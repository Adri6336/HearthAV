# SPDX-License-Identifier: GPL-2.0-only
"""HearthRoom Stage 4: 100% Deterministic Symbolic Natural-Language Realizer.

Implements a stratified computational-linguistics NLG pipeline (RST Document
Planner -> Lexical Aggregation -> Discourse Memory & Referring Expression
Generation -> English Morphological/Syntactic Surface Realizer) producing
Zoom-0 TL;DR, Zoom-1 cohesive narrative steps, and Zoom-2 proof trees with
zero neural weights, zero prompt-injection surface, and mandatory C11 escaping.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import hearthshell_actionable as hs_act
import hearthshell_atlas as hs_atlas
import hearthshell_dsl as hs_dsl
import hearthshell_lex as hs_lex
import hearthshell_pdg as hs_pdg

_FORBIDDEN_REASSURANCE = hs_act.FORBIDDEN_REASSURANCE_PHRASES

# Irregular English 3rd-person singular verb forms & morphological rules
_IRREGULAR_3SG = {
    "be": "is",
    "have": "has",
    "do": "does",
    "go": "goes",
    "copy": "copies",
    "modify": "modifies",
    "query": "queries",
    "verify": "verifies",
    "apply": "applies",
    "identify": "identifies",
    "try": "tries",
    "search": "searches",
    "watch": "watches",
    "fetch": "fetches",
    "switch": "switches",
    "flush": "flushes",
    "push": "pushes",
    "touch": "touches",
    "patch": "patches",
    "process": "processes",
    "compress": "compresses",
    "decompress": "decompresses",
    "access": "accesses",
    "pass": "passes",
}


def safe_lit(text: str, max_len: int = 120) -> str:
    """Escape every dynamic literal through C11 hs_lex.escape_display(Pango XML safe)."""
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


def inflect_3sg(verb_phrase: str) -> str:
    """Deterministically conjugate a base verb phrase to 3rd-person singular present."""
    vp = verb_phrase.strip()
    if not vp:
        return "runs"
    head, sep, tail = vp.partition(" ")
    low = head.lower()
    if low in _IRREGULAR_3SG:
        conj = _IRREGULAR_3SG[low]
    elif low.endswith(("s", "x", "z", "ch", "sh")):
        conj = low + "es"
    elif low.endswith("y") and len(low) >= 2 and low[-2] not in "aeiou":
        conj = low[:-1] + "ies"
    else:
        conj = low + "s"
    return f"{conj}{sep}{tail}"


def indef_article(noun: str) -> str:
    """Select 'a' or 'an' deterministically using English phonotactic rules."""
    w = noun.strip().lstrip("`\"'")
    if not w:
        return "a"
    low = w.lower()
    if low.startswith(("ssh", "http", "https", "elf", "ssl", "sql", "xml", "rpm", "apt", "aws", "ip", "nft", "x509")):
        return "an" if low[0] in ("s", "h", "e", "x", "r", "a", "i", "n") and not low.startswith("http") else "a"
    if low.startswith(("uni", "use", "url", "one")):
        return "a"
    if low[0] in "aeiou":
        return "an"
    return "a"


def oxford_list(items: list[str], *, limit: int = 4, quote: bool = True) -> str:
    non_empty = [x for x in items if x]
    if not non_empty:
        return ""
    cleaned = [safe_lit(x, 80) for x in non_empty[:limit]]
    fmt = [f"`{c}`" if quote else c for c in cleaned]
    extra = len(non_empty) - len(fmt)
    if extra > 0:
        return ", ".join(fmt) + f", and {extra} more"
    if len(fmt) == 1:
        return fmt[0]
    if len(fmt) == 2:
        return f"{fmt[0]} and {fmt[1]}"
    return ", ".join(fmt[:-1]) + f", and {fmt[-1]}"


def _capitalize_sentence(text: str) -> str:
    s = text.strip()
    if not s:
        return ""
    if s[0].isalpha():
        s = s[0].upper() + s[1:]
    if s[-1] not in ".!?":
        s += "."
    return s


# ============================================================================
# Discourse Memory & Referring Expression Generation (REG)
# ============================================================================

@dataclass
class _DiscourseEntity:
    entity_type: str  # "archive", "script", "directory", "file", "url", "stream"
    canonical: str
    first_step: int


class DiscourseMemory:
    """Tracks salient entities across realized steps for natural unambiguous anaphora."""

    def __init__(self) -> None:
        self._by_type: dict[str, list[_DiscourseEntity]] = {}

    def refer(self, entity_type: str, canonical: str, step_idx: int, *, full_label: str = "") -> str:
        c = canonical.strip()
        if not c:
            return full_label or f"the {entity_type}"
        items = self._by_type.setdefault(entity_type, [])
        existing = next((e for e in items if e.canonical == c), None)
        if existing is not None:
            # Use concise anaphor ONLY when unambiguous (sole entity of this kind in active discourse)
            if len(items) == 1 and step_idx - existing.first_step <= 3:
                return f"that {entity_type}"
            return f"`{safe_lit(c, 80)}`"
        items.append(_DiscourseEntity(entity_type=entity_type, canonical=c, first_step=step_idx))
        if full_label:
            return full_label
        return f"`{safe_lit(c, 80)}`"


# ============================================================================
# Idiom Realizers & Node Clause Realizers
# ============================================================================

def _realize_idiom(idiom: hs_pdg.IdiomMatch, discourse: DiscourseMemory, step_idx: int) -> str:
    iid = idiom.idiom_id
    s = idiom.slots

    if iid == "TOP_N_FREQUENCY_REPORT":
        src = f" in `{safe_lit(s['source'], 64)}`" if s.get("source") else " in the input stream"
        filt = f" matching `{safe_lit(s['filter'], 48)}`" if s.get("filter") else ""
        col = f" in {s['column']}" if s.get("column") else ""
        lim = f"top {safe_lit(str(s['limit']), 8)}" if s.get("limit") and s["limit"] != "top" else "most frequent"
        return _capitalize_sentence(f"ranks the {lim} values{col} across lines{filt}{src} (frequency count pipeline)")

    if iid == "STREAMING_TAR_OVER_SSH":
        comp = "compressed " if s.get("compressed") else ""
        src = safe_lit(s.get("source", "local files"), 64)
        host = safe_lit(s.get("host", "the remote host"), 64)
        return _capitalize_sentence(f"streams a {comp}tar copy of `{src}` over SSH directly to `{host}` without writing a local archive")

    if iid == "REMOTE_PIPE_TO_SHELL":
        url = safe_lit(s.get("url", "a remote server"), 96)
        sink = safe_lit(s.get("sink", "sh"), 24)
        root = " with administrator (`sudo`) privileges" if s.get("as_root") else ""
        discourse.refer("script", s.get("url", ""), step_idx, full_label=f"`{url}`")
        return _capitalize_sentence(f"downloads a remote script from `{url}` and pipes it straight into `{sink}`{root} without verifying it first (unpinned TOCTOU risk)")

    if iid == "GPG_KEYRING_IMPORT_PIPE":
        url = safe_lit(s.get("url", "a remote server"), 96)
        kr = safe_lit(s.get("keyring", "a keyring file"), 80)
        return _capitalize_sentence(f"downloads an OpenPGP signing key from `{url}`, converts it with `gpg --dearmor`, and installs it into `{kr}`")

    if iid == "CRED_HARVEST_EXFIL_PIPE":
        dest = safe_lit(s.get("dest", "a remote server"), 80)
        return _capitalize_sentence(f"reads sensitive local credentials and pipes them over the network to `{dest}`")

    if iid == "BULK_FIND_XARGS":
        find_s = str(s.get("find_summary", "Searches files")).rstrip(".")
        act = safe_lit(s.get("action", "a command"), 40)
        return _capitalize_sentence(f"{find_s}, then feeds every matching entry in batches into `{act}` via `xargs`")

    if iid == "FILTER_AND_COUNT":
        pat = safe_lit(s.get("pattern", ""), 48)
        src = f" in `{safe_lit(s['source'], 64)}`" if s.get("source") else ""
        return _capitalize_sentence(f"counts how many lines{src} match `{pat}`")

    if iid == "ARCHIVE_AND_ENCRYPT":
        src = safe_lit(s.get("source", "files"), 64)
        cr = safe_lit(s.get("crypto", "gpg"), 24)
        return _capitalize_sentence(f"archives `{src}` with `tar` and streams it directly into `{cr}` for encryption")

    if iid == "PKG_UPDATE_AND_INSTALL":
        mgr = safe_lit(s.get("manager", "apt"), 24)
        act = safe_lit(s.get("action", "install"), 24)
        pkgs = oxford_list(list(s.get("packages") or []), limit=5)
        root = " as administrator (`sudo`)" if s.get("as_root") else ""
        if pkgs:
            return _capitalize_sentence(f"refreshes the `{mgr}` package catalog and {inflect_3sg(act)} {pkgs}{root}")
        return _capitalize_sentence(f"refreshes the `{mgr}` package catalog and runs `{mgr} {act}`{root}")

    if iid == "VERIFIED_DOWNLOAD_EXTRACT":
        url = safe_lit(s.get("url", "a remote server"), 96)
        ver = safe_lit(s.get("verifier", "sha256sum"), 24)
        ext = safe_lit(s.get("extractor", "tar"), 24)
        return _capitalize_sentence(f"downloads an archive from `{url}`, verifies its integrity with `{ver}`, and extracts it using `{ext}`")

    if iid == "STAGED_DOWNLOAD_EXEC":
        url = safe_lit(s.get("url", "a remote server"), 96)
        fp = safe_lit(s.get("file", "the downloaded file"), 64)
        return _capitalize_sentence(f"downloads `{fp}` from `{url}`, marks it executable with `chmod`, and immediately runs it")

    if iid == "PROVISION_DIRECTORY":
        path_ref = discourse.refer("directory", s.get("path", ""), step_idx)
        extras: list[str] = []
        if s.get("owner"):
            extras.append(f"owned by `{safe_lit(s['owner'], 32)}`")
        if s.get("mode"):
            mode_desc, _, _ = hs_dsl.describe_chmod_mode(str(s["mode"]))
            extras.append(f"with permissions {mode_desc}")
        extra_s = " " + " and ".join(extras) if extras else ""
        return _capitalize_sentence(f"creates directory {path_ref}{extra_s}")

    if iid == "GIT_CLONE_AND_BUILD":
        url = safe_lit(s.get("url", "a Git repository"), 80)
        b = safe_lit(s.get("builder", "make"), 24)
        return _capitalize_sentence(f"clones `{url}`, enters the repository folder, and builds it using `{b}`")

    if iid == "SYSTEMD_RELOAD_ACTIVATE":
        act = safe_lit(s.get("action", "restart"), 24)
        units = oxford_list(list(s.get("units") or []), limit=4) or "the service"
        return _capitalize_sentence(f"reloads systemd unit definitions and {inflect_3sg(act)} {units}")

    return _capitalize_sentence(idiom.title)


def _control_prefix(node: hs_pdg.PdgNode) -> str:
    rel = node.control_rel
    if rel == "ON_SUCCESS":
        return "Only if the previous step succeeds, "
    if rel == "ON_FAILURE":
        return "Otherwise (if the previous step fails), "
    if rel == "BRANCH_IF" and node.condition_text:
        return f"If {safe_lit(node.condition_text, 80)}, "
    if rel == "BRANCH_ELIF" and node.condition_text:
        return f"Otherwise, if {safe_lit(node.condition_text, 80)}, "
    if rel == "BRANCH_ELSE":
        return "Otherwise, "
    if rel == "LOOP":
        if node.loop_var and node.loop_items:
            return f"For each `{safe_lit(node.loop_var, 24)}` in {oxford_list(node.loop_items, limit=4)}, "
        if node.condition_text:
            return f"Repeatedly ({safe_lit(node.condition_text, 72)}), "
        return "In a loop, "
    if rel == "CASE" and node.condition_text:
        return f"When {safe_lit(node.condition_text, 72)}, "
    if rel == "PIPE_NEXT":
        return "Takes the previous step's output and "
    return ""


def _context_prefix(node: hs_pdg.PdgNode) -> str:
    ctx = node.context_frame
    tgt = safe_lit(node.context_target, 64)
    if ctx == "REMOTE_SSH" and tgt:
        return f"Remotely on `{tgt}` over SSH, "
    if ctx == "CONTAINER" and tgt:
        return f"Inside container `{tgt}`, "
    if ctx == "SCHEDULED" and tgt:
        return f"Scheduled ({tgt}), "
    if ctx == "SUBSCRIPT" and tgt:
        return f"Inside `{tgt}`, "
    return ""


def _realize_single_node(
    node: hs_pdg.PdgNode,
    discourse: DiscourseMemory,
    step_idx: int,
    *,
    include_prefix: bool = True,
) -> str:
    # Unwrap transparent wrappers (sudo, nohup, timeout, ssh, docker) when they have a concrete child
    if node.children and node.binary in ("sudo", "pkexec", "doas"):
        child_s = _realize_single_node(node.children[0], discourse, step_idx, include_prefix=False).rstrip(".")
        who = f" as `{safe_lit(node.children[0].context_target, 32)}`" if node.children[0].context_target and node.children[0].context_target != "root" else " with administrator (`sudo`) privileges"
        prefix = (_control_prefix(node) if include_prefix else "")
        body = child_s[0].lower() + child_s[1:] if prefix and child_s else child_s
        return _capitalize_sentence(f"{prefix}{body}{who}")

    if node.children and node.binary == "ssh":
        host = safe_lit(node.children[0].context_target or (node.positionals[0] if node.positionals else "remote host"), 64)
        inner_parts = [_realize_single_node(ch, discourse, step_idx, include_prefix=(idx > 0)).rstrip(".") for idx, ch in enumerate(node.children[:3])]
        inner_joined = "; ".join(inner_parts)
        prefix = _control_prefix(node) if include_prefix else ""
        return _capitalize_sentence(f"{prefix}connects via SSH to `{host}` and runs: {inner_joined}")

    if node.children and node.binary in ("docker", "podman", "kubectl"):
        tgt = safe_lit(node.children[0].context_target, 64)
        inner_s = _realize_single_node(node.children[0], discourse, step_idx, include_prefix=False).rstrip(".")
        priv_note = " in PRIVILEGED mode (host-escape risk)" if any(f.token == "--privileged" for f in node.flags) else ""
        prefix = _control_prefix(node) if include_prefix else ""
        return _capitalize_sentence(f"{prefix}uses `{safe_lit(node.binary, 20)} {safe_lit(node.subcommand, 20)}` on `{tgt}`{priv_note} to run: {inner_s}")

    if node.children and node.binary in ("bash", "sh", "dash", "zsh", "env", "watch", "timeout", "nohup", "flock", "script", "systemd-run", "xargs"):
        inner_parts = [_realize_single_node(ch, discourse, step_idx, include_prefix=(idx > 0)).rstrip(".") for idx, ch in enumerate(node.children[:3])]
        inner_joined = "; ".join(inner_parts)
        wrapper_note = {
            "watch": "repeatedly runs",
            "timeout": "runs with a time limit",
            "nohup": "runs in the background immune to hangup",
            "xargs": "feeds input items into",
            "systemd-run": "launches in a transient systemd unit",
        }.get(node.binary, f"uses `{safe_lit(node.binary, 20)}` to run")
        prefix = (_control_prefix(node) + _context_prefix(node)) if include_prefix else ""
        return _capitalize_sentence(f"{prefix}{wrapper_note}: {inner_joined}")

    # Dedicated DSL summary wins when available (sed, awk, jq, find, chmod, firewall, openssl, tar, rsync, dd, python)
    if node.dsl is not None:
        core = node.dsl.summary.rstrip(".")
        # If find -exec also expanded a child command, weave what the called command does!
        if node.binary == "find" and node.children:
            child_desc = _realize_single_node(node.children[0], discourse, step_idx, include_prefix=False).rstrip(".")
            core += f" (which {child_desc[0].lower() + child_desc[1:]})"
        prefix = (_control_prefix(node) + _context_prefix(node)) if include_prefix else ""
        if prefix and core and core[0].isalpha():
            core = core[0].lower() + core[1:]
        return _capitalize_sentence(prefix + core)

    # Atlas-driven semantic clause synthesis
    prefix = (_control_prefix(node) + _context_prefix(node)) if include_prefix else ""
    b = safe_lit(node.binary, 40)

    # Subcommand-aware synthesis (git, systemctl, apt, docker, npm, pip, cargo, kubectl)
    sub_flag = next((f for f in node.flags if f.role_mask & hs_atlas.HS_FROLE_IS_SUBCOMMAND), None)
    notable_mods: list[str] = []
    for f in node.flags:
        if f is sub_flag or not f.recognized:
            continue
        if f.role_mask & (
            hs_atlas.HS_FROLE_DESTRUCTIVE
            | hs_atlas.HS_FROLE_SECURITY_WEAKEN
            | hs_atlas.HS_FROLE_PRIVILEGE
            | hs_atlas.HS_FROLE_FORCE
            | hs_atlas.HS_FROLE_RECURSIVE
            | hs_atlas.HS_FROLE_IN_PLACE
            | hs_atlas.HS_FROLE_DRY_RUN
            | hs_atlas.HS_FROLE_NET_UPLOAD
        ):
            notable_mods.append(f.desc)
        elif f.value and f.value_slot in ("output_file", "target_dir", "user", "port", "namespace"):
            notable_mods.append(f"{f.desc} (`{safe_lit(f.value, 48)}`)")
    notable_mods = notable_mods[:3]

    if sub_flag is not None:
        base = sub_flag.desc
        targets = oxford_list(node.positionals, limit=4)
        clause = f"uses `{b} {safe_lit(sub_flag.token, 24)}`: {base}"
        if targets:
            clause += f" for {targets}"
    elif node.atlas_summary:
        # Build natural verb-object clause using Atlas verb + positionals/URLs
        if node.binary in ("curl", "wget", "aria2c", "axel", "fetch"):
            url_s = oxford_list(node.urls, limit=2) or oxford_list(node.positionals, limit=2) or "a remote URL"
            has_upload = any(f.role_mask & hs_atlas.HS_FROLE_NET_UPLOAD for f in node.flags)
            if has_upload:
                clause = f"sends data to {url_s} using `{b}`"
            elif node.write_paths:
                out_ref = discourse.refer("file", node.write_paths[0], step_idx)
                clause = f"downloads {url_s} and saves it to {out_ref} using `{b}`"
            else:
                clause = f"downloads {url_s} using `{b}`"
        elif node.binary == "mkdir" and node.positionals:
            dir_ref = discourse.refer("directory", node.positionals[0], step_idx) if len(node.positionals) == 1 else oxford_list(node.positionals, limit=4)
            clause = f"creates directory {dir_ref}" if len(node.positionals) == 1 else f"creates directories {dir_ref}"
        elif node.binary == "rm" and node.positionals:
            tgts = oxford_list(node.positionals, limit=4)
            clause = f"permanently deletes {tgts}"
        elif node.binary in ("cp", "mv") and len(node.positionals) >= 2:
            verb_s = "copies" if node.binary == "cp" else "moves"
            clause = f"{verb_s} {oxford_list(node.positionals[:-1], limit=3)} to `{safe_lit(node.positionals[-1], 64)}`"
        elif node.binary in ("grep", "egrep", "fgrep", "rg") and node.positionals:
            pat = safe_lit(node.positionals[0], 48)
            files = oxford_list(node.positionals[1:], limit=3)
            clause = f"searches {files or 'input'} for lines matching `{pat}` using `{b}`"
        elif node.binary in ("cat", "head", "tail", "less", "bat") and node.positionals:
            clause = f"{inflect_3sg(node.atlas_verb)} {oxford_list(node.positionals, limit=4)} using `{b}`"
        elif node.positionals:
            clause = f"{node.atlas_summary} ({oxford_list(node.positionals, limit=3)})"
        else:
            clause = node.atlas_summary
    else:
        targets = oxford_list(node.positionals, limit=3)
        clause = f"runs local or custom command `{b}`" + (f" with {targets}" if targets else "")

    if notable_mods:
        clause += " (" + "; ".join(notable_mods) + ")"

    # Attach non-trivial redirections
    redir_notes: list[str] = []
    for r in node.redirections[:2]:
        op, tgt = r.get("op", ""), r.get("target", "")
        if not tgt:
            continue
        if op == ">>":
            redir_notes.append(f"appending output to `{safe_lit(tgt, 64)}`")
        elif op in (">", ">|") and tgt != "/dev/null":
            redir_notes.append(f"writing output to `{safe_lit(tgt, 64)}`")
        elif op in ("&>", "&>>") and tgt != "/dev/null":
            redir_notes.append(f"redirecting output and errors to `{safe_lit(tgt, 64)}`")
        elif op == "<":
            redir_notes.append(f"reading input from `{safe_lit(tgt, 64)}`")
    if redir_notes:
        clause += ", " + " and ".join(redir_notes)

    return _capitalize_sentence(prefix + clause)


# ============================================================================
# Microplanner: Lexical Aggregation Across Consecutive Homogeneous Nodes
# ============================================================================

def _try_aggregate_nodes(nodes: list[hs_pdg.PdgNode], start: int, consumed: set[int]) -> tuple[str, int] | None:
    """Fuse consecutive identical-verb local commands (`mkdir a; mkdir b`, `rm x; rm y`, etc.)."""
    n0 = nodes[start]
    if n0.binary not in ("mkdir", "rm", "touch", "chmod", "export") or n0.children or n0.pipeline_group > 0:
        return None
    grouped = [n0]
    j = start + 1
    while j < len(nodes):
        nj = nodes[j]
        if (
            nj.node_id not in consumed
            and nj.binary == n0.binary
            and nj.context_frame == n0.context_frame
            and nj.control_rel in ("SEQ", "ON_SUCCESS")
            and not nj.children
            and nj.pipeline_group <= 0
            and [f.token for f in nj.flags] == [f.token for f in n0.flags]
        ):
            grouped.append(nj)
            j += 1
        else:
            break
    if len(grouped) < 2:
        return None
    all_targets = [p for g in grouped for p in g.positionals]
    if not all_targets:
        return None
    if n0.binary == "mkdir":
        return _capitalize_sentence(f"creates directories {oxford_list(all_targets, limit=5)}"), len(grouped)
    if n0.binary == "rm":
        rec = " recursively" if any(f.token in ("-r", "-R", "--recursive") for f in n0.flags) else ""
        return _capitalize_sentence(f"permanently deletes{rec} {oxford_list(all_targets, limit=5)}"), len(grouped)
    if n0.binary == "touch":
        return _capitalize_sentence(f"creates or updates timestamps on {oxford_list(all_targets, limit=5)}"), len(grouped)
    if n0.binary == "export":
        names = [t.split("=", 1)[0] for t in all_targets]
        return _capitalize_sentence(f"exports environment variables {oxford_list(names, limit=5)} for child processes"), len(grouped)
    return None


# ============================================================================
# Top-Level Chinese Room Realizer (Zoom 0 TL;DR, Zoom 1 Narrative, Zoom 2 Proof)
# ============================================================================

def realize_pdg(
    graph: hs_pdg.PdgGraph,
    *,
    tier_num: int = 0,
    threat_summaries: list[str] | None = None,
    threat_effects: list[dict[str, Any]] | None = None,
    tls_assessment: dict[str, Any] | None = None,
    local_target_notes: list[str] | None = None,
) -> dict[str, Any]:
    """Compile a PDG + E-Graph idioms into Zoom 0/1/2 deterministic plain-English views."""
    discourse = DiscourseMemory()
    idiom_by_first: dict[int, hs_pdg.IdiomMatch] = {}
    idiom_member_ids: set[int] = set()
    for idm in graph.idioms:
        if idm.node_ids:
            idiom_by_first[idm.node_ids[0]] = idm
            idiom_member_ids.update(idm.node_ids)

    narrative_steps: list[str] = []
    seen_steps: set[str] = set()

    def _emit(sentence: str) -> None:
        s = sentence.strip()
        if s and s not in seen_steps:
            seen_steps.add(s)
            narrative_steps.append(s)

    # 1. Risk Hoisting (Invariant H6): High/Critical security findings ALWAYS lead!
    for ts in (threat_summaries or []):
        _emit(ts)

    # 2. Walk PDG in causal order, realizing E-Graph idioms & aggregated clusters
    i = 0
    nodes = graph.nodes
    while i < len(nodes):
        node = nodes[i]
        if node.node_id in idiom_by_first:
            idm = idiom_by_first[node.node_id]
            _emit(_realize_idiom(idm, discourse, len(narrative_steps)))
            i += 1
            continue
        if node.node_id in idiom_member_ids:
            i += 1
            continue
        agg = _try_aggregate_nodes(nodes, i, idiom_member_ids)
        if agg is not None:
            sent, span = agg
            _emit(sent)
            i += span
            continue
        _emit(_realize_single_node(node, discourse, len(narrative_steps)))
        i += 1

    # 3. Append local-target resolution notes (e.g. verified dpkg package / local script summary)
    for note in (local_target_notes or []):
        _emit(note)

    # 4. Synthesize Zoom-0 Executive TL;DR (1 concise verdict-consistent sentence)
    if threat_summaries:
        tldr = threat_summaries[0]
    elif graph.idioms:
        tldr = _realize_idiom(graph.idioms[0], DiscourseMemory(), 0)
    elif len(narrative_steps) == 1:
        tldr = narrative_steps[0]
    elif narrative_steps:
        first = narrative_steps[0].rstrip(".")
        tldr = f"{first} (plus {len(narrative_steps) - 1} additional step{'s' if len(narrative_steps) != 2 else ''})."
    else:
        tldr = "No executable shell commands found."

    # 5. Enforce Multi-Threat TL;DR Synthesis, Verdict Consistency & Zero False Reassurance on T3/T4
    if tier_num >= 3:
        tldr = hs_act.synthesize_verdict_consistent_tldr(
            tier_num=tier_num,
            headline=tldr,
            base_tldr=tldr,
            effects=list(threat_effects or ()),
            tls_assessment=tls_assessment,
        )
        narrative_steps = [
            hs_act.ensure_pango_safe(s)
            for s in narrative_steps
            if not hs_act.contains_false_reassurance(s)
        ]
    else:
        tldr = hs_act.ensure_pango_safe(tldr)
        narrative_steps = [hs_act.ensure_pango_safe(s) for s in narrative_steps]

    # 6. Build Zoom-2 Expandable Proof Tree (flag-by-flag + sub-command tree)
    proof_tree: list[dict[str, Any]] = []
    for n in nodes[:32]:
        proof_tree.append(
            {
                "command": safe_lit(n.binary, 48),
                "raw_head": safe_lit(n.raw_head, 80),
                "what_it_is": safe_lit(n.atlas_summary or f"command `{n.binary}`", 140),
                "category": n.atlas_category,
                "source": n.atlas_source,
                "context": n.context_frame,
                "control": n.control_rel,
                "flags": [
                    {
                        "flag": safe_lit(f.token, 40),
                        "meaning": safe_lit(f.desc, 140),
                        "value": safe_lit(f.value, 80),
                        "recognized": f.recognized,
                    }
                    for f in n.flags[:12]
                ],
                "dsl_breakdown": n.dsl.to_dict() if n.dsl is not None else None,
                "invoked_subcommands": [
                    {
                        "command": safe_lit(ch.binary, 48),
                        "context": ch.context_frame,
                        "summary": _realize_single_node(ch, DiscourseMemory(), 0, include_prefix=False),
                    }
                    for ch in n.children[:6]
                ],
            }
        )

    return {
        "schema_version": "hearthroom.nlg.v1",
        "tldr": tldr,
        "narrative_steps": narrative_steps[:48],
        "idioms_matched": [m.to_dict() for m in graph.idioms],
        "proof_tree": proof_tree,
        "pdg_summary": {
            "node_count": len(nodes),
            "edge_count": len(graph.edges),
            "idiom_count": len(graph.idioms),
            "truncated": graph.truncated,
        },
    }

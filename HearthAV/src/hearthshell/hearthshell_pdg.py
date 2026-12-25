# SPDX-License-Identifier: GPL-2.0-only
"""HearthRoom Stage 2-3: Interprocedural Shell PDG, Flag Unifier & E-Graph Idiom Rewriter.

Lifts HearthShell's Pillar A/B AST and symbolic environment into a typed Program
Dependence Graph (control flow, dataflow, context frames, flag semantics, nested
sub-command recursion up to depth 4) and applies bounded confluent algebraic
idiom rewriting to synthesize high-level operational intent deterministically.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
import shlex
from typing import Any

import hearthshell_atlas as hs_atlas
import hearthshell_dsl as hs_dsl
import hearthshell_parser as hs_parser

MAX_PDG_NODES = 128
MAX_SUBCMD_DEPTH = 4
MAX_REWRITE_PASSES = 4

_URL_RE = re.compile(r"(?:https?|ftp|tftp)://[^\s'\"`<>()]+", re.IGNORECASE)
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

_PRIV_WRAPPERS = frozenset({"sudo", "pkexec", "doas", "su"})
_SIMPLE_WRAPPERS = frozenset({"nohup", "setsid", "command", "builtin", "time", "exec", "nice", "ionice", "stdbuf"})
_SHELL_BINS = frozenset({"sh", "bash", "dash", "zsh", "ksh", "ash", "mksh", "fish"})
_DOWNLOAD_BINS = frozenset({"curl", "wget", "aria2c", "axel", "fetch", "lwp-download"})
_HASH_VERIFY_BINS = frozenset({"sha256sum", "sha512sum", "sha1sum", "md5sum", "b2sum", "gpg", "gpg2", "minisign", "cosign"})
_PKG_INSTALL_BINS = frozenset({"apt", "apt-get", "dnf", "yum", "zypper", "apk", "pacman"})
_BUILD_BINS = frozenset({"make", "gmake", "cmake", "ninja", "cargo", "npm", "yarn", "pnpm", "pip", "pip3", "go"})
_ARCHIVE_BINS = frozenset({"tar", "unzip", "gzip", "gunzip", "bzip2", "xz", "7z"})
_CRED_HINTS = (".ssh/", ".aws/", ".kube/", ".gnupg", "/etc/shadow", "key4.db", "logins.json", ".git-credentials", ".netrc")


@dataclass
class ParsedFlag:
    token: str
    desc: str
    value: str = ""
    value_slot: str = ""
    role_mask: int = 0
    impact_delta: int = 0
    recognized: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "token": self.token,
            "desc": self.desc,
            "value": self.value,
            "value_slot": self.value_slot,
            "recognized": self.recognized,
            "impact_delta": self.impact_delta,
        }


@dataclass
class PdgNode:
    node_id: int
    binary: str
    raw_head: str
    argv: list[str]
    control_rel: str = "SEQ"          # SEQ, ON_SUCCESS, ON_FAILURE, PIPE_NEXT, BRANCH_IF, BRANCH_ELSE, LOOP, CASE, BACKGROUND, SUBSHELL
    context_frame: str = "LOCAL_USER" # LOCAL_USER, ROOT_SUDO, REMOTE_SSH, CONTAINER, SCHEDULED, SUBSCRIPT
    context_target: str = ""
    condition_text: str = ""
    loop_var: str = ""
    loop_items: list[str] = field(default_factory=list)
    subcommand: str = ""
    atlas_summary: str = ""
    atlas_category: str = "unknown"
    atlas_verb: str = "run"
    atlas_role_mask: int = 0
    atlas_source: str = "unknown"
    flags: list[ParsedFlag] = field(default_factory=list)
    positionals: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    read_paths: list[str] = field(default_factory=list)
    write_paths: list[str] = field(default_factory=list)
    redirections: list[dict[str, str]] = field(default_factory=list)
    dsl: hs_dsl.DslAnalysis | None = None
    children: list[PdgNode] = field(default_factory=list)
    impact: int = 0
    pipeline_group: int = -1
    depth: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "binary": self.binary,
            "raw_head": self.raw_head,
            "subcommand": self.subcommand,
            "control_rel": self.control_rel,
            "context_frame": self.context_frame,
            "context_target": self.context_target,
            "condition_text": self.condition_text,
            "atlas_summary": self.atlas_summary,
            "atlas_category": self.atlas_category,
            "atlas_source": self.atlas_source,
            "flags": [f.to_dict() for f in self.flags[:16]],
            "positionals": list(self.positionals[:10]),
            "urls": list(self.urls[:6]),
            "read_paths": list(self.read_paths[:8]),
            "write_paths": list(self.write_paths[:8]),
            "redirections": list(self.redirections[:6]),
            "dsl": self.dsl.to_dict() if self.dsl is not None else None,
            "children": [c.to_dict() for c in self.children[:8]],
            "impact": self.impact,
            "pipeline_group": self.pipeline_group,
        }


@dataclass
class IdiomMatch:
    idiom_id: str
    title: str
    node_ids: list[int]
    slots: dict[str, Any] = field(default_factory=dict)
    impact: int = 0
    is_threat: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "idiom_id": self.idiom_id,
            "title": self.title,
            "node_ids": list(self.node_ids),
            "slots": dict(self.slots),
            "impact": self.impact,
            "is_threat": self.is_threat,
        }


@dataclass
class PdgGraph:
    nodes: list[PdgNode] = field(default_factory=list)
    edges: list[dict[str, Any]] = field(default_factory=list)
    idioms: list[IdiomMatch] = field(default_factory=list)
    truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_count": len(self.nodes),
            "nodes": [n.to_dict() for n in self.nodes],
            "edges": list(self.edges[:128]),
            "idioms": [m.to_dict() for m in self.idioms],
            "truncated": self.truncated,
        }


# ============================================================================
# Constraint-Based Option & Argument Unifier (Powered by C11 mmap Atlas)
# ============================================================================

def unify_command_args(
    atlas: hs_atlas.HearthShellAtlas,
    binary: str,
    args: list[str],
) -> tuple[hs_atlas.CommandSpec | None, str, list[ParsedFlag], list[str]]:
    """Unify argv against the zero-copy atlas supporting short bundling & subcommands."""
    spec = atlas.lookup_cmd(binary)
    parsed_flags: list[ParsedFlag] = []
    positionals: list[str] = []
    subcommand = ""
    end_of_opts = False
    i = 0
    n = len(args)

    while i < n:
        tok = args[i]
        if end_of_opts:
            positionals.append(tok)
            i += 1
            continue
        if tok == "--":
            end_of_opts = True
            i += 1
            continue

        # Long option --flag or --flag=val
        if tok.startswith("--") and len(tok) > 2:
            if "=" in tok:
                opt, val = tok.split("=", 1)
                fspec = atlas.lookup_flag(spec, opt) if spec else None
                if fspec is not None:
                    parsed_flags.append(
                        ParsedFlag(opt, fspec.desc, val, fspec.value_slot, fspec.role_mask, fspec.impact_delta, True)
                    )
                else:
                    parsed_flags.append(ParsedFlag(opt, f"sets option `{opt}`", val, "", 0, 0, False))
                i += 1
                continue
            fspec = atlas.lookup_flag(spec, tok) if spec else None
            if fspec is not None:
                val = ""
                if fspec.arity >= 1 and i + 1 < n:
                    val = args[i + 1]
                    i += 2
                else:
                    i += 1
                parsed_flags.append(
                    ParsedFlag(tok, fspec.desc, val, fspec.value_slot, fspec.role_mask, fspec.impact_delta, True)
                )
                continue
            parsed_flags.append(ParsedFlag(tok, f"uses option `{tok}`", "", "", 0, 0, False))
            i += 1
            continue

        # Short option -x or bundled -xzvf (unless single '-' representing stdin/stdout)
        if tok.startswith("-") and len(tok) > 1:
            # Exact match first (handles -Syu, -it, -nv, -name, -exec, -type, etc.)
            fspec = atlas.lookup_flag(spec, tok) if spec else None
            if fspec is not None:
                val = ""
                if fspec.arity == 1 and i + 1 < n:
                    val = args[i + 1]
                    i += 2
                elif fspec.arity == 2:
                    # Variable-length (e.g., find -exec ... ;)
                    j = i + 1
                    chunk: list[str] = []
                    while j < n and args[j] not in (";", "+"):
                        chunk.append(args[j])
                        j += 1
                    val = " ".join(chunk)
                    i = j + 1 if j < n else j
                else:
                    i += 1
                parsed_flags.append(
                    ParsedFlag(tok, fspec.desc, val, fspec.value_slot, fspec.role_mask, fspec.impact_delta, True)
                )
                continue

            # Expand bundled single-character POSIX flags like `-xzvf` or `-rf` or `-fsSL`
            if spec is not None and len(tok) > 2 and tok[1:].isalpha():
                j = 1
                matched_any = False
                consumed_next = False
                bundle_flags: list[ParsedFlag] = []
                while j < len(tok):
                    ch_tok = "-" + tok[j]
                    ch_spec = atlas.lookup_flag(spec, ch_tok)
                    if ch_spec is not None:
                        matched_any = True
                        if ch_spec.arity >= 1:
                            if j + 1 < len(tok):
                                val = tok[j + 1 :]
                                bundle_flags.append(
                                    ParsedFlag(ch_tok, ch_spec.desc, val, ch_spec.value_slot, ch_spec.role_mask, ch_spec.impact_delta, True)
                                )
                                break
                            if i + 1 < n:
                                val = args[i + 1]
                                consumed_next = True
                                bundle_flags.append(
                                    ParsedFlag(ch_tok, ch_spec.desc, val, ch_spec.value_slot, ch_spec.role_mask, ch_spec.impact_delta, True)
                                )
                                break
                        bundle_flags.append(
                            ParsedFlag(ch_tok, ch_spec.desc, "", ch_spec.value_slot, ch_spec.role_mask, ch_spec.impact_delta, True)
                        )
                    else:
                        bundle_flags.append(ParsedFlag(ch_tok, f"flag `{ch_tok}`", "", "", 0, 0, False))
                    j += 1
                if matched_any:
                    parsed_flags.extend(bundle_flags)
                    i += 2 if consumed_next else 1
                    continue

            # Attached value like -ofile or -p2222
            if spec is not None and len(tok) > 2:
                head_spec = atlas.lookup_flag(spec, tok[:2])
                if head_spec is not None and head_spec.arity >= 1:
                    parsed_flags.append(
                        ParsedFlag(tok[:2], head_spec.desc, tok[2:], head_spec.value_slot, head_spec.role_mask, head_spec.impact_delta, True)
                    )
                    i += 1
                    continue

            parsed_flags.append(ParsedFlag(tok, f"uses flag `{tok}`", "", "", 0, 0, False))
            i += 1
            continue

        # Positional or subcommand
        if not subcommand and spec is not None:
            sub_spec = atlas.lookup_flag(spec, tok)
            if sub_spec is not None and (sub_spec.role_mask & hs_atlas.HS_FROLE_IS_SUBCOMMAND):
                subcommand = tok
                parsed_flags.append(
                    ParsedFlag(tok, sub_spec.desc, "", sub_spec.value_slot, sub_spec.role_mask, sub_spec.impact_delta, True)
                )
                i += 1
                continue
        positionals.append(tok)
        i += 1

    return spec, subcommand, parsed_flags, positionals


# ============================================================================
# Nested / Delegated Sub-Command Extractor (Unconditional Benign + Threat!)
# ============================================================================

def _extract_delegated_subcommand(
    binary: str,
    args: list[str],
    subcommand: str,
    positionals: list[str],
    dsl: hs_dsl.DslAnalysis | None,
) -> tuple[str, str, list[str] | None, str | None]:
    """Return `(child_context, child_target, child_argv, child_shell_str)` if `binary` delegates execution."""
    # 1. Privilege wrappers: sudo / pkexec / doas / su
    if binary in ("sudo", "pkexec", "doas"):
        target_user = "root"
        i = 0
        opts_with_val = {"-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U", "--user"}
        while i < len(args):
            a = args[i]
            if a == "--":
                i += 1
                break
            if a in ("-u", "--user") and i + 1 < len(args):
                target_user = args[i + 1]
                i += 2
                continue
            if a in opts_with_val and i + 1 < len(args):
                i += 2
                continue
            if a.startswith("-") or _ENV_ASSIGN_RE.match(a):
                i += 1
                continue
            break
        inner = args[i:]
        if inner:
            return "ROOT_SUDO", target_user, inner, None
        return "", "", None, None

    if binary == "su":
        for i, a in enumerate(args):
            if a in ("-c", "--command") and i + 1 < len(args):
                return "ROOT_SUDO", "root", None, args[i + 1]
        return "", "", None, None

    # 2. Shell -c invocation: bash -c '...' / sh -lc '...'
    if binary in _SHELL_BINS:
        for i, a in enumerate(args):
            if (a in ("-c", "-lc", "-ec", "-xc", "-ce") or (a.startswith("-") and not a.startswith("--") and "c" in a[1:])) and i + 1 < len(args):
                return "LOCAL_USER", binary, None, args[i + 1]
        return "", "", None, None

    # 3. SSH remote command: ssh [opts] [user@]host command...
    if binary == "ssh":
        opts_with_val = {"-i", "-p", "-L", "-R", "-D", "-o", "-J", "-F", "-b", "-c", "-e", "-l", "-m", "-S", "-W", "-w"}
        i = 0
        host = ""
        while i < len(args):
            a = args[i]
            if a == "--":
                i += 1
                break
            if a in opts_with_val and i + 1 < len(args):
                i += 2
                continue
            if a.startswith("-"):
                i += 1
                continue
            host = a
            i += 1
            break
        remote_parts = args[i:]
        if host and remote_parts:
            shell_str = remote_parts[0] if len(remote_parts) == 1 else " ".join(remote_parts)
            return "REMOTE_SSH", host, None, shell_str
        return "", "", None, None

    # 4. Docker / Podman / nerdctl run|exec, kubectl exec|debug
    if binary in ("docker", "podman", "nerdctl") and subcommand in ("run", "exec"):
        opts_with_val = {
            "-v", "--volume", "--mount", "-p", "--publish", "-e", "--env", "--env-file",
            "-u", "--user", "-w", "--workdir", "--name", "--network", "--net", "--pid",
            "--cap-add", "--cap-drop", "--entrypoint", "--platform", "--restart", "-m", "--memory",
        }
        i = 0
        # advance past subcommand
        while i < len(args) and args[i] != subcommand:
            i += 1
        i += 1
        target_container = ""
        while i < len(args):
            a = args[i]
            if a in opts_with_val and i + 1 < len(args):
                i += 2
                continue
            if a.startswith("-"):
                i += 1
                continue
            target_container = a
            i += 1
            break
        inner = args[i:]
        if target_container and inner:
            return "CONTAINER", target_container, inner, None
        return "", "", None, None

    if binary == "kubectl" and subcommand == "exec":
        if "--" in args:
            idx = args.index("--")
            pod = positionals[0] if positionals else "pod"
            inner = args[idx + 1 :]
            if inner:
                return "CONTAINER", pod, inner, None
        return "", "", None, None

    # 5. find -exec / -execdir / -ok
    if binary == "find" and dsl is not None and dsl.inner_argvs:
        return "LOCAL_USER", "each matching file", dsl.inner_argvs[0], None

    # 6. xargs
    if binary == "xargs":
        opts_with_val = {"-I", "-i", "-L", "-l", "-n", "-P", "-s", "-d", "-E", "-a", "--max-args", "--max-procs", "--delimiter"}
        i = 0
        while i < len(args):
            a = args[i]
            if a == "--":
                i += 1
                break
            if a in opts_with_val and i + 1 < len(args):
                i += 2
                continue
            if a.startswith("-"):
                i += 1
                continue
            break
        inner = args[i:]
        if inner:
            return "LOCAL_USER", "each input item", inner, None
        return "", "", None, None

    # 7. Utility wrappers: env, watch, timeout, nohup, flock, script, systemd-run, taskset, chrt, numactl, strace
    if binary == "env":
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-S", "--split-string") and i + 1 < len(args):
                return "LOCAL_USER", "env -S", None, args[i + 1]
            if a.startswith("--split-string="):
                return "LOCAL_USER", "env -S", None, a.split("=", 1)[1]
            if a in ("-u", "-C") and i + 1 < len(args):
                i += 2
                continue
            if a.startswith("-") or _ENV_ASSIGN_RE.match(a):
                i += 1
                continue
            break
        if i < len(args):
            return "LOCAL_USER", "env", args[i:], None
        return "", "", None, None

    if binary in ("timeout", "watch", "taskset", "chrt", "numactl", "systemd-run", "flock", "strace", "ltrace", "script"):
        if binary == "script":
            for i, a in enumerate(args):
                if a in ("-c", "--command") and i + 1 < len(args):
                    return "LOCAL_USER", "script", None, args[i + 1]
            return "", "", None, None
        opts_with_val = {"-n", "--interval", "-c", "-f", "-p", "-k", "-s", "-o", "-e", "-w", "--wait", "--unit", "--property"}
        i = 0
        skipped_first_pos = False
        while i < len(args):
            a = args[i]
            if a == "--":
                i += 1
                break
            if a in opts_with_val and i + 1 < len(args):
                if binary == "flock" and a in ("-c", "--command"):
                    return "LOCAL_USER", "flock", None, args[i + 1]
                i += 2
                continue
            if a.startswith("-"):
                i += 1
                continue
            if binary in ("timeout", "flock") and not skipped_first_pos:
                skipped_first_pos = True
                i += 1
                continue
            break
        if i < len(args):
            return "LOCAL_USER", binary, args[i:], None

    if binary in _SIMPLE_WRAPPERS:
        i = 0
        while i < len(args) and args[i].startswith("-"):
            i += 1
        if i < len(args):
            return "LOCAL_USER", binary, args[i:], None

    return "", "", None, None


# ============================================================================
# AST -> PDG Builder
# ============================================================================

def _word_text(word: Any) -> str:
    if not isinstance(word, hs_parser.Word):
        return str(word or "")
    if word.parts:
        out: list[str] = []
        for p in word.parts:
            if isinstance(p, (hs_parser.LiteralPart, hs_parser.SingleQuotedPart)):
                out.append(p.text)
            elif isinstance(p, hs_parser.AnsiCQuotedPart):
                out.append(p.decoded)
            elif isinstance(p, hs_parser.DoubleQuotedPart):
                for sub in p.parts:
                    if isinstance(sub, hs_parser.LiteralPart):
                        out.append(sub.text)
                    elif isinstance(sub, hs_parser.VarExpansionPart):
                        out.append(sub.raw or f"${sub.name}")
                    else:
                        out.append(getattr(sub, "raw", ""))
            else:
                out.append(getattr(p, "raw", ""))
        joined = "".join(out)
        if joined:
            return joined
    return word.raw


def _summarize_condition_node(node: Any) -> str:
    """Turn a Bash `if`/`while` condition AST node into crisp plain-English condition text."""
    if isinstance(node, hs_parser.Script) and node.statements:
        return _summarize_condition_node(node.statements[0])
    if isinstance(node, hs_parser.List) and node.items:
        return _summarize_condition_node(node.items[0])
    if isinstance(node, hs_parser.Pipeline) and node.commands:
        neg = "not " if node.negated else ""
        return neg + _summarize_condition_node(node.commands[0])
    if isinstance(node, hs_parser.CondExpr):
        raw = node.raw.strip()
        m_unary = re.match(r"^\[\[\s*(!\s*)?(-[defLrwxsznh])\s+([^\]]+?)\s*\]\]$", raw)
        if m_unary:
            neg_s, op, tgt = m_unary.groups()
            desc = {
                "-d": f"directory `{tgt}` exists",
                "-f": f"file `{tgt}` exists",
                "-e": f"`{tgt}` exists",
                "-L": f"`{tgt}` is a symbolic link",
                "-r": f"`{tgt}` is readable",
                "-w": f"`{tgt}` is writable",
                "-x": f"`{tgt}` is executable",
                "-s": f"`{tgt}` is non-empty",
                "-z": f"`{tgt}` is empty",
                "-n": f"`{tgt}` is non-empty",
            }.get(op, f"condition `{raw}` holds")
            return (f"NOT ({desc})" if neg_s else desc)
        return f"condition `{raw[:80]}` holds"
    if isinstance(node, hs_parser.SimpleCommand) and node.words:
        toks = [_word_text(w) for w in node.words]
        head = toks[0]
        if head in ("[", "test"):
            inner = [t for t in toks[1:] if t != "]"]
            neg = False
            if inner and inner[0] == "!":
                neg = True
                inner = inner[1:]
            if len(inner) >= 2 and inner[0] in ("-d", "-f", "-e", "-r", "-w", "-x", "-z", "-n", "-s"):
                op, tgt = inner[0], inner[1]
                desc = {
                    "-d": f"directory `{tgt}` exists",
                    "-f": f"file `{tgt}` exists",
                    "-e": f"`{tgt}` exists",
                    "-r": f"`{tgt}` is readable",
                    "-w": f"`{tgt}` is writable",
                    "-x": f"`{tgt}` is executable",
                    "-s": f"`{tgt}` is non-empty",
                    "-z": f"`{tgt}` is empty",
                    "-n": f"`{tgt}` is non-empty",
                }[op]
                return f"`{tgt}` does not exist" if (neg and op in ("-d", "-f", "-e")) else (f"not ({desc})" if neg else desc)
        if head == "command" and len(toks) >= 3 and toks[1] == "-v":
            return f"command `{toks[2]}` is installed"
        if head == "which" and len(toks) >= 2:
            return f"command `{toks[1]}` is installed"
        if head == "grep":
            return f"`{' '.join(toks[:4])}` finds a match"
        return f"`{' '.join(toks[:4])}` succeeds"
    return "the condition succeeds"


class _PdgBuilder:
    def __init__(self, atlas: hs_atlas.HearthShellAtlas, recovered_by_line: list[dict[str, Any]] | None = None) -> None:
        self.atlas = atlas
        self.recovered = recovered_by_line or []
        self.graph = PdgGraph()
        self._next_id = 1
        self._next_pipe = 1
        self._file_writers: dict[str, int] = {}

    def _alloc_id(self) -> int:
        nid = self._next_id
        self._next_id += 1
        return nid

    def build_command_node(
        self,
        argv: list[str],
        *,
        redirections: list[dict[str, str]] | None = None,
        control_rel: str = "SEQ",
        context_frame: str = "LOCAL_USER",
        context_target: str = "",
        condition_text: str = "",
        loop_var: str = "",
        loop_items: list[str] | None = None,
        pipeline_group: int = -1,
        depth: int = 0,
    ) -> PdgNode | None:
        if not argv or len(self.graph.nodes) >= MAX_PDG_NODES:
            if len(self.graph.nodes) >= MAX_PDG_NODES:
                self.graph.truncated = True
            return None
        raw_head = argv[0]
        binary = raw_head.rsplit("/", 1)[-1]
        args = argv[1:]

        spec, subcommand, flags, positionals = unify_command_args(self.atlas, binary, args)
        dsl = hs_dsl.analyze_dsl(spec.dsl_kind, binary, args) if (spec and spec.dsl_kind) else None

        urls: list[str] = []
        read_paths: list[str] = []
        write_paths: list[str] = []
        for tok in args:
            for m in _URL_RE.finditer(tok):
                u = m.group(0).rstrip(".,;:'\")")
                if u not in urls:
                    urls.append(u)
        for f in flags:
            if f.value:
                if f.role_mask & hs_atlas.HS_FROLE_PATH_WRITE:
                    write_paths.append(f.value)
                elif f.role_mask & hs_atlas.HS_FROLE_PATH_READ:
                    read_paths.append(f.value)
        if dsl is not None:
            for u in dsl.urls:
                if u not in urls:
                    urls.append(u)
            for p in dsl.read_paths:
                if p not in read_paths:
                    read_paths.append(p)
            for p in dsl.write_paths:
                if p not in write_paths:
                    write_paths.append(p)

        redirs = list(redirections or [])
        for r in redirs:
            op = r.get("op", "")
            tgt = r.get("target", "")
            if not tgt or tgt in ("/dev/null", "/dev/stdout", "/dev/stderr", "1", "2"):
                continue
            if op in (">", ">>", ">|", "&>", "&>>"):
                if tgt not in write_paths:
                    write_paths.append(tgt)
            elif op == "<":
                if tgt not in read_paths:
                    read_paths.append(tgt)

        # Compute base semantic impact
        impact = spec.base_impact if spec is not None else 1
        for f in flags:
            if f.impact_delta > impact:
                impact = f.impact_delta
        if dsl is not None and dsl.impact > impact:
            impact = dsl.impact
        if context_frame == "ROOT_SUDO":
            impact = max(impact, 2)

        node = PdgNode(
            node_id=self._alloc_id(),
            binary=binary,
            raw_head=raw_head,
            argv=list(argv),
            control_rel=control_rel,
            context_frame=context_frame,
            context_target=context_target,
            condition_text=condition_text,
            loop_var=loop_var,
            loop_items=list(loop_items or []),
            subcommand=subcommand,
            atlas_summary=spec.summary if spec is not None else "",
            atlas_category=spec.category if spec is not None else "unknown",
            atlas_verb=spec.verb if spec is not None else "run",
            atlas_role_mask=spec.role_mask if spec is not None else 0,
            atlas_source=spec.source if spec is not None else "unknown",
            flags=flags,
            positionals=positionals,
            urls=urls,
            read_paths=read_paths,
            write_paths=write_paths,
            redirections=redirs,
            dsl=dsl,
            impact=impact,
            pipeline_group=pipeline_group,
            depth=depth,
        )

        # Track cross-command FILE_DEF_USE edges (download -> chmod/extract/exec!)
        for rp in read_paths + ([raw_head] if raw_head.startswith(("./", "/", "~/")) else []):
            writer_id = self._file_writers.get(rp)
            if writer_id is not None and writer_id != node.node_id:
                edge_kind = "DOWNLOAD_TO_EXEC" if (raw_head == rp or binary in _SHELL_BINS) else "FILE_DEF_USE"
                self.graph.edges.append({"src": writer_id, "dst": node.node_id, "kind": edge_kind, "path": rp})
        for wp in write_paths:
            self._file_writers[wp] = node.node_id

        # Unconditional depth-bounded sub-command recursion!
        if depth < MAX_SUBCMD_DEPTH:
            c_ctx, c_tgt, c_argv, c_shell = _extract_delegated_subcommand(binary, args, subcommand, positionals, dsl)
            eff_ctx = c_ctx or context_frame
            eff_tgt = c_tgt or context_target
            if c_argv:
                child = self.build_command_node(
                    c_argv,
                    control_rel="DELEGATED",
                    context_frame=eff_ctx,
                    context_target=eff_tgt,
                    depth=depth + 1,
                )
                if child is not None:
                    node.children.append(child)
                    node.impact = max(node.impact, child.impact)
            elif c_shell and c_shell.strip():
                try:
                    sub_ast = hs_parser.parse_bash(c_shell.encode("utf-8", errors="surrogateescape"))
                    sub_builder = _PdgBuilder(self.atlas)
                    sub_builder._walk(sub_ast, control_rel="DELEGATED", context_frame=eff_ctx, context_target=eff_tgt, depth=depth + 1)
                    for cn in sub_builder.graph.nodes[:8]:
                        cn.node_id = self._alloc_id()
                        node.children.append(cn)
                        node.impact = max(node.impact, cn.impact)
                except Exception:
                    pass

        return node

    def _walk(
        self,
        ast_node: Any,
        *,
        control_rel: str = "SEQ",
        context_frame: str = "LOCAL_USER",
        context_target: str = "",
        condition_text: str = "",
        loop_var: str = "",
        loop_items: list[str] | None = None,
        depth: int = 0,
    ) -> list[int]:
        if ast_node is None or len(self.graph.nodes) >= MAX_PDG_NODES:
            return []

        if isinstance(ast_node, hs_parser.Script):
            ids: list[int] = []
            for st in ast_node.statements:
                ids.extend(self._walk(st, control_rel=control_rel, context_frame=context_frame, context_target=context_target, condition_text=condition_text, loop_var=loop_var, loop_items=loop_items, depth=depth))
            return ids

        if isinstance(ast_node, hs_parser.List):
            ids = []
            prev_tail: int | None = None
            for idx, item in enumerate(ast_node.items):
                rel = control_rel
                if idx > 0 and idx - 1 < len(ast_node.operators):
                    op = ast_node.operators[idx - 1]
                    if op == "&&":
                        rel = "ON_SUCCESS"
                    elif op == "||":
                        rel = "ON_FAILURE"
                    elif op == "&":
                        rel = "BACKGROUND"
                    else:
                        rel = "SEQ"
                child_ids = self._walk(item, control_rel=rel, context_frame=context_frame, context_target=context_target, condition_text=condition_text if idx == 0 else "", loop_var=loop_var, loop_items=loop_items, depth=depth)
                if prev_tail is not None and child_ids and rel in ("ON_SUCCESS", "ON_FAILURE"):
                    self.graph.edges.append({"src": prev_tail, "dst": child_ids[0], "kind": rel})
                if child_ids:
                    prev_tail = child_ids[-1]
                    ids.extend(child_ids)
            return ids

        if isinstance(ast_node, hs_parser.Pipeline):
            if len(ast_node.commands) == 1:
                return self._walk(ast_node.commands[0], control_rel=control_rel, context_frame=context_frame, context_target=context_target, condition_text=condition_text, loop_var=loop_var, loop_items=loop_items, depth=depth)
            pg = self._next_pipe
            self._next_pipe += 1
            ids = []
            prev_id: int | None = None
            for idx, cmd in enumerate(ast_node.commands):
                rel = control_rel if idx == 0 else "PIPE_NEXT"
                c_ids = self._walk_pipe_stage(cmd, pg, rel, context_frame, context_target, condition_text if idx == 0 else "", loop_var, loop_items, depth)
                if prev_id is not None and c_ids:
                    self.graph.edges.append({"src": prev_id, "dst": c_ids[0], "kind": "PIPE"})
                if c_ids:
                    prev_id = c_ids[-1]
                    ids.extend(c_ids)
            return ids

        if isinstance(ast_node, hs_parser.SimpleCommand):
            return self._walk_pipe_stage(ast_node, -1, control_rel, context_frame, context_target, condition_text, loop_var, loop_items, depth)

        if isinstance(ast_node, (hs_parser.Subshell, hs_parser.BraceGroup)):
            return self._walk(ast_node.body, control_rel="SUBSHELL" if isinstance(ast_node, hs_parser.Subshell) else control_rel, context_frame=context_frame, context_target=context_target, condition_text=condition_text, depth=depth)

        if isinstance(ast_node, hs_parser.CompoundIf):
            ids = []
            for b_idx, (cond, body) in enumerate(ast_node.branches):
                ctext = _summarize_condition_node(cond)
                ids.extend(self._walk(body, control_rel="BRANCH_IF" if b_idx == 0 else "BRANCH_ELIF", context_frame=context_frame, context_target=context_target, condition_text=ctext, depth=depth))
            if ast_node.else_body is not None:
                ids.extend(self._walk(ast_node.else_body, control_rel="BRANCH_ELSE", context_frame=context_frame, context_target=context_target, condition_text="otherwise", depth=depth))
            return ids

        if isinstance(ast_node, hs_parser.CompoundFor):
            litems = [_word_text(w) for w in ast_node.words[:8]]
            return self._walk(ast_node.body, control_rel="LOOP", context_frame=context_frame, context_target=context_target, loop_var=ast_node.var_name, loop_items=litems, depth=depth)

        if isinstance(ast_node, hs_parser.CompoundWhileUntil):
            ctext = _summarize_condition_node(ast_node.condition)
            prefix = "until " if getattr(ast_node, "kind", "while") == "until" else "while "
            return self._walk(ast_node.body, control_rel="LOOP", context_frame=context_frame, context_target=context_target, condition_text=prefix + ctext, depth=depth)

        if isinstance(ast_node, hs_parser.CompoundCase):
            ids = []
            subj = _word_text(ast_node.word)
            for arm in ast_node.arms[:6]:
                pats = "|".join(_word_text(p) for p in arm.patterns[:3])
                ids.extend(self._walk(arm.body, control_rel="CASE", context_frame=context_frame, context_target=context_target, condition_text=f"`{subj}` matches `{pats}`", depth=depth))
            return ids

        if isinstance(ast_node, hs_parser.FunctionDef):
            return self._walk(ast_node.body, control_rel=control_rel, context_frame=context_frame, context_target=context_target, depth=depth)

        return []

    def _walk_pipe_stage(
        self,
        cmd: Any,
        pipeline_group: int,
        control_rel: str,
        context_frame: str,
        context_target: str,
        condition_text: str,
        loop_var: str,
        loop_items: list[str] | None,
        depth: int,
    ) -> list[int]:
        if not isinstance(cmd, hs_parser.SimpleCommand):
            return self._walk(cmd, control_rel=control_rel, context_frame=context_frame, context_target=context_target, condition_text=condition_text, loop_var=loop_var, loop_items=loop_items, depth=depth)
        argv = [_word_text(w) for w in cmd.words if _word_text(w)]
        if not argv:
            return []
        redirs = [{"op": r.operator, "target": _word_text(r.target)} for r in cmd.redirections]
        node = self.build_command_node(
            argv,
            redirections=redirs,
            control_rel=control_rel,
            context_frame=context_frame,
            context_target=context_target,
            condition_text=condition_text,
            loop_var=loop_var,
            loop_items=loop_items,
            pipeline_group=pipeline_group,
            depth=depth,
        )
        if node is None:
            return []
        self.graph.nodes.append(node)
        return [node.node_id]


# ============================================================================
# Stage 3: Bounded Confluent E-Graph / DAG Algebraic Idiom Rewriter
# ============================================================================

def _flatten_wrapper_head(node: PdgNode) -> PdgNode:
    """Unwrap transparent privilege/timing wrappers to match idioms on the core command."""
    cur = node
    hops = 0
    while cur.binary in (_PRIV_WRAPPERS | _SIMPLE_WRAPPERS) and cur.children and hops < 3:
        cur = cur.children[0]
        hops += 1
    return cur


def _has_flag(node: PdgNode, *tokens: str) -> bool:
    tset = set(tokens)
    return any(f.token in tset for f in node.flags)


def rewrite_idioms(graph: PdgGraph) -> list[IdiomMatch]:
    """Recognize higher-order composable DevOps, data-processing, and security idioms."""
    idioms: list[IdiomMatch] = []
    consumed: set[int] = set()
    nodes = graph.nodes

    # Group contiguous pipeline stages
    pipe_groups: dict[int, list[PdgNode]] = {}
    for n in nodes:
        if n.pipeline_group > 0:
            pipe_groups.setdefault(n.pipeline_group, []).append(n)

    # ---- Pipeline Idioms ----
    for pg_id, stages in sorted(pipe_groups.items()):
        core = [_flatten_wrapper_head(s) for s in stages]
        bins = [c.binary for c in core]
        ids = [s.node_id for s in stages]

        # 1. Top-N Frequency Report: [... | sort | uniq -c | sort -nr | head]
        if "sort" in bins and "uniq" in bins:
            u_idx = bins.index("uniq")
            if _has_flag(core[u_idx], "-c"):
                src = ""
                filt = ""
                col = ""
                limit = ""
                for c in core[:u_idx]:
                    if c.binary in ("cat", "grep", "egrep", "fgrep", "rg", "awk", "gawk") and c.positionals:
                        if c.binary == "cat":
                            src = c.positionals[0]
                        elif c.binary in ("grep", "egrep", "fgrep", "rg"):
                            filt = c.positionals[0]
                            if len(c.positionals) > 1 and not src:
                                src = c.positionals[1]
                        elif c.binary in ("awk", "gawk"):
                            m = re.search(r"\$(\d+|NF)", " ".join(c.argv))
                            if m:
                                col = "last column" if m.group(1) == "NF" else f"column {m.group(1)}"
                            if len(c.positionals) > 1 and not src:
                                src = c.positionals[-1]
                for c in core[u_idx + 1 :]:
                    if c.binary == "head":
                        for fl in c.flags:
                            if fl.token == "-n" and fl.value:
                                limit = fl.value
                        if not limit:
                            m_n = re.search(r"-(\d+)", " ".join(c.argv))
                            if m_n:
                                limit = m_n.group(1)
                idioms.append(
                    IdiomMatch(
                        idiom_id="TOP_N_FREQUENCY_REPORT",
                        title="Frequency count & top-N ranking pipeline",
                        node_ids=ids,
                        slots={"source": src, "filter": filt, "column": col, "limit": limit or "top"},
                        impact=0,
                    )
                )
                consumed.update(ids)
                continue

        # 2. Streaming Tar over SSH: tar -c ... | ssh host tar -x ...
        if len(core) >= 2 and core[0].binary == "tar" and _has_flag(core[0], "-c", "--create") and core[-1].binary == "ssh":
            ssh_children = [_flatten_wrapper_head(ch) for ch in core[-1].children]
            if any(ch.binary == "tar" and _has_flag(ch, "-x", "--extract") for ch in ssh_children):
                idioms.append(
                    IdiomMatch(
                        idiom_id="STREAMING_TAR_OVER_SSH",
                        title="Compressed tar stream over SSH",
                        node_ids=ids,
                        slots={
                            "source": ", ".join(core[0].positionals[:2]) or "local files",
                            "host": core[-1].children[0].context_target if core[-1].children else (core[-1].positionals[0] if core[-1].positionals else "remote host"),
                            "compressed": _has_flag(core[0], "-z", "-j", "-J", "--zstd"),
                        },
                        impact=2,
                    )
                )
                consumed.update(ids)
                continue

        # 3. Remote Download Piped Straight to Shell/Interpreter
        dl_idx = next((i for i, b in enumerate(bins) if b in _DOWNLOAD_BINS), None)
        ex_idx = next((i for i, b in enumerate(bins) if dl_idx is not None and i > dl_idx and b in (_SHELL_BINS | {"python", "python3", "perl", "ruby", "node"})), None)
        if dl_idx is not None and ex_idx is not None:
            is_root = any(s.binary in _PRIV_WRAPPERS or s.context_frame == "ROOT_SUDO" for s in stages[ex_idx:])
            idioms.append(
                IdiomMatch(
                    idiom_id="REMOTE_PIPE_TO_SHELL",
                    title="Unpinned remote download piped directly to execution",
                    node_ids=ids,
                    slots={
                        "url": core[dl_idx].urls[0] if core[dl_idx].urls else "",
                        "sink": core[ex_idx].binary,
                        "as_root": is_root,
                    },
                    impact=4,
                    is_threat=True,
                )
            )
            consumed.update(ids)
            continue

        # 4. APT / GPG Keyring Pipeline: curl <key> | [sudo] gpg --dearmor -o /usr/share/keyrings/...
        if dl_idx is not None and any(b in ("gpg", "gpg2") for b in bins[dl_idx + 1 :]):
            g_idx = next(i for i, b in enumerate(bins) if i > dl_idx and b in ("gpg", "gpg2"))
            if _has_flag(core[g_idx], "--dearmor"):
                idioms.append(
                    IdiomMatch(
                        idiom_id="GPG_KEYRING_IMPORT_PIPE",
                        title="Download and install package-signing GPG keyring",
                        node_ids=ids,
                        slots={
                            "url": core[dl_idx].urls[0] if core[dl_idx].urls else "",
                            "keyring": core[g_idx].write_paths[0] if core[g_idx].write_paths else "a keyring file",
                        },
                        impact=2,
                    )
                )
                consumed.update(ids)
                continue

        # 5. Credential Harvest + Encode + Exfil Pipeline
        if any(any(h in " ".join(c.argv) for h in _CRED_HINTS) for c in core[:-1]) and bins[-1] in (_DOWNLOAD_BINS | {"nc", "ncat", "netcat", "socat"}):
            idioms.append(
                IdiomMatch(
                    idiom_id="CRED_HARVEST_EXFIL_PIPE",
                    title="Sensitive credential harvest and network exfiltration pipeline",
                    node_ids=ids,
                    slots={"dest": core[-1].urls[0] if core[-1].urls else " ".join(core[-1].positionals[:2])},
                    impact=4,
                    is_threat=True,
                )
            )
            consumed.update(ids)
            continue

        # 6. Bulk Find -> Xargs Tree Operation
        if len(core) >= 2 and core[0].binary == "find" and core[1].binary == "xargs":
            inner_cmd = core[1].children[0].binary if core[1].children else (core[1].positionals[0] if core[1].positionals else "a command")
            idioms.append(
                IdiomMatch(
                    idiom_id="BULK_FIND_XARGS",
                    title="Recursive file search piped into batch execution",
                    node_ids=ids,
                    slots={
                        "find_summary": core[0].dsl.summary if core[0].dsl else "searches files",
                        "action": inner_cmd,
                    },
                    impact=max(core[0].impact, core[1].impact),
                )
            )
            consumed.update(ids)
            continue

        # 7. Log/Stream Filter & Line Count: (cat|grep|journalctl|dmesg) | grep ... | wc -l
        if len(core) >= 2 and bins[-1] == "wc" and _has_flag(core[-1], "-l") and any(b in ("grep", "egrep", "fgrep", "rg") for b in bins[:-1]):
            g_node = next(c for c in core[:-1] if c.binary in ("grep", "egrep", "fgrep", "rg"))
            pat = g_node.positionals[0] if g_node.positionals else ""
            src = next((c.positionals[0] for c in core[:-1] if c.binary == "cat" and c.positionals), "")
            if not src and len(g_node.positionals) > 1:
                src = g_node.positionals[1]
            idioms.append(
                IdiomMatch(
                    idiom_id="FILTER_AND_COUNT",
                    title="Filter matching lines and count occurrences",
                    node_ids=ids,
                    slots={"pattern": pat, "source": src},
                    impact=0,
                )
            )
            consumed.update(ids)
            continue

        # 8. Archive & Encrypt Stream: tar -c ... | gpg/openssl/age
        if len(core) >= 2 and core[0].binary == "tar" and _has_flag(core[0], "-c", "--create") and bins[-1] in ("gpg", "gpg2", "openssl", "age"):
            idioms.append(
                IdiomMatch(
                    idiom_id="ARCHIVE_AND_ENCRYPT",
                    title="Archive and encrypt files in a single stream",
                    node_ids=ids,
                    slots={"source": ", ".join(core[0].positionals[:2]) or "files", "crypto": bins[-1]},
                    impact=1,
                )
            )
            consumed.update(ids)
            continue

    # ---- Sequential / Chained Idioms (sliding window across unconsumed nodes) ----
    i = 0
    while i < len(nodes):
        if nodes[i].node_id in consumed:
            i += 1
            continue
        c0 = _flatten_wrapper_head(nodes[i])

        # 9. APT / System Package Update && Install
        if (
            i + 1 < len(nodes)
            and nodes[i + 1].node_id not in consumed
            and c0.binary in _PKG_INSTALL_BINS
            and c0.subcommand == "update"
        ):
            c1 = _flatten_wrapper_head(nodes[i + 1])
            if c1.binary == c0.binary and c1.subcommand in ("install", "add", "upgrade", "full-upgrade", "dist-upgrade"):
                idioms.append(
                    IdiomMatch(
                        idiom_id="PKG_UPDATE_AND_INSTALL",
                        title="Refresh package index and install/upgrade packages",
                        node_ids=[nodes[i].node_id, nodes[i + 1].node_id],
                        slots={
                            "manager": c0.binary,
                            "action": c1.subcommand,
                            "packages": c1.positionals[:6],
                            "as_root": nodes[i].context_frame == "ROOT_SUDO" or nodes[i].binary in _PRIV_WRAPPERS or nodes[i + 1].binary in _PRIV_WRAPPERS,
                        },
                        impact=2,
                    )
                )
                consumed.update((nodes[i].node_id, nodes[i + 1].node_id))
                i += 2
                continue

        # 10. Download -> Verify Checksum/Signature -> Extract
        if c0.binary in _DOWNLOAD_BINS and i + 2 < len(nodes):
            c1 = _flatten_wrapper_head(nodes[i + 1])
            c2 = _flatten_wrapper_head(nodes[i + 2])
            if c1.binary in _HASH_VERIFY_BINS and c2.binary in _ARCHIVE_BINS:
                idioms.append(
                    IdiomMatch(
                        idiom_id="VERIFIED_DOWNLOAD_EXTRACT",
                        title="Download, cryptographically verify, and extract archive",
                        node_ids=[nodes[i].node_id, nodes[i + 1].node_id, nodes[i + 2].node_id],
                        slots={"url": c0.urls[0] if c0.urls else "", "verifier": c1.binary, "extractor": c2.binary},
                        impact=1,
                    )
                )
                consumed.update((nodes[i].node_id, nodes[i + 1].node_id, nodes[i + 2].node_id))
                i += 3
                continue

        # 11. Staged Download -> chmod +x -> Execute
        if c0.binary in _DOWNLOAD_BINS and i + 2 < len(nodes):
            c1 = _flatten_wrapper_head(nodes[i + 1])
            c2 = _flatten_wrapper_head(nodes[i + 2])
            if c1.binary == "chmod" and (c2.raw_head in c0.write_paths or c2.binary in _SHELL_BINS):
                idioms.append(
                    IdiomMatch(
                        idiom_id="STAGED_DOWNLOAD_EXEC",
                        title="Download remote file, mark executable, and run it",
                        node_ids=[nodes[i].node_id, nodes[i + 1].node_id, nodes[i + 2].node_id],
                        slots={"url": c0.urls[0] if c0.urls else "", "file": c0.write_paths[0] if c0.write_paths else c2.raw_head},
                        impact=4,
                        is_threat=True,
                    )
                )
                consumed.update((nodes[i].node_id, nodes[i + 1].node_id, nodes[i + 2].node_id))
                i += 3
                continue

        # 12. Directory Provisioning: mkdir D && (chmod|chown) ... D
        if c0.binary == "mkdir" and c0.positionals and i + 1 < len(nodes) and nodes[i + 1].node_id not in consumed:
            c1 = _flatten_wrapper_head(nodes[i + 1])
            target_dir = c0.positionals[0]
            if c1.binary in ("chmod", "chown") and target_dir in c1.positionals:
                group_ids = [nodes[i].node_id, nodes[i + 1].node_id]
                mode_s = c1.positionals[0] if c1.binary == "chmod" and c1.positionals else ""
                owner_s = c1.positionals[0] if c1.binary == "chown" and c1.positionals else ""
                if i + 2 < len(nodes) and nodes[i + 2].node_id not in consumed:
                    c2 = _flatten_wrapper_head(nodes[i + 2])
                    if c2.binary in ("chmod", "chown") and c2.binary != c1.binary and target_dir in c2.positionals:
                        group_ids.append(nodes[i + 2].node_id)
                        if c2.binary == "chmod":
                            mode_s = c2.positionals[0]
                        else:
                            owner_s = c2.positionals[0]
                idioms.append(
                    IdiomMatch(
                        idiom_id="PROVISION_DIRECTORY",
                        title="Create directory and configure ownership/permissions",
                        node_ids=group_ids,
                        slots={"path": target_dir, "mode": mode_s, "owner": owner_s},
                        impact=max(nodes[k].impact for k in range(i, i + len(group_ids))),
                    )
                )
                consumed.update(group_ids)
                i += len(group_ids)
                continue

        # 13. Git Clone -> cd -> Build/Install
        if c0.binary == "git" and c0.subcommand == "clone" and i + 2 < len(nodes):
            c1 = _flatten_wrapper_head(nodes[i + 1])
            c2 = _flatten_wrapper_head(nodes[i + 2])
            if c1.binary == "cd" and c2.binary in _BUILD_BINS:
                idioms.append(
                    IdiomMatch(
                        idiom_id="GIT_CLONE_AND_BUILD",
                        title="Clone repository and build/install from source",
                        node_ids=[nodes[i].node_id, nodes[i + 1].node_id, nodes[i + 2].node_id],
                        slots={"url": c0.urls[0] if c0.urls else (c0.positionals[0] if c0.positionals else ""), "dir": c1.positionals[0] if c1.positionals else "", "builder": c2.binary},
                        impact=max(1, c2.impact),
                    )
                )
                consumed.update((nodes[i].node_id, nodes[i + 1].node_id, nodes[i + 2].node_id))
                i += 3
                continue

        # 14. Systemd Daemon Reload && Enable/Restart
        if c0.binary == "systemctl" and c0.subcommand == "daemon-reload" and i + 1 < len(nodes):
            c1 = _flatten_wrapper_head(nodes[i + 1])
            if c1.binary == "systemctl" and c1.subcommand in ("enable", "start", "restart"):
                idioms.append(
                    IdiomMatch(
                        idiom_id="SYSTEMD_RELOAD_ACTIVATE",
                        title="Reload systemd unit definitions and activate service",
                        node_ids=[nodes[i].node_id, nodes[i + 1].node_id],
                        slots={"action": c1.subcommand, "units": c1.positionals[:4]},
                        impact=2,
                    )
                )
                consumed.update((nodes[i].node_id, nodes[i + 1].node_id))
                i += 2
                continue

        i += 1

    graph.idioms = idioms
    return idioms


def build_pdg(
    script_ast: hs_parser.Script,
    *,
    atlas: hs_atlas.HearthShellAtlas | None = None,
    recovered_commands: list[dict[str, Any]] | None = None,
) -> PdgGraph:
    """Compile a parsed Pillar A Script AST into an enriched PDG with E-Graph idioms."""
    atl = atlas if atlas is not None else hs_atlas.get_atlas()
    builder = _PdgBuilder(atl, recovered_by_line=recovered_commands)
    builder._walk(script_ast)
    rewrite_idioms(builder.graph)
    return builder.graph

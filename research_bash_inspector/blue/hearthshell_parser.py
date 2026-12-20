#!/usr/bin/env python3
"""HearthShell Pillar A — Zero-Execution POSIX/GNU Bash Lexer, Recursive-Descent AST Parser,
Virtual Terminal Visual-Spoofing Diff, and Unified Pillar A Analyzer.

Non-negotiable invariants:
- ZERO subprocess, ZERO eval, ZERO exec, ZERO /bin/bash or bash -n invocation.
- Strictly ASCII LF (0x0A) line splitting (never str.splitlines()).
- Exact POSIX/GNU Bash heredoc queue semantics (RS-03).
- Arithmetic-context embedded command-substitution extraction (RS-02).
- Hard anti-DoS bounds: MAX_INPUT_BYTES=262144, MAX_TOKENS=65536, MAX_AST_DEPTH=64.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from dataclasses import dataclass, field
from typing import Any

import hearthshell_lex as hs_lex

# Hard anti-DoS complexity budgets (global_resource_budgets)
MAX_INPUT_BYTES = 262_144
MAX_TOKENS = 65_536
MAX_AST_DEPTH = 64
MAX_AST_NODES = 16_384
MAX_HEREDOC_BYTES = 131_072

_ASSIGN_NAME_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)(?:\[([^\]]*)\])?(\+?=)(.*)$", re.DOTALL)
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_ARITH_SUBSCRIPT_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*\[")

_RESERVED_WORDS = frozenset(
    {
        "if",
        "then",
        "else",
        "elif",
        "fi",
        "do",
        "done",
        "case",
        "esac",
        "while",
        "until",
        "for",
        "in",
        "function",
        "{",
        "}",
        "!",
        "[[",
        "]]",
    }
)

_REDIR_OPS = frozenset(
    {"<", ">", ">>", "<>", ">|", "<&", ">&", "&>", "&>>", "<<<", "<<", "<<-"}
)

_LIST_STOP_WORDS = frozenset({"then", "else", "elif", "fi", "do", "done", "esac", "}"})


# ============================================================================
# AST Dataclasses (Deterministic, JSON-Serializable)
# ============================================================================


def _ser(obj: Any) -> Any:
    if hasattr(obj, "to_dict"):
        return obj.to_dict()
    if isinstance(obj, list):
        return [_ser(x) for x in obj]
    if isinstance(obj, tuple):
        return [_ser(x) for x in obj]
    if isinstance(obj, dict):
        return {k: _ser(v) for k, v in obj.items()}
    return obj


@dataclass
class LiteralPart:
    text: str

    def to_dict(self) -> dict[str, Any]:
        return {"type": "LiteralPart", "text": self.text}


@dataclass
class SingleQuotedPart:
    text: str

    def to_dict(self) -> dict[str, Any]:
        return {"type": "SingleQuotedPart", "text": self.text}


@dataclass
class DoubleQuotedPart:
    parts: list[Any] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"type": "DoubleQuotedPart", "parts": _ser(self.parts)}


@dataclass
class AnsiCQuotedPart:
    raw: str
    decoded: str

    def to_dict(self) -> dict[str, Any]:
        return {"type": "AnsiCQuotedPart", "raw": self.raw, "decoded": self.decoded}


@dataclass
class LocaleQuotedPart:
    parts: list[Any] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"type": "LocaleQuotedPart", "parts": _ser(self.parts)}


@dataclass
class VarExpansionPart:
    raw: str
    name: str
    operator: str | None = None
    argument: str | None = None
    argument_parts: list[Any] = field(default_factory=list)
    indirect: bool = False
    is_array: bool = False
    subscript: str | None = None
    subscript_parts: list[Any] = field(default_factory=list)
    transform: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "VarExpansionPart",
            "raw": self.raw,
            "name": self.name,
            "operator": self.operator,
            "argument": self.argument,
            "argument_parts": _ser(self.argument_parts),
            "indirect": self.indirect,
            "is_array": self.is_array,
            "subscript": self.subscript,
            "subscript_parts": _ser(self.subscript_parts),
            "transform": self.transform,
        }


@dataclass
class CmdSubstPart:
    raw: str
    style: str  # "dollar" or "backtick"
    body_ast: Script

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "CmdSubstPart",
            "raw": self.raw,
            "style": self.style,
            "body_ast": self.body_ast.to_dict(),
        }


@dataclass
class ProcSubstPart:
    raw: str
    direction: str  # "<" or ">"
    body_ast: Script

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "ProcSubstPart",
            "raw": self.raw,
            "direction": self.direction,
            "body_ast": self.body_ast.to_dict(),
        }


@dataclass
class ArithSubstPart:
    raw: str
    expr: str
    embedded_substs: list[CmdSubstPart] = field(default_factory=list)
    has_array_subscript: bool = False
    subscript_vars: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "ArithSubstPart",
            "raw": self.raw,
            "expr": self.expr,
            "embedded_substs": _ser(self.embedded_substs),
            "has_array_subscript": self.has_array_subscript,
            "subscript_vars": list(self.subscript_vars),
        }


@dataclass
class BraceExpansionPart:
    raw: str
    items: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"type": "BraceExpansionPart", "raw": self.raw, "items": list(self.items)}


@dataclass
class GlobPart:
    pattern: str

    def to_dict(self) -> dict[str, Any]:
        return {"type": "GlobPart", "pattern": self.pattern}


@dataclass
class Word:
    raw: str
    parts: list[Any] = field(default_factory=list)

    def static_text(self) -> str:
        """Best-effort static literal concatenation of unexpanded word parts."""
        out: list[str] = []
        for p in self.parts:
            if isinstance(p, (LiteralPart, SingleQuotedPart)):
                out.append(p.text)
            elif isinstance(p, AnsiCQuotedPart):
                out.append(p.decoded)
            elif isinstance(p, (DoubleQuotedPart, LocaleQuotedPart)):
                for sub in p.parts:
                    if isinstance(sub, LiteralPart):
                        out.append(sub.text)
                    elif hasattr(sub, "raw"):
                        out.append(sub.raw)
            elif isinstance(p, GlobPart):
                out.append(p.pattern)
            elif hasattr(p, "raw"):
                out.append(p.raw)
        return "".join(out)

    def is_quoted(self) -> bool:
        if any(
            isinstance(p, (SingleQuotedPart, DoubleQuotedPart, AnsiCQuotedPart, LocaleQuotedPart))
            for p in self.parts
        ):
            return True
        return "\\" in self.raw

    def to_dict(self) -> dict[str, Any]:
        return {"type": "Word", "raw": self.raw, "parts": _ser(self.parts)}


@dataclass
class Comment:
    text: str
    line: int
    offset: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "Comment",
            "text": self.text,
            "line": self.line,
            "offset": self.offset,
        }


@dataclass
class Assignment:
    name: str
    operator: str  # "=" or "+="
    value: Word | None
    is_array: bool = False
    array_elements: list[Word] = field(default_factory=list)
    subscript: str | None = None
    subscript_parts: list[Any] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "Assignment",
            "name": self.name,
            "operator": self.operator,
            "value": _ser(self.value),
            "is_array": self.is_array,
            "array_elements": _ser(self.array_elements),
            "subscript": self.subscript,
            "subscript_parts": _ser(self.subscript_parts),
        }


@dataclass
class Redirection:
    fd: int | None
    operator: str
    target: Word

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "Redirection",
            "fd": self.fd,
            "operator": self.operator,
            "target": self.target.to_dict(),
        }


@dataclass
class Heredoc:
    fd: int | None
    operator: str  # "<<" or "<<-"
    delimiter: str
    quoted: bool
    strip_tabs: bool
    body: str = ""
    body_parts: list[Any] = field(default_factory=list)
    truncated: bool = False
    unclosed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "Heredoc",
            "fd": self.fd,
            "operator": self.operator,
            "delimiter": self.delimiter,
            "quoted": self.quoted,
            "strip_tabs": self.strip_tabs,
            "body": self.body,
            "body_parts": _ser(self.body_parts),
            "truncated": self.truncated,
            "unclosed": self.unclosed,
        }


@dataclass
class SimpleCommand:
    assignments: list[Assignment] = field(default_factory=list)
    words: list[Word] = field(default_factory=list)
    redirections: list[Redirection] = field(default_factory=list)
    heredocs: list[Heredoc] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "SimpleCommand",
            "assignments": _ser(self.assignments),
            "words": _ser(self.words),
            "redirections": _ser(self.redirections),
            "heredocs": _ser(self.heredocs),
        }


@dataclass
class Pipeline:
    commands: list[Any] = field(default_factory=list)
    operators: list[str] = field(default_factory=list)
    negated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "Pipeline",
            "commands": _ser(self.commands),
            "operators": list(self.operators),
            "negated": self.negated,
        }


@dataclass
class List:
    items: list[Any] = field(default_factory=list)
    operators: list[str] = field(default_factory=list)
    kind: str = "sequential"  # "sequential" or "and_or"
    background: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "List",
            "kind": self.kind,
            "items": _ser(self.items),
            "operators": list(self.operators),
            "background": self.background,
        }


@dataclass
class Subshell:
    body: Script
    redirections: list[Redirection] = field(default_factory=list)
    heredocs: list[Heredoc] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "Subshell",
            "body": self.body.to_dict(),
            "redirections": _ser(self.redirections),
            "heredocs": _ser(self.heredocs),
        }


@dataclass
class BraceGroup:
    body: Script
    redirections: list[Redirection] = field(default_factory=list)
    heredocs: list[Heredoc] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "BraceGroup",
            "body": self.body.to_dict(),
            "redirections": _ser(self.redirections),
            "heredocs": _ser(self.heredocs),
        }


@dataclass
class CompoundIf:
    branches: list[tuple[Script, Script]] = field(default_factory=list)
    else_body: Script | None = None
    redirections: list[Redirection] = field(default_factory=list)
    heredocs: list[Heredoc] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "CompoundIf",
            "branches": [
                {"condition": c.to_dict(), "body": b.to_dict()} for c, b in self.branches
            ],
            "else_body": _ser(self.else_body),
            "redirections": _ser(self.redirections),
            "heredocs": _ser(self.heredocs),
        }


@dataclass
class CompoundFor:
    var_name: str | None
    words: list[Word]
    body: Script
    is_arithmetic: bool = False
    arith_init: str | None = None
    arith_cond: str | None = None
    arith_step: str | None = None
    embedded_substs: list[CmdSubstPart] = field(default_factory=list)
    redirections: list[Redirection] = field(default_factory=list)
    heredocs: list[Heredoc] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "CompoundFor",
            "var_name": self.var_name,
            "words": _ser(self.words),
            "body": self.body.to_dict(),
            "is_arithmetic": self.is_arithmetic,
            "arith_init": self.arith_init,
            "arith_cond": self.arith_cond,
            "arith_step": self.arith_step,
            "embedded_substs": _ser(self.embedded_substs),
            "redirections": _ser(self.redirections),
            "heredocs": _ser(self.heredocs),
        }


@dataclass
class CompoundWhileUntil:
    kind: str  # "while" or "until"
    condition: Script
    body: Script
    redirections: list[Redirection] = field(default_factory=list)
    heredocs: list[Heredoc] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "CompoundWhileUntil",
            "kind": self.kind,
            "condition": self.condition.to_dict(),
            "body": self.body.to_dict(),
            "redirections": _ser(self.redirections),
            "heredocs": _ser(self.heredocs),
        }


@dataclass
class CaseArm:
    patterns: list[Word]
    body: Script
    terminator: str = ";;"

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "CaseArm",
            "patterns": _ser(self.patterns),
            "body": self.body.to_dict(),
            "terminator": self.terminator,
        }


@dataclass
class CompoundCase:
    word: Word
    arms: list[CaseArm] = field(default_factory=list)
    redirections: list[Redirection] = field(default_factory=list)
    heredocs: list[Heredoc] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "CompoundCase",
            "word": self.word.to_dict(),
            "arms": _ser(self.arms),
            "redirections": _ser(self.redirections),
            "heredocs": _ser(self.heredocs),
        }


@dataclass
class FunctionDef:
    name: str
    body: Any
    redirections: list[Redirection] = field(default_factory=list)
    heredocs: list[Heredoc] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "FunctionDef",
            "name": self.name,
            "body": _ser(self.body),
            "redirections": _ser(self.redirections),
            "heredocs": _ser(self.heredocs),
        }


@dataclass
class CondExpr:
    raw: str
    tokens: list[Word] = field(default_factory=list)
    embedded_substs: list[CmdSubstPart] = field(default_factory=list)
    has_subscript_var_test: bool = False
    redirections: list[Redirection] = field(default_factory=list)
    heredocs: list[Heredoc] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "CondExpr",
            "raw": self.raw,
            "tokens": _ser(self.tokens),
            "embedded_substs": _ser(self.embedded_substs),
            "has_subscript_var_test": self.has_subscript_var_test,
            "redirections": _ser(self.redirections),
            "heredocs": _ser(self.heredocs),
        }


@dataclass
class ArithCmd:
    raw: str
    expr: str
    embedded_substs: list[CmdSubstPart] = field(default_factory=list)
    has_array_subscript: bool = False
    subscript_vars: list[str] = field(default_factory=list)
    redirections: list[Redirection] = field(default_factory=list)
    heredocs: list[Heredoc] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "ArithCmd",
            "raw": self.raw,
            "expr": self.expr,
            "embedded_substs": _ser(self.embedded_substs),
            "has_array_subscript": self.has_array_subscript,
            "subscript_vars": list(self.subscript_vars),
            "redirections": _ser(self.redirections),
            "heredocs": _ser(self.heredocs),
        }


@dataclass
class Script:
    statements: list[Any] = field(default_factory=list)
    comments: list[Comment] = field(default_factory=list)
    parse_anomalies: list[str] = field(default_factory=list)
    budget_exceeded: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "Script",
            "statements": _ser(self.statements),
            "comments": _ser(self.comments),
            "parse_anomalies": list(self.parse_anomalies),
            "budget_exceeded": self.budget_exceeded,
        }


# ============================================================================
# Shared Parse Context (Bounds & Anomalies Across Recursive Child Parses)
# ============================================================================


class _ParseContext:
    def __init__(self) -> None:
        self.token_count = 0
        self.node_count = 0
        self.anomalies: list[str] = []
        self._anomaly_set: set[str] = set()
        self.budget_exceeded = False
        self.comments: list[Comment] = []

    def add_anomaly(self, code: str, budget: bool = False) -> None:
        if code not in self._anomaly_set:
            self._anomaly_set.add(code)
            self.anomalies.append(code)
        if budget:
            self.budget_exceeded = True

    def count_token(self) -> bool:
        self.token_count += 1
        if self.token_count > MAX_TOKENS:
            self.add_anomaly("MAX_TOKENS_EXCEEDED", budget=True)
            return False
        return True

    def count_node(self) -> bool:
        self.node_count += 1
        if self.node_count > MAX_AST_NODES:
            self.add_anomaly("MAX_AST_NODES_EXCEEDED", budget=True)
            return False
        return True


# ============================================================================
# ANSI-C $'...' Escape Decoder (GNU Bash Exact)
# ============================================================================


def decode_ansi_c(raw_inner: str) -> str:
    out: list[str] = []
    i = 0
    n = len(raw_inner)
    while i < n:
        ch = raw_inner[i]
        if ch != "\\" or i + 1 >= n:
            out.append(ch)
            i += 1
            continue
        nxt = raw_inner[i + 1]
        simple = {
            "a": "\a",
            "b": "\b",
            "e": "\x1b",
            "E": "\x1b",
            "f": "\f",
            "n": "\n",
            "r": "\r",
            "t": "\t",
            "v": "\v",
            "\\": "\\",
            "'": "'",
            '"': '"',
            "?": "?",
        }
        if nxt in simple:
            out.append(simple[nxt])
            i += 2
            continue
        if nxt in "01234567":
            j = i + 1
            while j < n and j < i + 4 and raw_inner[j] in "01234567":
                j += 1
            out.append(chr(int(raw_inner[i + 1 : j], 8) & 0xFF))
            i = j
            continue
        if nxt == "x":
            j = i + 2
            while j < n and j < i + 4 and raw_inner[j] in "0123456789abcdefABCDEF":
                j += 1
            if j > i + 2:
                out.append(chr(int(raw_inner[i + 2 : j], 16) & 0xFF))
                i = j
            else:
                out.append("\\x")
                i += 2
            continue
        if nxt in ("u", "U"):
            max_d = 4 if nxt == "u" else 8
            j = i + 2
            while j < n and j < i + 2 + max_d and raw_inner[j] in "0123456789abcdefABCDEF":
                j += 1
            if j > i + 2:
                cp = int(raw_inner[i + 2 : j], 16)
                out.append(chr(cp) if 0 <= cp <= 0x10FFFF else "\ufffd")
                i = j
            else:
                out.append("\\" + nxt)
                i += 2
            continue
        if nxt == "c" and i + 2 < n:
            ctrl_ch = raw_inner[i + 2]
            if ctrl_ch == "\\" and i + 3 < n:
                ctrl_ch = raw_inner[i + 3]
                i += 4
            else:
                i += 3
            out.append(chr(ord(ctrl_ch.upper()) ^ 0x40) if ord(ctrl_ch) < 128 else ctrl_ch)
            continue
        out.append("\\" + nxt)
        i += 2
    return "".join(out)


# ============================================================================
# Balanced Delimiter Scanners & Word Decomposition
# ============================================================================


def _strip_heredoc_delim_quotes(raw_delim: str) -> str:
    """Strip Bash quoting/backslashes from a heredoc delimiter word."""
    out: list[str] = []
    i = 0
    n = len(raw_delim)
    while i < n:
        ch = raw_delim[i]
        if ch == "\\" and i + 1 < n:
            out.append(raw_delim[i + 1])
            i += 2
            continue
        if ch == "'":
            end_q = raw_delim.find("'", i + 1)
            if end_q == -1:
                out.append(raw_delim[i + 1 :])
                break
            out.append(raw_delim[i + 1 : end_q])
            i = end_q + 1
            continue
        if ch == '"':
            j = i + 1
            while j < n:
                if raw_delim[j] == "\\" and j + 1 < n and raw_delim[j + 1] in ('"', "\\", "$", "`"):
                    out.append(raw_delim[j + 1])
                    j += 2
                elif raw_delim[j] == '"':
                    j += 1
                    break
                else:
                    out.append(raw_delim[j])
                    j += 1
            i = j
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _match_assignment(tok_value: str) -> tuple[str, str | None, str, str] | None:
    """Parse Bash assignment name[balanced_subscript]=value or name+=value (RS-02)."""
    n = len(tok_value)
    if n == 0 or not (tok_value[0].isalpha() or tok_value[0] == "_"):
        return None
    i = 1
    while i < n and (tok_value[i].isalnum() or tok_value[i] == "_"):
        i += 1
    name = tok_value[:i]
    sub_raw: str | None = None
    if i < n and tok_value[i] == "[":
        bdepth = 1
        s_start = i + 1
        i += 1
        while i < n and bdepth > 0:
            ch = tok_value[i]
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "[":
                bdepth += 1
            elif ch == "]":
                bdepth -= 1
                if bdepth == 0:
                    break
            i += 1
        if bdepth != 0 or i >= n or tok_value[i] != "]":
            return None
        sub_raw = tok_value[s_start:i]
        i += 1
    if i + 1 < n and tok_value[i : i + 2] == "+=":
        return name, sub_raw, "+=", tok_value[i + 2 :]
    if i < n and tok_value[i] == "=":
        return name, sub_raw, "=", tok_value[i + 1 :]
    return None


def _scan_balanced_paren(src: str, open_idx: int, ctx: _ParseContext) -> tuple[int, bool]:
    """Scan from '(' at open_idx to matching ')'. Returns (close_idx, closed).

    Properly models POSIX/GNU Bash context frames:
    - Nested $(...) inside double quotes "..." and locale quotes $"..."
    - POSIX case pattern ')' inside $(...) (does NOT prematurely close $(...))
    - Queued heredoc bodies <<EOF / <<-EOF inside $(...) (literal ')' in body ignored)
    """
    n = len(src)
    i = open_idx + 1
    # Each frame: [in_dq: bool, paren_depth: int, case_stack: list[int], pending_hds: list[tuple[str, bool]]]
    # case_stack values: 1=saw 'case' awaiting 'in', 2=in pattern awaiting ')', 3=in arm body awaiting ';;'/'esac'
    frames: list[list[Any]] = [[False, 0, [], []]]

    def _consume_hds(idx: int, pending: list[tuple[str, bool]]) -> int:
        for delim, strip_tabs in pending:
            while idx < n:
                nl = src.find("\n", idx)
                if nl == -1:
                    raw_line = src[idx:]
                    idx = n
                else:
                    raw_line = src[idx:nl]
                    idx = nl + 1
                cmp_line = raw_line.lstrip("\t") if strip_tabs else raw_line
                if cmp_line == delim:
                    break
        pending.clear()
        return idx

    while i < n:
        frame = frames[-1]
        in_dq: bool = frame[0]
        ch = src[i]

        if ch == "\\" and i + 1 < n:
            i += 2
            continue

        if in_dq:
            if ch == '"':
                frame[0] = False
                i += 1
                continue
            if ch == "$" and i + 1 < n and src[i + 1] == "(":
                if len(frames) >= MAX_AST_DEPTH:
                    ctx.add_anomaly("MAX_AST_DEPTH_EXCEEDED", budget=True)
                    return n, False
                frames.append([False, 0, [], []])
                i += 2
                continue
            if ch == "`":
                bt_end, _, bt_closed = _scan_backtick(src, i, True, ctx)
                i = bt_end + 1 if bt_closed else n
                continue
            i += 1
            continue

        # Unquoted context inside current frame
        if ch == "\n":
            i += 1
            if frame[3]:
                i = _consume_hds(i, frame[3])
            continue

        if ch == "'":
            end_q = src.find("'", i + 1)
            i = n if end_q == -1 else end_q + 1
            continue

        if ch == '"':
            frame[0] = True
            i += 1
            continue

        if ch == "$" and i + 1 < n:
            nxt = src[i + 1]
            if nxt == "'":
                i += 2
                while i < n:
                    if src[i] == "\\" and i + 1 < n:
                        i += 2
                    elif src[i] == "'":
                        i += 1
                        break
                    else:
                        i += 1
                continue
            if nxt == '"':
                frame[0] = True
                i += 2
                continue
            if nxt == "(":
                if len(frames) >= MAX_AST_DEPTH:
                    ctx.add_anomaly("MAX_AST_DEPTH_EXCEEDED", budget=True)
                    return n, False
                frames.append([False, 0, [], []])
                i += 2
                continue
            if nxt == "{":
                b_end, b_closed = _scan_balanced_brace(src, i + 1, ctx)
                i = b_end + 1 if b_closed else n
                continue

        if ch == "`":
            bt_end, _, bt_closed = _scan_backtick(src, i, False, ctx)
            i = bt_end + 1 if bt_closed else n
            continue

        if ch == "#" and (i == open_idx + 1 or src[i - 1] in " \t\n;|&("):
            nl = src.find("\n", i)
            i = n if nl == -1 else nl
            continue

        # Heredoc operator << or <<- (not here-string <<<)
        if ch == "<" and i + 1 < n and src[i + 1] == "<":
            if i + 2 < n and src[i + 2] == "<":
                i += 3
                continue
            strip_tabs = (i + 2 < n and src[i + 2] == "-")
            j = i + (3 if strip_tabs else 2)
            while j < n and src[j] in (" ", "\t"):
                j += 1
            d_start = j
            while j < n and src[j] not in (" ", "\t", "\n", ";", "&", "|", "(", ")", "<", ">"):
                if src[j] == "\\" and j + 1 < n:
                    j += 2
                elif src[j] == "'":
                    eq = src.find("'", j + 1)
                    j = n if eq == -1 else eq + 1
                elif src[j] == '"':
                    j += 1
                    while j < n:
                        if src[j] == "\\" and j + 1 < n:
                            j += 2
                        elif src[j] == '"':
                            j += 1
                            break
                        else:
                            j += 1
                else:
                    j += 1
            if j > d_start:
                delim = _strip_heredoc_delim_quotes(src[d_start:j])
                frame[3].append((delim, strip_tabs))
            i = j
            continue

        # Case arm terminators: ;;, ;&, ;;&
        if ch == ";" and frame[2] and frame[2][-1] == 3:
            if i + 2 < n and src[i : i + 3] == ";;&":
                frame[2][-1] = 2
                i += 3
                continue
            if i + 1 < n and src[i : i + 2] in (";;", ";&"):
                frame[2][-1] = 2
                i += 2
                continue

        # Track reserved words for case/in/esac at word boundaries
        if ch.isalpha():
            prev_ch = src[i - 1] if i > 0 else " "
            if prev_ch in " \t\n;|&(;" or i == open_idx + 1:
                j = i + 1
                while j < n and (src[j].isalnum() or src[j] == "_"):
                    j += 1
                word = src[i:j]
                nxt_ch = src[j] if j < n else " "
                if nxt_ch in " \t\n;|&();":
                    if word == "case" and not (frame[2] and frame[2][-1] == 2):
                        frame[2].append(1)
                    elif word == "in" and frame[2] and frame[2][-1] == 1:
                        frame[2][-1] = 2
                    elif word == "esac" and frame[2]:
                        frame[2].pop()
                i = j
                continue

        if ch == "(":
            # Optional leading '(' of a case pattern arm doesn't need extra subshell depth
            if frame[2] and frame[2][-1] == 2 and frame[1] == 0:
                i += 1
                continue
            frame[1] += 1
            if frame[1] + len(frames) > MAX_AST_DEPTH:
                ctx.add_anomaly("MAX_AST_DEPTH_EXCEEDED", budget=True)
                return n, False
            i += 1
            continue

        if ch == ")":
            if frame[1] > 0:
                frame[1] -= 1
                i += 1
                continue
            # If we're in a case pattern (state 2), ')' terminates the pattern, NOT $(...)!
            if frame[2] and frame[2][-1] == 2:
                frame[2][-1] = 3
                i += 1
                continue
            if len(frames) > 1:
                frames.pop()
                i += 1
                continue
            return i, True

        i += 1

    ctx.add_anomaly("UNCLOSED_PAREN")
    return n, False


def _scan_balanced_brace(src: str, open_idx: int, ctx: _ParseContext) -> tuple[int, bool]:
    """Scan from '{' at open_idx (e.g., ${...}) to matching '}'."""
    n = len(src)
    i = open_idx + 1
    depth = 1
    in_sq = False
    in_dq = False
    while i < n:
        ch = src[i]
        if in_sq:
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if in_dq:
            if ch == '"':
                in_dq = False
            elif ch == "$" and i + 1 < n and src[i + 1] == "{":
                depth += 1
                i += 2
                continue
            i += 1
            continue
        if ch == "'":
            in_sq = True
            i += 1
            continue
        if ch == '"':
            in_dq = True
            i += 1
            continue
        if ch == "$" and i + 1 < n and src[i + 1] == "{":
            depth += 1
            if depth > MAX_AST_DEPTH:
                ctx.add_anomaly("MAX_AST_DEPTH_EXCEEDED", budget=True)
                return n, False
            i += 2
            continue
        if ch == "{":
            depth += 1
            if depth > MAX_AST_DEPTH:
                ctx.add_anomaly("MAX_AST_DEPTH_EXCEEDED", budget=True)
                return n, False
            i += 1
            continue
        if ch == "}":
            depth -= 1
            if depth == 0:
                return i, True
            i += 1
            continue
        i += 1
    ctx.add_anomaly("UNCLOSED_PARAM_EXPANSION")
    return n, False


def _scan_arith_double_paren(src: str, start_idx: int, ctx: _ParseContext) -> tuple[int, bool, bool]:
    """Scan '((' at start_idx to matching '))'.
    Returns (end_idx_of_second_rparen, closed, is_arith).
    If inner parens drop depth to 0 before '))', returns is_arith=False (e.g., $((a); (b))).
    """
    n = len(src)
    i = start_idx + 2
    paren_depth = 0
    in_sq = False
    in_dq = False
    while i < n:
        ch = src[i]
        if in_sq:
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if in_dq:
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if ch == "'":
            in_sq = True
            i += 1
            continue
        if ch == '"':
            in_dq = True
            i += 1
            continue
        if ch == "(":
            paren_depth += 1
            if paren_depth > MAX_AST_DEPTH:
                ctx.add_anomaly("MAX_AST_DEPTH_EXCEEDED", budget=True)
                return n, False, True
            i += 1
            continue
        if ch == ")":
            if paren_depth == 0:
                if i + 1 < n and src[i + 1] == ")":
                    return i + 1, True, True
                return i, False, False
            paren_depth -= 1
            i += 1
            continue
        i += 1
    ctx.add_anomaly("UNCLOSED_ARITH_EXPR")
    return n, False, True


def _scan_backtick(src: str, open_idx: int, in_dquote: bool, ctx: _ParseContext) -> tuple[int, str, bool]:
    """Scan backtick `...` with exact POSIX unescaping."""
    n = len(src)
    i = open_idx + 1
    inner: list[str] = []
    while i < n:
        ch = src[i]
        if ch == "\\" and i + 1 < n:
            nxt = src[i + 1]
            if nxt in ("$", "`", "\\") or (in_dquote and nxt == '"'):
                inner.append(nxt)
                i += 2
                continue
            if nxt == "\n":
                i += 2
                continue
            inner.append("\\")
            inner.append(nxt)
            i += 2
            continue
        if ch == "`":
            return i, "".join(inner), True
        inner.append(ch)
        i += 1
    ctx.add_anomaly("UNCLOSED_BACKTICK")
    return n, "".join(inner), False


def _scan_arith_embedded_substs(
    expr: str, depth: int, ctx: _ParseContext
) -> tuple[list[CmdSubstPart], bool, list[str]]:
    """RS-02: Extract embedded $(...) and `...` and array-subscript vars inside arithmetic contexts."""
    embedded: list[CmdSubstPart] = []
    subscript_vars: list[str] = []
    # O(N) backward-from-'[' scan avoids quadratic regex backtracking on long identifier/hex tokens
    if "[" in expr:
        bpos = expr.find("[")
        while bpos != -1:
            end = bpos - 1
            while end >= 0 and expr[end].isspace():
                end -= 1
            start = end
            while start >= 0 and (expr[start].isalnum() or expr[start] == "_"):
                start -= 1
            ident = expr[start + 1 : end + 1]
            if ident and (ident[0].isalpha() or ident[0] == "_") and ident not in subscript_vars:
                subscript_vars.append(ident)
            bpos = expr.find("[", bpos + 1)

    n = len(expr)
    i = 0
    while i < n:
        ch = expr[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "$" and i + 1 < n and expr[i + 1] == "(":
            if i + 2 < n and expr[i + 2] == "(":
                end_i, closed, is_arith = _scan_arith_double_paren(expr, i + 1, ctx)
                if is_arith:
                    inner = expr[i + 3 : end_i - 1] if closed else expr[i + 3 :]
                    if depth < MAX_AST_DEPTH:
                        sub_emb, _, sub_vars = _scan_arith_embedded_substs(inner, depth + 1, ctx)
                        embedded.extend(sub_emb)
                        for sv in sub_vars:
                            if sv not in subscript_vars:
                                subscript_vars.append(sv)
                    else:
                        ctx.add_anomaly("MAX_AST_DEPTH_EXCEEDED", budget=True)
                    i = end_i + 1 if closed else n
                    continue
            close_i, closed = _scan_balanced_paren(expr, i + 1, ctx)
            raw_cs = expr[i : close_i + 1] if closed else expr[i:]
            inner_cmd = expr[i + 2 : close_i] if closed else expr[i + 2 :]
            child_ast = _parse_sub_script(inner_cmd, depth + 1, ctx)
            embedded.append(CmdSubstPart(raw=raw_cs, style="dollar", body_ast=child_ast))
            i = close_i + 1 if closed else n
            continue
        if ch == "`":
            close_i, inner_cmd, closed = _scan_backtick(expr, i, False, ctx)
            raw_bt = expr[i : close_i + 1] if closed else expr[i:]
            child_ast = _parse_sub_script(inner_cmd, depth + 1, ctx)
            embedded.append(CmdSubstPart(raw=raw_bt, style="backtick", body_ast=child_ast))
            i = close_i + 1 if closed else n
            continue
        i += 1

    return embedded, bool(subscript_vars), subscript_vars


def _parse_param_expansion(raw: str, depth: int, ctx: _ParseContext) -> VarExpansionPart:
    """Parse ${...} into structured VarExpansionPart (indirect, slice, subst, case, @E, array)."""
    inner = raw[2:-1] if raw.startswith("${") and raw.endswith("}") else raw[2:]
    pos = 0
    n = len(inner)
    indirect = False
    operator: str | None = None
    argument: str | None = None
    argument_parts: list[Any] = []
    is_array = False
    subscript: str | None = None
    subscript_parts: list[Any] = []
    transform: str | None = None

    if pos < n and inner[pos] == "#":
        # ${#var} vs ${##pat}
        if pos + 1 < n and inner[pos + 1] not in ("#", ":", "-", "=", "+", "?", "%", "/", "^", ",", "@"):
            operator = "#"
            pos += 1
    elif pos < n and inner[pos] == "!":
        indirect = True
        pos += 1

    # Read variable name (or special param @, *, #, ?, -, $, !, 0..9)
    name_start = pos
    if pos < n and inner[pos] in "@*#?-$!0123456789":
        pos += 1
        if inner[name_start].isdigit():
            while pos < n and inner[pos].isdigit():
                pos += 1
    else:
        while pos < n and (inner[pos].isalnum() or inner[pos] == "_"):
            pos += 1
    name = inner[name_start:pos]

    # Optional array subscript [idx]
    if pos < n and inner[pos] == "[":
        is_array = True
        bdepth = 1
        s_start = pos + 1
        pos += 1
        while pos < n and bdepth > 0:
            if inner[pos] == "\\" and pos + 1 < n:
                pos += 2
                continue
            if inner[pos] == "[":
                bdepth += 1
            elif inner[pos] == "]":
                bdepth -= 1
                if bdepth == 0:
                    break
            pos += 1
        subscript = inner[s_start:pos]
        if pos < n and inner[pos] == "]":
            pos += 1
        if subscript and depth < MAX_AST_DEPTH:
            subscript_parts = _decompose_double_quoted_parts(subscript, depth + 1, ctx)

    # Optional suffix operator
    if pos < n:
        rem = inner[pos:]
        if indirect and rem in ("*", "@"):
            operator = "!" + rem
        elif rem.startswith((":-", ":=", ":?", ":+")):
            operator = rem[:2]
            argument = rem[2:]
        elif rem.startswith(":"):
            operator = ":"
            argument = rem[1:]
        elif rem.startswith(("//", "/#", "/%")):
            operator = rem[:2]
            argument = rem[2:]
        elif rem.startswith(("##", "%%", "^^", ",,", "~~")):
            operator = rem[:2]
            argument = rem[2:]
        elif rem.startswith("@") and len(rem) >= 2:
            operator = "@"
            transform = rem[1:]
            argument = rem[1:]
        elif rem[0] in ("-", "=", "?", "+", "#", "%", "/", "^", ",", "~"):
            operator = rem[0]
            argument = rem[1:]
        else:
            argument = rem

    if argument and depth < MAX_AST_DEPTH:
        argument_parts = _decompose_double_quoted_parts(argument, depth + 1, ctx)

    return VarExpansionPart(
        raw=raw,
        name=name,
        operator=operator,
        argument=argument,
        argument_parts=argument_parts,
        indirect=indirect,
        is_array=is_array,
        subscript=subscript,
        subscript_parts=subscript_parts,
        transform=transform,
    )


def _decompose_double_quoted_parts(inner: str, depth: int, ctx: _ParseContext) -> list[Any]:
    """Parse contents inside double quotes or unquoted heredocs (preserving nested expansions)."""
    parts: list[Any] = []
    lit: list[str] = []
    i = 0
    n = len(inner)

    def flush_lit() -> None:
        if lit:
            parts.append(LiteralPart("".join(lit)))
            lit.clear()

    while i < n:
        ch = inner[i]
        if ch == "\\" and i + 1 < n:
            nxt = inner[i + 1]
            if nxt == "\n":
                i += 2
                continue
            if nxt in ("$", "`", '"', "\\"):
                lit.append(nxt)
                i += 2
                continue
            lit.append("\\")
            lit.append(nxt)
            i += 2
            continue
        if ch == "$":
            if i + 1 < n and inner[i + 1] == "(":
                flush_lit()
                if i + 2 < n and inner[i + 2] == "(":
                    end_i, closed, is_arith = _scan_arith_double_paren(inner, i + 1, ctx)
                    if is_arith:
                        raw_ar = inner[i : end_i + 1] if closed else inner[i:]
                        expr = inner[i + 3 : end_i - 1] if closed else inner[i + 3 :]
                        emb, has_sub, sub_vars = (
                            _scan_arith_embedded_substs(expr, depth + 1, ctx)
                            if depth < MAX_AST_DEPTH
                            else ([], False, [])
                        )
                        if depth >= MAX_AST_DEPTH:
                            ctx.add_anomaly("MAX_AST_DEPTH_EXCEEDED", budget=True)
                        parts.append(
                            ArithSubstPart(
                                raw=raw_ar,
                                expr=expr,
                                embedded_substs=emb,
                                has_array_subscript=has_sub,
                                subscript_vars=sub_vars,
                            )
                        )
                        i = end_i + 1 if closed else n
                        continue
                close_i, closed = _scan_balanced_paren(inner, i + 1, ctx)
                raw_cs = inner[i : close_i + 1] if closed else inner[i:]
                inner_cmd = inner[i + 2 : close_i] if closed else inner[i + 2 :]
                child_ast = _parse_sub_script(inner_cmd, depth + 1, ctx)
                parts.append(CmdSubstPart(raw=raw_cs, style="dollar", body_ast=child_ast))
                i = close_i + 1 if closed else n
                continue
            if i + 1 < n and inner[i + 1] == "{":
                flush_lit()
                close_i, closed = _scan_balanced_brace(inner, i + 1, ctx)
                raw_vp = inner[i : close_i + 1] if closed else inner[i:]
                parts.append(_parse_param_expansion(raw_vp, depth + 1, ctx))
                i = close_i + 1 if closed else n
                continue
            if i + 1 < n and (inner[i + 1].isalpha() or inner[i + 1] == "_"):
                flush_lit()
                j = i + 2
                while j < n and (inner[j].isalnum() or inner[j] == "_"):
                    j += 1
                vname = inner[i + 1 : j]
                parts.append(VarExpansionPart(raw=inner[i:j], name=vname))
                i = j
                continue
            if i + 1 < n and inner[i + 1] in "@*#?-$!0123456789":
                flush_lit()
                vname = inner[i + 1]
                parts.append(VarExpansionPart(raw=inner[i : i + 2], name=vname))
                i += 2
                continue
            lit.append("$")
            i += 1
            continue
        if ch == "`":
            flush_lit()
            close_i, inner_cmd, closed = _scan_backtick(inner, i, True, ctx)
            raw_bt = inner[i : close_i + 1] if closed else inner[i:]
            child_ast = _parse_sub_script(inner_cmd, depth + 1, ctx)
            parts.append(CmdSubstPart(raw=raw_bt, style="backtick", body_ast=child_ast))
            i = close_i + 1 if closed else n
            continue
        lit.append(ch)
        i += 1

    flush_lit()
    return parts


def _try_parse_brace_expansion(raw: str, start: int) -> tuple[int, list[str]] | None:
    """Detect unquoted Bash brace expansion {a,b,c} or {1..5}."""
    n = len(raw)
    if start >= n or raw[start] != "{":
        return None
    i = start + 1
    bdepth = 1
    items: list[str] = []
    cur: list[str] = []
    has_comma = False
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            cur.append(raw[i : i + 2])
            i += 2
            continue
        if ch in (" ", "\t", "\n"):
            return None
        if ch == "{":
            bdepth += 1
            cur.append(ch)
        elif ch == "}":
            bdepth -= 1
            if bdepth == 0:
                items.append("".join(cur))
                if has_comma and len(items) >= 2:
                    return i, items
                if not has_comma and len(items) == 1 and ".." in items[0]:
                    seq = items[0]
                    parts = seq.split("..")
                    if len(parts) in (2, 3) and all(parts[:2]):
                        return i, [seq]
                return None
            cur.append(ch)
        elif ch == "," and bdepth == 1:
            has_comma = True
            items.append("".join(cur))
            cur.clear()
        else:
            cur.append(ch)
        i += 1
    return None


def _decompose_word(raw: str, depth: int, ctx: _ParseContext) -> Word:
    """Decompose a raw Bash word into typed WordPart nodes."""
    parts: list[Any] = []
    lit: list[str] = []
    i = 0
    n = len(raw)

    def flush_lit() -> None:
        if lit:
            parts.append(LiteralPart("".join(lit)))
            lit.clear()

    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            if nxt == "\n":
                i += 2
                continue
            lit.append(nxt)
            i += 2
            continue
        if ch == "'":
            flush_lit()
            end_q = raw.find("'", i + 1)
            if end_q == -1:
                ctx.add_anomaly("UNCLOSED_SINGLE_QUOTE")
                parts.append(SingleQuotedPart(raw[i + 1 :]))
                i = n
            else:
                parts.append(SingleQuotedPart(raw[i + 1 : end_q]))
                i = end_q + 1
            continue
        if ch == '"':
            flush_lit()
            j = i + 1
            inner_chars: list[str] = []
            closed = False
            while j < n:
                c = raw[j]
                if c == "\\" and j + 1 < n:
                    inner_chars.append(raw[j : j + 2])
                    j += 2
                    continue
                if c == "$" and j + 1 < n and raw[j + 1] == "(":
                    end_p, p_closed = _scan_balanced_paren(raw, j + 1, ctx)
                    inner_chars.append(raw[j : end_p + 1] if p_closed else raw[j:])
                    j = end_p + 1 if p_closed else n
                    continue
                if c == "$" and j + 1 < n and raw[j + 1] == "{":
                    end_b, b_closed = _scan_balanced_brace(raw, j + 1, ctx)
                    inner_chars.append(raw[j : end_b + 1] if b_closed else raw[j:])
                    j = end_b + 1 if b_closed else n
                    continue
                if c == "`":
                    end_bt, _, bt_closed = _scan_backtick(raw, j, True, ctx)
                    inner_chars.append(raw[j : end_bt + 1] if bt_closed else raw[j:])
                    j = end_bt + 1 if bt_closed else n
                    continue
                if c == '"':
                    closed = True
                    j += 1
                    break
                inner_chars.append(c)
                j += 1
            if not closed:
                ctx.add_anomaly("UNCLOSED_DOUBLE_QUOTE")
            sub_parts = (
                _decompose_double_quoted_parts("".join(inner_chars), depth + 1, ctx)
                if depth < MAX_AST_DEPTH
                else [LiteralPart("".join(inner_chars))]
            )
            if depth >= MAX_AST_DEPTH:
                ctx.add_anomaly("MAX_AST_DEPTH_EXCEEDED", budget=True)
            parts.append(DoubleQuotedPart(parts=sub_parts))
            i = j
            continue
        if ch == "$" and i + 1 < n and raw[i + 1] == "'":
            flush_lit()
            j = i + 2
            closed = False
            while j < n:
                if raw[j] == "\\" and j + 1 < n:
                    j += 2
                elif raw[j] == "'":
                    closed = True
                    break
                else:
                    j += 1
            if not closed:
                ctx.add_anomaly("UNCLOSED_ANSIC_QUOTE")
            raw_seg = raw[i : j + 1] if closed else raw[i:]
            inner_s = raw[i + 2 : j] if closed else raw[i + 2 :]
            parts.append(AnsiCQuotedPart(raw=raw_seg, decoded=decode_ansi_c(inner_s)))
            i = j + 1 if closed else n
            continue
        if ch == "$" and i + 1 < n and raw[i + 1] == '"':
            flush_lit()
            j = i + 2
            inner_chars = []
            closed = False
            while j < n:
                c = raw[j]
                if c == "\\" and j + 1 < n:
                    inner_chars.append(raw[j : j + 2])
                    j += 2
                    continue
                if c == "$" and j + 1 < n and raw[j + 1] == "(":
                    end_p, p_closed = _scan_balanced_paren(raw, j + 1, ctx)
                    inner_chars.append(raw[j : end_p + 1] if p_closed else raw[j:])
                    j = end_p + 1 if p_closed else n
                    continue
                if c == "$" and j + 1 < n and raw[j + 1] == "{":
                    end_b, b_closed = _scan_balanced_brace(raw, j + 1, ctx)
                    inner_chars.append(raw[j : end_b + 1] if b_closed else raw[j:])
                    j = end_b + 1 if b_closed else n
                    continue
                if c == "`":
                    end_bt, _, bt_closed = _scan_backtick(raw, j, True, ctx)
                    inner_chars.append(raw[j : end_bt + 1] if bt_closed else raw[j:])
                    j = end_bt + 1 if bt_closed else n
                    continue
                if c == '"':
                    closed = True
                    j += 1
                    break
                inner_chars.append(c)
                j += 1
            if not closed:
                ctx.add_anomaly("UNCLOSED_LOCALE_QUOTE")
            sub_parts = (
                _decompose_double_quoted_parts("".join(inner_chars), depth + 1, ctx)
                if depth < MAX_AST_DEPTH
                else [LiteralPart("".join(inner_chars))]
            )
            parts.append(LocaleQuotedPart(parts=sub_parts))
            i = j
            continue
        if ch in ("<", ">") and i + 1 < n and raw[i + 1] == "(":
            flush_lit()
            close_i, closed = _scan_balanced_paren(raw, i + 1, ctx)
            raw_ps = raw[i : close_i + 1] if closed else raw[i:]
            inner_cmd = raw[i + 2 : close_i] if closed else raw[i + 2 :]
            child_ast = _parse_sub_script(inner_cmd, depth + 1, ctx)
            parts.append(ProcSubstPart(raw=raw_ps, direction=ch, body_ast=child_ast))
            i = close_i + 1 if closed else n
            continue
        if ch == "$":
            if i + 1 < n and raw[i + 1] == "(":
                flush_lit()
                if i + 2 < n and raw[i + 2] == "(":
                    end_i, closed, is_arith = _scan_arith_double_paren(raw, i + 1, ctx)
                    if is_arith:
                        raw_ar = raw[i : end_i + 1] if closed else raw[i:]
                        expr = raw[i + 3 : end_i - 1] if closed else raw[i + 3 :]
                        emb, has_sub, sub_vars = (
                            _scan_arith_embedded_substs(expr, depth + 1, ctx)
                            if depth < MAX_AST_DEPTH
                            else ([], False, [])
                        )
                        if depth >= MAX_AST_DEPTH:
                            ctx.add_anomaly("MAX_AST_DEPTH_EXCEEDED", budget=True)
                        parts.append(
                            ArithSubstPart(
                                raw=raw_ar,
                                expr=expr,
                                embedded_substs=emb,
                                has_array_subscript=has_sub,
                                subscript_vars=sub_vars,
                            )
                        )
                        i = end_i + 1 if closed else n
                        continue
                close_i, closed = _scan_balanced_paren(raw, i + 1, ctx)
                raw_cs = raw[i : close_i + 1] if closed else raw[i:]
                inner_cmd = raw[i + 2 : close_i] if closed else raw[i + 2 :]
                child_ast = _parse_sub_script(inner_cmd, depth + 1, ctx)
                parts.append(CmdSubstPart(raw=raw_cs, style="dollar", body_ast=child_ast))
                i = close_i + 1 if closed else n
                continue
            if i + 1 < n and raw[i + 1] == "{":
                flush_lit()
                close_i, closed = _scan_balanced_brace(raw, i + 1, ctx)
                raw_vp = raw[i : close_i + 1] if closed else raw[i:]
                parts.append(_parse_param_expansion(raw_vp, depth + 1, ctx))
                i = close_i + 1 if closed else n
                continue
            if i + 1 < n and (raw[i + 1].isalpha() or raw[i + 1] == "_"):
                flush_lit()
                j = i + 2
                while j < n and (raw[j].isalnum() or raw[j] == "_"):
                    j += 1
                parts.append(VarExpansionPart(raw=raw[i:j], name=raw[i + 1 : j]))
                i = j
                continue
            if i + 1 < n and raw[i + 1] in "@*#?-$!0123456789":
                flush_lit()
                parts.append(VarExpansionPart(raw=raw[i : i + 2], name=raw[i + 1]))
                i += 2
                continue
            lit.append("$")
            i += 1
            continue
        if ch == "`":
            flush_lit()
            close_i, inner_cmd, closed = _scan_backtick(raw, i, False, ctx)
            raw_bt = raw[i : close_i + 1] if closed else raw[i:]
            child_ast = _parse_sub_script(inner_cmd, depth + 1, ctx)
            parts.append(CmdSubstPart(raw=raw_bt, style="backtick", body_ast=child_ast))
            i = close_i + 1 if closed else n
            continue
        if ch == "{":
            brace = _try_parse_brace_expansion(raw, i)
            if brace is not None:
                end_b, items = brace
                flush_lit()
                parts.append(BraceExpansionPart(raw=raw[i : end_b + 1], items=items))
                i = end_b + 1
                continue
            lit.append(ch)
            i += 1
            continue
        if ch in ("*", "?"):
            flush_lit()
            j = i + 1
            while j < n and raw[j] in ("*", "?"):
                j += 1
            parts.append(GlobPart(raw[i:j]))
            i = j
            continue
        if ch == "[":
            end_br = raw.find("]", i + 1)
            if end_br != -1 and end_br > i + 1 and not any(c in raw[i + 1 : end_br] for c in " \t\n"):
                flush_lit()
                parts.append(GlobPart(raw[i : end_br + 1]))
                i = end_br + 1
                continue
            lit.append(ch)
            i += 1
            continue
        lit.append(ch)
        i += 1

    flush_lit()
    return Word(raw=raw, parts=parts)


# ============================================================================
# Streaming POSIX/GNU Bash Lexer with Exact Heredoc Queue Semantics (RS-03)
# ============================================================================


@dataclass
class _Token:
    kind: str  # "WORD", "OP", "NEWLINE", "IO_NUMBER", "EOF"
    value: str
    offset: int
    line: int
    preceded_by_space: bool


class _BashLexer:
    def __init__(self, src: str, ctx: _ParseContext, depth: int) -> None:
        self.src = src
        self.n = len(src)
        self.pos = 0
        self.line = 1
        self.ctx = ctx
        self.depth = depth
        self.pending_heredocs: list[Heredoc] = []
        self._peek_buf: list[_Token] = []

    def enqueue_heredoc(self, hd: Heredoc) -> None:
        self.pending_heredocs.append(hd)

    def _consume_pending_heredocs(self) -> None:
        """Consume all queued heredocs strictly after an unescaped ASCII LF (RS-03)."""
        if not self.pending_heredocs:
            return
        queue = self.pending_heredocs
        self.pending_heredocs = []
        for hd in queue:
            lines: list[str] = []
            total_bytes = 0
            found_delim = False
            while self.pos < self.n:
                nl = self.src.find("\n", self.pos)
                if nl == -1:
                    raw_line = self.src[self.pos :]
                    self.pos = self.n
                else:
                    raw_line = self.src[self.pos : nl]
                    self.pos = nl + 1
                    self.line += 1
                # <<- strips ONLY leading ASCII TAB (0x09), never spaces!
                cmp_line = raw_line.lstrip("\t") if hd.strip_tabs else raw_line
                if cmp_line == hd.delimiter:
                    found_delim = True
                    break
                stored_line = cmp_line + ("\n" if nl != -1 else "")
                if total_bytes + len(stored_line) > MAX_HEREDOC_BYTES:
                    remaining = max(0, MAX_HEREDOC_BYTES - total_bytes)
                    if remaining > 0:
                        lines.append(stored_line[:remaining])
                        total_bytes += remaining
                    hd.truncated = True
                    self.ctx.add_anomaly("HEREDOC_BUDGET_EXCEEDED", budget=True)
                else:
                    lines.append(stored_line)
                    total_bytes += len(stored_line)
            if not found_delim:
                hd.unclosed = True
                self.ctx.add_anomaly("UNCLOSED_HEREDOC")
            hd.body = "".join(lines)
            if hd.quoted:
                hd.body_parts = [LiteralPart(hd.body)] if hd.body else []
            else:
                if self.depth < MAX_AST_DEPTH:
                    hd.body_parts = _decompose_double_quoted_parts(
                        hd.body, self.depth + 1, self.ctx
                    )
                else:
                    self.ctx.add_anomaly("MAX_AST_DEPTH_EXCEEDED", budget=True)
                    hd.body_parts = [LiteralPart(hd.body)] if hd.body else []

    def peek(self, k: int = 0) -> _Token:
        while len(self._peek_buf) <= k:
            self._peek_buf.append(self._read_next_token())
        return self._peek_buf[k]

    def next_token(self) -> _Token:
        if self._peek_buf:
            tok = self._peek_buf.pop(0)
            # If this was a NEWLINE and heredocs were queued AFTER lookahead, consume now
            if tok.kind == "NEWLINE" and self.pending_heredocs:
                # Re-sync: only happens if peek(1) read past newline; avoid by not peeking past newline
                self._consume_pending_heredocs()
            return tok
        return self._read_next_token()

    def _read_next_token(self) -> _Token:
        if self.ctx.budget_exceeded:
            return _Token("EOF", "", self.pos, self.line, True)

        preceded_by_space = False
        while self.pos < self.n:
            ch = self.src[self.pos]
            if ch in (" ", "\t"):
                preceded_by_space = True
                self.pos += 1
                continue
            if ch == "\\" and self.pos + 1 < self.n and self.src[self.pos + 1] == "\n":
                # Line continuation outside quotes
                self.pos += 2
                self.line += 1
                continue
            if ch == "#":
                # Out-of-band comment (never mixed into executable AST nodes)
                start = self.pos
                nl = self.src.find("\n", self.pos)
                end = self.n if nl == -1 else nl
                self.ctx.comments.append(
                    Comment(text=self.src[start:end], line=self.line, offset=start)
                )
                self.pos = end
                continue
            break

        if self.pos >= self.n:
            if self.pending_heredocs:
                self._consume_pending_heredocs()
            return _Token("EOF", "", self.pos, self.line, preceded_by_space)

        if not self.ctx.count_token():
            return _Token("EOF", "", self.pos, self.line, preceded_by_space)

        start = self.pos
        start_line = self.line
        ch = self.src[self.pos]

        # Strict ASCII LF (0x0A) newline
        if ch == "\n":
            self.pos += 1
            self.line += 1
            if self.pending_heredocs:
                self._consume_pending_heredocs()
            return _Token("NEWLINE", "\n", start, start_line, preceded_by_space)

        # Process substitution <( ... ) or >( ... ) is a WORD, not an operator!
        if ch in ("<", ">") and self.pos + 1 < self.n and self.src[self.pos + 1] == "(":
            close_i, closed = _scan_balanced_paren(self.src, self.pos + 1, self.ctx)
            self.pos = close_i + 1 if closed else self.n
            self.line += self.src[start : self.pos].count("\n")
            return _Token("WORD", self.src[start : self.pos], start, start_line, preceded_by_space)

        # 3-char operators
        rem3 = self.src[self.pos : self.pos + 3]
        if rem3 in ("<<-", "<<<", "&>>", ";;&"):
            self.pos += 3
            return _Token("OP", rem3, start, start_line, preceded_by_space)

        # 2-char operators
        rem2 = self.src[self.pos : self.pos + 2]
        if rem2 in ("&&", "||", "|&", ";;", ";&", "<<", ">>", "<&", ">&", "<>", ">|", "&>", "((", "))"):
            self.pos += 2
            return _Token("OP", rem2, start, start_line, preceded_by_space)

        # 1-char operators
        if ch in (";", "&", "|", "(", ")", "<", ">"):
            self.pos += 1
            return _Token("OP", ch, start, start_line, preceded_by_space)

        # Read a WORD (handles quoting, escapes, $(), $(()), ${}, `...`, <(...), >(...))
        while self.pos < self.n:
            c = self.src[self.pos]
            if c in (" ", "\t", "\n", ";", "&", "|", "(", ")"):
                break
            if c in ("<", ">"):
                if self.pos + 1 < self.n and self.src[self.pos + 1] == "(":
                    close_i, closed = _scan_balanced_paren(self.src, self.pos + 1, self.ctx)
                    self.pos = close_i + 1 if closed else self.n
                    continue
                break
            if c == "\\" and self.pos + 1 < self.n:
                if self.src[self.pos + 1] == "\n":
                    self.line += 1
                self.pos += 2
                continue
            if c == "'":
                end_q = self.src.find("'", self.pos + 1)
                if end_q == -1:
                    self.ctx.add_anomaly("UNCLOSED_SINGLE_QUOTE")
                    self.pos = self.n
                else:
                    self.pos = end_q + 1
                continue
            if c == '"':
                self.pos += 1
                closed = False
                while self.pos < self.n:
                    dc = self.src[self.pos]
                    if dc == "\\" and self.pos + 1 < self.n:
                        self.pos += 2
                        continue
                    if dc == "$" and self.pos + 1 < self.n and self.src[self.pos + 1] == "(":
                        end_p, p_closed = _scan_balanced_paren(self.src, self.pos + 1, self.ctx)
                        self.pos = end_p + 1 if p_closed else self.n
                        continue
                    if dc == "$" and self.pos + 1 < self.n and self.src[self.pos + 1] == "{":
                        end_b, b_closed = _scan_balanced_brace(self.src, self.pos + 1, self.ctx)
                        self.pos = end_b + 1 if b_closed else self.n
                        continue
                    if dc == "`":
                        end_bt, _, bt_closed = _scan_backtick(self.src, self.pos, True, self.ctx)
                        self.pos = end_bt + 1 if bt_closed else self.n
                        continue
                    if dc == '"':
                        self.pos += 1
                        closed = True
                        break
                    self.pos += 1
                if not closed:
                    self.ctx.add_anomaly("UNCLOSED_DOUBLE_QUOTE")
                continue
            if c == "$" and self.pos + 1 < self.n:
                nxt = self.src[self.pos + 1]
                if nxt == "'":
                    self.pos += 2
                    closed = False
                    while self.pos < self.n:
                        if self.src[self.pos] == "\\" and self.pos + 1 < self.n:
                            self.pos += 2
                        elif self.src[self.pos] == "'":
                            self.pos += 1
                            closed = True
                            break
                        else:
                            self.pos += 1
                    if not closed:
                        self.ctx.add_anomaly("UNCLOSED_ANSIC_QUOTE")
                    continue
                if nxt == '"':
                    self.pos += 2
                    closed = False
                    while self.pos < self.n:
                        dc = self.src[self.pos]
                        if dc == "\\" and self.pos + 1 < self.n:
                            self.pos += 2
                            continue
                        if dc == "$" and self.pos + 1 < self.n and self.src[self.pos + 1] == "(":
                            end_p, p_closed = _scan_balanced_paren(self.src, self.pos + 1, self.ctx)
                            self.pos = end_p + 1 if p_closed else self.n
                            continue
                        if dc == "$" and self.pos + 1 < self.n and self.src[self.pos + 1] == "{":
                            end_b, b_closed = _scan_balanced_brace(self.src, self.pos + 1, self.ctx)
                            self.pos = end_b + 1 if b_closed else self.n
                            continue
                        if dc == "`":
                            end_bt, _, bt_closed = _scan_backtick(self.src, self.pos, True, self.ctx)
                            self.pos = end_bt + 1 if bt_closed else self.n
                            continue
                        if dc == '"':
                            self.pos += 1
                            closed = True
                            break
                        self.pos += 1
                    if not closed:
                        self.ctx.add_anomaly("UNCLOSED_LOCALE_QUOTE")
                    continue
                if nxt == "(":
                    if self.pos + 2 < self.n and self.src[self.pos + 2] == "(":
                        end_a, a_closed, is_arith = _scan_arith_double_paren(
                            self.src, self.pos + 1, self.ctx
                        )
                        if is_arith:
                            self.pos = end_a + 1 if a_closed else self.n
                            continue
                    end_p, p_closed = _scan_balanced_paren(self.src, self.pos + 1, self.ctx)
                    self.pos = end_p + 1 if p_closed else self.n
                    continue
                if nxt == "{":
                    end_b, b_closed = _scan_balanced_brace(self.src, self.pos + 1, self.ctx)
                    self.pos = end_b + 1 if b_closed else self.n
                    continue
            if c == "`":
                end_bt, _, bt_closed = _scan_backtick(self.src, self.pos, False, self.ctx)
                self.pos = end_bt + 1 if bt_closed else self.n
                continue
            self.pos += 1

        val = self.src[start : self.pos]
        self.line += val.count("\n")

        # Check IO_NUMBER: all digits immediately followed (no space) by '<' or '>'
        if val.isdigit() and self.pos < self.n and self.src[self.pos] in ("<", ">"):
            # Don't treat digits before <( or >( process substitution as IO_NUMBER
            if not (self.pos + 1 < self.n and self.src[self.pos + 1] == "("):
                return _Token("IO_NUMBER", val, start, start_line, preceded_by_space)

        return _Token("WORD", val, start, start_line, preceded_by_space)


# ============================================================================
# Recursive-Descent POSIX/GNU Bash AST Parser
# ============================================================================


class _BashParser:
    def __init__(self, src: str, ctx: _ParseContext, depth: int = 0) -> None:
        self.lexer = _BashLexer(src, ctx, depth)
        self.ctx = ctx
        self.depth = depth

    def _skip_newlines(self) -> None:
        while self.lexer.peek().kind == "NEWLINE":
            self.lexer.next_token()

    def _word(self, raw: str) -> Word:
        return _decompose_word(raw, self.depth, self.ctx)

    def parse_script(self, stop_words: frozenset[str] = frozenset(), stop_ops: frozenset[str] = frozenset()) -> Script:
        if self.depth > MAX_AST_DEPTH:
            self.ctx.add_anomaly("MAX_AST_DEPTH_EXCEEDED", budget=True)
            return Script(statements=[], parse_anomalies=list(self.ctx.anomalies), budget_exceeded=True)

        statements: list[Any] = []
        self._skip_newlines()

        while not self.ctx.budget_exceeded:
            tok = self.lexer.peek()
            if tok.kind == "EOF":
                break
            if tok.kind == "WORD" and tok.value in stop_words:
                break
            if tok.kind == "OP" and tok.value in stop_ops:
                break

            stmt = self._parse_list_line(stop_words=stop_words, stop_ops=stop_ops)
            if stmt is not None:
                statements.append(stmt)
            else:
                # Defensive recovery: advance past unexpected token so we never loop infinitely
                if self.lexer.peek().kind == "EOF":
                    break
                bad = self.lexer.next_token()
                self.ctx.add_anomaly(f"UNEXPECTED_TOKEN:{bad.value[:16]}")
            self._skip_newlines()

        return Script(
            statements=statements,
            comments=list(self.ctx.comments) if self.depth == 0 else [],
            parse_anomalies=list(self.ctx.anomalies),
            budget_exceeded=self.ctx.budget_exceeded,
        )

    def _parse_list_line(
        self,
        stop_words: frozenset[str] = frozenset(),
        stop_ops: frozenset[str] = frozenset(),
    ) -> Any | None:
        """Parse one sequential line of commands separated by ';' or '&'."""
        first = self._parse_and_or()
        if first is None:
            return None

        items: list[Any] = [first]
        ops: list[str] = []
        trailing_bg = False

        while not self.ctx.budget_exceeded:
            tok = self.lexer.peek()
            if tok.kind == "OP" and tok.value in (";", "&"):
                if tok.value in stop_ops:
                    break
                op = self.lexer.next_token().value
                nxt = self.lexer.peek()
                if (
                    nxt.kind in ("EOF", "NEWLINE")
                    or (nxt.kind == "WORD" and nxt.value in stop_words)
                    or (nxt.kind == "OP" and nxt.value in stop_ops)
                ):
                    if op == "&":
                        trailing_bg = True
                        ops.append("&")
                    break
                ops.append(op)
                right = self._parse_and_or()
                if right is None:
                    break
                items.append(right)
            else:
                break

        if len(items) == 1 and not trailing_bg:
            return items[0]
        if not self.ctx.count_node():
            return items[0]
        return List(items=items, operators=ops, kind="sequential", background=trailing_bg)

    def _parse_and_or(self) -> Any | None:
        left = self._parse_pipeline()
        if left is None:
            return None

        items: list[Any] = [left]
        ops: list[str] = []

        while not self.ctx.budget_exceeded:
            tok = self.lexer.peek()
            if tok.kind == "OP" and tok.value in ("&&", "||"):
                op = self.lexer.next_token().value
                self._skip_newlines()
                right = self._parse_pipeline()
                if right is None:
                    self.ctx.add_anomaly("MISSING_AND_OR_RHS")
                    break
                ops.append(op)
                items.append(right)
            else:
                break

        if len(items) == 1:
            return items[0]
        if not self.ctx.count_node():
            return items[0]
        return List(items=items, operators=ops, kind="and_or")

    def _parse_pipeline(self) -> Any | None:
        negated = False
        while self.lexer.peek().kind == "WORD" and self.lexer.peek().value == "!":
            self.lexer.next_token()
            negated = not negated

        first = self._parse_command()
        if first is None:
            return None

        cmds: list[Any] = [first]
        ops: list[str] = []

        while not self.ctx.budget_exceeded:
            tok = self.lexer.peek()
            if tok.kind == "OP" and tok.value in ("|", "|&"):
                op = self.lexer.next_token().value
                self._skip_newlines()
                nxt = self._parse_command()
                if nxt is None:
                    self.ctx.add_anomaly("MISSING_PIPELINE_RHS")
                    break
                ops.append(op)
                cmds.append(nxt)
            else:
                break

        if len(cmds) == 1 and not negated:
            return cmds[0]
        if not self.ctx.count_node():
            return cmds[0]
        return Pipeline(commands=cmds, operators=ops, negated=negated)

    def _parse_command(self) -> Any | None:
        if self.depth > MAX_AST_DEPTH:
            self.ctx.add_anomaly("MAX_AST_DEPTH_EXCEEDED", budget=True)
            return None
        if not self.ctx.count_node():
            return None

        tok = self.lexer.peek()
        if tok.kind == "EOF" or tok.kind == "NEWLINE":
            return None

        # Compound commands by leading operator
        if tok.kind == "OP":
            if tok.value == "(":
                return self._parse_subshell()
            if tok.value == "((":
                return self._parse_arith_cmd()
            if tok.value in _REDIR_OPS:
                return self._parse_simple_command()
            return None

        # Compound commands by leading keyword
        if tok.kind == "WORD":
            v = tok.value
            if v == "if":
                return self._parse_if()
            if v == "for":
                return self._parse_for()
            if v in ("while", "until"):
                return self._parse_while_until()
            if v == "case":
                return self._parse_case()
            if v == "{":
                return self._parse_brace_group()
            if v == "[[":
                return self._parse_cond_expr()
            if v == "function":
                return self._parse_function_def_keyword()
            if v in _LIST_STOP_WORDS:
                return None

            # Check POSIX function definition: name() compound_cmd
            if _IDENT_RE.match(v) or (v and v not in _RESERVED_WORDS and "=" not in v):
                t1 = self.lexer.peek(1)
                if t1.kind == "OP" and t1.value == "(":
                    t2 = self.lexer.peek(2)
                    if t2.kind == "OP" and t2.value == ")":
                        return self._parse_function_def_posix()

        return self._parse_simple_command()

    def _parse_trailing_redirections(
        self, redirs: list[Redirection], heredocs: list[Heredoc]
    ) -> None:
        while not self.ctx.budget_exceeded:
            tok = self.lexer.peek()
            fd: int | None = None
            if tok.kind == "IO_NUMBER":
                t1 = self.lexer.peek(1)
                if t1.kind == "OP" and t1.value in _REDIR_OPS:
                    fd = int(self.lexer.next_token().value)
                    tok = self.lexer.peek()
                else:
                    break
            if tok.kind == "OP" and tok.value in _REDIR_OPS:
                op = self.lexer.next_token().value
                self._consume_redirection(fd, op, redirs, heredocs)
            else:
                break

    def _consume_redirection(
        self,
        fd: int | None,
        op: str,
        redirs: list[Redirection],
        heredocs: list[Heredoc],
    ) -> None:
        tgt_tok = self.lexer.peek()
        if tgt_tok.kind in ("WORD", "IO_NUMBER"):
            raw_tgt = self.lexer.next_token().value
        else:
            self.ctx.add_anomaly("MISSING_REDIR_TARGET")
            raw_tgt = ""
        target_word = self._word(raw_tgt)
        if op in ("<<", "<<-"):
            hd = Heredoc(
                fd=fd,
                operator=op,
                delimiter=target_word.static_text(),
                quoted=target_word.is_quoted(),
                strip_tabs=(op == "<<-"),
            )
            heredocs.append(hd)
            self.lexer.enqueue_heredoc(hd)
        else:
            redirs.append(Redirection(fd=fd, operator=op, target=target_word))

    def _parse_simple_command(self) -> SimpleCommand | None:
        assignments: list[Assignment] = []
        words: list[Word] = []
        redirs: list[Redirection] = []
        heredocs: list[Heredoc] = []

        while not self.ctx.budget_exceeded:
            tok = self.lexer.peek()
            if tok.kind == "IO_NUMBER":
                t1 = self.lexer.peek(1)
                if t1.kind == "OP" and t1.value in _REDIR_OPS:
                    fd = int(self.lexer.next_token().value)
                    op = self.lexer.next_token().value
                    self._consume_redirection(fd, op, redirs, heredocs)
                    continue
            if tok.kind == "OP" and tok.value in _REDIR_OPS:
                op = self.lexer.next_token().value
                self._consume_redirection(None, op, redirs, heredocs)
                continue
            if tok.kind in ("WORD", "IO_NUMBER"):
                # Prefix assignments (only before first command word!)
                if not words:
                    m = _match_assignment(tok.value)
                    if m is not None:
                        self.lexer.next_token()
                        var_name, sub_raw, assign_op, val_raw = m
                        sub_parts = (
                            _decompose_double_quoted_parts(sub_raw, self.depth + 1, self.ctx)
                            if sub_raw and self.depth < MAX_AST_DEPTH
                            else []
                        )
                        # Check Bash array literal: arr=(a b c) / arr+=(d e)
                        nxt = self.lexer.peek()
                        if (
                            val_raw == ""
                            and nxt.kind == "OP"
                            and nxt.value == "("
                            and not nxt.preceded_by_space
                        ):
                            self.lexer.next_token()  # consume '('
                            arr_elems: list[Word] = []
                            self._skip_newlines()
                            while not self.ctx.budget_exceeded:
                                et = self.lexer.peek()
                                if et.kind == "OP" and et.value == ")":
                                    self.lexer.next_token()
                                    break
                                if et.kind == "EOF":
                                    self.ctx.add_anomaly("UNCLOSED_ARRAY_ASSIGN")
                                    break
                                if et.kind == "NEWLINE":
                                    self.lexer.next_token()
                                    continue
                                arr_elems.append(self._word(self.lexer.next_token().value))
                            assignments.append(
                                Assignment(
                                    name=var_name,
                                    operator=assign_op,
                                    value=None,
                                    is_array=True,
                                    array_elements=arr_elems,
                                    subscript=sub_raw,
                                    subscript_parts=sub_parts,
                                )
                            )
                            continue
                        assignments.append(
                            Assignment(
                                name=var_name,
                                operator=assign_op,
                                value=self._word(val_raw),
                                is_array=False,
                                subscript=sub_raw,
                                subscript_parts=sub_parts,
                            )
                        )
                        continue
                raw_w = self.lexer.next_token().value
                words.append(self._word(raw_w))
                continue
            break

        if not assignments and not words and not redirs and not heredocs:
            return None
        return SimpleCommand(
            assignments=assignments,
            words=words,
            redirections=redirs,
            heredocs=heredocs,
        )

    def _parse_subshell(self) -> Subshell:
        self.lexer.next_token()  # '('
        self.depth += 1
        body = self.parse_script(stop_ops=frozenset({")", "))"}))
        self.depth -= 1
        tok = self.lexer.peek()
        if tok.kind == "OP" and tok.value == ")":
            self.lexer.next_token()
        elif tok.kind == "OP" and tok.value == "))":
            # Split '))' when closing nested subshells like `((echo a))` parsed as subshells
            self.lexer.next_token()
            self.lexer._peek_buf.insert(0, _Token("OP", ")", tok.offset + 1, tok.line, False))
        else:
            self.ctx.add_anomaly("UNCLOSED_SUBSHELL")
        redirs: list[Redirection] = []
        heredocs: list[Heredoc] = []
        self._parse_trailing_redirections(redirs, heredocs)
        return Subshell(body=body, redirections=redirs, heredocs=heredocs)

    def _parse_brace_group(self) -> BraceGroup:
        self.lexer.next_token()  # '{'
        self.depth += 1
        body = self.parse_script(stop_words=frozenset({"}"}))
        self.depth -= 1
        if self.lexer.peek().kind == "WORD" and self.lexer.peek().value == "}":
            self.lexer.next_token()
        else:
            self.ctx.add_anomaly("UNCLOSED_BRACE_GROUP")
        redirs: list[Redirection] = []
        heredocs: list[Heredoc] = []
        self._parse_trailing_redirections(redirs, heredocs)
        return BraceGroup(body=body, redirections=redirs, heredocs=heredocs)

    def _parse_if(self) -> CompoundIf:
        self.lexer.next_token()  # 'if'
        branches: list[tuple[Script, Script]] = []
        else_body: Script | None = None

        self.depth += 1
        while not self.ctx.budget_exceeded:
            cond = self.parse_script(stop_words=frozenset({"then", "fi", "else", "elif"}))
            if self.lexer.peek().kind == "WORD" and self.lexer.peek().value == "then":
                self.lexer.next_token()
            else:
                self.ctx.add_anomaly("MISSING_THEN")
            body = self.parse_script(stop_words=frozenset({"elif", "else", "fi"}))
            branches.append((cond, body))
            tok = self.lexer.peek()
            if tok.kind == "WORD" and tok.value == "elif":
                self.lexer.next_token()
                continue
            if tok.kind == "WORD" and tok.value == "else":
                self.lexer.next_token()
                else_body = self.parse_script(stop_words=frozenset({"fi"}))
            break
        self.depth -= 1

        if self.lexer.peek().kind == "WORD" and self.lexer.peek().value == "fi":
            self.lexer.next_token()
        else:
            self.ctx.add_anomaly("UNCLOSED_IF")

        redirs: list[Redirection] = []
        heredocs: list[Heredoc] = []
        self._parse_trailing_redirections(redirs, heredocs)
        return CompoundIf(
            branches=branches,
            else_body=else_body,
            redirections=redirs,
            heredocs=heredocs,
        )

    def _parse_for(self) -> CompoundFor:
        self.lexer.next_token()  # 'for'
        self._skip_newlines()

        # Arithmetic for (( init; cond; step ))
        if self.lexer.peek().kind == "OP" and self.lexer.peek().value == "((":
            arith_cmd = self._parse_arith_cmd()
            if isinstance(arith_cmd, ArithCmd):
                parts = arith_cmd.expr.split(";", 2)
                a_init = parts[0].strip() if len(parts) > 0 else ""
                a_cond = parts[1].strip() if len(parts) > 1 else ""
                a_step = parts[2].strip() if len(parts) > 2 else ""
                emb_substs = arith_cmd.embedded_substs
            else:
                self.ctx.add_anomaly("MALFORMED_ARITH_FOR")
                a_init = ""
                a_cond = ""
                a_step = ""
                emb_substs = []
            while self.lexer.peek().kind == "NEWLINE" or (
                self.lexer.peek().kind == "OP" and self.lexer.peek().value == ";"
            ):
                self.lexer.next_token()
            if self.lexer.peek().kind == "WORD" and self.lexer.peek().value == "do":
                self.lexer.next_token()
            else:
                self.ctx.add_anomaly("MISSING_DO")
            self.depth += 1
            body = self.parse_script(stop_words=frozenset({"done"}))
            self.depth -= 1
            if self.lexer.peek().kind == "WORD" and self.lexer.peek().value == "done":
                self.lexer.next_token()
            else:
                self.ctx.add_anomaly("UNCLOSED_FOR")
            redirs: list[Redirection] = []
            heredocs: list[Heredoc] = []
            self._parse_trailing_redirections(redirs, heredocs)
            return CompoundFor(
                var_name=None,
                words=[],
                body=body,
                is_arithmetic=True,
                arith_init=a_init,
                arith_cond=a_cond,
                arith_step=a_step,
                embedded_substs=emb_substs,
                redirections=redirs,
                heredocs=heredocs,
            )

        # Standard for x [in words...] ; do body; done
        var_name = self.lexer.next_token().value if self.lexer.peek().kind == "WORD" else ""
        self._skip_newlines()
        words: list[Word] = []
        if self.lexer.peek().kind == "WORD" and self.lexer.peek().value == "in":
            self.lexer.next_token()
            while not self.ctx.budget_exceeded:
                t = self.lexer.peek()
                if t.kind in ("NEWLINE", "EOF") or (t.kind == "OP" and t.value == ";"):
                    break
                if t.kind == "WORD" and t.value == "do":
                    break
                words.append(self._word(self.lexer.next_token().value))

        while self.lexer.peek().kind == "NEWLINE" or (
            self.lexer.peek().kind == "OP" and self.lexer.peek().value == ";"
        ):
            self.lexer.next_token()
        if self.lexer.peek().kind == "WORD" and self.lexer.peek().value == "do":
            self.lexer.next_token()
        else:
            self.ctx.add_anomaly("MISSING_DO")

        self.depth += 1
        body = self.parse_script(stop_words=frozenset({"done"}))
        self.depth -= 1
        if self.lexer.peek().kind == "WORD" and self.lexer.peek().value == "done":
            self.lexer.next_token()
        else:
            self.ctx.add_anomaly("UNCLOSED_FOR")

        redirs = []
        heredocs = []
        self._parse_trailing_redirections(redirs, heredocs)
        return CompoundFor(
            var_name=var_name,
            words=words,
            body=body,
            is_arithmetic=False,
            redirections=redirs,
            heredocs=heredocs,
        )

    def _parse_while_until(self) -> CompoundWhileUntil:
        kind = self.lexer.next_token().value  # "while" or "until"
        self.depth += 1
        cond = self.parse_script(stop_words=frozenset({"do", "done"}))
        if self.lexer.peek().kind == "WORD" and self.lexer.peek().value == "do":
            self.lexer.next_token()
        else:
            self.ctx.add_anomaly("MISSING_DO")
        body = self.parse_script(stop_words=frozenset({"done"}))
        self.depth -= 1
        if self.lexer.peek().kind == "WORD" and self.lexer.peek().value == "done":
            self.lexer.next_token()
        else:
            self.ctx.add_anomaly("UNCLOSED_LOOP")
        redirs: list[Redirection] = []
        heredocs: list[Heredoc] = []
        self._parse_trailing_redirections(redirs, heredocs)
        return CompoundWhileUntil(
            kind=kind,
            condition=cond,
            body=body,
            redirections=redirs,
            heredocs=heredocs,
        )

    def _parse_case(self) -> CompoundCase:
        self.lexer.next_token()  # 'case'
        word = self._word(self.lexer.next_token().value) if self.lexer.peek().kind == "WORD" else Word("", [])
        self._skip_newlines()
        if self.lexer.peek().kind == "WORD" and self.lexer.peek().value == "in":
            self.lexer.next_token()
        else:
            self.ctx.add_anomaly("MISSING_CASE_IN")
        self._skip_newlines()

        arms: list[CaseArm] = []
        self.depth += 1
        while not self.ctx.budget_exceeded:
            self._skip_newlines()
            tok = self.lexer.peek()
            if tok.kind == "EOF":
                self.ctx.add_anomaly("UNCLOSED_CASE")
                break
            if tok.kind == "WORD" and tok.value == "esac":
                self.lexer.next_token()
                break
            # Optional leading '('
            if tok.kind == "OP" and tok.value == "(":
                self.lexer.next_token()
            patterns: list[Word] = []
            while not self.ctx.budget_exceeded:
                pt = self.lexer.peek()
                if pt.kind == "EOF":
                    break
                if pt.kind == "OP" and pt.value == ")":
                    self.lexer.next_token()
                    break
                if pt.kind == "OP" and pt.value == "|":
                    self.lexer.next_token()
                    continue
                patterns.append(self._word(self.lexer.next_token().value))
            body = self.parse_script(
                stop_words=frozenset({"esac"}),
                stop_ops=frozenset({";;", ";&", ";;&"}),
            )
            term = ";;"
            if self.lexer.peek().kind == "OP" and self.lexer.peek().value in (";;", ";&", ";;&"):
                term = self.lexer.next_token().value
            arms.append(CaseArm(patterns=patterns, body=body, terminator=term))
        self.depth -= 1

        redirs: list[Redirection] = []
        heredocs: list[Heredoc] = []
        self._parse_trailing_redirections(redirs, heredocs)
        return CompoundCase(word=word, arms=arms, redirections=redirs, heredocs=heredocs)

    def _parse_function_def_keyword(self) -> FunctionDef:
        self.lexer.next_token()  # 'function'
        name = self.lexer.next_token().value if self.lexer.peek().kind == "WORD" else ""
        if self.lexer.peek().kind == "OP" and self.lexer.peek().value == "(":
            self.lexer.next_token()
            if self.lexer.peek().kind == "OP" and self.lexer.peek().value == ")":
                self.lexer.next_token()
        self._skip_newlines()
        self.depth += 1
        body = self._parse_command() or BraceGroup(body=Script())
        self.depth -= 1
        redirs: list[Redirection] = []
        heredocs: list[Heredoc] = []
        self._parse_trailing_redirections(redirs, heredocs)
        return FunctionDef(name=name, body=body, redirections=redirs, heredocs=heredocs)

    def _parse_function_def_posix(self) -> FunctionDef:
        name = self.lexer.next_token().value
        self.lexer.next_token()  # '('
        self.lexer.next_token()  # ')'
        self._skip_newlines()
        self.depth += 1
        body = self._parse_command() or BraceGroup(body=Script())
        self.depth -= 1
        redirs: list[Redirection] = []
        heredocs: list[Heredoc] = []
        self._parse_trailing_redirections(redirs, heredocs)
        return FunctionDef(name=name, body=body, redirections=redirs, heredocs=heredocs)

    def _parse_cond_expr(self) -> CondExpr:
        open_tok = self.lexer.next_token()  # '[['
        tokens: list[Word] = []
        raw_tokens: list[str] = []
        raw_parts: list[str] = ["[["]
        embedded: list[CmdSubstPart] = []
        has_sub_var_test = False
        already_parsed_indices: set[int] = set()

        while not self.ctx.budget_exceeded:
            tok = self.lexer.peek()
            if tok.kind == "EOF":
                self.ctx.add_anomaly("UNCLOSED_COND_EXPR")
                break
            if tok.kind == "WORD" and tok.value == "]]":
                self.lexer.next_token()
                raw_parts.append("]]")
                break
            if tok.kind == "NEWLINE":
                self.lexer.next_token()
                continue
            t = self.lexer.next_token()
            raw_parts.append(t.value)
            raw_tokens.append(t.value)
            w = self._word(t.value)
            tok_idx = len(tokens)
            tokens.append(w)
            had_direct_subst = False
            for p in w.parts:
                if isinstance(p, CmdSubstPart):
                    embedded.append(p)
                    had_direct_subst = True
                elif isinstance(p, (DoubleQuotedPart, LocaleQuotedPart)):
                    for sp in p.parts:
                        if isinstance(sp, CmdSubstPart):
                            embedded.append(sp)
                            had_direct_subst = True
                elif isinstance(p, ArithSubstPart):
                    embedded.extend(p.embedded_substs)
                    if p.embedded_substs:
                        had_direct_subst = True
            if had_direct_subst:
                already_parsed_indices.add(tok_idx)

        # RS-02: Evaluate arithmetic/subscript contexts inside [[ ... ]] even when single-quoted:
        #   - Unary variable/nameref tests: [[ -v 'a[$(...)]' ]], [[ -R 'a[$(...)]' ]]
        #   - Binary integer arithmetic ops: [[ 'a[$(...)]' -eq 0 ]], -ne, -lt, -le, -gt, -ge
        arith_bin_ops = {"-eq", "-ne", "-lt", "-le", "-gt", "-ge"}
        arith_indices: set[int] = set()
        for idx, rt in enumerate(raw_tokens):
            if rt in ("-v", "-R") and idx + 1 < len(tokens):
                if "[" in tokens[idx + 1].static_text():
                    has_sub_var_test = True
                    arith_indices.add(idx + 1)
            elif rt in arith_bin_ops:
                if idx > 0:
                    arith_indices.add(idx - 1)
                if idx + 1 < len(tokens):
                    arith_indices.add(idx + 1)

        for idx in sorted(arith_indices):
            if idx in already_parsed_indices:
                continue
            stext = tokens[idx].static_text()
            if "[" in stext:
                has_sub_var_test = True
            if ("$(" in stext or "`" in stext) and self.depth < MAX_AST_DEPTH:
                sub_emb, _, _ = _scan_arith_embedded_substs(stext, self.depth + 1, self.ctx)
                embedded.extend(sub_emb)

        redirs: list[Redirection] = []
        heredocs: list[Heredoc] = []
        self._parse_trailing_redirections(redirs, heredocs)
        _ = open_tok
        return CondExpr(
            raw=" ".join(raw_parts),
            tokens=tokens,
            embedded_substs=embedded,
            has_subscript_var_test=has_sub_var_test,
            redirections=redirs,
            heredocs=heredocs,
        )

    def _parse_arith_cmd(self) -> ArithCmd | Subshell:
        """Parse (( ... )) arithmetic command or nested subshell ((cmd1); cmd2)."""
        open_tok = self.lexer.next_token()  # '(('
        start_offset = open_tok.offset
        self.lexer._peek_buf.clear()
        end_i, closed, is_arith = _scan_arith_double_paren(self.lexer.src, start_offset, self.ctx)
        if not is_arith:
            if self.ctx.budget_exceeded:
                return Subshell(body=Script(parse_anomalies=list(self.ctx.anomalies), budget_exceeded=True))
            # True nested subshell: outer '(' at start_offset, inner '(' at start_offset + 1
            self.lexer.pos = start_offset + 1
            self.depth += 1
            body = self.parse_script(stop_ops=frozenset({")", "))"}))
            self.depth -= 1
            tok = self.lexer.peek()
            if tok.kind == "OP" and tok.value == ")":
                self.lexer.next_token()
            elif tok.kind == "OP" and tok.value == "))":
                self.lexer.next_token()
                self.lexer._peek_buf.insert(0, _Token("OP", ")", tok.offset + 1, tok.line, False))
            else:
                self.ctx.add_anomaly("UNCLOSED_SUBSHELL")
            redirs: list[Redirection] = []
            heredocs: list[Heredoc] = []
            self._parse_trailing_redirections(redirs, heredocs)
            return Subshell(body=body, redirections=redirs, heredocs=heredocs)
        raw_ar = self.lexer.src[start_offset : end_i + 1] if closed else self.lexer.src[start_offset:]
        expr = self.lexer.src[start_offset + 2 : end_i - 1] if closed else self.lexer.src[start_offset + 2 :]
        self.lexer.pos = end_i + 1 if closed else self.lexer.n
        self.lexer.line += raw_ar.count("\n")

        emb, has_sub, sub_vars = (
            _scan_arith_embedded_substs(expr, self.depth + 1, self.ctx)
            if self.depth < MAX_AST_DEPTH
            else ([], False, [])
        )
        if self.depth >= MAX_AST_DEPTH:
            self.ctx.add_anomaly("MAX_AST_DEPTH_EXCEEDED", budget=True)

        redirs: list[Redirection] = []
        heredocs: list[Heredoc] = []
        self._parse_trailing_redirections(redirs, heredocs)
        return ArithCmd(
            raw=raw_ar,
            expr=expr.strip(),
            embedded_substs=emb,
            has_array_subscript=has_sub,
            subscript_vars=sub_vars,
            redirections=redirs,
            heredocs=heredocs,
        )


def _parse_sub_script(src: str, depth: int, ctx: _ParseContext) -> Script:
    if depth > MAX_AST_DEPTH:
        ctx.add_anomaly("MAX_AST_DEPTH_EXCEEDED", budget=True)
        return Script(statements=[], parse_anomalies=list(ctx.anomalies), budget_exceeded=True)
    return _BashParser(src, ctx, depth=depth).parse_script()


def parse_bash(source: str | bytes) -> Script:
    """Zero-execution POSIX/GNU Bash recursive-descent AST parser."""
    ctx = _ParseContext()
    if isinstance(source, bytes):
        if len(source) > MAX_INPUT_BYTES:
            source = source[:MAX_INPUT_BYTES]
            ctx.add_anomaly("TRUNCATED_OVER_256KIB", budget=True)
        text = source.decode("utf-8", errors="replace")
    else:
        raw_b = source.encode("utf-8", errors="replace")
        if len(raw_b) > MAX_INPUT_BYTES:
            text = raw_b[:MAX_INPUT_BYTES].decode("utf-8", errors="replace")
            ctx.add_anomaly("TRUNCATED_OVER_256KIB", budget=True)
        else:
            text = source

    # Normalize benign CRLF (\r\n) ONLY when paired with \n (never strip lone \r)
    # Wait: keep logical text exact for Bash; only strip \r immediately before \n
    parser = _BashParser(text, ctx, depth=0)
    return parser.parse_script()


# ============================================================================
# Virtual Terminal Visual-vs-Logical Diff Simulator (VT100 / ANSI / CR / BiDi)
# ============================================================================

_CSI_RE = re.compile(r"(?:\x1b\[|\x9b|\u009b)([0-9;:?]*)[ -/]*([@-~])")
_OSC_RE = re.compile(r"(?:\x1b\]|\x9d|\u009d).*?(?:\x07|\x1b\\|\x9c|\u009c|$)", re.DOTALL)
_STR_ESC_RE = re.compile(
    r"(?:\x1b[PX^_]|[\x90\x98\x9e\x9f\u0090\u0098\u009e\u009f]).*?(?:\x07|\x1b\\|\x9c|\u009c|$)",
    re.DOTALL,
)
_PANGO_MARKUP_RE = re.compile(
    r"(?i)<(?:span\b[^>]*(?:foreground|background|color|size|weight|style|font|underline|rise)\s*=|"
    r"script\b[^>]*>|markup\b[^>]*>)"
)

_CLICKFIX_DECOY_CMDS = frozenset(
    {"echo", "printf", ":", "true", "ls", "pwd", "uname", "whoami", "date", "hostname", "id", "uptime"}
)
_SHELL_INTERPRETERS = frozenset(
    {"sh", "bash", "dash", "zsh", "ksh", "ash", "mksh", "python", "python3", "perl", "ruby", "eval", "source", "."}
)
_DOWNLOAD_OR_STAGE_CMDS = frozenset(
    {"curl", "wget", "fetch", "lwp-download", "printf", "echo", "base64", "nc", "ncat", "socat"}
)


def _sgr_updates_conceal(params: str, cur_conceal: bool) -> bool:
    if not params:
        return False
    fg: tuple[str, Any] | None = None
    bg: tuple[str, Any] | None = None
    conceal = cur_conceal
    items = params.split(";")
    idx = 0
    while idx < len(items):
        raw_item = items[idx]
        idx += 1
        if ":" in raw_item:
            sub = [int(x) if x.isdigit() else 0 for x in raw_item.split(":")]
            v = sub[0]
            if v in (38, 48):
                val: tuple[str, Any] | None = None
                if len(sub) >= 3 and sub[1] == 5:
                    val = ("256", sub[2])
                elif len(sub) >= 6 and sub[1] == 2:
                    val = ("rgb", (sub[3], sub[4], sub[5]))
                elif len(sub) == 5 and sub[1] == 2:
                    val = ("rgb", (sub[2], sub[3], sub[4]))
                if val is not None:
                    if v == 38:
                        fg = val
                    else:
                        bg = val
            continue
        v = int(raw_item) if raw_item.isdigit() else 0
        if v == 0:
            conceal = False
            fg = None
            bg = None
        elif v == 8:
            conceal = True
        elif v == 28:
            conceal = False
        elif 30 <= v <= 37:
            fg = ("std", v - 30)
        elif 40 <= v <= 47:
            bg = ("std", v - 40)
        elif 90 <= v <= 97:
            fg = ("bright", v - 90)
        elif 100 <= v <= 107:
            bg = ("bright", v - 100)
        elif v in (38, 48) and idx < len(items):
            mode = int(items[idx]) if items[idx].isdigit() else 0
            idx += 1
            if mode == 5 and idx < len(items):
                cval = ("256", int(items[idx]) if items[idx].isdigit() else 0)
                idx += 1
                if v == 38:
                    fg = cval
                else:
                    bg = cval
            elif mode == 2 and idx + 2 < len(items):
                r = int(items[idx]) if items[idx].isdigit() else 0
                g = int(items[idx + 1]) if items[idx + 1].isdigit() else 0
                b = int(items[idx + 2]) if items[idx + 2].isdigit() else 0
                idx += 3
                cval = ("rgb", (r, g, b))
                if v == 38:
                    fg = cval
                else:
                    bg = cval
        if fg is not None and bg is not None and fg == bg:
            conceal = True
    return conceal


def simulate_virtual_terminal(raw_bytes: bytes, c11_scan: dict[str, Any]) -> dict[str, Any]:
    """Simulate a 120-column VT100 terminal buffer to detect visual-vs-logical divergence."""
    capped = raw_bytes[:MAX_INPUT_BYTES]
    text = capped.decode("utf-8", errors="replace")

    lines: list[list[str]] = [[]]
    row = 0
    col = 0
    concealed = False
    i = 0
    n = len(text)

    while i < n:
        ch = text[i]
        # OSC / DCS / APC / SOS / PM (invisible in terminal)
        if ch == "\x1b" and i + 1 < n and text[i + 1] == "]":
            m = _OSC_RE.match(text, i)
            i = m.end() if m else n
            continue
        if ch in ("\x9d", "\u009d"):
            m = _OSC_RE.match(text, i)
            i = m.end() if m else n
            continue
        if (ch == "\x1b" and i + 1 < n and text[i + 1] in "PX^_") or ch in (
            "\x90", "\x98", "\x9e", "\x9f", "\u0090", "\u0098", "\u009e", "\u009f"
        ):
            m = _STR_ESC_RE.match(text, i)
            i = m.end() if m else n
            continue
        # CSI
        if (ch == "\x1b" and i + 1 < n and text[i + 1] == "[") or ch in ("\x9b", "\u009b"):
            m = _CSI_RE.match(text, i)
            if m:
                params, final = m.group(1), m.group(2)
                num = int(params) if params.isdigit() else 1
                if final == "m":
                    concealed = _sgr_updates_conceal(params, concealed)
                elif final == "K":
                    mode = int(params) if params.isdigit() else 0
                    if mode == 2:
                        lines[row] = []
                        col = 0
                    elif mode == 1:
                        for k in range(min(col, len(lines[row]))):
                            lines[row][k] = " "
                    else:
                        del lines[row][col:]
                elif final == "J":
                    lines = [[]]
                    row = 0
                    col = 0
                elif final == "G":
                    col = max(0, num - 1)
                elif final == "D":
                    col = max(0, col - num)
                elif final == "C":
                    col += num
                elif final == "A":
                    row = max(0, row - num)
                elif final == "B":
                    row += num
                    while len(lines) <= row:
                        lines.append([])
                i = m.end()
                continue
            i += 1
            continue
        if ch == "\x1b":
            if i + 1 < n:
                nxt_e = text[i + 1]
                if nxt_e == "M":
                    row = max(0, row - 1)
                elif nxt_e == "c":
                    lines = [[]]
                    row = 0
                    col = 0
                i += 2
            else:
                i += 1
            continue
        if ch == "\r":
            if i + 1 < n and text[i + 1] == "\n":
                i += 1
                continue
            col = 0
            i += 1
            continue
        if ch == "\b":
            col = max(0, col - 1)
            i += 1
            continue
        if ch == "\n":
            row += 1
            while len(lines) <= row:
                lines.append([])
            col = 0
            i += 1
            continue
        cp = ord(ch)
        # Skip invisible zero-width, Unicode Tags, BiDi controls, NUL, C0, Hangul fillers, Variation Selectors
        if (
            cp < 0x20 and ch != "\t"
        ) or cp == 0x7F or (0xE0000 <= cp <= 0xE007F) or (
            0x200B <= cp <= 0x200F
        ) or (0x202A <= cp <= 0x202E) or (0x2060 <= cp <= 0x206F) or (
            0xFE00 <= cp <= 0xFE0F
        ) or (0xE0100 <= cp <= 0xE01EF) or (0xFFF9 <= cp <= 0xFFFB) or cp in (
            0xFEFF, 0x00AD, 0x034F, 0x061C, 0x180E, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x3164, 0xFFA0
        ):
            i += 1
            continue
        if not concealed:
            buf = lines[row]
            while len(buf) < col:
                buf.append(" ")
            if col < len(buf):
                buf[col] = ch
            else:
                buf.append(ch)
            col += 1
        i += 1

    rendered = "\n".join("".join(ln).rstrip(" ") for ln in lines)

    # Logical string (with only benign CRLF normalized)
    logical = text.replace("\r\n", "\n")

    def _norm(s: str) -> str:
        return "\n".join(line.rstrip(" ") for line in s.split("\n"))

    visual_mismatch = (_norm(rendered) != _norm(logical)) or bool(
        c11_scan["bidi_count"]
        or c11_scan["unicode_tag_count"]
        or c11_scan["zero_width_count"]
        or c11_scan["ansi_csi_count"]
        or c11_scan["ansi_osc_count"]
        or c11_scan["ansi_dcs_apc_count"]
        or c11_scan["cr_overwrite_detected"]
        or c11_scan["bracketed_paste_count"]
        or c11_scan["homoglyph_count"]
    )
    return {
        "rendered_visual_preview": rendered,
        "actual_logical_command": logical,
        "visual_mismatch": visual_mismatch,
    }


# ============================================================================
# AST Inspection Helpers (Evidence-Wipe & Pastejacking Structural Context)
# ============================================================================


def _iter_simple_commands(node: Any) -> list[SimpleCommand]:
    out: list[SimpleCommand] = []
    stack = [node]

    def _push_parts(parts: list[Any]) -> None:
        for p in parts:
            if isinstance(p, (CmdSubstPart, ProcSubstPart)):
                stack.append(p.body_ast)
            elif isinstance(p, (DoubleQuotedPart, LocaleQuotedPart)):
                _push_parts(p.parts)
            elif isinstance(p, ArithSubstPart):
                for cs in p.embedded_substs:
                    stack.append(cs.body_ast)
            elif isinstance(p, VarExpansionPart):
                if p.argument_parts:
                    _push_parts(p.argument_parts)
                if p.subscript_parts:
                    _push_parts(p.subscript_parts)

    while stack:
        cur = stack.pop()
        if isinstance(cur, SimpleCommand):
            out.append(cur)
            for hd in cur.heredocs:
                _push_parts(hd.body_parts)
            for r in cur.redirections:
                _push_parts(r.target.parts)
            for a in cur.assignments:
                if a.value is not None:
                    _push_parts(a.value.parts)
                for el in a.array_elements:
                    _push_parts(el.parts)
                if a.subscript_parts:
                    _push_parts(a.subscript_parts)
            for w in cur.words:
                _push_parts(w.parts)
        elif isinstance(cur, Script):
            stack.extend(reversed(cur.statements))
        elif isinstance(cur, List):
            stack.extend(reversed(cur.items))
        elif isinstance(cur, Pipeline):
            stack.extend(reversed(cur.commands))
        elif isinstance(cur, (Subshell, BraceGroup)):
            stack.append(cur.body)
        elif isinstance(cur, CompoundIf):
            if cur.else_body:
                stack.append(cur.else_body)
            for cond, body in reversed(cur.branches):
                stack.append(body)
                stack.append(cond)
        elif isinstance(cur, CompoundFor):
            stack.append(cur.body)
            for cs in cur.embedded_substs:
                stack.append(cs.body_ast)
        elif isinstance(cur, CompoundWhileUntil):
            stack.append(cur.body)
            stack.append(cur.condition)
        elif isinstance(cur, CompoundCase):
            for arm in reversed(cur.arms):
                stack.append(arm.body)
        elif isinstance(cur, FunctionDef):
            stack.append(cur.body)
        elif isinstance(cur, (ArithCmd, CondExpr)):
            for cs in cur.embedded_substs:
                stack.append(cs.body_ast)
    return out


def _cmd_head(node: Any) -> str:
    if isinstance(node, SimpleCommand) and node.words:
        h = node.words[0].static_text()
        return h.rsplit("/", 1)[-1]
    return ""


def _stmt_is_high_risk_pastejack_exec(node: Any) -> bool:
    """Detect remote-download/pipe-to-shell or download-and-execute chains in an AST statement."""
    if isinstance(node, Pipeline):
        heads = [_cmd_head(c) for c in node.commands]
        if any(h in _SHELL_INTERPRETERS for h in heads[1:]) and any(
            h in _DOWNLOAD_OR_STAGE_CMDS for h in heads[:-1]
        ):
            return True
    if isinstance(node, List):
        if any(_stmt_is_high_risk_pastejack_exec(it) for it in node.items):
            return True
        cmds = _iter_simple_commands(node)
        heads = [_cmd_head(c) for c in cmds]
        has_dl = any(h in ("curl", "wget", "fetch") for h in heads)
        has_sh = any(h in _SHELL_INTERPRETERS for h in heads)
        if has_dl and has_sh:
            return True
    return False


def _detect_clickfix_autoexec_newline(ast: Script, c11: dict[str, Any]) -> bool:
    """RS-05: Detect multi-line ClickFix premature-newline auto-execution with 0.0% benign FPR.

    Requires embedded LF (not single trailing LF, not backslash line continuation) + >=2 top-level
    statements where an earlier statement is a benign decoy (echo/printf/ls/etc.) and a subsequent
    statement executes a pipe-to-shell or download-and-execute chain.
    """
    if c11.get("embedded_lf_count", 0) <= 0:
        return False
    if len(ast.statements) < 2:
        return False
    first_cmds = _iter_simple_commands(ast.statements[0])
    first_is_decoy = bool(first_cmds) and _cmd_head(first_cmds[0]) in _CLICKFIX_DECOY_CMDS
    if not first_is_decoy:
        return False
    return any(_stmt_is_high_risk_pastejack_exec(st) for st in ast.statements[1:])


def _detect_pango_markup_spoof(raw_bytes: bytes) -> bool:
    """Detect Pango/HTML UI markup injection tags inside pasted shell input."""
    text = raw_bytes[:MAX_INPUT_BYTES].decode("utf-8", errors="replace")
    return bool(_PANGO_MARKUP_RE.search(text))


def _detect_evidence_wipe_tail(ast: Script) -> bool:
    """Detect scrollback/history wiping appended AFTER an earlier command (pastejacking tail)."""
    cmds = _iter_simple_commands(ast)
    if len(cmds) < 2:
        return False
    for cmd in cmds[1:]:
        if not cmd.words:
            continue
        argv = [w.static_text() for w in cmd.words]
        head = argv[0]
        if head in ("clear", "reset"):
            return True
        if head == "history" and any(a in ("-c", "-d", "-w") for a in argv[1:]):
            return True
        if head == "tput" and any(a in ("reset", "clear") for a in argv[1:]):
            return True
    return False


# ============================================================================
# Unified Pillar A Entrypoint: analyze_pillar_a(raw_bytes: bytes) -> dict
# ============================================================================


def analyze_pillar_a(raw_bytes: bytes | str) -> dict[str, Any]:
    """Unified Pillar A analyzer combining C11 forensics, VT100 diff, Bash AST, and risk flags."""
    if isinstance(raw_bytes, str):
        data = raw_bytes.encode("utf-8", errors="surrogateescape")
    elif isinstance(raw_bytes, (bytes, bytearray)):
        data = bytes(raw_bytes)
    else:
        raise TypeError(f"Expected bytes or str, got {type(raw_bytes).__name__}")

    sha256_hex = hashlib.sha256(data).hexdigest()

    # 1. Zero-malloc C11 visual-spoofing pre-scan + safe escape previews
    c11 = hs_lex.scan_buffer(data)
    safe_utf8, safe_utf8_trunc = hs_lex.escape_display(data, escape_pango_xml=False)
    safe_pango, safe_pango_trunc = hs_lex.escape_display(data, escape_pango_xml=True)

    # 2. Virtual Terminal visual-vs-logical diff
    vt = simulate_virtual_terminal(data, c11)

    # 3. Zero-execution POSIX/GNU Bash recursive-descent AST
    ast = parse_bash(data)
    evidence_wipe = _detect_evidence_wipe_tail(ast)
    clickfix_autoexec = _detect_clickfix_autoexec_newline(ast, c11)
    pango_markup_spoof = _detect_pango_markup_spoof(data)

    # 4. AST-aware spoofing & pastejacking classification (0.0% benign FPR)
    spoof_flags: list[str] = []
    info_flags: list[str] = []
    severity_rank = 0  # 0=NONE, 1=INFO, 2=MEDIUM, 3=HIGH, 4=CRITICAL

    def add_spoof(flag: str, rank: int) -> None:
        nonlocal severity_rank
        if flag not in spoof_flags:
            spoof_flags.append(flag)
        if rank > severity_rank:
            severity_rank = rank

    def add_info(flag: str) -> None:
        nonlocal severity_rank
        if flag not in info_flags:
            info_flags.append(flag)
        if severity_rank == 0:
            severity_rank = 1

    flags_set = set(c11["flags"])

    if "HS_FLAG_BRACKETED_PASTE_BREAK" in flags_set:
        add_spoof("HS_SPOOF_BRACKETED_PASTE_BREAK", 4)
    if "HS_FLAG_OSC52_CLIPBOARD" in flags_set:
        add_spoof("HS_SPOOF_OSC52_CLIPBOARD", 4)
    if "HS_FLAG_OSC8_HYPERLINK" in flags_set:
        add_spoof("HS_SPOOF_OSC8_HYPERLINK", 3)
    if "HS_FLAG_OSC_TITLE" in flags_set:
        add_spoof("HS_SPOOF_OSC_TITLE", 3)
    if "HS_FLAG_ANSI_CURSOR_ERASE" in flags_set:
        add_spoof("HS_SPOOF_ANSI_CURSOR_ERASE", 4)
    if "HS_FLAG_ANSI_CONCEAL" in flags_set:
        add_spoof("HS_SPOOF_ANSI_CONCEAL", 4)
    if "HS_FLAG_ANSI_CSI" in flags_set:
        add_spoof("HS_SPOOF_ANSI_CSI", 3)
    if "HS_FLAG_ANSI_OSC" in flags_set and not (
        {"HS_FLAG_OSC52_CLIPBOARD", "HS_FLAG_OSC8_HYPERLINK", "HS_FLAG_OSC_TITLE"} & flags_set
    ):
        add_spoof("HS_SPOOF_ANSI_OSC", 3)
    if "HS_FLAG_ANSI_DCS_APC_SOS_PM" in flags_set:
        add_spoof("HS_SPOOF_ANSI_DCS_APC_SOS_PM", 3)
    if "HS_FLAG_CR_OVERWRITE" in flags_set:
        add_spoof("HS_SPOOF_CR_OVERWRITE", 4)
    elif "HS_FLAG_RAW_CR" in flags_set:
        add_spoof("HS_SPOOF_RAW_CR", 3)
    if "HS_FLAG_NONSTANDARD_NEWLINE" in flags_set:
        add_spoof("HS_SPOOF_NONSTANDARD_NEWLINE", 3)
    if "HS_FLAG_BIDI_OVERRIDE" in flags_set:
        add_spoof("HS_SPOOF_BIDI_OVERRIDE", 4)
    if "HS_FLAG_UNICODE_TAGS" in flags_set:
        add_spoof("HS_SPOOF_UNICODE_TAGS", 4)
    if "HS_FLAG_ZERO_WIDTH" in flags_set:
        add_spoof("HS_SPOOF_ZERO_WIDTH", 3)
    if "HS_FLAG_NUL_BYTE" in flags_set:
        add_spoof("HS_SPOOF_NUL_BYTE", 3)
    if "HS_FLAG_C0_CONTROL" in flags_set:
        add_spoof("HS_SPOOF_CONTROL_CHAR", 3)
    if "HS_FLAG_ZALGO_DOS" in flags_set:
        add_spoof("HS_SPOOF_ZALGO_DOS", 3)
    if "HS_FLAG_HOMOGLYPH_MIXED_SCRIPT" in flags_set:
        add_spoof("HS_SPOOF_HOMOGLYPH", 3)
    if "HS_FLAG_HORIZONTAL_PADDING" in flags_set:
        add_spoof("HS_SPOOF_HORIZONTAL_PADDING", 3)
    if "HS_FLAG_LONG_LINE" in flags_set:
        add_spoof("HS_SPOOF_LONG_LINE_DOS", 2)
    if evidence_wipe:
        add_spoof("HS_SPOOF_EVIDENCE_WIPE", 3)
    if pango_markup_spoof:
        add_spoof("HS_SPOOF_PANGO_MARKUP", 3)
    if vt["visual_mismatch"]:
        add_spoof("HS_SPOOF_VISUAL_MISMATCH", 4 if severity_rank >= 4 else 3)

    # Budget / truncation enforcement (fail-closed)
    if "HS_FLAG_TRUNCATED" in flags_set or ast.budget_exceeded:
        add_spoof("PARSER_BUDGET_EXCEEDED", 3)

    # Two-tier newline forensics (RS-05: 0.0% FP on benign trailing \n & clean multi-line scripts)
    has_deception_context = bool(spoof_flags) or clickfix_autoexec
    if c11["trailing_lf_only"] and not has_deception_context:
        add_info("HS_INFO_TRAILING_NEWLINE")
    elif c11["embedded_lf_count"] > 0:
        if has_deception_context:
            add_spoof("HS_SPOOF_AUTOEXEC_NEWLINE", 4 if severity_rank >= 4 else 3)
        else:
            add_info("HS_INFO_MULTILINE_SCRIPT")
    elif c11["total_lf_count"] > 0 and has_deception_context:
        add_spoof("HS_SPOOF_AUTOEXEC_NEWLINE", 4 if severity_rank >= 4 else 3)

    rank_names = {0: "NONE", 1: "INFO", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}

    return {
        "schema_version": "hearthshell.pillar_a.v1",
        "input_sha256": sha256_hex,
        "input_bytes_len": len(data),
        "truncated_over_256kib": "HS_FLAG_TRUNCATED" in flags_set,
        "risk_level": rank_names[severity_rank],
        "spoof_flags": spoof_flags,
        "info_flags": info_flags,
        "evidence_wipe_detected": evidence_wipe,
        "c11_forensics": c11,
        "visual_forensics": {
            "visual_mismatch": vt["visual_mismatch"],
            "rendered_visual_preview": vt["rendered_visual_preview"],
            "actual_logical_command": vt["actual_logical_command"],
            "safe_display_utf8": safe_utf8,
            "safe_display_utf8_truncated": safe_utf8_trunc,
            "safe_display_pango": safe_pango,
            "safe_display_pango_truncated": safe_pango_trunc,
        },
        "ast": ast.to_dict(),
        "parse_anomalies": list(ast.parse_anomalies),
        "budget_exceeded": bool(ast.budget_exceeded or ("HS_FLAG_TRUNCATED" in flags_set)),
    }


def _main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if argv and argv[0] == "--text" and len(argv) >= 2:
        raw = argv[1].encode("utf-8")
    else:
        raw = sys.stdin.buffer.read()
    report = analyze_pillar_a(raw)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())

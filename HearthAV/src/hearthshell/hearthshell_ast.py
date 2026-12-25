# SPDX-License-Identifier: GPL-2.0-only
"""HearthShell Pillar A AST node definitions, bounds, and shared parse context."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

# Hard anti-DoS complexity budgets (global_resource_budgets)
MAX_INPUT_BYTES = 262_144
MAX_TOKENS = 65_536
MAX_AST_DEPTH = 64
MAX_AST_NODES = 16_384
MAX_HEREDOC_BYTES = 131_072
MAX_SUB_SCRIPTS = 64
MAX_CMD_WORDS = 2048

_ASSIGN_NAME_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)(?:\[([^\]]*)\])?(\+?=)(.*)$", re.DOTALL)
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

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

    @property
    def is_until(self) -> bool:
        return self.kind == "until"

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
    def __init__(
        self,
        *,
        sub_parser: Callable[[str, int, "_ParseContext"], Script] | None = None,
    ) -> None:
        self._sub_parser = sub_parser
        self.token_count = 0
        self.node_count = 0
        self.sub_script_count = 0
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


    def parse_sub_script(self, src: str, depth: int) -> Script:
        if self.budget_exceeded:
            return Script(statements=[], budget_exceeded=True)
        self.sub_script_count += 1
        if self.sub_script_count > MAX_SUB_SCRIPTS:
            self.add_anomaly("MAX_SUB_SCRIPTS_EXCEEDED", budget=True)
            return Script(statements=[], budget_exceeded=True)
        if self._sub_parser is not None:
            return self._sub_parser(src, depth, self)
        return Script(statements=[])

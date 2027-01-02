# SPDX-License-Identifier: GPL-2.0-only
"""Deep multi-layer Python AST static unfolder and threat explainer for HearthShell (H6).

Zero execution, zero eval/exec, zero filesystem or network I/O. Evaluates Python code
embedded in shell invocations (`python3 -c`, `python3.12 -c`, heredocs, piped stdin)
through strictly bounded AST node/step budgets (up to 6 recursive layers) and translates
recovered behaviors into canonical Pillar C effects and IOCs.
"""

from __future__ import annotations

import ast
import base64
import binascii
import codecs
import re
import warnings
from typing import Any

from hearthshell_deobf_env import (
    MAX_STRING_LEN,
    _DecompressionBombError,
    _safe_decompress_stream,
)
from hearthshell_translate_rules import (
    EFFECT_BENIGN_LOCAL_OP,
    EFFECT_CREDENTIAL_SECRET_ACCESS,
    EFFECT_DEFENSE_EVASION_TAMPER,
    EFFECT_DESTRUCTIVE_LOCAL_OP,
    EFFECT_ENV_HOOK_OR_MEMORY_LOADER,
    EFFECT_GTFOBINS_PROXY_EXEC,
    EFFECT_NETWORK_DOWNLOAD,
    EFFECT_NETWORK_EXFIL_UPLOAD,
    EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
    EFFECT_PERSISTENCE_INSTALL,
    EFFECT_PRIVILEGE_ESCALATION_AUTH,
    EFFECT_REMOTE_CODE_EXEC_PIPE,
    EFFECT_REVERSE_OR_BIND_SHELL,
    _CRITICAL_RM_ROOTS,
    _IPV4_RE,
    _LOG_HISTORY_PATH_RE,
    _SUDOERS_PATH_RE,
    _URL_RE,
    _extract_host_from_url,
    _extract_port_int,
    _find_inline_credential_paths,
    _is_ip,
    _looks_like_domain,
    _match_credential_path,
    _match_persistence_path,
    _normalize_rm_target,
    _safe,
)

# ============================================================================
# Resource Budgets & Python Binary Matchers
# ============================================================================

MAX_PY_CODE_LEN = 65_536
MAX_PY_LAYERS = 6
MAX_PY_AST_NODES = 4096
MAX_PY_STEPS = 2048

_PY_BIN_RE = re.compile(r"^(?:python(?:\d+(?:\.\d+)?)?|pypy3?)$", re.IGNORECASE)
_UNKNOWN = object()
_PY_METACLASS_DUNDERS: frozenset[str] = frozenset(
    {
        "__init_subclass__", "__new__", "__init__", "__del__",
        "__getattr__", "__getattribute__", "__set_name__",
        "__reduce__", "__reduce_ex__", "__class_getitem__", "__enter__",
    }
)
_PY_REFLECTION_HIGH_DUNDERS: frozenset[str] = frozenset(
    {"__subclasses__", "__globals__"}
)
_PY_REFLECTION_HIERARCHY_DUNDERS: frozenset[str] = frozenset(
    {"__base__", "__bases__", "__mro__"}
)
_PY_REFLECTION_ALL_DUNDERS: frozenset[str] = frozenset(
    {
        "__class__", "__base__", "__bases__", "__mro__", "__subclasses__",
        "__globals__", "__builtins__", "__dict__", "__code__", "__closure__",
        "__loader__", "__spec__", "__import__",
    }
)
_PY_REFLECTION_SKIP_CALLS: frozenset[str] = frozenset(
    {
        "getattr", "builtins.getattr", "__builtins__.getattr",
        "hasattr", "isinstance", "issubclass", "next", "filter", "map",
        "list", "tuple", "set", "dict", "print", "type", "repr", "str", "len",
        "__import__", "builtins.__import__", "__builtins__.__import__",
    }
)
_PY_REFLECTION_SKIP_METHS: frozenset[str] = frozenset(
    {"__subclasses__", "mro", "keys", "values", "items", "get", "startswith", "endswith"}
)
_PY_SHELL_CMD_HINT_RE = re.compile(
    r"(?:\b(?:sh|bash|dash|zsh|curl|wget|fetch|nc|ncat|socat|python3?|perl|ruby|php|chmod|chown|rm|shred|crontab|iptables|nft|ssh|scp|cat|id|whoami|uname)\b|"
    r"https?://|/dev/tcp/|/bin/(?:ba)?sh|\|)",
    re.IGNORECASE,
)

_PY_SHELL_EXEC_FUNCS: frozenset[str] = frozenset(
    {
        "os.system", "os.popen", "system", "popen",
        "subprocess.run", "subprocess.Popen", "subprocess.call",
        "subprocess.check_output", "subprocess.check_call",
        "subprocess.getoutput", "subprocess.getstatusoutput",
        "pty.spawn", "pty.fork",
        "os.execl", "os.execle", "os.execlp", "os.execlpe",
        "os.execv", "os.execve", "os.execvp", "os.execvpe",
        "execl", "execle", "execlp", "execlpe",
        "execv", "execve", "execvp", "execvpe",
        "os.spawnl", "os.spawnle", "os.spawnlp", "os.spawnlpe",
        "os.spawnv", "os.spawnve", "os.spawnvp", "os.spawnvpe",
        "spawnl", "spawnle", "spawnlp", "spawnlpe",
        "spawnv", "spawnve", "spawnvp", "spawnvpe",
        "os.posix_spawn", "os.posix_spawnp", "posix_spawn", "posix_spawnp",
        "os.forkexec", "_posixsubprocess.fork_exec",
    }
)


def _extract_exec_spawn_payloads(cname: str, args: list[Any]) -> list[str]:
    """Extract shell commands and `-c` payloads from `os.exec*`/`os.spawn*`/`subprocess` args."""
    out: list[str] = []
    short = cname.rsplit(".", 1)[-1]

    def _from_argv(argv_seq: list[str]) -> None:
        cleaned = [x for x in argv_seq if isinstance(x, str) and x.strip()]
        if not cleaned:
            return
        for idx, tok in enumerate(cleaned):
            if tok in ("-c", "-lc") and idx + 1 < len(cleaned):
                out.append(cleaned[idx + 1])
                return
        out.append(" ".join(cleaned))

    if short.startswith("spawnl"):
        # os.spawnl*(mode, path, arg0, arg1, ...)
        str_tail = [a for a in args[2:] if isinstance(a, str)]
        if str_tail:
            _from_argv(str_tail)
        elif len(args) >= 2 and isinstance(args[1], str) and args[1].strip():
            out.append(args[1])
        return out

    if short.startswith("spawnv"):
        # os.spawnv*(mode, path, argv[, env])
        if len(args) >= 3 and isinstance(args[2], (list, tuple)):
            _from_argv([x for x in args[2] if isinstance(x, str)])
        if not out and len(args) >= 2 and isinstance(args[1], str) and args[1].strip():
            out.append(args[1])
        return out

    if short.startswith(("execv", "posix_spawn")) or short == "fork_exec":
        # os.execv*(path, argv) / os.posix_spawn*(path, argv, env)
        if len(args) >= 2 and isinstance(args[1], (list, tuple)):
            _from_argv([x for x in args[1] if isinstance(x, str)])
        if not out and args and isinstance(args[0], str) and args[0].strip():
            out.append(args[0])
        return out

    if short.startswith("execl"):
        # os.execl*(path, arg0, arg1, ...)
        str_tail = [a for a in args[1:] if isinstance(a, str)]
        if str_tail:
            _from_argv(str_tail)
        elif args and isinstance(args[0], str) and args[0].strip():
            out.append(args[0])
        return out

    if args:
        if isinstance(args[0], str) and args[0].strip():
            out.append(args[0])
        elif isinstance(args[0], (list, tuple)):
            _from_argv([x for x in args[0] if isinstance(x, str)])
    return out


def is_python_command(binary: str) -> bool:
    """Return True for `python`, `python2`, `python3`, `python3.12`, `pypy3`, etc."""
    if not binary:
        return False
    base = binary.rsplit("/", 1)[-1]
    return bool(_PY_BIN_RE.match(base))


def _safe_b64decode(text: str) -> bytes | None:
    cleaned = re.sub(r"\s+", "", text)
    if not cleaned or len(cleaned) > MAX_STRING_LEN:
        return None
    pad = (-len(cleaned)) % 4
    if pad:
        cleaned += "=" * pad
    try:
        return base64.b64decode(cleaned, validate=False)
    except Exception:
        return None


def _safe_b32decode(text: str) -> bytes | None:
    cleaned = re.sub(r"\s+", "", text).upper()
    if not cleaned or len(cleaned) > MAX_STRING_LEN:
        return None
    pad = (-len(cleaned)) % 8
    if pad:
        cleaned += "=" * pad
    try:
        return base64.b32decode(cleaned, casefold=True)
    except Exception:
        return None


# ============================================================================
# Bounded Pure-AST Static Unfolder (Single Layer)
# ============================================================================


def _eval_bounded_join(recv: Any, seq: Any) -> Any:
    if isinstance(recv, str) and all(isinstance(x, str) for x in seq):
        if sum(len(x) for x in seq) + len(recv) * max(0, len(seq) - 1) <= MAX_STRING_LEN:
            return recv.join(seq)[:MAX_STRING_LEN]
    elif isinstance(recv, bytes) and all(isinstance(x, (bytes, bytearray)) for x in seq):
        if sum(len(x) for x in seq) + len(recv) * max(0, len(seq) - 1) <= MAX_STRING_LEN:
            return recv.join(seq)[:MAX_STRING_LEN]
    return _UNKNOWN


class _LayerAnalyzer:
    """Pure-AST bounded static evaluator and behavioral feature extractor for one Python layer."""

    def __init__(
        self,
        *,
        env_vars: dict[str, str] | None = None,
        stdin_text: str = "",
        stdin_bytes: bytes = b"",
    ) -> None:
        self.env_vars: dict[str, str] = dict(env_vars or {})
        self.stdin_text = stdin_text
        self.stdin_bytes = stdin_bytes
        self.vars: dict[str, Any] = {}
        self.imports: set[str] = set()
        self.alias_map: dict[str, str] = {}
        self.steps = 0

        self.nested_python: list[tuple[str, str]] = []
        self.shell_payloads: list[str] = []
        self.stdout_chunks: list[str] = []
        self.stdout_bytes: list[bytes] = []
        self.obf_tags: set[str] = set()
        self.bomb_detected = False

        # Behavioral signals extracted directly from AST
        self.called_funcs: set[str] = set()
        self.string_literals: list[str] = []
        self.opened_reads: list[str] = []
        self.opened_writes: list[str] = []
        self.rmtree_targets: list[str] = []
        self.chmod_calls: list[tuple[str, int]] = []
        self.download_urls: list[str] = []
        self.download_files: list[str] = []
        self.tls_bypass_markers: list[str] = []
        self.has_network_send = False
        self.has_env_read = False
        self.has_exec_or_eval = False
        self.has_socket = False
        self.has_socket_connect = False
        self.has_shell_spawn = False
        self.has_mem_loader = False
        self.reflection_attrs: set[str] = set()
        self.has_reflection_escape = False
        self.reflective_vars: set[str] = set()

    def _note_reflection_attr(self, attr: str) -> None:
        if attr not in _PY_REFLECTION_ALL_DUNDERS:
            return
        self.reflection_attrs.add(attr)
        if attr in _PY_REFLECTION_HIGH_DUNDERS:
            self.has_reflection_escape = True
            self.obf_tags.add("OBF_PYTHON_REFLECTION")
        elif attr in _PY_REFLECTION_HIERARCHY_DUNDERS and (
            "__class__" in self.reflection_attrs or attr == "__mro__"
        ):
            self.has_reflection_escape = True
            self.obf_tags.add("OBF_PYTHON_REFLECTION")
        elif attr == "__builtins__" and bool(
            self.reflection_attrs
            & {"__globals__", "__subclasses__", "__mro__", "__base__", "__bases__"}
        ):
            self.has_reflection_escape = True
            self.obf_tags.add("OBF_PYTHON_REFLECTION")

    def _expr_is_reflective(self, node: ast.AST) -> bool:
        """Bounded AST check for reflection chains or variables derived from reflection."""
        seen = 0
        for sub in ast.walk(node):
            seen += 1
            if seen > 64:
                break
            if isinstance(sub, ast.Name) and sub.id in self.reflective_vars:
                return True
            if isinstance(sub, ast.Attribute) and sub.attr in (
                _PY_REFLECTION_HIGH_DUNDERS | _PY_REFLECTION_HIERARCHY_DUNDERS
            ):
                return True
            if (
                isinstance(sub, ast.Constant)
                and isinstance(sub.value, str)
                and sub.value in (_PY_REFLECTION_HIGH_DUNDERS | _PY_REFLECTION_HIERARCHY_DUNDERS)
            ):
                return True
        return False

    def _extract_reflective_call_payloads(
        self, cname: str, meth: str, args: list[Any], kwargs: dict[str, Any]
    ) -> None:
        """Extract inner shell or Python payloads passed to reflective/sandbox-escape callables."""
        if not args or cname in _PY_REFLECTION_SKIP_CALLS or meth in _PY_REFLECTION_SKIP_METHS:
            return
        first = args[0]
        if isinstance(first, (list, tuple)):
            str_items = [x for x in first if isinstance(x, str) and x.strip()]
            if str_items:
                self.has_shell_spawn = True
                for payload in _extract_exec_spawn_payloads("subprocess.Popen", [str_items]):
                    if payload not in self.shell_payloads:
                        self.shell_payloads.append(payload)
            return
        if isinstance(first, str) and first.strip():
            s = first.strip()
            if cname in ("eval", "exec") or meth in ("eval", "exec"):
                self.has_exec_or_eval = True
                self.nested_python.append((cname or meth, s))
                return
            if kwargs.get("shell") is True or _PY_SHELL_CMD_HINT_RE.search(s):
                self.has_shell_spawn = True
                if s not in self.shell_payloads:
                    self.shell_payloads.append(s)

    def _tick(self) -> bool:
        self.steps += 1
        return self.steps <= MAX_PY_STEPS

    def run(self, tree: ast.Module) -> None:
        for stmt in tree.body:
            if not self._tick():
                break
            self._visit_stmt(stmt)

    def _visit_stmt(self, stmt: ast.stmt) -> None:
        if not self._tick():
            return
        if isinstance(stmt, ast.Import):
            for al in stmt.names:
                self.imports.add(al.name)
                if al.asname:
                    self.alias_map[al.asname] = al.name
            return
        if isinstance(stmt, ast.ImportFrom):
            mod = stmt.module or ""
            if mod:
                self.imports.add(mod)
            for al in stmt.names:
                full = f"{mod}.{al.name}" if mod else al.name
                self.imports.add(full)
                self.alias_map[al.asname or al.name] = full
            return
        if isinstance(stmt, ast.Assign):
            had_refl = self.has_reflection_escape
            val = self._eval_expr(stmt.value)
            is_refl_val = (self.has_reflection_escape and not had_refl) or self._expr_is_reflective(stmt.value)
            rname = self._resolve_name(stmt.value) if val is _UNKNOWN else ""
            for tgt in stmt.targets:
                if isinstance(tgt, ast.Name):
                    if is_refl_val:
                        self.reflective_vars.add(tgt.id)
                    if val is not _UNKNOWN:
                        self.vars[tgt.id] = val
                    elif rname:
                        self.alias_map[tgt.id] = rname
                elif isinstance(tgt, ast.Attribute) and tgt.attr == "check_hostname" and val is False:
                    self.tls_bypass_markers.append("check_hostname=False")
                elif isinstance(tgt, ast.Attribute) and tgt.attr == "verify_mode" and val == 0:
                    self.tls_bypass_markers.append("verify_mode=0")
            return
        if isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
            cur = self.vars.get(stmt.target.id, _UNKNOWN)
            rhs = self._eval_expr(stmt.value)
            if cur is not _UNKNOWN and rhs is not _UNKNOWN:
                nv = self._apply_binop(stmt.op, cur, rhs)
                if nv is not _UNKNOWN:
                    self.vars[stmt.target.id] = nv
            return
        if isinstance(stmt, ast.Expr):
            self._eval_expr(stmt.value)
            return
        if isinstance(stmt, ast.For):
            it = self._eval_expr(stmt.iter)
            if isinstance(stmt.target, ast.Name) and isinstance(it, (list, tuple, str, bytes, range)):
                for item in list(it)[:128]:
                    if not self._tick():
                        break
                    self.vars[stmt.target.id] = item
                    for sub in stmt.body:
                        self._visit_stmt(sub)
            else:
                for sub in stmt.body:
                    self._visit_stmt(sub)
            return
        if isinstance(stmt, ast.With):
            for item in stmt.items:
                self._eval_expr(item.context_expr)
            for sub in stmt.body:
                self._visit_stmt(sub)
            return
        if isinstance(stmt, ast.If):
            self._eval_expr(stmt.test)
            for sub in stmt.body:
                self._visit_stmt(sub)
            for sub in stmt.orelse:
                self._visit_stmt(sub)
            return
        if isinstance(stmt, (ast.Try, ast.While)):
            for sub in stmt.body:
                self._visit_stmt(sub)
            for handler in getattr(stmt, "handlers", []):
                for sub in handler.body:
                    self._visit_stmt(sub)
            for sub in getattr(stmt, "orelse", []):
                self._visit_stmt(sub)
            for sub in getattr(stmt, "finalbody", []):
                self._visit_stmt(sub)
            return
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in stmt.decorator_list:
                self._eval_expr(dec)
            for sub in stmt.body:
                self._visit_stmt(sub)
            return
        if isinstance(stmt, ast.ClassDef):
            for dec in stmt.decorator_list:
                self._eval_expr(dec)
            for base in stmt.bases:
                self._eval_expr(base)
            for sub in stmt.body:
                self._visit_stmt(sub)
            return
        if isinstance(stmt, ast.Return) and stmt.value is not None:
            self._eval_expr(stmt.value)
            return
        if isinstance(stmt, ast.Raise) and stmt.exc is not None:
            self._eval_expr(stmt.exc)
            return
        if isinstance(stmt, ast.Assert):
            self._eval_expr(stmt.test)
            if stmt.msg is not None:
                self._eval_expr(stmt.msg)
            return
        if isinstance(stmt, ast.Delete):
            for tgt in stmt.targets:
                self._eval_expr(tgt)

    def _resolve_name(self, node: ast.expr) -> str:
        if isinstance(node, ast.Name):
            return self.alias_map.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            self._note_reflection_attr(node.attr)
            base = self._resolve_name(node.value)
            return f"{base}.{node.attr}" if base else node.attr
        if isinstance(node, ast.Subscript):
            # __builtins__['exec'], __builtins__.__dict__['exec'], builtins.__dict__['eval']
            base = self._resolve_name(node.value)
            key = self._eval_expr(node.slice)
            if isinstance(key, str):
                self._note_reflection_attr(key)
            if isinstance(key, str) and any(
                b in base for b in ("__builtins__", "builtins", "__dict__", "globals")
            ):
                self.obf_tags.add("OBF_PYTHON_BUILTINS_LOOKUP")
                return key
        if isinstance(node, ast.Call):
            cname = self._resolve_name(node.func)
            if cname in (
                "__import__",
                "builtins.__import__",
                "__builtins__.__import__",
                "importlib.import_module",
            ) and node.args:
                mod = self._eval_expr(node.args[0])
                if isinstance(mod, str) and mod:
                    self.obf_tags.add("OBF_PYTHON_DYNAMIC_IMPORT")
                    return mod
            if cname in ("getattr", "builtins.getattr", "__builtins__.getattr") and len(node.args) >= 2:
                obj_name = self._resolve_name(node.args[0])
                attr = self._eval_expr(node.args[1])
                if isinstance(attr, str) and attr:
                    self._note_reflection_attr(attr)
                    self.obf_tags.add("OBF_PYTHON_GETATTR_DISPATCH")
                    return f"{obj_name}.{attr}" if obj_name else attr
            if cname in ("vars", "builtins.vars", "__builtins__.vars") and node.args:
                obj_name = self._resolve_name(node.args[0])
                if obj_name:
                    return f"{obj_name}.__dict__"
        return ""

    def _eval_expr(self, node: ast.expr) -> Any:
        if not self._tick():
            return _UNKNOWN
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str) and node.value:
                if len(self.string_literals) < 256:
                    self.string_literals.append(node.value[:4096])
            return node.value
        if isinstance(node, ast.Name):
            if node.id == "CERT_NONE":
                self.tls_bypass_markers.append("CERT_NONE")
            return self.vars.get(node.id, _UNKNOWN)
        if isinstance(node, ast.Attribute):
            self._note_reflection_attr(node.attr)
            full = self._resolve_name(node)
            if full == "os.environ":
                self.has_env_read = True
                return dict(self.env_vars)
            if node.attr == "CERT_NONE":
                self.tls_bypass_markers.append("CERT_NONE")
            if isinstance(node.value, (ast.Call, ast.Attribute, ast.Subscript)):
                self._eval_expr(node.value)
            return _UNKNOWN
        if isinstance(node, ast.JoinedStr):
            parts = []
            for v in node.values:
                if isinstance(v, ast.Constant) and isinstance(v.value, str):
                    parts.append(v.value)
                elif isinstance(v, ast.FormattedValue):
                    ev = self._eval_expr(v.value)
                    parts.append(str(ev) if ev is not _UNKNOWN else "{}")
            joined = "".join(parts)
            if joined and len(self.string_literals) < 256:
                self.string_literals.append(joined[:4096])
            return joined
        if isinstance(node, ast.List):
            vals = [self._eval_expr(e) for e in node.elts]
            return vals if all(v is not _UNKNOWN for v in vals) else _UNKNOWN
        if isinstance(node, ast.Tuple):
            vals = [self._eval_expr(e) for e in node.elts]
            return tuple(vals) if all(v is not _UNKNOWN for v in vals) else _UNKNOWN
        if isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                if k is not None:
                    self._eval_expr(k)
                self._eval_expr(v)
            return _UNKNOWN
        if isinstance(node, ast.IfExp):
            cond = self._eval_expr(node.test)
            if cond is True:
                return self._eval_expr(node.body)
            if cond is False:
                return self._eval_expr(node.orelse)
            a = self._eval_expr(node.body)
            b = self._eval_expr(node.orelse)
            return a if a is not _UNKNOWN else b
        if isinstance(node, ast.UnaryOp):
            v = self._eval_expr(node.operand)
            if isinstance(v, int):
                if isinstance(node.op, ast.USub):
                    return -v
                if isinstance(node.op, ast.Invert):
                    return ~v
                if isinstance(node.op, ast.UAdd):
                    return +v
            return _UNKNOWN
        if isinstance(node, ast.BinOp):
            lhs = self._eval_expr(node.left)
            rhs = self._eval_expr(node.right)
            if lhs is _UNKNOWN or rhs is _UNKNOWN:
                return _UNKNOWN
            res = self._apply_binop(node.op, lhs, rhs)
            if isinstance(res, str) and res and len(self.string_literals) < 256:
                self.string_literals.append(res[:4096])
            return res
        if isinstance(node, ast.Subscript):
            return self._eval_subscript(node)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            return self._eval_comprehension(node)
        if isinstance(node, ast.Lambda):
            self._eval_expr(node.body)
            return _UNKNOWN
        if isinstance(node, ast.NamedExpr):
            val = self._eval_expr(node.value)
            if isinstance(node.target, ast.Name):
                if val is not _UNKNOWN:
                    self.vars[node.target.id] = val
                else:
                    rname = self._resolve_name(node.value)
                    if rname:
                        self.alias_map[node.target.id] = rname
            return val
        if isinstance(node, ast.BoolOp):
            for v in node.values:
                self._eval_expr(v)
            return _UNKNOWN
        if isinstance(node, ast.Compare):
            self._eval_expr(node.left)
            for cmp_e in node.comparators:
                self._eval_expr(cmp_e)
            return _UNKNOWN
        if isinstance(node, ast.Set):
            for e in node.elts:
                self._eval_expr(e)
            return _UNKNOWN
        if isinstance(node, (ast.Starred, ast.Await, ast.Yield, ast.YieldFrom)):
            inner = getattr(node, "value", None)
            if inner is not None:
                self._eval_expr(inner)
            return _UNKNOWN
        if isinstance(node, ast.Call):
            return self._eval_call(node)
        return _UNKNOWN

    def _eval_subscript(self, node: ast.Subscript) -> Any:
        base_name = self._resolve_name(node.value)
        if base_name == "os.environ":
            self.has_env_read = True
            key = self._eval_expr(node.slice)
            if isinstance(key, str) and key in self.env_vars:
                return self.env_vars[key]
            return _UNKNOWN
        val = self._eval_expr(node.value)
        sl = node.slice
        if isinstance(sl, ast.Slice):
            lo = self._eval_expr(sl.lower) if sl.lower else None
            hi = self._eval_expr(sl.upper) if sl.upper else None
            st = self._eval_expr(sl.step) if sl.step else None
            if val is _UNKNOWN or not isinstance(val, (str, bytes, bytearray, list, tuple)):
                return _UNKNOWN
            if _UNKNOWN in (lo, hi, st):
                return _UNKNOWN
            if st == -1:
                self.obf_tags.add("OBF_PYTHON_SLICE_REVERSE")
            try:
                return val[lo:hi:st]  # type: ignore[index]
            except Exception:
                return _UNKNOWN
        idx = self._eval_expr(sl)
        if isinstance(idx, str):
            self._note_reflection_attr(idx)
        if val is _UNKNOWN or not isinstance(val, (str, bytes, bytearray, list, tuple, dict)):
            return _UNKNOWN
        if isinstance(val, dict) and idx in val:
            return val[idx]
        if isinstance(idx, int) and isinstance(val, (str, bytes, bytearray, list, tuple)):
            if -len(val) <= idx < len(val):
                return val[idx]
        return _UNKNOWN

    def _walk_comprehension_body(
        self, node: ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp
    ) -> None:
        if isinstance(node, ast.DictComp):
            self._eval_expr(node.key)
            self._eval_expr(node.value)
        else:
            self._eval_expr(node.elt)

    def _eval_comprehension(
        self, node: ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp
    ) -> Any:
        # Concrete single-generator fast path (e.g. [chr(x ^ k) for x in [...]])
        if (
            isinstance(node, (ast.ListComp, ast.GeneratorExp))
            and len(node.generators) == 1
            and isinstance(node.generators[0].target, ast.Name)
            and not node.generators[0].ifs
        ):
            gen = node.generators[0]
            it = self._eval_expr(gen.iter)
            if isinstance(it, (list, tuple, bytes, bytearray, str, range)):
                out: list[Any] = []
                old = self.vars.get(gen.target.id, _UNKNOWN)
                try:
                    for item in list(it)[:2048]:
                        if not self._tick():
                            break
                        self.vars[gen.target.id] = item
                        ev = self._eval_expr(node.elt)
                        if ev is _UNKNOWN:
                            return _UNKNOWN
                        out.append(ev)
                    return out
                finally:
                    if old is _UNKNOWN:
                        self.vars.pop(gen.target.id, None)
                    else:
                        self.vars[gen.target.id] = old
            # Unknown/non-iterable gen.iter: ALWAYS walk elt so inner calls/reflection are analyzed!
            self._eval_expr(node.elt)
            return _UNKNOWN

        # General path: multi-generator, filtered (`if ...`), SetComp, or DictComp
        for gen in node.generators:
            self._eval_expr(gen.iter)
            for cond in gen.ifs:
                self._eval_expr(cond)
        self._walk_comprehension_body(node)
        return _UNKNOWN

    def _apply_binop(self, op: ast.operator, lhs: Any, rhs: Any) -> Any:
        try:
            if isinstance(op, ast.Add):
                if isinstance(lhs, (str, bytes, list, tuple)) and len(lhs) + len(rhs) > MAX_STRING_LEN:
                    return _UNKNOWN
                return lhs + rhs
            if isinstance(op, ast.Div) and isinstance(lhs, str) and isinstance(rhs, str):
                # pathlib.Path.home() / ".ssh" / "id_rsa"
                joined = lhs.rstrip("/") + "/" + rhs.lstrip("/")
                if len(self.string_literals) < 256:
                    self.string_literals.append(joined[:4096])
                return joined
            if isinstance(op, ast.Sub) and isinstance(lhs, int) and isinstance(rhs, int):
                return lhs - rhs
            if isinstance(op, ast.Mult):
                if isinstance(lhs, (str, bytes, list, tuple)) and isinstance(rhs, int):
                    if rhs > 0 and (len(lhs) * rhs > MAX_STRING_LEN or (isinstance(lhs, (list, tuple)) and sum(len(x) for x in lhs if isinstance(x, (str, bytes, bytearray))) * rhs > MAX_STRING_LEN)):
                        return _UNKNOWN
                elif isinstance(rhs, (str, bytes, list, tuple)) and isinstance(lhs, int):
                    if lhs > 0 and (len(rhs) * lhs > MAX_STRING_LEN or (isinstance(rhs, (list, tuple)) and sum(len(x) for x in rhs if isinstance(x, (str, bytes, bytearray))) * lhs > MAX_STRING_LEN)):
                        return _UNKNOWN
                elif isinstance(lhs, int) and isinstance(rhs, int) and (lhs.bit_length() + rhs.bit_length() > 4096):
                    return _UNKNOWN
                return lhs * rhs
            if isinstance(op, ast.BitXor) and isinstance(lhs, int) and isinstance(rhs, int):
                self.obf_tags.add("OBF_XOR_DECODE")
                return lhs ^ rhs
            if isinstance(op, ast.BitAnd) and isinstance(lhs, int) and isinstance(rhs, int):
                return lhs & rhs
            if isinstance(op, ast.BitOr) and isinstance(lhs, int) and isinstance(rhs, int):
                return lhs | rhs
        except Exception:
            return _UNKNOWN
        return _UNKNOWN

    def _eval_inline_lambda_call(
        self,
        lam: ast.Lambda,
        arg_nodes: list[ast.expr],
        args: list[Any],
        kwargs: dict[str, Any],
    ) -> Any:
        """Bind formal parameters of an immediately-invoked `(lambda ...)(...)` and evaluate its body."""
        param_names = [p.arg for p in lam.args.args]
        arg_resolved = [self._resolve_name(a) for a in arg_nodes]
        saved_vars: dict[str, Any] = {}
        saved_aliases: dict[str, Any] = {}
        bound_params: list[str] = []

        def _bind(pname: str, val: Any, rname: str) -> None:
            if pname not in bound_params:
                saved_vars[pname] = self.vars.get(pname, _UNKNOWN)
                saved_aliases[pname] = self.alias_map.get(pname, _UNKNOWN)
                bound_params.append(pname)
            if val is not _UNKNOWN:
                self.vars[pname] = val
            if rname:
                self.alias_map[pname] = rname

        for idx, pname in enumerate(param_names):
            if idx < len(args):
                _bind(pname, args[idx], arg_resolved[idx])
            elif pname in kwargs:
                _bind(pname, kwargs[pname], "")
        try:
            return self._eval_expr(lam.body)
        finally:
            for pname in bound_params:
                if saved_vars[pname] is _UNKNOWN:
                    self.vars.pop(pname, None)
                else:
                    self.vars[pname] = saved_vars[pname]
                if saved_aliases[pname] is _UNKNOWN:
                    self.alias_map.pop(pname, None)
                else:
                    self.alias_map[pname] = saved_aliases[pname]

    def _eval_call(self, node: ast.Call) -> Any:
        had_refl_before = self.has_reflection_escape
        cname = self._resolve_name(node.func)
        if cname:
            self.called_funcs.add(cname)

        # Evaluate receiver or complex callable target (`[...][0](...)`, `next(...)(...)`, `a.b(...)`)
        recv = _UNKNOWN
        meth = ""
        if isinstance(node.func, ast.Attribute):
            recv = self._eval_expr(node.func.value)
            meth = node.func.attr
            self._note_reflection_attr(meth)
        elif isinstance(node.func, (ast.Subscript, ast.Call, ast.IfExp, ast.NamedExpr)):
            self._eval_expr(node.func)

        func_is_reflective = (self.has_reflection_escape and not had_refl_before) or self._expr_is_reflective(node.func)

        args = [self._eval_expr(a) for a in node.args]
        kwargs: dict[str, Any] = {}
        for kw in node.keywords:
            kv = self._eval_expr(kw.value)
            if kw.arg:
                kwargs[kw.arg] = kv
                if kw.arg == "verify" and kv is False:
                    self.tls_bypass_markers.append("verify=False")
                if kw.arg == "data" and kv is not _UNKNOWN:
                    self.has_network_send = True

        # Immediately-invoked lambda: `(lambda fn, cmd: fn(cmd))(__import__('os').system, '...')`
        if isinstance(node.func, ast.Lambda):
            return self._eval_inline_lambda_call(node.func, node.args, args, kwargs)

        # Reflective sandbox-escape callable invocation (`[c for c in ...][0](['sh', '-c', '...'])`)
        if func_is_reflective and cname not in _PY_SHELL_EXEC_FUNCS and cname not in (
            "exec", "eval", "builtins.exec", "builtins.eval",
            "__builtins__.exec", "__builtins__.eval",
        ):
            self._extract_reflective_call_payloads(cname, meth, args, kwargs)

        # Reflective dynamic class/metaclass hook: `type('X', (), {'__init_subclass__': ...})`
        if (
            cname in ("type", "builtins.type", "__builtins__.type")
            and len(node.args) == 3
            and isinstance(node.args[2], ast.Dict)
        ):
            for dk in node.args[2].keys:
                if isinstance(dk, ast.Constant) and isinstance(dk.value, str) and dk.value in _PY_METACLASS_DUNDERS:
                    self.obf_tags.add("OBF_PYTHON_METACLASS_HOOK")
                    break

        # Pathlib & file helpers
        if cname in ("pathlib.Path.home", "Path.home"):
            return "~"
        if cname in ("pathlib.Path", "Path") and args and isinstance(args[0], str):
            return args[0]
        if cname in ("os.path.expanduser", "expanduser") and args and isinstance(args[0], str):
            return args[0]
        if cname in ("os.path.join", "join") and args and all(isinstance(a, str) for a in args):
            return "/".join(a.rstrip("/") for a in args if a)
        if cname in ("os.getenv", "os.environ.get") and args and isinstance(args[0], str):
            self.has_env_read = True
            return self.env_vars.get(args[0], args[1] if len(args) > 1 else _UNKNOWN)

        # File open / read / write tracking
        if cname == "open" or meth == "open":
            path_val = args[0] if (cname == "open" and args and isinstance(args[0], str)) else (recv if isinstance(recv, str) else None)
            mode_arg = args[1] if (cname == "open" and len(args) > 1 and isinstance(args[1], str)) else (
                args[0] if (meth == "open" and args and isinstance(args[0], str)) else str(kwargs.get("mode", "r"))
            )
            if path_val:
                if any(ch in mode_arg for ch in ("w", "a", "+", "x")):
                    self.opened_writes.append(path_val)
                else:
                    self.opened_reads.append(path_val)
                return path_val
        if meth in ("read_text", "read_bytes") and isinstance(recv, str):
            self.opened_reads.append(recv)
            return _UNKNOWN
        if meth in ("write_text", "write_bytes") and isinstance(recv, str):
            self.opened_writes.append(recv)
            return _UNKNOWN

        # Threat-significant behavioral calls
        self._record_behavioral_call(cname, meth, args, kwargs)

        # String/bytes method evaluators
        if recv is not _UNKNOWN:
            mres = self._eval_method_call(recv, meth, args)
            if mres is not _UNKNOWN:
                return mres

        # Stdout emitters (preserve bash | python | bash chains!)
        if cname == "print" and all(a is not _UNKNOWN for a in args):
            end_s = kwargs.get("end", "\n")
            if not isinstance(end_s, str):
                end_s = "\n"
            txt = " ".join(a.decode("utf-8", errors="replace") if isinstance(a, (bytes, bytearray)) else str(a) for a in args) + end_s
            self.stdout_chunks.append(txt)
            return None
        if cname == "sys.stdout.write" and args and args[0] is not _UNKNOWN:
            self.stdout_chunks.append(str(args[0]))
            return None
        if cname == "sys.stdout.buffer.write" and args and isinstance(args[0], (bytes, bytearray)):
            self.stdout_bytes.append(bytes(args[0]))
            return None

        # Static decoders
        return self._eval_decoder_call(cname, args)

    def _record_behavioral_call(
        self, cname: str, meth: str, args: list[Any], kwargs: dict[str, Any]
    ) -> None:
        if cname in (
            "exec", "eval", "builtins.exec", "builtins.eval",
            "__builtins__.exec", "__builtins__.eval",
        ):
            self.has_exec_or_eval = True
            if args and isinstance(args[0], (str, bytes)):
                code_s = args[0].decode("utf-8", errors="replace") if isinstance(args[0], bytes) else args[0]
                if code_s.strip():
                    self.nested_python.append((cname, code_s))
            return

        if cname in _PY_SHELL_EXEC_FUNCS:
            self.has_shell_spawn = True
            for payload in _extract_exec_spawn_payloads(cname, args):
                if payload not in self.shell_payloads:
                    self.shell_payloads.append(payload)
            return

        if cname in ("shutil.rmtree", "rmtree") and args and isinstance(args[0], str):
            self.rmtree_targets.append(args[0])
            return
        if cname in ("os.chmod", "chmod") and len(args) >= 2 and isinstance(args[0], str) and isinstance(args[1], int):
            self.chmod_calls.append((args[0], args[1]))
            return

        if cname in ("urllib.request.urlopen", "urlopen", "urllib.request.Request", "Request", "requests.get", "requests.post", "requests.put") or meth == "urlopen":
            if args and isinstance(args[0], str) and _URL_RE.match(args[0]):
                self.download_urls.append(args[0])
            is_urllib_post = (
                (cname in ("urllib.request.urlopen", "urlopen", "urllib.request.Request", "Request") or meth == "urlopen")
                and len(args) >= 2
                and args[1] is not None
            )
            if cname in ("requests.post", "requests.put") or is_urllib_post or "data" in kwargs or "json" in kwargs:
                self.has_network_send = True
            return
        if cname in ("http.client.HTTPConnection", "http.client.HTTPSConnection", "HTTPConnection", "HTTPSConnection"):
            if args and isinstance(args[0], str) and args[0].strip():
                scheme = "https" if "HTTPS" in cname else "http"
                self.download_urls.append(f"{scheme}://{args[0].strip()}")
            return
        if cname in ("urllib.request.urlretrieve", "urlretrieve"):
            if args and isinstance(args[0], str):
                self.download_urls.append(args[0])
            if len(args) >= 2 and isinstance(args[1], str):
                self.download_files.append(args[1])
            return

        if cname in ("socket.socket", "socket.create_connection"):
            self.has_socket = True
        if meth in ("connect", "connect_ex"):
            self.has_socket = True
            self.has_socket_connect = True
        if meth in ("send", "sendall", "sendto"):
            self.has_network_send = True
        if meth == "request" and (
            (args and isinstance(args[0], str) and args[0].upper() in ("POST", "PUT", "PATCH"))
            or len(args) >= 3
            or "body" in kwargs
        ):
            self.has_network_send = True
        if cname in ("ctypes.CDLL", "CDLL", "ctypes.cdll.LoadLibrary", "LoadLibrary", "ctypes.string_at", "string_at", "marshal.loads", "pickle.loads") or meth in ("memfd_create", "execveat", "syscall", "LoadLibrary", "string_at"):
            self.has_mem_loader = True
        if cname in ("ssl._create_unverified_context", "_create_unverified_context"):
            self.tls_bypass_markers.append("ssl._create_unverified_context")

    def _eval_method_call(self, recv: Any, meth: str, args: list[Any]) -> Any:
        if any(a is _UNKNOWN for a in args):
            return _UNKNOWN
        if meth == "joinpath" and isinstance(recv, str) and args and all(isinstance(a, str) for a in args):
            joined = recv.rstrip("/")
            for seg in args:
                joined = seg if seg.startswith("/") else f"{joined}/{seg.lstrip('/')}"
            if len(self.string_literals) < 256:
                self.string_literals.append(joined[:4096])
            return joined[:MAX_STRING_LEN]
        if meth == "join" and len(args) == 1 and isinstance(args[0], (list, tuple)):
            return _eval_bounded_join(recv, args[0])
        if meth == "decode" and isinstance(recv, (bytes, bytearray)):
            enc = args[0] if args and isinstance(args[0], str) else "utf-8"
            try:
                if enc.lower().replace("-", "_") in ("rot_13", "rot13"):
                    self.obf_tags.add("OBF_PYTHON_ROT13")
                    return codecs.decode(recv.decode("latin-1"), "rot_13")
                return recv.decode(enc, errors="replace")
            except (LookupError, PermissionError, ValueError, TypeError):
                return _UNKNOWN
        if meth == "encode" and isinstance(recv, str):
            enc = args[0] if args and isinstance(args[0], str) else "utf-8"
            try:
                return recv.encode(enc, errors="replace")
            except (LookupError, PermissionError, ValueError, TypeError):
                return _UNKNOWN
        if meth == "replace" and isinstance(recv, str) and len(args) == 2:
            old_s, new_s = str(args[0]), str(args[1])
            if old_s == "":
                est = len(recv) + (len(recv) + 1) * len(new_s)
            elif len(new_s) > len(old_s):
                est = len(recv) + recv.count(old_s) * (len(new_s) - len(old_s))
            else:
                est = len(recv)
            if est > MAX_STRING_LEN:
                return _UNKNOWN
            return recv.replace(old_s, new_s)[:MAX_STRING_LEN]
        if meth == "strip" and isinstance(recv, (str, bytes)):
            return recv.strip(*args) if args else recv.strip()
        return _UNKNOWN

    def _eval_decoder_call(self, cname: str, args: list[Any]) -> Any:
        if any(a is _UNKNOWN for a in args):
            return _UNKNOWN
        if cname == "compile" and args and isinstance(args[0], (str, bytes)):
            self.obf_tags.add("OBF_PYTHON_COMPILE")
            return args[0]
        if cname == "chr" and len(args) == 1 and isinstance(args[0], int) and 0 <= args[0] <= 0x10FFFF:
            return chr(args[0])
        if cname == "ord" and len(args) == 1 and isinstance(args[0], str) and len(args[0]) == 1:
            return ord(args[0])
        if cname in ("bytes", "bytearray") and len(args) == 1:
            if isinstance(args[0], (list, tuple)) and all(isinstance(x, int) and 0 <= x <= 255 for x in args[0]):
                return bytes(args[0])
            if isinstance(args[0], (bytes, bytearray)):
                return bytes(args[0])
        if cname in ("bytes.fromhex", "bytearray.fromhex", "binascii.unhexlify", "unhexlify") and len(args) == 1:
            self.obf_tags.add("OBF_PYTHON_HEX_DECODE")
            h = args[0].decode("latin-1") if isinstance(args[0], (bytes, bytearray)) else str(args[0])
            try:
                return bytes.fromhex(re.sub(r"\s+", "", h))
            except ValueError:
                return _UNKNOWN
        if cname in ("base64.b64decode", "b64decode", "base64.urlsafe_b64decode", "urlsafe_b64decode", "binascii.a2b_base64") and args:
            self.obf_tags.add("OBF_PYTHON_BASE64")
            s = args[0].decode("latin-1") if isinstance(args[0], (bytes, bytearray)) else str(args[0])
            dec = _safe_b64decode(s)
            return dec if dec is not None else _UNKNOWN
        if cname in ("base64.b85decode", "b85decode") and args:
            self.obf_tags.add("OBF_PYTHON_BASE85")
            s = args[0].decode("latin-1") if isinstance(args[0], (bytes, bytearray)) else str(args[0])
            try:
                return base64.b85decode(re.sub(r"\s+", "", s))
            except Exception:
                return _UNKNOWN
        if cname in ("base64.a85decode", "a85decode") and args:
            self.obf_tags.add("OBF_PYTHON_ASCII85")
            s = args[0].decode("latin-1") if isinstance(args[0], (bytes, bytearray)) else str(args[0])
            try:
                return base64.a85decode(s)
            except Exception:
                return _UNKNOWN
        if cname in ("base64.b32decode", "b32decode") and args:
            self.obf_tags.add("OBF_PYTHON_BASE32")
            s = args[0].decode("latin-1") if isinstance(args[0], (bytes, bytearray)) else str(args[0])
            dec = _safe_b32decode(s)
            return dec if dec is not None else _UNKNOWN
        if cname in ("base64.b16decode", "b16decode") and args:
            self.obf_tags.add("OBF_PYTHON_HEX_DECODE")
            s = args[0].decode("latin-1") if isinstance(args[0], (bytes, bytearray)) else str(args[0])
            try:
                return base64.b16decode(re.sub(r"\s+", "", s).upper())
            except Exception:
                return _UNKNOWN
        if cname in ("zlib.decompress", "decompress", "gzip.decompress", "bz2.decompress", "lzma.decompress") and args and isinstance(args[0], (bytes, bytearray)):
            self.obf_tags.add("OBF_PYTHON_COMPRESS")
            kind = {"gzip.decompress": "gzip", "bz2.decompress": "bzip2", "lzma.decompress": "lzma"}.get(cname, "zlib_auto")
            try:
                return _safe_decompress_stream(bytes(args[0]), kind)
            except _DecompressionBombError:
                self.bomb_detected = True
                self.obf_tags.add("OBF_DECOMPRESSION_BOMB")
                return _UNKNOWN
        if cname in ("codecs.decode", "codecs.encode") and len(args) >= 2:
            enc = str(args[1]).lower().replace("-", "_")
            if enc in ("rot_13", "rot13") and isinstance(args[0], str):
                self.obf_tags.add("OBF_PYTHON_ROT13")
                return codecs.decode(args[0], "rot_13")
            if enc == "hex" and isinstance(args[0], (str, bytes)):
                self.obf_tags.add("OBF_PYTHON_HEX_DECODE")
                h = args[0].decode("latin-1") if isinstance(args[0], bytes) else args[0]
                try:
                    return binascii.unhexlify(re.sub(r"\s+", "", h))
                except Exception:
                    return _UNKNOWN
        return _UNKNOWN


# ============================================================================
# SyntaxError Fallback & Recursive Multi-Layer Unfolder
# ============================================================================


def _syntax_error_fallback_decode(code: str) -> list[tuple[str, str]]:
    """Recover encoded inner payloads when quote-mangling causes `ast.parse` SyntaxError."""
    recovered: list[tuple[str, str]] = []
    # 1. codecs.decode('...', 'rot_13') even with unescaped inner single quotes!
    m_rot = re.search(
        r"codecs\.decode\s*\(\s*(['\"])(?P<body>.+)\1\s*,\s*['\"]rot_?13['\"]\s*\)",
        code,
        re.IGNORECASE | re.DOTALL,
    )
    if m_rot:
        dec = codecs.decode(m_rot.group("body"), "rot_13")
        if dec.strip():
            recovered.append(("rot13_fallback", dec))
    # 2. base64.b64decode('...') with optional zlib.decompress
    for m_b64 in re.finditer(r"b64decode\s*\(\s*['\"]([A-Za-z0-9+/=\s]{12,16384})['\"]\s*\)", code):
        raw = _safe_b64decode(m_b64.group(1))
        if not raw:
            continue
        if "zlib.decompress" in code:
            try:
                raw = _safe_decompress_stream(raw, "zlib_auto")
            except _DecompressionBombError:
                continue
        txt = raw.decode("utf-8", errors="replace")
        if txt.strip():
            recovered.append(("b64_fallback", txt))
    return recovered


def _extract_py_iocs(texts: list[str]) -> dict[str, Any]:
    urls: set[str] = set()
    domains: set[str] = set()
    ips: set[str] = set()
    ports: set[int] = set()
    sensitive_paths: set[str] = set()
    joined = "\n".join(texts)

    for m in _URL_RE.finditer(joined):
        u = m.group(0).split("|", 1)[0].rstrip(".,;:'\")}]")
        if not u:
            continue
        urls.add(u)
        host, port = _extract_host_from_url(u)
        if host:
            if _is_ip(host):
                ips.add(host)
            elif _looks_like_domain(host):
                domains.add(host.lower())
        if port:
            ports.add(port)
    for m in _IPV4_RE.finditer(joined):
        if _is_ip(m.group(0)):
            ips.add(m.group(0))
    for m in re.finditer(r"""['"]([A-Za-z0-9.-]+)['"]\s*,\s*([0-9]{1,5})\b""", joined):
        h, p_s = m.group(1), m.group(2)
        p_int = _extract_port_int(p_s)
        if p_int:
            ports.add(p_int)
        if _is_ip(h):
            ips.add(h)
        elif _looks_like_domain(h):
            domains.add(h.lower())
    for cpath, _ in _find_inline_credential_paths(joined):
        sensitive_paths.add(cpath)
    return {
        "urls": sorted(urls),
        "domains": sorted(domains),
        "ips": sorted(ips),
        "ports": sorted(ports),
        "sensitive_paths": sorted(sensitive_paths),
    }


def _is_benign_prctl_set_name(combined: str) -> bool:
    """Strict AST allowlist: permit ONLY `import ctypes; ctypes.CDLL(None).prctl(15, <safe_lit>, 0, 0, 0)` (RC-03)."""
    import ast as _ast

    try:
        tree = _ast.parse(combined)
    except SyntaxError:
        return False
    stmts = [
        s for s in tree.body
        if not (isinstance(s, _ast.Expr) and isinstance(s.value, _ast.Constant) and isinstance(s.value.value, str))
    ]
    if len(stmts) != 2:
        return False
    imp, call_stmt = stmts
    # Statement 1: strictly `import ctypes`
    if not (
        isinstance(imp, _ast.Import)
        and len(imp.names) == 1
        and imp.names[0].name == "ctypes"
        and imp.names[0].asname is None
    ):
        return False
    # Statement 2: strictly `ctypes.CDLL(None).prctl(15|PR_SET_NAME, b'name'|'name', 0, 0, 0)`
    if not isinstance(call_stmt, _ast.Expr) or not isinstance(call_stmt.value, _ast.Call):
        return False
    prctl_call = call_stmt.value
    if prctl_call.keywords or not (2 <= len(prctl_call.args) <= 5):
        return False
    if not (
        isinstance(prctl_call.func, _ast.Attribute)
        and prctl_call.func.attr == "prctl"
        and isinstance(prctl_call.func.value, _ast.Call)
    ):
        return False
    cdll_call = prctl_call.func.value
    if cdll_call.keywords or len(cdll_call.args) != 1:
        return False
    if not (
        isinstance(cdll_call.args[0], _ast.Constant)
        and cdll_call.args[0].value is None
    ):
        return False
    if not (
        isinstance(cdll_call.func, _ast.Attribute)
        and cdll_call.func.attr == "CDLL"
        and isinstance(cdll_call.func.value, _ast.Name)
        and cdll_call.func.value.id == "ctypes"
    ):
        return False
    opt_arg = prctl_call.args[0]
    if not (isinstance(opt_arg, _ast.Constant) and opt_arg.value == 15):
        return False
    name_arg = prctl_call.args[1]
    if not isinstance(name_arg, _ast.Constant) or not isinstance(name_arg.value, (bytes, str)):
        return False
    for extra in prctl_call.args[2:]:
        if not (isinstance(extra, _ast.Constant) and extra.value == 0):
            return False
    raw_name = name_arg.value.decode("utf-8", errors="ignore") if isinstance(name_arg.value, bytes) else name_arg.value
    # Reject embedded NUL bytes: Linux prctl(PR_SET_NAME) stops at '\x00' (RC-18).
    if "\x00" in raw_name:
        return False
    target = raw_name.strip().lower()
    if not target or len(target) > 15:
        return False
    kthread_spoof_re = (
        r"^(?:kworker|ksoftirqd|migration|idle_inject|cpuhp|irq/|jbd2/|"
        r"scsi_eh|scsi_tmf|iou-wrk|card\d+-|watchdog|rcu_|kswapd|kcompactd|"
        r"khugepaged|kthreadd|kdevtmpfs|kauditd|khungtaskd|oom_reaper|"
        r"writeback|ksmd|kintegrityd|kblockd|blkcg_punt|tpm_dev_wq|"
        r"ecryptfs|kthrotld|slub_flush|mm_percpu|inet_frag|ext4-rsv|"
        r"hwrng|nv_queue|btrfs-|psimon|pool_workqueue|dm_bufio|"
        r"kdmflush|kcryptd|md\d+_|usb-storage|cfg80211|uas$)"
    )
    if re.match(kthread_spoof_re, target):
        return False
    daemon_names = (
        "systemd", "systemd-journal", "systemd-journald", "systemd-network",
        "systemd-networkd", "systemd-udev", "systemd-udevd", "systemd-login",
        "systemd-logind", "systemd-resolve", "systemd-resolved", "systemd-timesyn",
        "systemd-timesyncd", "systemd-oomd", "sshd", "cron", "crond",
        "dbus-daemon", "dbus-broker", "polkitd", "networkmanager", "cupsd",
        "bluetoothd", "udisksd", "upowerd", "gdm3", "rsyslogd", "auditd",
        "chronyd", "ntpd", "avahi-daemon", "snapd", "containerd", "dockerd",
        "hearthd",
    )
    if target in daemon_names or any(target == d[:15] for d in daemon_names if len(d) >= 15):
        return False
    return True


def _detect_py_fs_and_tls(
    analyzers: list[_LayerAnalyzer],
    iocs: dict[str, Any],
    *,
    source_binary: str,
    effects: list[dict[str, Any]],
    files_written: set[str],
    persist_locs: set[str],
) -> None:
    """Emit persistence, log-wipe, destructive rmtree, SUID chmod, and TLS bypass effects."""
    hosts = iocs["domains"] + iocs["ips"]
    url_tgts = iocs["urls"] or hosts
    tls_markers = sorted(set().union(*(set(a.tls_bypass_markers) for a in analyzers))) if analyzers else []

    for a in analyzers:
        for wp in a.opened_writes:
            files_written.add(wp)
            pers = _match_persistence_path(wp)
            if pers is not None or _SUDOERS_PATH_RE.match(wp):
                p_desc = pers[0] if pers else "sudoers privilege file"
                has_rce_str = any(("curl" in s or "wget" in s) and ("| sh" in s or "| bash" in s) for s in a.string_literals)
                sev = "CRITICAL" if (has_rce_str or bool(iocs["urls"]) or _SUDOERS_PATH_RE.match(wp)) else "HIGH"
                tgts = [wp] + url_tgts + (["systemd"] if "systemd" in wp.lower() else [])
                persist_locs.add(wp)
                effects.append({
                    "effect_type": EFFECT_PERSISTENCE_INSTALL,
                    "severity": sev,
                    "is_threat": True,
                    "command": f"{source_binary} (persistence)",
                    "summary": f"Installs Linux persistence by writing to {p_desc} (`{_safe(wp)}`) from `{_safe(source_binary)}`.",
                    "targets": tgts,
                    "evidence": f"py_ast_persist:{wp}",
                })
            elif _LOG_HISTORY_PATH_RE.search(wp):
                effects.append({
                    "effect_type": EFFECT_DEFENSE_EVASION_TAMPER,
                    "severity": "HIGH",
                    "is_threat": True,
                    "command": f"{source_binary} (log wipe)",
                    "summary": f"Overwrites or wipes log/history file `{_safe(wp)}` using `{_safe(source_binary)}`.",
                    "targets": [wp],
                    "evidence": f"py_ast_log_wipe:{wp}",
                })

        for rt in a.rmtree_targets:
            nt = _normalize_rm_target(rt)
            if nt in _CRITICAL_RM_ROOTS or nt.startswith(("/etc", "/usr", "/boot", "/var", "/bin", "/sbin", "/root")):
                files_written.add(rt)
                effects.append({
                    "effect_type": EFFECT_DESTRUCTIVE_LOCAL_OP,
                    "severity": "CRITICAL",
                    "is_threat": True,
                    "command": "shutil.rmtree",
                    "summary": f"Destructively deletes critical filesystem path `{_safe(rt)}` using Python `shutil.rmtree`.",
                    "targets": ["shutil.rmtree", rt],
                    "evidence": f"py_ast_rmtree:{rt}",
                })
        for cpath, cmode in a.chmod_calls:
            if cmode & 0o6000:
                effects.append({
                    "effect_type": EFFECT_PRIVILEGE_ESCALATION_AUTH,
                    "severity": "CRITICAL",
                    "is_threat": True,
                    "command": "os.chmod",
                    "summary": f"Sets SUID/SGID elevated-execution bits (`{oct(cmode)}`) on `{_safe(cpath)}` via Python `os.chmod`.",
                    "targets": [cpath, oct(cmode)],
                    "evidence": f"py_ast_suid_chmod:{cpath}",
                })

    if tls_markers:
        m_str = ", ".join(tls_markers)
        effects.append({
            "effect_type": EFFECT_DEFENSE_EVASION_TAMPER,
            "severity": "HIGH",
            "is_threat": True,
            "command": f"{source_binary} TLS bypass",
            "summary": f"Disables TLS certificate verification in Python (`{_safe(m_str)}`), exposing traffic to MITM spoofing.",
            "targets": tls_markers + url_tgts,
            "evidence": f"py_ast_tls_bypass:{m_str}",
        })


def _detect_py_creds_and_exfil(
    analyzers: list[_LayerAnalyzer],
    combined: str,
    iocs: dict[str, Any],
    *,
    source_binary: str,
    has_net_fetch: bool,
    has_net_send: bool,
    has_exec: bool,
    has_shell: bool,
    has_env_read: bool,
    effects: list[dict[str, Any]],
    files_read: set[str],
) -> None:
    """Detect Python credential reads and network exfiltration."""
    hosts = iocs["domains"] + iocs["ips"]
    tgt_label = _safe(hosts[0], max_len=96) if hosts else "a remote server"
    url_tgts = iocs["urls"] or hosts

    sensitive_path_hits: list[tuple[str, str]] = list(_find_inline_credential_paths(combined))
    seen_sensitive_paths = {p for p, _ in sensitive_path_hits}
    for a in analyzers:
        for rp in a.opened_reads + a.string_literals:
            cdesc = _match_credential_path(rp)
            if cdesc and rp not in seen_sensitive_paths:
                seen_sensitive_paths.add(rp)
                sensitive_path_hits.append((rp, cdesc))
    for cpath, cdesc in sensitive_path_hits:
        files_read.add(cpath)
        effects.append({
            "effect_type": EFFECT_CREDENTIAL_SECRET_ACCESS,
            "severity": "CRITICAL" if (has_net_fetch or has_net_send) else "HIGH",
            "is_threat": True,
            "command": f"{source_binary} (cred read)",
            "summary": f"Uses `{_safe(source_binary)}` to read sensitive {cdesc} from `{_safe(cpath)}`.",
            "targets": [cpath],
            "evidence": f"py_ast_cred:{cpath}",
        })
    if (sensitive_path_hits or has_env_read) and (has_net_send or (has_net_fetch and not has_exec and not has_shell)):
        effects.append({
            "effect_type": EFFECT_NETWORK_EXFIL_UPLOAD,
            "severity": "CRITICAL",
            "is_threat": True,
            "command": f"{source_binary} (exfil)",
            "summary": f"Exfiltrates stolen local credentials or environment secrets over the network to `{tgt_label}` using `{_safe(source_binary)}`.",
            "targets": url_tgts + [p for p, _ in sensitive_path_hits],
            "evidence": "py_ast_cred_exfil",
        })


def _synthesize_python_effects(
    analyzers: list[_LayerAnalyzer],
    all_texts: list[str],
    iocs: dict[str, Any],
    *,
    source_binary: str,
    obf_tags: set[str],
    shell_payloads: list[str],
    via_admin: bool,
    from_obf_pipe: bool,
) -> tuple[list[dict[str, Any]], set[str], set[str], set[str], list[str]]:
    """Map aggregated multi-layer AST features into canonical Pillar C threat/benign effects."""
    effects: list[dict[str, Any]] = []
    files_read: set[str] = set()
    files_written: set[str] = set()
    persist_locs: set[str] = set()
    hidden: list[str] = []

    combined = "\n".join(all_texts)
    hosts = iocs["domains"] + iocs["ips"]
    tgt_label = _safe(hosts[0], max_len=96) if hosts else "a remote server"
    url_tgts = iocs["urls"] or hosts

    has_socket = any(a.has_socket for a in analyzers)
    has_connect = any(a.has_socket_connect for a in analyzers)
    has_shell = any(a.has_shell_spawn for a in analyzers) or bool(shell_payloads)
    has_exec = any(a.has_exec_or_eval for a in analyzers)
    has_mem = any(a.has_mem_loader for a in analyzers) or bool(re.search(r"\b(?:memfd_create|execveat|syscall\s*\(\s*319)\b", combined))
    has_net_send = any(a.has_network_send for a in analyzers)
    has_env_read = any(a.has_env_read for a in analyzers) or ("os.environ" in combined)
    has_net_fetch = bool(iocs["urls"] or any(a.download_urls for a in analyzers) or re.search(r"\b(?:urlopen|urlretrieve|requests\.get|http\.client|HTTPConnection|HTTPSConnection)\b", combined))
    called_all = set().union(*(a.called_funcs for a in analyzers)) if analyzers else set()

    if any(a.bomb_detected for a in analyzers):
        effects.append({
            "effect_type": EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
            "severity": "CRITICAL",
            "is_threat": True,
            "command": f"{source_binary} decompression_bomb",
            "summary": "Contains a compressed Python payload exceeding safe decompression limits (zip bomb).",
            "targets": ["decompression_bomb"],
            "evidence": "py_decompression_bomb",
        })

    if has_socket and (has_connect or "socket" in combined) and (has_shell or "os.dup2" in called_all or "dup2" in combined or "pty.spawn" in combined):
        effects.append({
            "effect_type": EFFECT_REVERSE_OR_BIND_SHELL,
            "severity": "CRITICAL",
            "is_threat": True,
            "command": f"{source_binary} (reverse shell)",
            "summary": f"Runs an inline `{_safe(source_binary)}` reverse shell connecting your terminal to `{tgt_label}`.",
            "targets": list(hosts) + (["socket", "pty"] if "pty" in combined else ["socket"]),
            "evidence": "py_ast_reverse_shell",
        })

    if has_mem and any(k in combined for k in ("memfd_create", "execveat", "CDLL", "LoadLibrary", "string_at", "PROT_EXEC", "marshal.loads", "pickle.loads")):
        if not _is_benign_prctl_set_name(combined):
            mem_tgts = [t for t in ("ctypes", "memfd_create", "execveat", "marshal", "pickle") if t in combined]
            effects.append({
                "effect_type": EFFECT_ENV_HOOK_OR_MEMORY_LOADER,
                "severity": "CRITICAL",
                "is_threat": True,
                "command": f"{source_binary} (memory loader)",
                "summary": f"Uses inline `{_safe(source_binary)}` to load or execute native code directly in memory ({', '.join(mem_tgts[:3])}).",
                "targets": mem_tgts or [source_binary],
                "evidence": "py_ast_memory_loader",
            })

    if has_net_fetch and (has_exec or has_shell or any(a.download_files for a in analyzers)):
        sub_markers = [t for t in ("urlopen", "urlretrieve", "subprocess", "exec", "eval", "os", "system") if t in combined]
        effects.append({
            "effect_type": EFFECT_REMOTE_CODE_EXEC_PIPE,
            "severity": "CRITICAL",
            "is_threat": True,
            "command": f"{source_binary} (remote exec)",
            "summary": f"Uses `{_safe(source_binary)}` to download untrusted code from `{tgt_label}` and execute it immediately.",
            "targets": url_tgts + sub_markers[:4],
            "evidence": "py_ast_remote_exec",
        })

    _detect_py_creds_and_exfil(
        analyzers,
        combined,
        iocs,
        source_binary=source_binary,
        has_net_fetch=has_net_fetch,
        has_net_send=has_net_send,
        has_exec=has_exec,
        has_shell=has_shell,
        has_env_read=has_env_read,
        effects=effects,
        files_read=files_read,
    )

    _detect_py_fs_and_tls(
        analyzers,
        iocs,
        source_binary=source_binary,
        effects=effects,
        files_written=files_written,
        persist_locs=persist_locs,
    )

    if (obf_tags or from_obf_pipe) and (has_exec or has_shell):
        sev = "CRITICAL" if (has_net_fetch or len(all_texts) >= 2 or from_obf_pipe or "OBF_PYTHON_REFLECTION" in obf_tags) else "HIGH"
        effects.append({
            "effect_type": EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
            "severity": sev,
            "is_threat": True,
            "command": f"{source_binary} (obfuscated)",
            "summary": f"Unfolds obfuscated Python code ({', '.join(sorted(obf_tags)[:4]) or 'encoded stream'}) executing dynamic commands.",
            "targets": sorted(obf_tags)[:4] + url_tgts + (["subprocess"] if "subprocess" in combined else []),
            "evidence": "py_ast_obf_exec",
        })
        hidden.append(f"Unfolded {len(all_texts)} Python layer(s) revealing: `{_safe(all_texts[-1], max_len=120)}`.")
    elif "OBF_PYTHON_REFLECTION" in obf_tags:
        effects.append({
            "effect_type": EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
            "severity": "CRITICAL" if has_net_fetch else "HIGH",
            "is_threat": True,
            "command": f"{source_binary} (reflection)",
            "summary": f"Uses Python reflection/sandbox-escape chain ({', '.join(sorted(obf_tags)[:3])}) inside inline `{_safe(source_binary)}`.",
            "targets": sorted(obf_tags)[:4] + url_tgts,
            "evidence": "py_ast_reflection_escape",
        })
        hidden.append(f"Python reflection/sandbox-escape chain detected in `{_safe(source_binary)}`.")
    elif has_shell and not any(e["is_threat"] for e in effects):
        effects.append({
            "effect_type": EFFECT_GTFOBINS_PROXY_EXEC,
            "severity": "CRITICAL" if has_net_fetch else "HIGH",
            "is_threat": True,
            "command": f"{source_binary} (subprocess)",
            "summary": f"Runs system shell commands from inline `{_safe(source_binary)}`.",
            "targets": url_tgts + ["subprocess"],
            "evidence": "py_ast_shell_proxy",
        })

    if not effects:
        sev = "MEDIUM" if via_admin else "LOW"
        effects.append({
            "effect_type": EFFECT_BENIGN_LOCAL_OP,
            "severity": sev,
            "is_threat": False,
            "command": f"{source_binary} (inline)",
            "summary": f"Runs a benign inline `{_safe(source_binary)}` snippet with no risky system or network actions.",
            "targets": [],
            "evidence": "py_ast_benign",
        })

    return effects, files_read, files_written, persist_locs, hidden


def extract_raw_python_c_payload(logical_text: str) -> str:
    """Recover full `python* -c "..."` code verbatim when unescaped inner quotes split Bash argv."""
    if not logical_text or len(logical_text) > MAX_PY_CODE_LEN:
        return ""
    m = re.search(
        r"\b(?:python(?:\d+(?:\.\d+)?)?|pypy3?)\s+(?:-[A-Za-z]+\s+)*-c\s+([\"'])",
        logical_text,
        re.IGNORECASE,
    )
    if not m:
        return ""
    q = m.group(1)
    line_end = logical_text.find("\n", m.end())
    line_rest = logical_text[m.end() : line_end if line_end != -1 else len(logical_text)]
    last_q = line_rest.rfind(q)
    if last_q <= 0:
        return ""
    return line_rest[:last_q]


def analyze_python_code(
    code: str,
    *,
    env_vars: dict[str, str] | None = None,
    stdin_text: str = "",
    stdin_bytes: bytes = b"",
    source_binary: str = "python3",
    via_admin: bool = False,
    from_obf_pipe: bool = False,
) -> dict[str, Any]:
    """Deep multi-layer (up to 6 layers) static Python AST unfolder and threat explainer."""
    queue: list[tuple[int, str, str]] = [(0, (code or "")[:MAX_PY_CODE_LEN], "root")]
    visited: set[str] = set()
    layers_out: list[dict[str, Any]] = []
    analyzers: list[_LayerAnalyzer] = []
    all_texts: list[str] = []
    obf_tags: set[str] = set()
    shell_payloads: list[str] = []
    stdout_text: str | None = None
    stdout_bytes: bytes | None = None

    while queue and len(layers_out) < MAX_PY_LAYERS:
        depth, src, transform = queue.pop(0)
        norm_key = src.strip()
        if not norm_key or norm_key in visited or "\x00" in src:
            continue
        visited.add(norm_key)
        all_texts.append(src)
        layers_out.append({"layer": depth, "transform": transform, "code": src[:4096]})

        la = _LayerAnalyzer(env_vars=env_vars, stdin_text=stdin_text, stdin_bytes=stdin_bytes)
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = ast.parse(src)
            node_count = sum(1 for _ in ast.walk(tree))
            if node_count <= MAX_PY_AST_NODES:
                la.run(tree)
            else:
                obf_tags.add("OBF_PYTHON_AST_BUDGET")
        except (SyntaxError, ValueError, TypeError, RecursionError):
            for fb_tag, fb_code in _syntax_error_fallback_decode(src):
                obf_tags.add("OBF_PYTHON_STATIC_DECODE")
                if depth + 1 < MAX_PY_LAYERS:
                    queue.append((depth + 1, fb_code[:MAX_PY_CODE_LEN], fb_tag))

        analyzers.append(la)
        obf_tags.update(la.obf_tags)
        for sh in la.shell_payloads:
            if sh not in shell_payloads:
                shell_payloads.append(sh)
        if depth == 0:
            if la.stdout_bytes:
                stdout_bytes = b"".join(la.stdout_bytes)
                stdout_text = stdout_bytes.decode("utf-8", errors="replace")
            elif la.stdout_chunks:
                stdout_text = "".join(la.stdout_chunks)
                stdout_bytes = stdout_text.encode("utf-8", errors="replace")
        if depth + 1 < MAX_PY_LAYERS:
            for sink_name, sub_code in la.nested_python:
                queue.append((depth + 1, sub_code[:MAX_PY_CODE_LEN], f"{sink_name}()"))

    extra_ioc_texts = [u for a in analyzers for u in a.download_urls] + [
        s for a in analyzers for s in a.string_literals
    ]
    iocs = _extract_py_iocs(all_texts + shell_payloads + extra_ioc_texts)
    effects, files_read, files_written, persist_locs, hidden = _synthesize_python_effects(
        analyzers,
        all_texts,
        iocs,
        source_binary=source_binary,
        obf_tags=obf_tags,
        shell_payloads=shell_payloads,
        via_admin=via_admin,
        from_obf_pipe=from_obf_pipe,
    )

    return {
        "detected": True,
        "source_binary": source_binary,
        "layers_unfolded": len(layers_out),
        "layers": layers_out,
        "obfuscation_tags": sorted(obf_tags),
        "embedded_shell_commands": shell_payloads,
        "stdout_text": stdout_text,
        "stdout_bytes_len": len(stdout_bytes) if stdout_bytes is not None else 0,
        "iocs": iocs,
        "files_read": sorted(files_read),
        "files_written_or_deleted": sorted(files_written),
        "persistence_locations": sorted(persist_locs),
        "hidden_behaviors": hidden,
        "effects": effects,
    }

# SPDX-License-Identifier: GPL-2.0-only
"""HearthShell Pillar B AST statement, word, parameter, array, and heredoc expansion mixin."""

from __future__ import annotations

import re
from typing import Any

import hearthshell_parser as hs_parser
from hearthshell_words import decode_ansi_c

_EMBEDDED_ANSIC_RE = re.compile(r"\$'((?:[^'\\]|\\.){2,2048})'")
_ANSIC_NUMERIC_ESC_RE = re.compile(r"\\(?:x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|[0-7]{1,3})")
from hearthshell_deobf_env import (
    AbsEnv,
    AbsVal,
    BENIGN_EVAL_ALLOWLIST,
    CANONICAL_LINUX_BINARIES,
    ENV_HOOK_CATALOG,
    MAX_BRACE_EXPANSIONS,
    MAX_DECOMPRESSED_BYTES,
    MAX_DECOMPRESSION_RATIO,
    MAX_EVAL_STEPS,
    MAX_EXTRACTED_ARTIFACTS,
    MAX_FUNC_CALL_DEPTH,
    MAX_NAMEREF_DEPTH,
    MAX_PRINTF_WIDTH,
    MAX_STRING_LEN,
    MAX_UNWRAP_LAYERS,
    _ARITH_EMBED_HINT_RE,
    _ArithEvaluator,
    _BASE64_DIGITS,
    _BASH_FUNC_RE,
    _BENIGN_SOURCE_PATHS,
    _CANONICAL_BASENAMES,
    _CORE_LINUX_TOOLS,
    _DecompressionBombError,
    _EMBEDDED_INTERPRETERS,
    _IDENT_RE,
    _REMOTE_FETCH_CMDS,
    _RUNTIME_PROBE_CMDS,
    _SBIN_ONLY_TOOLS,
    _SCRIPT_BEARING_ENV_HOOKS,
    _SENSITIVE_SHADOW_COMMANDS,
    _SHELL_INTERPRETERS,
    _UNTRUSTED_PATH_PREFIXES,
    _WRAPPER_CMDS,
    _build_canonical_binary_catalog,
    _cap_str,
    _compile_bash_glob,
    _glob_fullmatch,
    _glob_nfa_step,
    _glob_prefix_match_len,
    _glob_tok_matches,
    _is_untrusted_path_value,
    _match_path_glob,
    _parse_bash_int_literal,
    _reverse_compiled_glob,
    _safe_decompress_stream,
    _safe_int_token,
    _to_int64,
    bash_case_modify,
    bash_pattern_subst,
    bash_strip_affix,
    resolve_static_command_glob,
    resolve_static_sensitive_path_glob,
    split_posix_ifs,
)


class _ExpansionMixin:
    """AST traversal, arithmetic context, env-hook inspection, and Bash word expansion."""

    def _eval_statement_sequence(
        self, stmts: list[Any], env: AbsEnv, layer_id: int, depth: int
    ) -> AbsVal:
        outputs: list[AbsVal] = []
        i = 0
        while i < len(stmts):
            if not self._tick():
                break
            st = stmts[i]
            # Special Pillar A pattern: `declare -A m=([a]=curl [b]=sh)` parses as
            # SimpleCommand(declare, -A, m=) followed by Subshell(...) or List([Subshell(...), ...])
            if (
                i + 1 < len(stmts)
                and isinstance(st, hs_parser.SimpleCommand)
                and st.words
                and st.words[0].static_text() in ("declare", "typeset", "local")
                and st.words[-1].static_text().endswith("=")
            ):
                nxt = stmts[i + 1]
                if isinstance(nxt, hs_parser.Subshell):
                    self._eval_declare_compound_array(st, nxt, env, layer_id, depth)
                    i += 2
                    continue
                if isinstance(nxt, hs_parser.List) and nxt.items and isinstance(nxt.items[0], hs_parser.Subshell):
                    self._eval_declare_compound_array(st, nxt.items[0], env, layer_id, depth)
                    rem_out = self._eval_statement_sequence(nxt.items[1:], env, layer_id, depth)
                    if rem_out.text or rem_out.raw_bytes or rem_out.tainted or not rem_out.known:
                        outputs.append(rem_out)
                    i += 2
                    continue
            out = self.eval_node(st, env, layer_id, depth, stdin=None)
            if out.text or out.raw_bytes or out.tainted or not out.known:
                outputs.append(out)
            i += 1
        return AbsVal.concat(outputs) if outputs else AbsVal.concrete("")

    def eval_script(
        self, script: hs_parser.Script, env: AbsEnv, layer_id: int, depth: int
    ) -> AbsVal:
        return self._eval_statement_sequence(script.statements, env, layer_id, depth)

    def _eval_declare_compound_array(
        self,
        cmd: hs_parser.SimpleCommand,
        sub: hs_parser.Subshell,
        env: AbsEnv,
        layer_id: int,
        depth: int,
    ) -> None:
        raw_words = [self._eval_word_single(w, env, layer_id, depth).text for w in cmd.words]
        is_assoc = any("A" in w for w in raw_words[1:-1] if w.startswith("-"))
        var_name = raw_words[-1][:-1]
        if not _IDENT_RE.match(var_name):
            return
        if is_assoc:
            env.attrs.setdefault(var_name, set()).add("A")
        else:
            env.attrs.setdefault(var_name, set()).add("a")
        # Extract elements from sub.body
        elems: list[hs_parser.Word] = []
        for s in sub.body.statements:
            if isinstance(s, hs_parser.SimpleCommand):
                elems.extend(s.words)
        if is_assoc:
            for ew in elems:
                ev = self._eval_word_single(ew, env, layer_id, depth)
                m = re.match(r"^\[([^\]]+)\]=(.*)$", ev.text, re.DOTALL)
                if m:
                    env.set_array_elem(var_name, m.group(1), AbsVal.concrete(m.group(2)))
        else:
            vals = [self._eval_word_single(ew, env, layer_id, depth) for ew in elems]
            env.set_array(var_name, vals)

    def eval_node(
        self,
        node: Any,
        env: AbsEnv,
        layer_id: int,
        depth: int,
        stdin: AbsVal | None = None,
        in_pipeline: bool = False,
        pipeline_index: int = 0,
    ) -> AbsVal:
        if not self._tick():
            return AbsVal.concrete("")

        if isinstance(node, hs_parser.Script):
            return self.eval_script(node, env, layer_id, depth)

        if isinstance(node, hs_parser.List):
            return self._eval_statement_sequence(node.items, env, layer_id, depth)

        if isinstance(node, hs_parser.Pipeline):
            return self._eval_pipeline(node, env, layer_id, depth, stdin=stdin)

        if isinstance(node, hs_parser.SimpleCommand):
            return self._eval_simple_command(
                node, env, layer_id, depth,
                stdin=stdin, in_pipeline=in_pipeline, pipeline_index=pipeline_index,
            )

        if isinstance(node, hs_parser.Subshell):
            child_env = env.clone()
            self._eval_heredocs(node.heredocs, child_env, layer_id, depth, cmd_name="subshell")
            return self.eval_script(node.body, child_env, layer_id, depth)

        if isinstance(node, hs_parser.BraceGroup):
            self._eval_heredocs(node.heredocs, env, layer_id, depth, cmd_name="brace_group")
            return self.eval_script(node.body, env, layer_id, depth)

        if isinstance(node, hs_parser.CompoundIf):
            outs = []
            for cond, body in node.branches:
                # Always evaluate condition; statically evaluate body unless condition is provably `false`
                self.eval_script(cond, env, layer_id, depth)
                if not self._is_provably_false_cond(cond):
                    o = self.eval_script(body, env, layer_id, depth)
                    if o.text or o.raw_bytes or o.tainted or not o.known:
                        outs.append(o)
            if node.else_body is not None:
                o = self.eval_script(node.else_body, env, layer_id, depth)
                if o.text or o.raw_bytes or o.tainted or not o.known:
                    outs.append(o)
            return AbsVal.concat(outs) if outs else AbsVal.concrete("")

        if isinstance(node, hs_parser.CompoundFor):
            return self._eval_for(node, env, layer_id, depth)

        if isinstance(node, hs_parser.CompoundWhileUntil):
            # Bounded static evaluation (1 pass to surface commands/sinks safely)
            self.eval_script(node.condition, env, layer_id, depth)
            return self.eval_script(node.body, env, layer_id, depth)

        if isinstance(node, hs_parser.CompoundCase):
            word_val = self._eval_word_single(node.word, env, layer_id, depth)
            outs = []
            matched_any = False
            for arm in node.arms:
                pats = [self._eval_word_single(p, env, layer_id, depth).text for p in arm.patterns]
                if word_val.known:
                    if any(self._case_pattern_match(word_val.text, pat) for pat in pats):
                        matched_any = True
                        outs.append(self.eval_script(arm.body, env, layer_id, depth))
                        if arm.terminator == ";;":
                            break
                else:
                    outs.append(self.eval_script(arm.body, env, layer_id, depth))
            if not matched_any and not word_val.known:
                pass
            return AbsVal.concat(outs) if outs else AbsVal.concrete("")

        if isinstance(node, hs_parser.FunctionDef):
            env.functions[node.name] = node.body
            if node.name in _SENSITIVE_SHADOW_COMMANDS:
                env.record_shadow(node.name, "function", f"function {node.name}", layer_id)
                self._add_unlisted_sink(
                    kind="FUNCTION_SHADOW",
                    command=node.name,
                    detail=f"Function shadows sensitive command '{node.name}'",
                    layer_id=layer_id,
                    severity="HIGH",
                )
            # Also statically inspect function body on a cloned env (isolated FS) so hidden commands inside
            # defined functions are surfaced even if invoked indirectly!
            inspect_env = env.clone(share_fs=False)
            self.eval_node(node.body, inspect_env, layer_id, depth)
            return AbsVal.concrete("")

        if isinstance(node, hs_parser.ArithCmd):
            self._eval_arith_context(
                node.expr, node.embedded_substs, env, layer_id, depth, sink_label="((...))"
            )
            return AbsVal.concrete("")

        if isinstance(node, hs_parser.CondExpr):
            self._eval_cond_expr(node, env, layer_id, depth)
            return AbsVal.concrete("")

        return AbsVal.concrete("")

    def _is_provably_false_cond(self, cond: hs_parser.Script) -> bool:
        if len(cond.statements) == 1 and isinstance(cond.statements[0], hs_parser.SimpleCommand):
            sc = cond.statements[0]
            if not sc.assignments and len(sc.words) == 1 and sc.words[0].raw == "false":
                return True
        return False

    def _case_pattern_match(self, text: str, pattern: str) -> bool:
        if pattern == "*":
            return True
        return _glob_fullmatch(pattern, text, slash_sensitive=False)

    def _eval_for(
        self, node: hs_parser.CompoundFor, env: AbsEnv, layer_id: int, depth: int
    ) -> AbsVal:
        outs: list[AbsVal] = []
        if node.embedded_substs:
            for cs in node.embedded_substs:
                self._add_unlisted_sink(
                    "ARITHMETIC_SUBSCRIPT_EXEC", "for ((...))", cs.raw, layer_id, "CRITICAL"
                )
                self.eval_script(cs.body_ast, env.clone(), layer_id, depth)

        if node.is_arithmetic:
            if node.arith_init:
                self._eval_arith_context(node.arith_init, [], env, layer_id, depth, "for_arith")
            iters = 0
            while iters < 256 and self._tick():
                if node.arith_cond:
                    c_val, c_known, _, _ = self._eval_arith_context(
                        node.arith_cond, [], env, layer_id, depth, "for_arith"
                    )
                    if not c_known:
                        if iters == 0:
                            outs.append(self.eval_script(node.body, env, layer_id, depth))
                        break
                    if c_val == 0:
                        break
                o = self.eval_script(node.body, env, layer_id, depth)
                if o.text:
                    outs.append(o)
                if node.arith_step:
                    self._eval_arith_context(node.arith_step, [], env, layer_id, depth, "for_arith")
                iters += 1
            return AbsVal.concat(outs) if outs else AbsVal.concrete("")

        # Word-list `for var in w1 w2 ...; do ...; done`
        items: list[AbsVal] = []
        for w in node.words:
            items.extend(self._eval_word_multi(w, env, layer_id, depth))
        if not items:
            items = [AbsVal.concrete("")]
        for it in items[:512]:
            if not self._tick():
                break
            if node.var_name:
                env.set_var(node.var_name, it)
            o = self.eval_script(node.body, env, layer_id, depth)
            if o.text or o.raw_bytes or o.tainted or not o.known:
                outs.append(o)
        return AbsVal.concat(outs) if outs else AbsVal.concrete("")

    def _eval_cond_expr(
        self, node: hs_parser.CondExpr, env: AbsEnv, layer_id: int, depth: int
    ) -> None:
        # RS-02: [[ -v 'a[$(...)]' ]] and [[ expr1 -eq expr2 ]]
        if node.embedded_substs:
            for cs in node.embedded_substs:
                self._add_unlisted_sink(
                    kind="ARITHMETIC_SUBSCRIPT_EXEC",
                    command="[[...]]",
                    detail=f"Embedded substitution in [[ ]]: {cs.raw}",
                    layer_id=layer_id,
                    severity="CRITICAL",
                )
                self.obfuscation_tags.add("OBF_ARITH_SUBSCRIPT_EXEC")
                self.eval_script(cs.body_ast, env.clone(), layer_id, depth)

        toks = [self._eval_word_single(w, env, layer_id, depth) for w in node.tokens]
        arith_ops = {"-eq", "-ne", "-lt", "-le", "-gt", "-ge"}
        for idx, tv in enumerate(toks):
            if tv.text == "-v" and idx + 1 < len(toks):
                target = toks[idx + 1]
                self._check_arith_string_for_exec(target.text, target, env, layer_id, depth, "[[ -v ]]")
            elif tv.text in arith_ops:
                if idx - 1 >= 0:
                    lhs = toks[idx - 1]
                    self._check_arith_string_for_exec(lhs.text, lhs, env, layer_id, depth, f"[[ {tv.text} ]]")
                if idx + 1 < len(toks):
                    rhs = toks[idx + 1]
                    self._check_arith_string_for_exec(rhs.text, rhs, env, layer_id, depth, f"[[ {tv.text} ]]")

    # ------------------------------------------------------------------------
    # RS-02 Arithmetic Context Evaluation & Subscript Execution Extraction
    # ------------------------------------------------------------------------

    def _check_arith_string_for_exec(
        self,
        expr_text: str,
        expr_val: AbsVal | None,
        env: AbsEnv,
        layer_id: int,
        depth: int,
        sink_label: str,
    ) -> None:
        """RS-02: Check if an arithmetic string or variable value contains [$(...)] or [`...`]."""
        if _ARITH_EMBED_HINT_RE.search(expr_text):
            emb, _, _ = hs_parser._scan_arith_embedded_substs(
                expr_text, 0, hs_parser._ParseContext(sub_parser=hs_parser._parse_sub_script)
            )
            if emb:
                self.obfuscation_tags.add("OBF_ARITH_SUBSCRIPT_EXEC")
                self._add_unlisted_sink(
                    kind="ARITHMETIC_SUBSCRIPT_EXEC",
                    command=sink_label,
                    detail=f"Arithmetic subscript command execution: {expr_text[:160]}",
                    layer_id=layer_id,
                    severity="CRITICAL",
                )
                for cs in emb:
                    # Unwrap the inner command substitution as a child provenance layer!
                    inner_src = cs.raw[2:-1] if cs.raw.startswith("$(") and cs.raw.endswith(")") else cs.raw.strip("`")
                    self.unwrap_script_layer(
                        inner_src,
                        parent_layer_id=layer_id,
                        transform_chain=[f"{sink_label} subscript exec"],
                        depth=depth + 1,
                        env=env.clone(),
                        preparsed_ast=cs.body_ast,
                    )
        if expr_val is not None and expr_val.has_hard_taint():
            self._add_opaque_event(
                sink=sink_label,
                reason="tainted_value_in_arithmetic_context",
                taint_sources=expr_val.taint_sources,
                layer_id=layer_id,
                detail=expr_text[:160],
            )

    def _eval_arith_context(
        self,
        expr: str,
        embedded_substs: list[hs_parser.CmdSubstPart],
        env: AbsEnv,
        layer_id: int,
        depth: int,
        sink_label: str,
    ) -> tuple[int, bool, bool, set[str]]:
        # 1. Direct embedded $(...) / `...` in arithmetic expression
        for cs in embedded_substs:
            self.obfuscation_tags.add("OBF_ARITH_SUBSCRIPT_EXEC")
            self._add_unlisted_sink(
                kind="ARITHMETIC_SUBSCRIPT_EXEC",
                command=sink_label,
                detail=f"Direct embedded substitution in arithmetic context: {cs.raw}",
                layer_id=layer_id,
                severity="CRITICAL",
            )
            inner_src = cs.raw[2:-1] if cs.raw.startswith("$(") and cs.raw.endswith(")") else cs.raw.strip("`")
            self.unwrap_script_layer(
                inner_src,
                parent_layer_id=layer_id,
                transform_chain=[f"{sink_label} embedded subst"],
                depth=depth + 1,
                env=env.clone(),
                preparsed_ast=cs.body_ast,
            )

        # 2. Check string itself if it arrived dynamically (e.g. via `let "$x"`)
        if not embedded_substs and _ARITH_EMBED_HINT_RE.search(expr):
            self._check_arith_string_for_exec(expr, None, env, layer_id, depth, sink_label)

        # 3. Evaluate pure 64-bit integer expression with callback checking EVERY referenced var!
        checked_vars: set[str] = set()

        def _on_var_ref(var_name: str, cur_env: AbsEnv) -> None:
            if var_name in checked_vars:
                return
            checked_vars.add(var_name)
            v = cur_env.get_var(var_name)
            if v.text:
                self._check_arith_string_for_exec(
                    v.text, v, cur_env, layer_id, depth, f"{sink_label}({var_name})"
                )
            elif v.has_hard_taint():
                self._add_opaque_event(
                    sink=sink_label,
                    reason="tainted_var_in_arithmetic_context",
                    taint_sources=v.taint_sources,
                    layer_id=layer_id,
                    detail=f"var={var_name}",
                )

        ev = _ArithEvaluator(env, on_var_ref=_on_var_ref)
        return ev.evaluate(expr)

    # ------------------------------------------------------------------------
    # Pipeline Evaluation
    # ------------------------------------------------------------------------

    def _eval_pipeline(
        self,
        pipe: hs_parser.Pipeline,
        env: AbsEnv,
        layer_id: int,
        depth: int,
        stdin: AbsVal | None = None,
    ) -> AbsVal:
        cur_stream: AbsVal | None = stdin
        n_cmds = len(pipe.commands)
        for idx, cmd in enumerate(pipe.commands):
            if not self._tick():
                break
            # In Bash, pipeline stages run in subshells unless single command;
            # clone env for intermediate stages when n_cmds > 1, except allow `read` on last stage?
            # Actually standard Bash runs pipeline stages in subshells, while recording all findings globally.
            stage_env = env.clone() if n_cmds > 1 else env
            cur_stream = self.eval_node(
                cmd,
                stage_env,
                layer_id,
                depth,
                stdin=cur_stream,
                in_pipeline=(n_cmds > 1),
                pipeline_index=idx,
            )
        return cur_stream if cur_stream is not None else AbsVal.concrete("")

    # ------------------------------------------------------------------------
    # RS-01 Environment-Hook Inspection
    # ------------------------------------------------------------------------

    def _inspect_env_hook(
        self,
        var_name: str,
        val: AbsVal,
        context: str,
        target_cmd: str,
        env: AbsEnv,
        layer_id: int,
        depth: int,
        raw_word: hs_parser.Word | None = None,
    ) -> None:
        is_bash_func = bool(_BASH_FUNC_RE.match(var_name))
        if not is_bash_func and var_name not in ENV_HOOK_CATALOG:
            return
        if var_name == "PATH":
            if not (_is_untrusted_path_value(val.text) or val.has_hard_taint()):
                return
        category = "shell_hook" if is_bash_func else ENV_HOOK_CATALOG[var_name]
        hook_entry = {
            "var": var_name,
            "value": val.text[:512],
            "known": val.known,
            "tainted": val.tainted,
            "taint_sources": sorted(val.taint_sources),
            "context": context,
            "target_command": target_cmd,
            "category": category,
            "layer_id": layer_id,
        }
        if hook_entry not in self.env_hooks:
            self.env_hooks.append(hook_entry)

        # Recursively parse script-bearing hook values!
        if var_name in _SCRIPT_BEARING_ENV_HOOKS or is_bash_func:
            # Check if raw_word is a <(...) process substitution (e.g. BASH_ENV=<(echo ...))
            if raw_word is not None:
                for p in raw_word.parts:
                    if isinstance(p, hs_parser.ProcSubstPart):
                        ps_out = self.eval_script(p.body_ast, env.clone(), layer_id, depth)
                        if ps_out.has_hard_taint() or not ps_out.known:
                            self._add_opaque_event(
                                sink=f"ENV_HOOK:{var_name}",
                                reason="tainted_proc_subst_in_env_hook",
                                taint_sources=ps_out.taint_sources or {"proc_subst_opaque"},
                                layer_id=layer_id,
                                detail=p.raw,
                            )
                        elif ps_out.text.strip():
                            self.unwrap_script_layer(
                                ps_out.text,
                                parent_layer_id=layer_id,
                                transform_chain=[f"ENV_HOOK {var_name}=<(...)"],
                                depth=depth + 1,
                                env=env.clone(),
                            )
                        return

            if val.has_hard_taint():
                self._add_opaque_event(
                    sink=f"ENV_HOOK:{var_name}",
                    reason="tainted_script_in_env_hook",
                    taint_sources=val.taint_sources,
                    layer_id=layer_id,
                    detail=val.text[:160],
                )
            elif val.text.strip():
                payload = val.text.strip()
                if is_bash_func:
                    # Shellshock-style `() { body; }`
                    m_bf = re.match(r"^\(\)\s*\{(.*)\}\s*$", payload, re.DOTALL)
                    if m_bf:
                        payload = m_bf.group(1).strip()
                if var_name in ("BASH_ENV", "ENV") and payload.startswith("/") and payload in env.written_files:
                    payload = env.written_files[payload].text
                elif var_name in ("BASH_ENV", "ENV") and payload in env.tainted_files:
                    self._add_opaque_event(
                        sink=f"ENV_HOOK:{var_name}",
                        reason="tainted_file_in_bash_env",
                        taint_sources=env.tainted_files[payload],
                        layer_id=layer_id,
                        detail=payload,
                    )
                    return
                elif var_name in ("BASH_ENV", "ENV") and payload.startswith("/") and " " not in payload:
                    # File path (not inline script) — recorded in env_hooks, nothing inline to unwrap
                    return
                self.unwrap_script_layer(
                    payload,
                    parent_layer_id=layer_id,
                    transform_chain=[f"ENV_HOOK {var_name}"],
                    depth=depth + 1,
                    env=env.clone(),
                )

    # ------------------------------------------------------------------------
    # Word & Expansion Evaluation
    # ------------------------------------------------------------------------

    def _detect_word_obfuscation(self, word: hs_parser.Word, expanded_text: str, is_cmd_pos: bool) -> None:
        raw = word.raw
        # Empty quote splicing like c''url or c""url or multi-segment quote splitting c'u'r"l"
        if len(word.parts) >= 2:
            if any(
                (isinstance(p, hs_parser.SingleQuotedPart) and p.text == "")
                or (isinstance(p, hs_parser.DoubleQuotedPart) and not p.parts)
                for p in word.parts
            ):
                self.obfuscation_tags.add("OBF_QUOTE_BACKSLASH_SPLIT")
            elif is_cmd_pos and any(
                isinstance(p, (hs_parser.SingleQuotedPart, hs_parser.DoubleQuotedPart))
                for p in word.parts
            ):
                self.obfuscation_tags.add("OBF_QUOTE_BACKSLASH_SPLIT")
            # Empty var / empty cmdsubst splice like c$()u$@r$*l or c${x}url
            has_lit = any(isinstance(p, (hs_parser.LiteralPart, hs_parser.SingleQuotedPart)) and p.text for p in word.parts)
            if has_lit and is_cmd_pos:
                for p in word.parts:
                    if isinstance(p, hs_parser.CmdSubstPart) and not p.body_ast.statements:
                        self.obfuscation_tags.add("OBF_EMPTY_VAR_SPLICE")
                    elif isinstance(p, hs_parser.VarExpansionPart) and p.name in ("@", "*"):
                        self.obfuscation_tags.add("OBF_EMPTY_VAR_SPLICE")
        # Backslash splitting inside command word e.g. c\url or \c\u\r\l or c\\\nu\\\nr\\\nl
        if is_cmd_pos and "\\" in raw and not raw.startswith(("'", '"')):
            # Ignore single leading \cmd (common alias bypass like \ls) or single benign `\\\n` line wrap
            is_single_line_wrap = raw.count("\\") == 1 and "\\\n" in raw
            if not is_single_line_wrap and (raw.count("\\") >= 2 or raw.find("\\") > 0):
                self.obfuscation_tags.add("OBF_QUOTE_BACKSLASH_SPLIT")
        # ANSI-C quoting decoding printable non-whitespace ASCII letters/symbols
        for p in word.parts:
            if isinstance(p, hs_parser.AnsiCQuotedPart):
                if re.search(r"\\(?:x[0-9a-fA-F]{1,2}|[0-7]{1,3}|u[0-9a-fA-F]{1,4})", p.raw):
                    if any(0x21 <= ord(c) <= 0x7E for c in p.decoded):
                        self.obfuscation_tags.add("OBF_ANSI_C_QUOTING")
            elif isinstance(p, hs_parser.LocaleQuotedPart):
                if is_cmd_pos or any(not isinstance(sp, hs_parser.LiteralPart) for sp in p.parts):
                    self.obfuscation_tags.add("OBF_LOCALE_QUOTING")

    def _expand_brace_items(self, items: list[str], _depth: int = 0) -> tuple[list[str], bool]:
        """Expand a single BraceExpansionPart's items (comma list or a..z / 1..10 sequence)."""
        if _depth >= 16:
            return [], True
        if len(items) == 1 and ".." in items[0]:
            parts = items[0].split("..")
            if len(parts) in (2, 3):
                a, b = parts[0], parts[1]
                step_v = _safe_int_token(parts[2], max_digits=18) if len(parts) == 3 else 1
                step = max(1, abs(step_v if step_v is not None else 1))
                # Integer range
                if re.fullmatch(r"-?\d+", a) and re.fullmatch(r"-?\d+", b):
                    ia = _safe_int_token(a, max_digits=18)
                    ib = _safe_int_token(b, max_digits=18)
                    if ia is None or ib is None:
                        return [], True
                    width = 0
                    if (a.startswith("0") and len(a) > 1) or (b.startswith("0") and len(b) > 1):
                        width = min(max(len(a), len(b)), 32)
                    direction = 1 if ia <= ib else -1
                    total = (abs(ib - ia) // step) + 1
                    exceeded = total > MAX_BRACE_EXPANSIONS
                    res: list[str] = []
                    cur = ia
                    for _ in range(min(total, MAX_BRACE_EXPANSIONS)):
                        s = str(cur).zfill(width) if width else str(cur)
                        res.append(s)
                        cur += direction * step
                    return res, exceeded
                # Single-char alpha range
                if len(a) == 1 and len(b) == 1 and a.isalpha() and b.isalpha():
                    oa, ob = ord(a), ord(b)
                    direction = 1 if oa <= ob else -1
                    total = (abs(ob - oa) // step) + 1
                    exceeded = total > MAX_BRACE_EXPANSIONS
                    res = []
                    cur = oa
                    for _ in range(min(total, MAX_BRACE_EXPANSIONS)):
                        res.append(chr(cur))
                        cur += direction * step
                    return res, exceeded
        # Comma list (recursively expand nested braces inside items)
        out: list[str] = []
        exceeded = False
        for it in items:
            if "{" in it and "}" in it:
                sub_w = hs_parser._decompose_word(
                    it, 0, hs_parser._ParseContext(sub_parser=hs_parser._parse_sub_script)
                )
                sub_expanded, sub_exc = self._expand_word_braces(sub_w, _depth=_depth + 1)
                if sub_exc:
                    exceeded = True
                for sw in sub_expanded:
                    if len(out) >= MAX_BRACE_EXPANSIONS:
                        exceeded = True
                        break
                    out.append(sw.raw)
            else:
                if len(out) >= MAX_BRACE_EXPANSIONS:
                    exceeded = True
                    break
                out.append(it)
        return out, exceeded

    def _expand_word_braces(self, word: hs_parser.Word, _depth: int = 0) -> tuple[list[hs_parser.Word], bool]:
        """Expand unquoted BraceExpansionPart(s) into multiple Words (capped at 64)."""
        if _depth >= 16:
            self._add_budget_flag("EXPANSION_BOMB_DETECTED")
            return [word], True
        if not any(isinstance(p, hs_parser.BraceExpansionPart) for p in word.parts):
            return [word], False

        self.obfuscation_tags.add("OBF_BRACE_EXPANSION")
        combos: list[str] = [""]
        exceeded = False

        for part in word.parts:
            if isinstance(part, hs_parser.BraceExpansionPart):
                alts, part_exc = self._expand_brace_items(part.items, _depth=_depth + 1)
                if part_exc:
                    exceeded = True
                new_combos: list[str] = []
                for prefix in combos:
                    for alt in alts:
                        if len(new_combos) >= MAX_BRACE_EXPANSIONS:
                            exceeded = True
                            break
                        new_combos.append(prefix + alt)
                    if exceeded:
                        break
                combos = new_combos
            else:
                seg = getattr(part, "raw", None)
                if seg is None:
                    if isinstance(part, hs_parser.LiteralPart):
                        seg = part.text
                    elif isinstance(part, hs_parser.SingleQuotedPart):
                        seg = "'" + part.text + "'"
                    elif isinstance(part, hs_parser.GlobPart):
                        seg = part.pattern
                    else:
                        seg = ""
                combos = [c + seg for c in combos]

        if exceeded:
            self._add_budget_flag("EXPANSION_BOMB_DETECTED")
        ctx = hs_parser._ParseContext(sub_parser=hs_parser._parse_sub_script)
        return [hs_parser._decompose_word(c, 0, ctx) for c in combos], exceeded

    def _eval_word_single(
        self, word: hs_parser.Word, env: AbsEnv, layer_id: int, depth: int, is_cmd_pos: bool = False
    ) -> AbsVal:
        """Evaluate a Word to a single concatenated AbsVal (no IFS word splitting)."""
        parts_vals: list[AbsVal] = []
        for part in word.parts:
            parts_vals.append(self._eval_part(part, env, layer_id, depth, quoted=True))
        res = AbsVal.concat(parts_vals) if parts_vals else AbsVal.concrete("")
        self._detect_word_obfuscation(word, res.text, is_cmd_pos=is_cmd_pos)
        return res

    def _eval_word_multi(
        self, word: hs_parser.Word, env: AbsEnv, layer_id: int, depth: int, is_cmd_pos: bool = False
    ) -> list[AbsVal]:
        """Evaluate a Word with brace expansion, parameter expansion, and exact POSIX IFS splitting."""
        if len(word.parts) == 1 and type(word.parts[0]) is hs_parser.LiteralPart:
            txt = word.parts[0].text
            if txt == word.raw and "\\" not in txt and not txt.startswith("~"):
                return [AbsVal.concrete(txt)]
        expanded_words, _ = self._expand_word_braces(word)
        results: list[AbsVal] = []
        ifs = env.get_ifs()
        custom_ifs = ifs != " \t\n"

        for w_idx, w in enumerate(expanded_words):
            cmd_pos_here = is_cmd_pos and (w_idx == 0) and (len(results) == 0)
            # Check for pure "${arr[@]}" / "${arr[@]<op>...}" or "$@" / "${@:off:len}" inside DoubleQuotedPart -> multiple words
            if (
                len(w.parts) == 1
                and isinstance(w.parts[0], hs_parser.DoubleQuotedPart)
                and len(w.parts[0].parts) == 1
                and isinstance(w.parts[0].parts[0], hs_parser.VarExpansionPart)
            ):
                vp = w.parts[0].parts[0]
                if not vp.indirect and (
                    (vp.name == "@" and not vp.is_array)
                    or (vp.is_array and vp.subscript == "@")
                ):
                    arr_multi = self._eval_array_expansion_multi(vp, env, layer_id, depth, quoted=True)
                    if arr_multi is not None:
                        results.extend(arr_multi)
                        continue

            # Check for unquoted array expansion ${arr[@]} / ${arr[*]} (with or without slice/strip/subst/case op)
            if len(w.parts) == 1 and isinstance(w.parts[0], hs_parser.VarExpansionPart):
                vp = w.parts[0]
                if (
                    not vp.indirect
                    and (
                        (vp.name in ("@", "*") and not vp.is_array)
                        or (vp.is_array and vp.subscript in ("@", "*"))
                    )
                ):
                    arr_multi = self._eval_array_expansion_multi(vp, env, layer_id, depth, quoted=False)
                    if arr_multi is not None:
                        for av in arr_multi:
                            pieces = split_posix_ifs(av.text, ifs)
                            if pieces:
                                for pc in pieces:
                                    nv = av.copy()
                                    nv.text = pc
                                    results.append(nv)
                        continue

            # General word evaluation: track quoted vs unquoted segments for POSIX IFS splitting!
            # Each item: (AbsVal, splittable: bool)
            segments: list[tuple[AbsVal, bool]] = []
            has_quoted_part = False
            for part in w.parts:
                if isinstance(part, (hs_parser.SingleQuotedPart, hs_parser.AnsiCQuotedPart, hs_parser.DoubleQuotedPart, hs_parser.LocaleQuotedPart)):
                    has_quoted_part = True
                    segments.append((self._eval_part(part, env, layer_id, depth, quoted=True), False))
                elif isinstance(part, (hs_parser.LiteralPart, hs_parser.GlobPart)):
                    segments.append((self._eval_part(part, env, layer_id, depth, quoted=False), False))
                else:
                    # Unquoted expansion (VarExpansionPart, CmdSubstPart, ArithSubstPart, ProcSubstPart)
                    av = self._eval_part(part, env, layer_id, depth, quoted=False)
                    splittable = not isinstance(part, hs_parser.ProcSubstPart)
                    segments.append((av, splittable))

            # Build resulting words with exact IFS splitting on splittable segments
            cur_word_parts: list[AbsVal] = []
            produced_words: list[AbsVal] = []
            for av, splittable in segments:
                if not splittable:
                    cur_word_parts.append(av)
                    continue
                if not av.text:
                    # Empty unquoted expansion produces nothing (preserves taint if hard-tainted)
                    if av.has_hard_taint():
                        cur_word_parts.append(av)
                    elif av.has_only_unset_taint() and len(segments) == 1:
                        cur_word_parts.append(av)
                    continue
                pieces = split_posix_ifs(av.text, ifs)
                if not pieces:
                    if cur_word_parts and ifs and any(c in ifs for c in av.text):
                        produced_words.append(AbsVal.concat(cur_word_parts))
                        cur_word_parts = []
                        self.obfuscation_tags.add("OBF_CUSTOM_IFS")
                    continue
                if len(pieces) > 1 and custom_ifs:
                    self.obfuscation_tags.add("OBF_CUSTOM_IFS")
                ifs_ws = {c for c in ifs if c in (" ", "\t", "\n")}
                starts_with_delim = bool(ifs) and av.text[0] in ifs and (av.text[0] not in ifs_ws or bool(cur_word_parts))
                ends_with_delim = bool(ifs) and av.text[-1] in ifs

                if starts_with_delim and cur_word_parts:
                    produced_words.append(AbsVal.concat(cur_word_parts))
                    cur_word_parts = []

                for p_i, pc in enumerate(pieces):
                    pv = av.copy()
                    pv.text = pc
                    if p_i == 0:
                        cur_word_parts.append(pv)
                    else:
                        produced_words.append(AbsVal.concat(cur_word_parts))
                        cur_word_parts = [pv]

                if ends_with_delim and cur_word_parts:
                    produced_words.append(AbsVal.concat(cur_word_parts))
                    cur_word_parts = []

            if cur_word_parts:
                produced_words.append(AbsVal.concat(cur_word_parts))
            elif has_quoted_part and not produced_words:
                produced_words.append(AbsVal.concrete(""))

            if produced_words:
                self._detect_word_obfuscation(w, produced_words[0].text, is_cmd_pos=cmd_pos_here)
                # Static command-path glob resolution in command position (zero host FS!)
                if cmd_pos_here and any(isinstance(p, hs_parser.GlobPart) for p in w.parts):
                    pat = produced_words[0].text
                    resolved = resolve_static_command_glob(pat)
                    if resolved:
                        self.obfuscation_tags.add("OBF_CMD_PATH_GLOB")
                        produced_words[0].text = resolved[0]
                        produced_words[0].alternatives = tuple(resolved)
                elif not cmd_pos_here and any(isinstance(p, hs_parser.GlobPart) for p in w.parts):
                    pat = produced_words[0].text
                    sens_resolved = resolve_static_sensitive_path_glob(pat)
                    if sens_resolved:
                        self.obfuscation_tags.add("OBF_CMD_PATH_GLOB")
                        produced_words[0].text = sens_resolved[0]
                        produced_words[0].alternatives = tuple(sens_resolved)
                results.extend(produced_words)

        return results

    def _eval_part(
        self, part: Any, env: AbsEnv, layer_id: int, depth: int, quoted: bool
    ) -> AbsVal:
        if isinstance(part, hs_parser.LiteralPart):
            txt = part.text
            # Basic tilde expansion at unquoted literal start
            if not quoted and (txt == "~" or txt.startswith("~/")):
                home = env.get_var("HOME").text or "/home/user"
                txt = home + txt[1:]
            return AbsVal.concrete(txt)

        if isinstance(part, hs_parser.SingleQuotedPart):
            return AbsVal.concrete(part.text)

        if isinstance(part, hs_parser.AnsiCQuotedPart):
            return AbsVal.concrete(part.decoded)

        if isinstance(part, (hs_parser.DoubleQuotedPart, hs_parser.LocaleQuotedPart)):
            sub_vals = [self._eval_part(sp, env, layer_id, depth, quoted=True) for sp in part.parts]
            res = AbsVal.concat(sub_vals) if sub_vals else AbsVal.concrete("")
            if "$'" in res.text and "\\" in res.text:
                decoded_any = False

                def _repl_ansic(m: re.Match[str]) -> str:
                    nonlocal decoded_any
                    inner = m.group(1)
                    if not _ANSIC_NUMERIC_ESC_RE.search(inner):
                        return m.group(0)
                    decoded_any = True
                    return decode_ansi_c(inner)

                new_txt = _EMBEDDED_ANSIC_RE.sub(_repl_ansic, res.text)
                if decoded_any:
                    res = res.copy()
                    res.text = new_txt
                    self.obfuscation_tags.add("OBF_ANSI_C_QUOTING")
            return res

        if isinstance(part, hs_parser.GlobPart):
            return AbsVal.concrete(part.pattern)

        if isinstance(part, hs_parser.VarExpansionPart):
            return self._eval_var_expansion(part, env, layer_id, depth, quoted=quoted)

        if isinstance(part, hs_parser.CmdSubstPart):
            child_env = env.clone()
            self._cmdsubst_depth += 1
            try:
                out = self.eval_script(part.body_ast, child_env, layer_id, depth)
            finally:
                self._cmdsubst_depth -= 1
            # Bash strips trailing newlines from command substitution stdout!
            out.text = out.text.rstrip("\n")
            return out

        if isinstance(part, hs_parser.ProcSubstPart):
            # Evaluate process substitution body to capture stdout & record any commands inside
            child_env = env.clone()
            before_cmds = len(self.recovered_commands)
            out = self.eval_script(part.body_ast, child_env, layer_id, depth)
            if part.direction == ">":
                # Output process substitution `>(cmd)` is a write sink feeding cmd's stdin!
                # Unwrap transparent wrappers (`env`, `command`, `nice`, `nohup`, `timeout`, `stdbuf`, `sudo`, `exec`).
                _PROCSUB_WRAPPERS = frozenset({
                    "env", "command", "nice", "nohup", "timeout", "stdbuf", "sudo", "exec", "setsid",
                })
                sink_bin = ""
                for rec in self.recovered_commands[before_cmds:]:
                    argv_rec = [str(a) for a in rec.get("argv", [])]
                    rb = str(rec.get("resolved_binary", "")).strip()
                    cand = rb
                    if argv_rec:
                        idx_w = 0
                        while idx_w < len(argv_rec):
                            tok = argv_rec[idx_w].strip()
                            base_tok = tok.rsplit("/", 1)[-1]
                            if base_tok in _PROCSUB_WRAPPERS:
                                idx_w += 1
                                while idx_w < len(argv_rec):
                                    opt = argv_rec[idx_w].strip()
                                    if opt == "--":
                                        idx_w += 1
                                        break
                                    if opt.startswith("-") or (base_tok == "env" and "=" in opt):
                                        idx_w += 1
                                        continue
                                    break
                                continue
                            cand = base_tok
                            break
                    if cand:
                        sink_bin = cand
                        break
                vpath = (
                    f"/dev/fd/procsub_out_{self.eval_steps}:{sink_bin}"
                    if sink_bin
                    else f"/dev/fd/procsub_out_{self.eval_steps}"
                )
                return AbsVal.concrete(vpath)
            # Represent input `<(...)` as virtual fd token while keeping stdout payload on a pseudo-path in env!
            vpath = f"/dev/fd/procsub_{self.eval_steps}"
            if out.has_hard_taint() or not out.known:
                env.tainted_files[vpath] = set(out.taint_sources or {"proc_subst_opaque"})
            else:
                env.written_files[vpath] = out.copy()
            av = AbsVal.concrete(vpath)
            if out.has_hard_taint():
                av.tainted = True
                av.taint_sources = set(out.taint_sources)
            return av

        if isinstance(part, hs_parser.ArithSubstPart):
            val, known, tainted, tsrcs = self._eval_arith_context(
                part.expr, part.embedded_substs, env, layer_id, depth, sink_label="$((...))"
            )
            if known:
                return AbsVal.concrete(str(val))
            return AbsVal(text=str(val), known=False, tainted=tainted, taint_sources=tsrcs)

        return AbsVal.concrete("")

    def _apply_param_op_to_val(
        self,
        val: AbsVal,
        vp: hs_parser.VarExpansionPart,
        name: str,
        env: AbsEnv,
        layer_id: int,
        depth: int,
        quoted: bool,
    ) -> AbsVal:
        """Apply scalar parameter operator (:, /, //, /#, /%, #, ##, %, %%, ^, ,, ~, @) to one AbsVal."""
        op = vp.operator
        if op is None:
            return val
        if not val.known and val.has_hard_taint():
            return val

        def _eval_arg() -> AbsVal:
            if vp.argument_parts:
                return AbsVal.concat(
                    [self._eval_part(p, env, layer_id, depth, quoted=quoted) for p in vp.argument_parts]
                )
            return AbsVal.concrete(vp.argument or "")

        if op == ":":
            self.obfuscation_tags.add("OBF_SUBSTRING_SLICING")
            arg_text = _eval_arg().text
            off_s, len_s = self._split_slice_args(arg_text)
            off_val, off_ok, _, _ = self._eval_arith_context(off_s, [], env, layer_id, depth, "slice_off")
            if not off_ok:
                return AbsVal.opaque(f"slice:{name}")
            s = val.text
            start = (len(s) + off_val) if off_val < 0 else off_val
            if start < 0:
                return AbsVal.concrete("")
            if len_s is None:
                res_s = s[start:]
            else:
                len_val, len_ok, _, _ = self._eval_arith_context(len_s, [], env, layer_id, depth, "slice_len")
                if not len_ok:
                    return AbsVal.opaque(f"slice:{name}")
                if len_val < 0:
                    end = len(s) + len_val
                    res_s = s[start:end] if end >= start else ""
                else:
                    res_s = s[start : start + len_val]
            out = val.copy()
            out.text = res_s
            return out

        if op in ("/", "//", "/#", "/%"):
            self.obfuscation_tags.add("OBF_PATTERN_SUBST")
            pat_s, rep_s = self._split_subst_args(vp.argument or "", env, layer_id, depth)
            out = val.copy()
            out.text = _cap_str(bash_pattern_subst(val.text, pat_s, rep_s, op))
            return out

        if op in ("#", "##", "%", "%%"):
            pat_s = _eval_arg().text
            out = val.copy()
            out.text = bash_strip_affix(val.text, pat_s, op)
            return out

        if op in ("^", "^^", ",", ",,", "~", "~~"):
            self.obfuscation_tags.add("OBF_CASE_MODIFICATION")
            pat_s = _eval_arg().text if vp.argument else None
            out = val.copy()
            out.text = bash_case_modify(val.text, pat_s, op)
            return out

        if op == "@":
            xf = vp.transform or (vp.argument or "")
            out = val.copy()
            if xf == "E":
                self.obfuscation_tags.add("OBF_PARAM_TRANSFORM_AT_E")
                out.text = hs_parser.decode_ansi_c(val.text)
            elif xf == "Q":
                out.text = "'" + val.text.replace("'", "'\\''") + "'"
            elif xf == "L":
                self.obfuscation_tags.add("OBF_CASE_MODIFICATION")
                out.text = val.text.lower()
            elif xf == "U":
                self.obfuscation_tags.add("OBF_CASE_MODIFICATION")
                out.text = val.text.upper()
            elif xf == "u":
                self.obfuscation_tags.add("OBF_CASE_MODIFICATION")
                out.text = val.text[:1].upper() + val.text[1:]
            elif xf == "a":
                out.text = "".join(sorted(env.attrs.get(name, set())))
            return out

        return val

    def _eval_array_expansion_multi(
        self,
        vp: hs_parser.VarExpansionPart,
        env: AbsEnv,
        layer_id: int,
        depth: int,
        quoted: bool,
    ) -> list[AbsVal] | None:
        """Evaluate array-wide expansion `${arr[@]}` / `${arr[@]:off:len}` / `${arr[@]#pfx}` /
        `${arr[@]//pat/rep}` / `${@:off:len}` returning per-element list of AbsVals."""
        op = vp.operator
        if op == "#" and vp.raw.startswith("${#"):
            return None
        if op in (":-", "-", ":=", "=", ":+", "+", ":?", "?"):
            return None

        is_pos_params = (vp.name in ("@", "*")) and not vp.is_array
        arr_vals = env.get_array_all(vp.name)

        if op is None:
            return arr_vals

        if op == ":":
            self.obfuscation_tags.add("OBF_SUBSTRING_SLICING")
            if vp.argument_parts:
                arg_text = AbsVal.concat(
                    [self._eval_part(p, env, layer_id, depth, quoted=quoted) for p in vp.argument_parts]
                ).text
            else:
                arg_text = vp.argument or ""
            off_s, len_s = self._split_slice_args(arg_text)
            off_val, off_ok, _, _ = self._eval_arith_context(off_s, [], env, layer_id, depth, "arr_slice_off")
            if not off_ok:
                return [AbsVal.opaque(f"slice:{vp.name}")]
            if is_pos_params:
                # For ${@:off:len}, offset 0 is $0, offset 1 is $1
                seq = [env.get_var("0")] + arr_vals
            else:
                seq = arr_vals
            start = (len(seq) + off_val) if off_val < 0 else off_val
            if start < 0:
                return []
            if len_s is None:
                return seq[start:]
            len_val, len_ok, _, _ = self._eval_arith_context(len_s, [], env, layer_id, depth, "arr_slice_len")
            if not len_ok:
                return [AbsVal.opaque(f"slice:{vp.name}")]
            if len_val < 0:
                return []
            return seq[start : start + len_val]

        if op in ("/", "//", "/#", "/%", "#", "##", "%", "%%", "^", "^^", ",", ",,", "~", "~~", "@"):
            return [
                self._apply_param_op_to_val(el, vp, vp.name, env, layer_id, depth, quoted=quoted)
                for el in arr_vals
            ]
        return None

    def _eval_var_expansion(
        self,
        vp: hs_parser.VarExpansionPart,
        env: AbsEnv,
        layer_id: int,
        depth: int,
        quoted: bool,
    ) -> AbsVal:
        raw = vp.raw
        name = vp.name
        op = vp.operator

        # 1. ${!prefix*} / ${!prefix@}
        if vp.indirect and op in ("!*", "!@"):
            self.obfuscation_tags.add("OBF_INDIRECT_EXPANSION")
            matching = sorted(k for k in env.vars.keys() if k.startswith(name))
            ifs = env.get_ifs()
            sep = (ifs[0] if ifs else "") if op == "!*" else " "
            return AbsVal.concrete(sep.join(matching))

        # 2. ${!arr[@]} / ${!arr[*]} (array keys)
        if vp.indirect and vp.is_array and vp.subscript in ("@", "*"):
            self.obfuscation_tags.add("OBF_INDIRECT_EXPANSION")
            keys = env.get_array_keys(name)
            ifs = env.get_ifs()
            sep = (ifs[0] if ifs else "") if vp.subscript == "*" else " "
            return AbsVal.concrete(sep.join(keys))

        # 3. Length ${#var} or ${#arr[@]} / ${#arr[*]}
        if op == "#" and raw.startswith("${#"):
            if vp.is_array and vp.subscript in ("@", "*"):
                return AbsVal.concrete(str(len(env.get_array_all(name))))
            val = self._fetch_var_or_elem(vp, env, layer_id, depth)
            return AbsVal.concrete(str(len(val.text))) if val.known else AbsVal.opaque(f"len:{name}")

        # 4. Indirect expansion ${!ptr}
        if vp.indirect:
            self.obfuscation_tags.add("OBF_INDIRECT_EXPANSION")
            ptr_val = env.get_var(name)
            if ptr_val.has_hard_taint() or not ptr_val.known:
                return AbsVal.opaque(f"indirect:{name}")
            target_spec = ptr_val.text.strip()
            if not target_spec:
                return AbsVal.concrete("")
            # Support indirect array element like ptr='a[1]'
            m_arr = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\[([^\]]+)\]", target_spec)
            if m_arr:
                sub_vp = hs_parser.VarExpansionPart(
                    raw=f"${{{target_spec}}}",
                    name=m_arr.group(1),
                    is_array=True,
                    subscript=m_arr.group(2),
                )
                val = self._fetch_var_or_elem(sub_vp, env, layer_id, depth)
                var_is_set = True
            else:
                val = env.get_var(target_spec)
                var_is_set = env.is_set(target_spec)
                name = target_spec
        else:
            _, used_nameref = env.resolve_nameref(name)
            if used_nameref:
                self.obfuscation_tags.add("OBF_NAMEREF")
            # Array "${arr[*]}" / "${arr[@]}" (with optional element-wise slice/strip/subst/case op)
            if vp.is_array and vp.subscript in ("*", "@"):
                arr_multi = self._eval_array_expansion_multi(vp, env, layer_id, depth, quoted=quoted)
                if arr_multi is not None:
                    if vp.subscript == "*":
                        ifs = env.get_ifs()
                        if ifs != " \t\n":
                            self.obfuscation_tags.add("OBF_CUSTOM_IFS")
                        sep = ifs[0] if ifs else ""
                    else:
                        sep = " "
                    parts: list[AbsVal] = []
                    for i, av in enumerate(arr_multi):
                        if i > 0 and sep:
                            parts.append(AbsVal.concrete(sep))
                        parts.append(av)
                    return AbsVal.concat(parts) if parts else AbsVal.concrete("")
                arr_vals = env.get_array_all(name)
                if vp.subscript == "*":
                    ifs = env.get_ifs()
                    if ifs != " \t\n":
                        self.obfuscation_tags.add("OBF_CUSTOM_IFS")
                    sep = ifs[0] if ifs else ""
                    parts = []
                    for i, av in enumerate(arr_vals):
                        if i > 0 and sep:
                            parts.append(AbsVal.concrete(sep))
                        parts.append(av)
                    val = AbsVal.concat(parts) if parts else AbsVal.concrete("")
                else:
                    parts = []
                    for i, av in enumerate(arr_vals):
                        if i > 0:
                            parts.append(AbsVal.concrete(" "))
                        parts.append(av)
                    val = AbsVal.concat(parts) if parts else AbsVal.concrete("")
                var_is_set = bool(arr_vals)
            else:
                val = self._fetch_var_or_elem(vp, env, layer_id, depth)
                var_is_set = env.is_set(name) if not vp.is_array else (val.known or bool(val.text))

        if op is None:
            return val

        # Evaluate argument parts if needed
        def _eval_arg() -> AbsVal:
            if vp.argument_parts:
                return AbsVal.concat(
                    [self._eval_part(p, env, layer_id, depth, quoted=quoted) for p in vp.argument_parts]
                )
            return AbsVal.concrete(vp.argument or "")

        # 5. Default / Assign / Alternate / Error operators (RS-04 := / = mutate AbsEnv!)
        if op in (":-", "-", ":=", "=", ":+", "+", ":?", "?"):
            is_empty = (not var_is_set) or (val.known and val.text == "")
            cond_unset = is_empty if op.startswith(":") else (not var_is_set)
            if op in (":-", "-"):
                return _eval_arg() if cond_unset else val
            if op in (":=", "="):
                if cond_unset:
                    arg_v = _eval_arg()
                    env.set_var(name, arg_v)
                    return arg_v
                return val
            if op in (":+", "+"):
                return AbsVal.concrete("") if cond_unset else _eval_arg()
            if op in (":?", "?"):
                return AbsVal.concrete("") if cond_unset else val

        return self._apply_param_op_to_val(val, vp, name, env, layer_id, depth, quoted=quoted)

    def _fetch_var_or_elem(
        self, vp: hs_parser.VarExpansionPart, env: AbsEnv, layer_id: int, depth: int
    ) -> AbsVal:
        name = vp.name
        target, _ = env.resolve_nameref(name)
        if not vp.is_array:
            return env.get_var(name)
        sub_raw = vp.subscript or "0"
        # Evaluate subscript parts (RS-02: check for embedded command substitution in subscript!)
        if vp.subscript_parts:
            sub_val = AbsVal.concat(
                [self._eval_part(p, env, layer_id, depth, quoted=True) for p in vp.subscript_parts]
            )
            sub_str = sub_val.text
        else:
            sub_str = sub_raw
        if _ARITH_EMBED_HINT_RE.search(sub_raw):
            self._check_arith_string_for_exec(sub_raw, None, env, layer_id, depth, f"${{{name}[...]}}")

        if "A" in env.attrs.get(target, set()) or target in env.assoc_arrays:
            d = env.assoc_arrays.get(target, {})
            if sub_str in d:
                return d[sub_str].copy()
            return AbsVal(text="", known=False, tainted=True, taint_sources={f"unset_var:{target}[{sub_str}]"})

        idx_val, idx_ok, _, _ = self._eval_arith_context(sub_str, [], env, layer_id, depth, f"{target}[]")
        if not idx_ok:
            return AbsVal.opaque(f"array_idx:{target}")
        if target in env.arrays:
            arr = env.arrays[target]
            if idx_val < 0 and arr:
                idx_val = max(arr.keys()) + 1 + idx_val
            if idx_val in arr:
                return arr[idx_val].copy()
            return AbsVal.concrete("")
        if idx_val == 0 and target in env.vars:
            return env.vars[target].copy()
        return AbsVal.concrete("")

    def _split_slice_args(self, arg: str) -> tuple[str, str | None]:
        depth = 0
        for i, ch in enumerate(arg):
            if ch in ("(", "{", "["):
                depth += 1
            elif ch in (")", "}", "]"):
                depth = max(0, depth - 1)
            elif ch == ":" and depth == 0:
                return arg[:i], arg[i + 1 :]
        return arg, None

    def _split_subst_args(
        self, raw_arg: str, env: AbsEnv, layer_id: int, depth: int
    ) -> tuple[str, str]:
        i = 0
        n = len(raw_arg)
        bdepth = 0
        split_at = -1
        while i < n:
            ch = raw_arg[i]
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch in ("{", "("):
                bdepth += 1
            elif ch in ("}", ")"):
                bdepth = max(0, bdepth - 1)
            elif ch == "/" and bdepth == 0:
                split_at = i
                break
            i += 1
        ctx = hs_parser._ParseContext(sub_parser=hs_parser._parse_sub_script)
        if split_at == -1:
            p_parts = hs_parser._decompose_double_quoted_parts(raw_arg, 0, ctx)
            pat = AbsVal.concat([self._eval_part(p, env, layer_id, depth, True) for p in p_parts]).text
            return pat, ""
        p_raw, r_raw = raw_arg[:split_at], raw_arg[split_at + 1 :]
        p_parts = hs_parser._decompose_double_quoted_parts(p_raw, 0, ctx)
        r_parts = hs_parser._decompose_double_quoted_parts(r_raw, 0, ctx)
        pat = AbsVal.concat([self._eval_part(p, env, layer_id, depth, True) for p in p_parts]).text
        rep = AbsVal.concat([self._eval_part(p, env, layer_id, depth, True) for p in r_parts]).text
        return pat, rep

    # ------------------------------------------------------------------------
    # Heredoc Evaluation (RS-03: Unquoted Heredocs Execute Even on ':' or 'true'!)
    # ------------------------------------------------------------------------

    def _eval_heredocs(
        self,
        heredocs: list[hs_parser.Heredoc],
        env: AbsEnv,
        layer_id: int,
        depth: int,
        cmd_name: str,
    ) -> AbsVal | None:
        last_body: AbsVal | None = None
        for hd in heredocs:
            if hd.quoted:
                # Strictly quoted heredoc: dead code on ':' / 'true'
                body_val = AbsVal.concrete(hd.body)
                if cmd_name not in (":", "true") and len(hd.body.strip()) >= 8:
                    self._add_artifact(
                        hd.body.encode("utf-8", errors="replace"),
                        artifact_type="heredoc",
                        ext="txt",
                        source_transform=f"heredoc <<'{hd.delimiter}'",
                        layer_id=layer_id,
                    )
                last_body = body_val
            else:
                # RS-03: Unquoted heredoc ALWAYS evaluates $, $(...), `...`, $((...)) EVEN on ':' or 'true'!
                has_exec_subst = any(
                    isinstance(p, (hs_parser.CmdSubstPart, hs_parser.ArithSubstPart))
                    for p in hd.body_parts
                )
                if has_exec_subst and cmd_name in (":", "true"):
                    self.obfuscation_tags.add("OBF_UNQUOTED_HEREDOC_EXEC")
                    self._add_unlisted_sink(
                        kind="UNQUOTED_HEREDOC_NOOP",
                        command=cmd_name,
                        detail=f"Unquoted heredoc <<{hd.delimiter} on '{cmd_name}' executes substitutions",
                        layer_id=layer_id,
                        severity="CRITICAL",
                    )
                parts_vals = [
                    self._eval_part(p, env, layer_id, depth, quoted=True)
                    for p in hd.body_parts
                ]
                last_body = AbsVal.concat(parts_vals) if parts_vals else AbsVal.concrete("")
        return last_body

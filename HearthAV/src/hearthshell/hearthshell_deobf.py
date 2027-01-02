# SPDX-License-Identifier: GPL-2.0-only
"""Bounded symbolic evaluation and recovery of encoded shell commands.

Symbolic evaluation is organized into cohesive DAG sibling modules:
- `hearthshell_deobf_env.py`: abstract values, environment, glob/IFS/pattern ops, arithmetic
- `hearthshell_deobf_emulators.py`: printf, tr, sed, awk, xxd, Python/Perl/JS/Ruby emulators
- `hearthshell_deobf_expand.py`: AST statement, word, parameter, array, and heredoc expansion
- `hearthshell_deobf_builtins.py`: Bash builtins, eval/source/sh sinks, wrapper dispatch
- `hearthshell_deobf_cmds.py`: stream codec, remote-fetch, and embedded interpreter handlers
"""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass, field
from typing import Any

import hearthshell_gate_rules as hs_gate_rules
import hearthshell_parser as hs_parser
import hearthshell_powershell as hs_ps
import hearthshell_python_ast as hs_py
from hearthshell_deobf_builtins import _BuiltinsAndWrappersMixin
from hearthshell_deobf_cmds import _CommandHandlersMixin
from hearthshell_deobf_emulators import (
    _InterpResult,
    _SED_MAX_BRACE_REPEAT,
    _SED_MAX_BRANCH_PRODUCT,
    _SED_MAX_CHOICE_POINTS,
    _SED_MAX_LINE_LEN,
    _SED_MAX_OPS,
    _SED_MAX_PAT_LEN,
    _SafePythonStaticEval,
    _SedBudgetExceeded,
    _UNKNOWN,
    _decode_echo_e_escapes,
    _decode_printf_escapes,
    _emulate_awk,
    _emulate_cut,
    _emulate_dd,
    _emulate_od,
    _emulate_other_interpreter,
    _emulate_printf,
    _emulate_sed,
    _emulate_tr,
    _emulate_uudecode,
    _emulate_xxd_reverse,
    _expand_tr_set,
    _extract_expect_shell_cmds,
    _is_safe_sed_regex,
    _safe_b32decode,
    _safe_b64decode,
    _squeeze_chars,
    _tcl_braces_to_shell_quotes,
)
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
    _classify_binary_artifact,
    _compile_bash_glob,
    _glob_fullmatch,
    _glob_nfa_step,
    _glob_prefix_match_len,
    _glob_tok_matches,
    _is_likely_binary,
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
    split_posix_ifs,
)
from hearthshell_deobf_expand import _ExpansionMixin

# ============================================================================


@dataclass
class ProvenanceLayer:
    layer_id: int
    parent_layer_id: int | None
    transform_chain: list[str]
    source_text: str
    sha256: str
    bytes_len: int
    canonical_commands: list[str] = field(default_factory=list)
    children: list[ProvenanceLayer] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "layer_id": self.layer_id,
            "parent_layer_id": self.parent_layer_id,
            "transform_chain": list(self.transform_chain),
            "sha256": self.sha256,
            "bytes_len": self.bytes_len,
            "source_text": self.source_text[:8192],
            "canonical_commands": list(self.canonical_commands),
            "children": [ch.to_dict() for ch in self.children],
        }


# ============================================================================
# Core Symbolic Evaluator & Recursive Multi-Layer Unwrapper
# ============================================================================


class _SymbolicEvaluator(_ExpansionMixin, _BuiltinsAndWrappersMixin, _CommandHandlersMixin):
    def __init__(self, pillar_a: dict[str, Any]) -> None:
        self.pillar_a = pillar_a
        self.has_pillar_a_spoofing = bool(pillar_a.get("spoof_flags"))

        self.eval_steps = 0
        self.budget_exceeded = bool(pillar_a.get("budget_exceeded"))
        self.budget_flags: list[str] = []
        self._budget_flag_set: set[str] = set()

        self.obfuscation_tags: set[str] = set()
        self.recovered_commands: list[dict[str, Any]] = []
        self.env_hooks: list[dict[str, Any]] = []
        self.unlisted_sinks: list[dict[str, Any]] = []
        self.opaque_dynamic_exec_events: list[dict[str, Any]] = []
        self.extracted_artifacts: list[dict[str, Any]] = []
        self._artifact_dedup: set[tuple[str, str]] = set()
        self.benign_allowlisted_evals: list[dict[str, Any]] = []

        self.layers: list[ProvenanceLayer] = []
        self._layer_by_id: dict[int, ProvenanceLayer] = {}
        self._next_layer_id = 0
        self.max_layer_depth = 0
        self._func_call_depth = 0
        self._alias_depth = 0
        self._alias_def_unwraps = 0
        self._cmdsubst_depth = 0

        self.root_env = AbsEnv()

    def _add_budget_flag(self, flag: str) -> None:
        self.budget_exceeded = True
        if flag not in self._budget_flag_set:
            self._budget_flag_set.add(flag)
            self.budget_flags.append(flag)

    def _tick(self) -> bool:
        self.eval_steps += 1
        if self.eval_steps > MAX_EVAL_STEPS:
            self._add_budget_flag("EVAL_STEP_BUDGET_EXCEEDED")
            return False
        return True

    def _add_opaque_event(
        self,
        sink: str,
        reason: str,
        taint_sources: set[str] | list[str],
        layer_id: int,
        detail: str = "",
    ) -> None:
        srcs = sorted(set(taint_sources))
        entry = {
            "event": "OPAQUE_DYNAMIC_EXEC",
            "sink": sink,
            "reason": reason,
            "taint_sources": srcs,
            "layer_id": layer_id,
            "detail": detail[:256],
        }
        if entry not in self.opaque_dynamic_exec_events:
            self.opaque_dynamic_exec_events.append(entry)

    def _add_unlisted_sink(
        self,
        kind: str,
        command: str,
        detail: str,
        layer_id: int,
        severity: str = "HIGH",
    ) -> None:
        entry = {
            "kind": kind,
            "command": command,
            "detail": detail[:256],
            "layer_id": layer_id,
            "severity": severity,
        }
        if entry not in self.unlisted_sinks:
            self.unlisted_sinks.append(entry)

    def _add_artifact(
        self,
        raw_bytes: bytes,
        artifact_type: str,
        ext: str,
        source_transform: str,
        layer_id: int,
    ) -> None:
        if not raw_bytes or len(self.extracted_artifacts) >= MAX_EXTRACTED_ARTIFACTS:
            return
        capped = raw_bytes[:MAX_DECOMPRESSED_BYTES]
        sha = hashlib.sha256(capped).hexdigest()
        key = (artifact_type, sha)
        if key in self._artifact_dedup:
            return
        self._artifact_dedup.add(key)
        idx = len(self.extracted_artifacts)
        is_bin = _is_likely_binary(capped)
        text_preview = None if is_bin else capped[:8192].decode("utf-8", errors="replace")
        self.extracted_artifacts.append(
            {
                "artifact_id": f"art_{idx}",
                "layer_id": layer_id,
                "artifact_type": artifact_type,
                "suggested_filename": f"artifact_{idx}_L{layer_id}.{ext}",
                "source_transform": source_transform,
                "sha256": sha,
                "size_bytes": len(capped),
                "content_text": text_preview,
                "content_b64": base64.b64encode(capped).decode("ascii"),
            }
        )

    def _create_layer(
        self,
        source_text: str,
        parent_layer_id: int | None,
        transform_chain: list[str],
        depth: int,
    ) -> ProvenanceLayer:
        lid = self._next_layer_id
        self._next_layer_id += 1
        raw = source_text.encode("utf-8", errors="replace")
        layer = ProvenanceLayer(
            layer_id=lid,
            parent_layer_id=parent_layer_id,
            transform_chain=list(transform_chain),
            source_text=source_text,
            sha256=hashlib.sha256(raw).hexdigest(),
            bytes_len=len(raw),
        )
        self.layers.append(layer)
        self._layer_by_id[lid] = layer
        if parent_layer_id is not None and parent_layer_id in self._layer_by_id:
            self._layer_by_id[parent_layer_id].children.append(layer)
        if depth > self.max_layer_depth:
            self.max_layer_depth = depth
        return layer

    def unwrap_script_layer(
        self,
        source_text: str,
        parent_layer_id: int | None,
        transform_chain: list[str],
        depth: int,
        env: AbsEnv,
        preparsed_ast: hs_parser.Script | None = None,
    ) -> tuple[ProvenanceLayer | None, AbsVal]:
        """Parse and symbolically evaluate a Bash script layer (Layer 0..16)."""
        if depth > MAX_UNWRAP_LAYERS:
            self._add_budget_flag("MAX_UNWRAP_LAYERS_EXCEEDED")
            self._add_opaque_event(
                sink=transform_chain[-1] if transform_chain else "unwrap",
                reason="max_unwrap_layers_exceeded",
                taint_sources={"depth_budget_exceeded"},
                layer_id=parent_layer_id or 0,
                detail=source_text[:128],
            )
            return None, AbsVal.opaque("max_unwrap_layers_exceeded")

        if not self._tick():
            return None, AbsVal.opaque("eval_step_budget_exceeded")

        layer = self._create_layer(source_text, parent_layer_id, transform_chain, depth)
        if depth >= 1 and source_text.strip():
            self._add_artifact(
                source_text.encode("utf-8", errors="replace"),
                artifact_type="shell_layer",
                ext="sh",
                source_transform=" -> ".join(transform_chain),
                layer_id=layer.layer_id,
            )

        ast = preparsed_ast if preparsed_ast is not None else hs_parser.parse_bash(source_text)
        if ast.budget_exceeded:
            self._add_budget_flag("PARSER_BUDGET_EXCEEDED")
        stdout = self.eval_script(ast, env, layer.layer_id, depth)
        return layer, stdout

    # ------------------------------------------------------------------------

    # ------------------------------------------------------------------------
    # SimpleCommand Evaluation (Scoped Prefix Assignments, $_, Sinks, Wrappers)
    # ------------------------------------------------------------------------

    def _apply_assignment(
        self,
        asgn: hs_parser.Assignment,
        target_env: AbsEnv,
        eval_env: AbsEnv,
        layer_id: int,
        depth: int,
    ) -> tuple[str, AbsVal, hs_parser.Word | None]:
        append = asgn.operator == "+="
        if asgn.is_array:
            elems: list[AbsVal] = []
            for w in asgn.array_elements:
                elems.extend(self._eval_word_multi(w, eval_env, layer_id, depth))
            target_env.set_array(asgn.name, elems, append=append)
            joined = AbsVal.concrete(" ".join(e.text for e in elems))
            return asgn.name, joined, None

        val = (
            self._eval_word_single(asgn.value, eval_env, layer_id, depth)
            if asgn.value is not None
            else AbsVal.concrete("")
        )
        # Check integer attribute (declare -i) -> arithmetic context (RS-02!)
        if "i" in target_env.attrs.get(asgn.name, set()):
            ival, ik, it, its = self._eval_arith_context(
                val.text, [], eval_env, layer_id, depth, f"declare -i {asgn.name}"
            )
            if ik:
                val = AbsVal.concrete(str(ival))
            elif it:
                val = AbsVal(text=val.text, known=False, tainted=True, taint_sources=its)

        if asgn.subscript is not None:
            # RS-02: array subscript in assignment
            if asgn.subscript_parts:
                sub_val = AbsVal.concat(
                    [self._eval_part(p, eval_env, layer_id, depth, quoted=True) for p in asgn.subscript_parts]
                )
                sub_s = sub_val.text
            else:
                sub_s = asgn.subscript
            if _ARITH_EMBED_HINT_RE.search(asgn.subscript):
                self._check_arith_string_for_exec(
                    asgn.subscript, None, eval_env, layer_id, depth, f"{asgn.name}[...]="
                )
            target_env.set_array_elem(asgn.name, sub_s, val, append=append)
        else:
            target_env.set_var(asgn.name, val, append=append)
        resolved_name, used_nr = target_env.resolve_nameref(asgn.name)
        if used_nr:
            self.obfuscation_tags.add("OBF_NAMEREF")
        return resolved_name, val, asgn.value

    def _eval_simple_command(
        self,
        cmd: hs_parser.SimpleCommand,
        env: AbsEnv,
        layer_id: int,
        depth: int,
        stdin: AbsVal | None = None,
        in_pipeline: bool = False,
        pipeline_index: int = 0,
    ) -> AbsVal:
        # 1. Bare variable assignment or redirection-only statement (e.g. `$(< file)` fast read!)
        if not cmd.words:
            for asgn in cmd.assignments:
                vname, vval, raw_w = self._apply_assignment(asgn, env, env, layer_id, depth)
                self._inspect_env_hook(vname, vval, "assignment", "", env, layer_id, depth, raw_w)
            if cmd.heredocs:
                self._eval_heredocs(cmd.heredocs, env, layer_id, depth, cmd_name="")
            # Bash built-in `$(< file)` / `$(< <(cmd))` reads file/procsub to stdout when wordless!
            if cmd.redirections:
                read_out: AbsVal | None = None
                for r in cmd.redirections:
                    tval = self._eval_word_single(r.target, env, layer_id, depth)
                    if r.operator == "<":
                        if tval.text in env.written_files:
                            read_out = env.written_files[tval.text].copy()
                        elif tval.text in env.tainted_files:
                            read_out = AbsVal(
                                text="",
                                known=False,
                                tainted=True,
                                taint_sources=set(env.tainted_files[tval.text]),
                            )
                        elif tval.has_hard_taint():
                            read_out = AbsVal(
                                text="",
                                known=False,
                                tainted=True,
                                taint_sources=set(tval.taint_sources),
                            )
                        else:
                            read_out = AbsVal.opaque(f"host_file:{tval.text}")
                    elif r.operator == "<<<":
                        hs_v = tval.copy()
                        hs_v.text = hs_v.text + "\n"
                        read_out = hs_v
                    elif r.operator in (">", ">|") and tval.text not in ("/dev/null", "/dev/stderr", "/dev/stdout"):
                        env.written_files[tval.text] = AbsVal.concrete("")
                if read_out is not None:
                    return read_out
            return AbsVal.concrete("")

        # 2. Check RS-05 Strict Benign Eval Allowlist BEFORE evaluating inner $(...)!
        allowlisted = self._check_benign_eval_allowlist(cmd, env, layer_id)
        if allowlisted is not None:
            self.benign_allowlisted_evals.append(allowlisted)
            self._record_recovered_command(
                layer_id=layer_id,
                argv=["eval", cmd.words[1].raw],
                raw_cmd=self._format_raw_cmd(cmd),
                tainted=False,
                taint_sources=set(),
                in_pipeline=in_pipeline,
                pipeline_index=pipeline_index,
                redirections=[],
                prefix_assignments={},
            )
            return AbsVal.concrete("")

        # 3. Scoped prefix assignment isolation (RS-04!):
        # Prefix assignments on a command (e.g. IFS=, read -r a b <<< ...) MUST NOT corrupt global env!
        cmd_env = env.clone() if cmd.assignments else env
        prefix_map: dict[str, str] = {}
        prefix_raw_words: dict[str, tuple[AbsVal, hs_parser.Word | None]] = {}
        for asgn in cmd.assignments:
            vname, vval, raw_w = self._apply_assignment(asgn, cmd_env, env, layer_id, depth)
            prefix_map[vname] = vval.text
            prefix_raw_words[vname] = (vval, raw_w)

        # 4. Expand command words (preserve verbatim PowerShell -c script payloads without Bash $var/backtick mangling)
        pwsh_raw_after = self._pwsh_verbatim_arg_start(cmd.words)
        argv_vals: list[AbsVal] = []
        for idx, w in enumerate(cmd.words):
            if pwsh_raw_after is not None and idx >= pwsh_raw_after:
                argv_vals.append(self._eval_pwsh_verbatim_word(w, cmd_env, layer_id, depth))
                continue
            expanded = self._eval_word_multi(w, cmd_env, layer_id, depth, is_cmd_pos=(idx == 0 and not argv_vals))
            argv_vals.extend(expanded)

        # Handle Shellshock-style `BASH_FUNC_foo%%="() { ...; }" cmd` (parsed as leading Word by Pillar A)
        while argv_vals:
            m_bf = re.match(r"^(BASH_FUNC_[A-Za-z0-9_.-]+%%)=(.*)$", argv_vals[0].text, re.DOTALL)
            if not m_bf:
                break
            bf_name, bf_val = m_bf.group(1), AbsVal.concrete(m_bf.group(2))
            prefix_map[bf_name] = bf_val.text
            prefix_raw_words[bf_name] = (bf_val, None)
            argv_vals.pop(0)

        if not argv_vals:
            for vname, (vval, raw_w) in prefix_raw_words.items():
                self._inspect_env_hook(vname, vval, "prefix", "", env, layer_id, depth, raw_w)
            return AbsVal.concrete("")

        argv = [v.text for v in argv_vals]
        head_full = argv[0]
        head = head_full.rsplit("/", 1)[-1]

        # Inspect all prefix assignments for RS-01 ENV_HOOK_INJECTION
        for vname, (vval, raw_w) in prefix_raw_words.items():
            self._inspect_env_hook(vname, vval, "prefix", head, cmd_env, layer_id, depth, raw_w)

        # 5. Evaluate redirections & heredocs
        cmd_stdin: AbsVal | None = stdin
        redir_summaries: list[dict[str, str]] = []
        stdout_redir_target: str | None = None
        stdout_redir_append = False

        for r in cmd.redirections:
            tval = self._eval_word_single(r.target, cmd_env, layer_id, depth)
            redir_summaries.append({"op": r.operator, "target": tval.text})
            # Track persistent FD bindings opened via `exec N< ...` or command-scoped `N<<< ...` (e.g. `sh /dev/fd/3 3<<< ...`).
            if r.fd is not None and ((head == "exec" and r.fd >= 0) or r.fd >= 3):
                if r.operator in ("<", "<>"):
                    if tval.text in env.written_files:
                        bound = env.written_files[tval.text].copy()
                        env.fd_written[r.fd] = bound
                        env.written_files[f"/dev/fd/{r.fd}"] = bound
                        env.written_files[f"/proc/self/fd/{r.fd}"] = bound
                    elif tval.text in env.tainted_files:
                        ts = set(env.tainted_files[tval.text])
                        env.fd_tainted[r.fd] = ts
                        env.tainted_files[f"/dev/fd/{r.fd}"] = set(ts)
                        env.tainted_files[f"/proc/self/fd/{r.fd}"] = set(ts)
                    elif tval.has_hard_taint():
                        ts = set(tval.taint_sources)
                        env.fd_tainted[r.fd] = ts
                        env.tainted_files[f"/dev/fd/{r.fd}"] = set(ts)
                        env.tainted_files[f"/proc/self/fd/{r.fd}"] = set(ts)
                elif r.operator == "<<<":
                    hs_v = tval.copy()
                    hs_v.text = hs_v.text + "\n"
                    if hs_v.has_hard_taint():
                        env.fd_tainted[r.fd] = set(hs_v.taint_sources)
                        env.tainted_files[f"/dev/fd/{r.fd}"] = set(hs_v.taint_sources)
                        env.tainted_files[f"/proc/self/fd/{r.fd}"] = set(hs_v.taint_sources)
                    else:
                        env.fd_written[r.fd] = hs_v
                        env.written_files[f"/dev/fd/{r.fd}"] = hs_v
                        env.written_files[f"/proc/self/fd/{r.fd}"] = hs_v
                elif r.operator == "<&" and tval.text.isdigit():
                    src_fd = int(tval.text)
                    if src_fd in env.fd_written:
                        env.fd_written[r.fd] = env.fd_written[src_fd].copy()
                        env.written_files[f"/dev/fd/{r.fd}"] = env.fd_written[src_fd].copy()
                    elif src_fd in env.fd_tainted:
                        env.fd_tainted[r.fd] = set(env.fd_tainted[src_fd])
                        env.tainted_files[f"/dev/fd/{r.fd}"] = set(env.fd_tainted[src_fd])
            if r.operator == "<<<" and r.fd in (None, 0):
                # Here-string feeds stdin with trailing newline
                hs_val = tval.copy()
                hs_val.text = hs_val.text + "\n"
                cmd_stdin = hs_val
            elif r.operator == "<" and r.fd in (None, 0):
                if tval.text in env.written_files:
                    cmd_stdin = env.written_files[tval.text].copy()
                elif tval.text in env.tainted_files:
                    cmd_stdin = AbsVal(
                        text="", known=False, tainted=True, taint_sources=set(env.tainted_files[tval.text])
                    )
                elif tval.has_hard_taint():
                    cmd_stdin = AbsVal(
                        text="", known=False, tainted=True, taint_sources=set(tval.taint_sources)
                    )
            elif r.operator == "<&" and r.fd in (None, 0) and tval.text.isdigit():
                src_fd = int(tval.text)
                if src_fd in env.fd_written:
                    cmd_stdin = env.fd_written[src_fd].copy()
                elif src_fd in env.fd_tainted:
                    cmd_stdin = AbsVal(
                        text="", known=False, tainted=True, taint_sources=set(env.fd_tainted[src_fd])
                    )
            elif r.operator in (">", ">>", ">|", "&>", "&>>"):
                stdout_redir_target = tval.text
                stdout_redir_append = r.operator in (">>", "&>>")

        if cmd.heredocs:
            hd_val = self._eval_heredocs(cmd.heredocs, cmd_env, layer_id, depth, cmd_name=head)
            if hd_val is not None:
                cmd_stdin = hd_val
                redir_summaries.append({"op": "<<", "target": hd_val.text[:8192]})

        # Propagate concrete `<(...)` process-substitution payloads referenced as config/file args
        # (e.g. `curl -K <(printf ...)` or `make -f <(printf ...)`) into `redir_summaries` for Pillar C.
        if head in ("curl", "make", "gmake", "bmake") and len(argv) > 1:
            for a_tok in argv[1:]:
                cand_vp = a_tok
                for pfx in ("--config=", "-K", "--file=", "--makefile=", "-f"):
                    if cand_vp.startswith(pfx) and cand_vp[len(pfx):].startswith("/dev/fd/procsub_"):
                        cand_vp = cand_vp[len(pfx):]
                        break
                if cand_vp.startswith("/dev/fd/procsub_") and cand_vp in env.written_files:
                    vp_text = env.written_files[cand_vp].text
                    if vp_text:
                        redir_summaries.append({"op": "<<<", "target": vp_text[:8192]})

        # 6. Update $_ (last expanded argument of SimpleCommand — RS-04!)
        if argv:
            env.set_var("_", AbsVal.concrete(argv[-1]))

        # 7. Alias expansion (when interactive / expand_aliases enabled, unless escaped `\cmd`)
        raw_head_escaped = cmd.words[0].raw.startswith(("\\", "'", '"'))
        if (
            env.expand_aliases
            and not raw_head_escaped
            and head in env.aliases
            and self._alias_depth < MAX_FUNC_CALL_DEPTH
        ):
            alias_body = env.aliases[head]
            expanded_line = alias_body + (" " + " ".join(argv[1:]) if len(argv) > 1 else "")
            self.obfuscation_tags.add("OBF_ALIAS_EXPANSION")
            self._alias_depth += 1
            try:
                _, alias_out = self.unwrap_script_layer(
                    expanded_line,
                    parent_layer_id=layer_id,
                    transform_chain=[f"alias {head}"],
                    depth=depth + 1,
                    env=env,
                )
                return alias_out
            finally:
                self._alias_depth -= 1

        # 8. Record recovered command in flat list & layer provenance
        cmd_tainted = any(v.has_hard_taint() for v in argv_vals)
        cmd_taint_sources: set[str] = set()
        for v in argv_vals:
            if v.has_hard_taint():
                cmd_taint_sources.update(v.taint_sources)
        self._record_recovered_command(
            layer_id=layer_id,
            argv=argv,
            raw_cmd=self._format_raw_cmd(cmd),
            tainted=cmd_tainted,
            taint_sources=cmd_taint_sources,
            in_pipeline=in_pipeline,
            pipeline_index=pipeline_index,
            redirections=redir_summaries,
            prefix_assignments=prefix_map,
        )

        # 9. Dispatch builtins, wrappers, transforms, execution sinks, functions!
        out_val = self._dispatch_command(
            head=head,
            head_full=head_full,
            argv=argv,
            argv_vals=argv_vals,
            cmd=cmd,
            env=env,
            cmd_env=cmd_env,
            stdin=cmd_stdin,
            layer_id=layer_id,
            depth=depth,
            in_pipeline=in_pipeline,
        )

        # 10. Propagate stdout redirection to virtual filesystem tracking (`written_files`/`tainted_files`)
        if stdout_redir_target and stdout_redir_target not in ("/dev/null", "/dev/stderr", "/dev/stdout"):
            if out_val.has_hard_taint():
                env.tainted_files.setdefault(stdout_redir_target, set()).update(out_val.taint_sources)
            elif out_val.known and (out_val.text or out_val.raw_bytes):
                if stdout_redir_append and stdout_redir_target in env.written_files:
                    env.written_files[stdout_redir_target] = AbsVal.concat(
                        [env.written_files[stdout_redir_target], out_val]
                    )
                else:
                    env.written_files[stdout_redir_target] = out_val.copy()
            return AbsVal.concrete("")

        return out_val

    def _record_recovered_command(
        self,
        layer_id: int,
        argv: list[str],
        raw_cmd: str,
        tainted: bool,
        taint_sources: set[str],
        in_pipeline: bool,
        pipeline_index: int,
        redirections: list[dict[str, str]],
        prefix_assignments: dict[str, str],
    ) -> None:
        if not argv:
            return
        canonical = " ".join(argv)
        layer = self._layer_by_id.get(layer_id)
        if layer is not None and canonical not in layer.canonical_commands:
            layer.canonical_commands.append(canonical)
        self.recovered_commands.append(
            {
                "layer_id": layer_id,
                "argv": list(argv),
                "binary": argv[0],
                "resolved_binary": argv[0].rsplit("/", 1)[-1],
                "raw_command": raw_cmd[:512],
                "canonical_command": canonical[:512],
                "tainted": tainted,
                "taint_sources": sorted(taint_sources),
                "in_pipeline": in_pipeline,
                "pipeline_index": pipeline_index,
                "redirections": redirections,
                "prefix_assignments": dict(sorted(prefix_assignments.items())),
            }
        )

    def _format_raw_cmd(self, cmd: hs_parser.SimpleCommand) -> str:
        parts = [w.raw for w in cmd.words]
        return " ".join(parts)

    def _eval_pwsh_verbatim_word(
        self, w: hs_parser.Word, cmd_env: AbsEnv, layer_id: int, depth: int
    ) -> AbsVal:
        """Preserve PS `$var`/backticks verbatim after `pwsh -c`, while evaluating Bash `$(...)`/backtick substs."""
        if len(w.parts) == 1 and isinstance(w.parts[0], hs_parser.SingleQuotedPart):
            return AbsVal.concrete(w.parts[0].text)
        backtick_cls = getattr(hs_parser, "BacktickPart", None)
        cmdsubst_types = (hs_parser.CmdSubstPart, backtick_cls) if backtick_cls else (hs_parser.CmdSubstPart,)

        def _walk_substs(parts_list: list[Any]) -> None:
            for sp in parts_list:
                if isinstance(sp, cmdsubst_types):
                    self._eval_part(sp, cmd_env, layer_id, depth, quoted=True)
                elif isinstance(sp, (hs_parser.DoubleQuotedPart, hs_parser.LocaleQuotedPart)):
                    _walk_substs(sp.parts)
                elif isinstance(sp, hs_parser.ProcSubstPart) and getattr(sp, "body_ast", None) is not None:
                    self._eval_part(sp, cmd_env, layer_id, depth, quoted=True)
                elif isinstance(sp, hs_parser.ArithSubstPart):
                    for emb in getattr(sp, "embedded_substs", ()):
                        self._eval_part(emb, cmd_env, layer_id, depth, quoted=True)

        _walk_substs(w.parts)
        raw_s = w.raw
        if len(raw_s) >= 2 and raw_s[0] == raw_s[-1] and raw_s[0] in ("'", '"'):
            raw_s = raw_s[1:-1]
        return AbsVal.concrete(raw_s)

    @staticmethod
    def _pwsh_verbatim_arg_start(words: list[hs_parser.Word]) -> int | None:
        """Return arg index after `pwsh`/`powershell` `-c`/`-Command` to preserve PS `$var`/backticks."""
        if not words:
            return None
        pwsh_idx: int | None = None
        for idx, w in enumerate(words[:6]):
            tok = w.raw.strip("'\"").rsplit("/", 1)[-1].lower()
            if hs_ps.is_powershell_command(tok):
                pwsh_idx = idx
                break
            if idx == 0 and tok not in ("sudo", "nohup", "env", "doas", "pkexec", "setsid", "timeout"):
                return None
        if pwsh_idx is None:
            return None
        for j in range(pwsh_idx + 1, len(words)):
            flag = words[j].raw.strip("'\"").lower()
            if flag in ("-c", "-command") or (flag.startswith("-co") and "-command".startswith(flag)):
                if j + 1 < len(words) and words[j + 1].raw.strip("'\"") != "-":
                    return j + 1
                return None
        return None

    # ------------------------------------------------------------------------
    # Strict Per-AST-Node Benign eval Allowlist (RS-05)
    # ------------------------------------------------------------------------

    def _check_benign_eval_allowlist(
        self, cmd: hs_parser.SimpleCommand, env: AbsEnv, layer_id: int
    ) -> dict[str, Any] | None:
        """RS-05: Strict allowlist for eval \"$(ssh-agent -s)\", eval \"$(dircolors -b)\", etc.

        Requires:
        - Zero Pillar A spoofing, zero env_hooks, zero PATH hijack, zero aliasing/shadowing.
        - No prefix assignments, no redirections, no heredocs on eval.
        - Exactly 1 argument: \"$(...)\" or $(...) containing exactly ONE SimpleCommand
          with purely literal words matching BENIGN_EVAL_ALLOWLIST.
        """
        if self.has_pillar_a_spoofing or self.env_hooks or self.unlisted_sinks or env.path_modified:
            return None
        if cmd.assignments or cmd.redirections or cmd.heredocs:
            return None
        if len(cmd.words) != 2:
            return None
        if cmd.words[0].raw != "eval":
            return None
        if "eval" in env.aliases or "eval" in env.functions:
            return None

        arg_w = cmd.words[1]
        cs: hs_parser.CmdSubstPart | None = None
        if len(arg_w.parts) == 1 and isinstance(arg_w.parts[0], hs_parser.CmdSubstPart):
            cs = arg_w.parts[0]
        elif (
            len(arg_w.parts) == 1
            and isinstance(arg_w.parts[0], hs_parser.DoubleQuotedPart)
            and len(arg_w.parts[0].parts) == 1
            and isinstance(arg_w.parts[0].parts[0], hs_parser.CmdSubstPart)
        ):
            cs = arg_w.parts[0].parts[0]
        if cs is None:
            return None

        inner_stmts = cs.body_ast.statements
        if len(inner_stmts) != 1 or not isinstance(inner_stmts[0], hs_parser.SimpleCommand):
            return None
        inner = inner_stmts[0]
        if inner.assignments or inner.redirections or inner.heredocs or not inner.words:
            return None

        # Every word inside $(...) must be purely literal (no quoting splits, vars, globs, nested $())
        lit_words: list[str] = []
        for iw in inner.words:
            if len(iw.parts) != 1 or not isinstance(iw.parts[0], hs_parser.LiteralPart):
                return None
            if "\\" in iw.raw:
                return None
            lit_words.append(iw.parts[0].text)

        tool_full = lit_words[0]
        tool_base = tool_full.rsplit("/", 1)[-1]
        flags_tuple = tuple(lit_words[1:])

        # Zero shadowing via alias, function, hash -p, or enable -f!
        if (
            tool_full in env.aliases
            or tool_base in env.aliases
            or tool_full in env.functions
            or tool_base in env.functions
            or tool_full in env.shadowed_commands
            or tool_base in env.shadowed_commands
            or tool_full in env.hashed_commands
            or tool_base in env.hashed_commands
        ):
            return None

        if (tool_full, flags_tuple) in BENIGN_EVAL_ALLOWLIST:
            return {
                "layer_id": layer_id,
                "tool": tool_full,
                "args": list(flags_tuple),
                "raw": f"eval {arg_w.raw}",
            }
        return None

    # ------------------------------------------------------------------------
    # Command Dispatcher (Builtins, Wrappers, Transforms, Execution Sinks)
    # ------------------------------------------------------------------------

    def _dispatch_command(
        self,
        head: str,
        head_full: str,
        argv: list[str],
        argv_vals: list[AbsVal],
        cmd: hs_parser.SimpleCommand,
        env: AbsEnv,
        cmd_env: AbsEnv,
        stdin: AbsVal | None,
        layer_id: int,
        depth: int,
        in_pipeline: bool,
    ) -> AbsVal:
        # ---- Builtins mutating AbsEnv ----
        if head in (":", "true", "false"):
            env.last_exit_status = 1 if head == "false" else 0
            return AbsVal.concrete("")

        if head in ("export", "declare", "typeset", "local", "readonly"):
            return self._builtin_declare(head, argv, argv_vals, cmd, env, layer_id, depth)

        if head == "unset":
            for a in argv[1:]:
                if not a.startswith("-"):
                    env.unset_var(a)
            return AbsVal.concrete("")

        if head == "set":
            if "--" in argv[1:]:
                idx = argv.index("--", 1)
                env.positional_params = [v.copy() for v in argv_vals[idx + 1 :]]
            return AbsVal.concrete("")

        if head == "shopt":
            if "-s" in argv and "expand_aliases" in argv:
                env.expand_aliases = True
            elif "-u" in argv and "expand_aliases" in argv:
                env.expand_aliases = False
            return AbsVal.concrete("")

        if head == "alias":
            return self._builtin_alias(argv, env, layer_id, depth)

        if head == "unalias":
            for a in argv[1:]:
                if a == "-a":
                    env.aliases.clear()
                elif not a.startswith("-"):
                    env.aliases.pop(a, None)
            return AbsVal.concrete("")

        if head == "read":
            return self._builtin_read(argv, env, cmd_env, stdin, layer_id, depth)

        if head in ("mapfile", "readarray"):
            return self._builtin_mapfile(argv, env, stdin, layer_id, depth)

        if head == "hash":
            return self._builtin_hash(argv, env, layer_id)

        if head == "let":
            for arg_v in argv_vals[1:]:
                if arg_v.has_hard_taint():
                    self._add_opaque_event(
                        "let", "tainted_arg_in_let", arg_v.taint_sources, layer_id, arg_v.text
                    )
                self._eval_arith_context(arg_v.text, [], env, layer_id, depth, sink_label="let")
            return AbsVal.concrete("")

        # ---- RS-02 Unlisted Bash Builtin Execution Sinks ----
        if head == "trap":
            return self._builtin_trap(argv, argv_vals, env, layer_id, depth)

        if head == "enable":
            if "-f" in argv[1:]:
                self._add_unlisted_sink(
                    kind="ENABLE_DLOPEN",
                    command="enable",
                    detail=" ".join(argv),
                    layer_id=layer_id,
                    severity="CRITICAL",
                )
                f_idx = argv.index("-f", 1)
                for bname in argv[f_idx + 2 :]:
                    if not bname.startswith("-"):
                        env.record_shadow(bname, "enable_f", " ".join(argv), layer_id)
            return AbsVal.concrete("")

        if head == "bind":
            return self._builtin_bind(argv, argv_vals, env, layer_id, depth)

        if head in ("complete", "compgen"):
            return self._builtin_complete(head, argv, argv_vals, env, layer_id, depth)

        if head == "fc":
            if any(a.startswith("-s") or a == "-s" for a in argv[1:]):
                self._add_unlisted_sink(
                    kind="FC_HISTORY_EXEC",
                    command="fc",
                    detail=" ".join(argv),
                    layer_id=layer_id,
                    severity="HIGH",
                )
            return AbsVal.concrete("")

        # ---- Execution Sinks: eval, source/., bash/sh/dash/zsh/ksh ----
        if head == "eval":
            return self._sink_eval(argv, argv_vals, env, cmd_env, stdin, layer_id, depth)

        if head in ("source", "."):
            return self._sink_source(argv, argv_vals, env, cmd_env, stdin, layer_id, depth)

        if head in _SHELL_INTERPRETERS:
            return self._sink_shell(head, argv, argv_vals, env, cmd_env, stdin, layer_id, depth)

        # ---- Command Wrappers (env, sudo, su, nohup, timeout, pkexec, doas, xargs, find) ----
        if head in _WRAPPER_CMDS:
            return self._dispatch_wrapper(head, argv, argv_vals, cmd, env, cmd_env, stdin, layer_id, depth, in_pipeline)

        if head == "xargs":
            return self._dispatch_xargs(argv, argv_vals, env, stdin, layer_id, depth)

        if head == "find":
            return self._dispatch_find(argv, argv_vals, env, layer_id, depth)

        # ---- User-Defined Shell Functions ----
        if head in env.functions and self._func_call_depth < MAX_FUNC_CALL_DEPTH:
            fn_env = env.clone()
            fn_env.positional_params = [v.copy() for v in argv_vals[1:]]
            self._func_call_depth += 1
            try:
                return self.eval_node(env.functions[head], fn_env, layer_id, depth, stdin=stdin)
            finally:
                self._func_call_depth -= 1

        # ---- Data Producers & Pipeline Transforms ----
        if head == "echo":
            return self._cmd_echo(argv, argv_vals)

        if head == "printf":
            return self._cmd_printf(argv, argv_vals, env, layer_id, depth)

        if head == "cat":
            return self._cmd_cat(argv, argv_vals, env, stdin)

        if head == "tee":
            return self._cmd_tee(argv, env, stdin)

        if head in ("mv", "cp", "ln", "install"):
            return self._cmd_file_transfer(head, argv, env)

        if head == "base64":
            return self._cmd_base64(argv, env, stdin, layer_id)

        if head == "base32":
            return self._cmd_base32(argv, env, stdin, layer_id)

        if head == "openssl":
            return self._cmd_openssl(argv, argv_vals, stdin, layer_id)

        if head in ("gpg", "gpg2"):
            if any(a in ("-d", "--decrypt") for a in argv[1:]):
                return AbsVal.opaque("encrypted_stream:gpg")
            return AbsVal.opaque("unknown_cmd:gpg")

        if head == "xxd":
            return self._cmd_xxd(argv, env, stdin, layer_id)

        if head == "od":
            if stdin is not None and stdin.known:
                rb = stdin.raw_bytes if stdin.raw_bytes is not None else stdin.text.encode("utf-8", errors="replace")
                r = _emulate_od(rb, argv)
                if r is not None:
                    return AbsVal.concrete(r)
            return AbsVal.opaque("unknown_cmd:od")

        if head == "uudecode":
            inp = self._resolve_cmd_input_stream(argv, env, stdin, flags_with_arg=("-o",))
            if inp is not None and inp.known:
                dec = _emulate_uudecode(inp.text)
                if dec is not None:
                    self.obfuscation_tags.add("OBF_UUDECODE")
                    return self._bytes_to_absval(dec, "uudecode", layer_id)
            return AbsVal.opaque("unknown_cmd:uudecode")

        if head == "rev":
            inp = self._resolve_cmd_input_stream(argv, env, stdin)
            if inp is not None and inp.known:
                self.obfuscation_tags.add("OBF_REV_PIPELINE")
                lines = inp.text.split("\n")
                trailing = inp.text.endswith("\n")
                if trailing:
                    lines = lines[:-1]
                rev_txt = "\n".join(ln[::-1] for ln in lines) + ("\n" if trailing else "")
                return AbsVal.concrete(rev_txt)
            return inp.copy() if inp is not None else AbsVal.opaque("unknown_cmd:rev")

        if head == "tac":
            inp = self._resolve_cmd_input_stream(argv, env, stdin, flags_with_arg=("-s", "--separator"))
            if inp is not None and inp.known:
                lines = inp.text.splitlines()
                return AbsVal.concrete("\n".join(reversed(lines)) + ("\n" if inp.text.endswith("\n") else ""))
            return inp.copy() if inp is not None else AbsVal.opaque("unknown_cmd:tac")

        if head == "tr":
            if stdin is not None and stdin.known:
                res = _emulate_tr(stdin.text, argv)
                if res is not None:
                    self.obfuscation_tags.add("OBF_TR_SUBST")
                    return AbsVal.concrete(res)
            return stdin.copy() if stdin is not None else AbsVal.opaque("unknown_cmd:tr")

        if head == "sed":
            inp = self._resolve_sed_input_stream(argv, env, stdin)
            if inp is not None and inp.known:
                res = _emulate_sed(inp.text, argv)
                if res is not None:
                    self.obfuscation_tags.add("OBF_SED_TRANSFORM")
                    return AbsVal.concrete(res)
            return inp.copy() if inp is not None else AbsVal.opaque("unknown_cmd:sed")

        if head in ("awk", "gawk", "mawk", "nawk"):
            return self._cmd_awk(head, argv, env, stdin, layer_id, depth)

        if head == "cut":
            inp = self._resolve_cmd_input_stream(argv, env, stdin, flags_with_arg=("-d", "-f", "-c", "-b"))
            if inp is not None and inp.known:
                res = _emulate_cut(inp.text, argv)
                if res is not None:
                    return AbsVal.concrete(res)
            return AbsVal.opaque("unknown_cmd:cut")

        if head == "dd":
            if stdin is not None and stdin.known:
                rb = stdin.raw_bytes if stdin.raw_bytes is not None else stdin.text.encode("utf-8", errors="replace")
                res = _emulate_dd(rb, argv)
                if res is not None:
                    self.obfuscation_tags.add("OBF_DD_SWAB")
                    return self._bytes_to_absval(res, "dd conv=swab", layer_id)
            return AbsVal.opaque("unknown_cmd:dd")

        if head in ("gzip", "gunzip", "zcat", "bzip2", "bunzip2", "bzcat", "xz", "unxz", "xzcat", "lzma", "unlzma", "lzcat"):
            return self._cmd_decompress(head, argv, env, stdin, layer_id)

        if head in ("head", "tail", "fold"):
            if stdin is not None and stdin.known:
                return self._cmd_slice_stream(head, argv, stdin)
            return AbsVal.opaque(f"host_file:{head}")

        # ---- PowerShell-on-Linux (`pwsh`, `powershell`, `powershell.exe`) ----
        if hs_ps.is_powershell_command(head):
            return self._cmd_powershell(head, argv, env, stdin, layer_id)

        # ---- Embedded Interpreters (python3/3.12 -c, perl -e, node -e, ruby -e, php -r, or piped stdin) ----
        if head in _EMBEDDED_INTERPRETERS or hs_py.is_python_command(head):
            return self._cmd_embedded_interpreter(head, argv, argv_vals, env, stdin, layer_id, depth)

        # ---- Scheduled Job Installers (`crontab`, `at`, `batch`) ----
        if head == "crontab":
            return self._cmd_crontab(argv, env, stdin, layer_id, depth)

        if head in ("at", "batch"):
            return self._cmd_at_batch(head, argv, env, stdin, layer_id, depth)

        # ---- Network Downloaders (Track tainted_files for RS-06 + Remote Fetch Taint for H4!) ----
        if head in _REMOTE_FETCH_CMDS:
            return self._cmd_remote_fetch(head, argv, env)

        # ---- Runtime / Host Probes (H4 Taint!) ----
        if head in _RUNTIME_PROBE_CMDS:
            return AbsVal.opaque(f"runtime_probe:{head}")

        # ---- Direct invocation of a downloaded tainted file (RS-06: /tmp/a or ./a) ----
        if head_full in env.tainted_files:
            self._add_opaque_event(
                sink=head_full,
                reason="exec_of_tainted_downloaded_file",
                taint_sources=env.tainted_files[head_full],
                layer_id=layer_id,
                detail=" ".join(argv),
            )
            return AbsVal.opaque(f"tainted_file_exec:{head_full}")
        if head_full in env.written_files:
            script_val = env.written_files[head_full]
            if script_val.text.strip():
                _, out = self.unwrap_script_layer(
                    script_val.text,
                    parent_layer_id=layer_id,
                    transform_chain=[f"exec written file {head_full}"],
                    depth=depth + 1,
                    env=env.clone(),
                )
                return out

        # Default unknown external command -> opaque stdout
        return AbsVal.opaque(f"unknown_cmd:{head}")

    def _cmd_powershell(
        self,
        head: str,
        argv: list[str],
        env: AbsEnv,
        stdin: AbsVal | None,
        layer_id: int,
    ) -> AbsVal:
        """Handle `pwsh`/`powershell` stdin taint, tainted script files, and artifact extraction."""
        st_txt = stdin.text if (stdin is not None and stdin.known) else ""
        if stdin is not None and (stdin.has_hard_taint() or not stdin.known):
            inv_chk = hs_ps.unwrap_pwsh_invocation(argv)
            if not inv_chk["script_text"] or inv_chk["reads_stdin"]:
                self._add_opaque_event(
                    sink=f"| {head}",
                    reason="tainted_or_opaque_stream_into_interpreter",
                    taint_sources=stdin.taint_sources or {"opaque_stdin"},
                    layer_id=layer_id,
                )
                return AbsVal.opaque(f"pipe_{head}_opaque")
        inv = hs_ps.unwrap_pwsh_invocation(argv, stdin_text=st_txt)
        if inv["file_target"] and inv["file_target"] in env.tainted_files:
            self._add_opaque_event(
                sink=head,
                reason="interpreter_exec_of_tainted_file",
                taint_sources=env.tainted_files[inv["file_target"]],
                layer_id=layer_id,
                detail=inv["file_target"],
            )
        if inv["script_text"].strip():
            self._add_artifact(
                inv["script_text"].encode("utf-8", errors="replace"),
                artifact_type="powershell",
                ext="ps1",
                source_transform=f"{head} -EncodedCommand" if inv["encoded_command"] else f"{head} -c",
                layer_id=layer_id,
            )
            if inv["reads_stdin"] and self.recovered_commands:
                self.recovered_commands[-1]["stdin_text"] = inv["script_text"][:8192]
        return AbsVal.opaque(f"interp_stdout:{head}")



# ============================================================================
# Broken-Paste Normalization & Visual-Spoofing De-Spoof Recovery (H7)
# ============================================================================

_HOMOGLYPH_TRANS = str.maketrans(
    {
        "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
        "\u0443": "y", "\u0445": "x", "\u0455": "s", "\u0456": "i", "\u0458": "j",
        "\u04cf": "l", "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K",
        "\u041c": "M", "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C",
        "\u0422": "T", "\u0425": "X", "\u03b1": "a", "\u03b5": "e", "\u03b9": "i",
        "\u03ba": "k", "\u03bd": "v", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t",
        "\u03c5": "u", "\u03c7": "x", "\u0391": "A", "\u0392": "B", "\u0395": "E",
        "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O", "\u03a1": "P",
        "\u03a4": "T", "\u03a7": "X",
    }
)

_DESPOOF_TRIGGER_FLAGS: frozenset[str] = frozenset(
    {
        "HS_SPOOF_ANSI_CSI",
        "HS_SPOOF_ANSI_CONCEAL",
        "HS_SPOOF_ANSI_CURSOR_ERASE",
        "HS_SPOOF_ANSI_OSC",
        "HS_SPOOF_OSC_TITLE",
        "HS_SPOOF_OSC8_HYPERLINK",
        "HS_SPOOF_OSC52_CLIPBOARD",
        "HS_SPOOF_ANSI_DCS_APC_SOS_PM",
        "HS_SPOOF_BRACKETED_PASTE_BREAK",
        "HS_SPOOF_BIDI_OVERRIDE",
        "HS_SPOOF_UNICODE_TAGS",
        "HS_SPOOF_ZERO_WIDTH",
        "HS_SPOOF_NONSTANDARD_NEWLINE",
        "HS_SPOOF_HOMOGLYPH",
    }
)

_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_DCS_RE = re.compile(r"\x1b[PX^_][^\x1b]*(?:\x1b\\|$)")
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-9;?]*[ -/]*[@-~]")
_INVIS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad\u034f\u061c]")

_BOX_BORDER_LINE_RE = re.compile(r"^[ \t]*[┌┐└┘├┤┬┴┼─━═╭╮╯╰]+[ \t]*$")
_KALI_TOP_RE = re.compile(r"^[ \t]*┌──\([^)\n]+\)-\[[^\]\n]*\][ \t]*$")
_KALI_BOT_RE = re.compile(r"^[ \t]*└─[$#%][ \t]+")
_USER_HOST_PROMPT_RE = re.compile(
    r"^[ \t]*(?:\([A-Za-z0-9._-]+\)[ \t]+)?[A-Za-z0-9._-]+@[A-Za-z0-9._-]+:[^\s$#]*[$#][ \t]+"
)
_PS_PROMPT_RE = re.compile(r"^[ \t]*PS[ \t]+[^\s>]+>[ \t]+")
_LINE_NUM_PREFIX_RE = re.compile(r"^[ \t]*\d{1,4}(?::[ \t]+|\.[ \t]+(?=[$#%][ \t]))")
_ROOT_PROMPT_CMDS: frozenset[str] = frozenset(
    {
        "rm", "chmod", "chown", "cat", "curl", "wget", "apt", "apt-get", "dnf", "yum",
        "pacman", "systemctl", "service", "useradd", "usermod", "passwd", "iptables",
        "ufw", "mount", "dd", "mkfs", "tar", "find", "cp", "mv", "tee", "echo", "shred",
        "kill", "pkill", "ip", "ss", "ls", "df", "lsblk", "sudo", "bash", "sh", "python3",
    }
)


def _normalize_broken_paste_text(logical_text: str) -> str:
    """Normalize copy-paste formatting artifacts (prompts, smart quotes, NBSP, box borders, wraps).

    Runs strictly AFTER Pillar A raw byte forensics so zero spoofing indicators are ever lost.
    """
    if not logical_text or len(logical_text) > hs_parser.MAX_INPUT_BYTES:
        return logical_text

    # 1. Smart quotes & non-breaking spaces -> ASCII equivalents
    txt = (
        logical_text.replace("\u201c", '"')
        .replace("\u201d", '"')
        .replace("\u2018", "'")
        .replace("\u2019", "'")
        .replace("\u00a0", " ")
        .replace("\u2007", " ")
        .replace("\u202f", " ")
    )

    raw_lines = txt.split("\n")
    non_empty = [ln for ln in raw_lines if ln.strip()]
    all_hash_prompt = bool(non_empty) and all(
        ln.lstrip().startswith("# ") and not ln.lstrip().startswith("#!") for ln in non_empty
    )
    if all_hash_prompt:
        first_toks = [ln.lstrip()[2:].strip().split(None, 1)[0].rsplit("/", 1)[-1] for ln in non_empty if ln.lstrip()[2:].strip()]
        if not first_toks or not all(t in _ROOT_PROMPT_CMDS for t in first_toks):
            all_hash_prompt = False

    cleaned_lines: list[str] = []
    prev_ended_backslash = False
    for ln in raw_lines:
        if _BOX_BORDER_LINE_RE.match(ln) or _KALI_TOP_RE.match(ln):
            prev_ended_backslash = False
            continue
        cur = ln
        # Strip box-drawing vertical pane edges `│ ... │` or `│ ...`
        stripped_edge = cur.strip()
        if stripped_edge.startswith(("│", "┃", "║")):
            cur = stripped_edge.lstrip("│┃║").rstrip("│┃║").strip()
        cur = _KALI_BOT_RE.sub("", cur, count=1)
        cur = _LINE_NUM_PREFIX_RE.sub("", cur, count=1)
        cur = _PS_PROMPT_RE.sub("", cur, count=1)
        cur = _USER_HOST_PROMPT_RE.sub("", cur, count=1)
        if re.match(r"^[ \t]*[$%][ \t]+", cur):
            cur = re.sub(r"^[ \t]*[$%][ \t]+", "", cur, count=1)
        elif all_hash_prompt and cur.lstrip().startswith("# "):
            cur = cur.lstrip()[2:]
        elif prev_ended_backslash and re.match(r"^[ \t]*>[ \t]+", cur):
            cur = re.sub(r"^[ \t]*>[ \t]+", "", cur, count=1)

        # Rejoin wrapped leading pipe onto previous non-empty line (`curl ... \n| sudo bash`)
        if cleaned_lines and re.match(r"^[ \t]*\|(?![|])", cur) and not cleaned_lines[-1].rstrip().endswith("\\"):
            cleaned_lines[-1] = cleaned_lines[-1].rstrip() + " " + cur.lstrip()
        else:
            cleaned_lines.append(cur)
        prev_ended_backslash = cur.rstrip().endswith("\\")

    out = "\n".join(cleaned_lines)
    # Rejoin hard-wrapped download output path: `curl ... -o /tmp/\nagent` -> `-o /tmp/agent`
    out = re.sub(r"((?:-[oO]|--output|--output-document)[ \t]+/[^\s\n]+/)\n([A-Za-z0-9._-]+)", r"\1\2", out)
    return out


def _despoof_text_for_recovery(logical_text: str, spoof_flags: list[str]) -> str | None:
    """Strip ANSI, BiDi, zero-width, non-standard newlines, and homoglyphs to recover hidden commands."""
    if not (set(spoof_flags) & _DESPOOF_TRIGGER_FLAGS):
        return None
    txt = logical_text
    txt = _ANSI_OSC_RE.sub("", txt)
    txt = _ANSI_DCS_RE.sub("", txt)
    txt = _ANSI_CSI_RE.sub("", txt)
    txt = txt.replace("\u2028", "\n").replace("\u2029", "\n").replace("\u0085", "\n")
    txt = hs_gate_rules.strip_adversarial_invisible_chars(txt)
    if "HS_SPOOF_HOMOGLYPH" in spoof_flags:
        txt = txt.translate(_HOMOGLYPH_TRANS)
    return txt if txt != logical_text and txt.strip() else None


# ============================================================================
# Public Entrypoint: analyze_pillar_b(raw_bytes: bytes | str) -> dict
# ============================================================================


def analyze_pillar_b(
    raw_bytes: bytes | str,
    *,
    serialize_ast: bool = True,
    return_ast: bool = False,
) -> dict[str, Any] | tuple[dict[str, Any], hs_parser.Script]:
    """Unified Pillar B entrypoint: runs Pillar A + bounded symbolic Bash deobfuscator
    & recursive multi-layer unwrapper, returning deterministic JSON-serializable output.
    """
    if isinstance(raw_bytes, str):
        data = raw_bytes.encode("utf-8", errors="surrogateescape")
    elif isinstance(raw_bytes, (bytes, bytearray)):
        data = bytes(raw_bytes)
    else:
        raise TypeError(f"Expected bytes or str, got {type(raw_bytes).__name__}")

    pillar_a, parsed_ast = hs_parser.analyze_pillar_a(
        data, serialize_ast=serialize_ast, return_ast=True
    )
    logical_text = pillar_a["visual_forensics"]["actual_logical_command"]
    norm_text = _normalize_broken_paste_text(logical_text)
    raw_decoded = data[:hs_parser.MAX_INPUT_BYTES].decode("utf-8", errors="replace")
    if norm_text == raw_decoded:
        root_ast = parsed_ast
    else:
        root_ast = hs_parser.parse_bash(norm_text)

    evaluator = _SymbolicEvaluator(pillar_a)
    root_layer, _ = evaluator.unwrap_script_layer(
        source_text=norm_text,
        parent_layer_id=None,
        transform_chain=["raw_input"],
        depth=0,
        env=evaluator.root_env,
        preparsed_ast=root_ast,
    )

    # When visual spoofing / ANSI / BiDi / zero-width / nonstandard-newline / homoglyphs were
    # detected on raw bytes, ALSO unwrap the de-spoofed command intent cleanly into Layer 1!
    spoof_flags = list(pillar_a.get("spoof_flags", []))
    despoofed = _despoof_text_for_recovery(norm_text, spoof_flags)
    if despoofed is not None:
        evaluator.unwrap_script_layer(
            source_text=despoofed,
            parent_layer_id=0,
            transform_chain=["despoof_visual_homoglyph"],
            depth=1,
            env=evaluator.root_env.clone(),
        )
    if "HS_SPOOF_UNICODE_TAGS" in spoof_flags:
        tag_inline = hs_gate_rules.decode_inline_tag_split_text(norm_text)
        if tag_inline is not None and tag_inline != despoofed:
            evaluator.unwrap_script_layer(
                source_text=tag_inline,
                parent_layer_id=0,
                transform_chain=["despoof_unicode_tag_inline"],
                depth=1,
                env=evaluator.root_env.clone(),
            )

    # Flatten shadowed commands deterministically
    shadowed_flat: list[dict[str, Any]] = []
    for k in sorted(evaluator.root_env.shadowed_commands.keys()):
        shadowed_flat.extend(evaluator.root_env.shadowed_commands[k])

    # Build canonical script view (unfolded commands across all layers for Pillar C & D)
    canonical_lines: list[str] = []
    seen_lines: set[str] = set()
    for rc in evaluator.recovered_commands:
        c = rc["canonical_command"]
        if c and c not in seen_lines:
            seen_lines.add(c)
            canonical_lines.append(c)
    canonical_script = "\n".join(canonical_lines)

    tainted_files_dict = {
        k: sorted(v) for k, v in sorted(evaluator.root_env.tainted_files.items())
    }

    result = {
        "schema_version": "hearthshell.pillar_b.v1",
        "input_sha256": pillar_a["input_sha256"],
        "input_bytes_len": pillar_a["input_bytes_len"],
        "pillar_a": pillar_a,
        "normalized_logical_text": norm_text[:8192],
        "provenance_tree": root_layer.to_dict() if root_layer is not None else {},
        "layers": [
            {
                "layer_id": l.layer_id,
                "parent_layer_id": l.parent_layer_id,
                "transform_chain": list(l.transform_chain),
                "sha256": l.sha256,
                "bytes_len": l.bytes_len,
                "source_text": l.source_text[:8192],
                "canonical_commands": list(l.canonical_commands),
            }
            for l in evaluator.layers
        ],
        "max_layer_depth": evaluator.max_layer_depth,
        "canonical_script": canonical_script,
        "recovered_commands": evaluator.recovered_commands,
        "obfuscation_tags": sorted(evaluator.obfuscation_tags),
        "env_hooks": evaluator.env_hooks,
        "unlisted_sinks": evaluator.unlisted_sinks,
        "shadowed_commands": shadowed_flat,
        "tainted_files": tainted_files_dict,
        "opaque_dynamic_exec_events": evaluator.opaque_dynamic_exec_events,
        "extracted_artifacts": evaluator.extracted_artifacts,
        "benign_allowlisted_evals": evaluator.benign_allowlisted_evals,
        "budget_exceeded": evaluator.budget_exceeded,
        "budget_flags": list(evaluator.budget_flags),
        "eval_steps_used": evaluator.eval_steps,
    }
    if return_ast:
        return result, root_ast
    return result

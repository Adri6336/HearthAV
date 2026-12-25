# SPDX-License-Identifier: GPL-2.0-only
"""HearthShell Pillar B Bash builtins, execution sinks, and wrapper dispatch mixin."""

from __future__ import annotations

import re
from typing import Any

import hearthshell_parser as hs_parser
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


class _BuiltinsAndWrappersMixin:
    """Shell builtin handlers, eval/source/sh sinks, and process wrapper dispatch."""

    def _builtin_declare(
        self,
        head: str,
        argv: list[str],
        argv_vals: list[AbsVal],
        cmd: hs_parser.SimpleCommand,
        env: AbsEnv,
        layer_id: int,
        depth: int,
    ) -> AbsVal:
        flags: set[str] = set()
        if head == "export":
            flags.add("x")
        elif head == "readonly":
            flags.add("r")

        i = 1
        while i < len(argv) and argv[i].startswith("-") and argv[i] != "--":
            for fl in argv[i][1:]:
                flags.add(fl)
            i += 1
        if i < len(argv) and argv[i] == "--":
            i += 1

        for idx in range(i, len(argv)):
            raw_item = argv[idx]
            item_val = argv_vals[idx]
            eq = raw_item.find("=")
            if eq != -1:
                vname = raw_item[:eq]
                append = False
                if vname.endswith("+"):
                    vname = vname[:-1]
                    append = True
                rhs_str = raw_item[eq + 1 :]
                rhs_val = AbsVal(
                    text=rhs_str,
                    known=item_val.known,
                    tainted=item_val.tainted,
                    taint_sources=set(item_val.taint_sources),
                )
                if "n" in flags:
                    env.attrs.setdefault(vname, set()).add("n")
                    env.namerefs[vname] = rhs_str.strip()
                    self.obfuscation_tags.add("OBF_NAMEREF")
                else:
                    env.attrs.setdefault(vname, set()).update(flags)
                    if "i" in flags:
                        ival, ik, it, its = self._eval_arith_context(
                            rhs_str, [], env, layer_id, depth, f"{head} -i {vname}"
                        )
                        if ik:
                            rhs_val = AbsVal.concrete(str(ival))
                        elif it:
                            rhs_val = AbsVal(text=rhs_str, known=False, tainted=True, taint_sources=its)
                    env.set_var(vname, rhs_val, append=append)
                if "x" in flags:
                    env.exported_vars.add(vname)
                    self._inspect_env_hook(vname, rhs_val, "export", "", env, layer_id, depth)
                else:
                    self._inspect_env_hook(vname, rhs_val, "assignment", "", env, layer_id, depth)
            else:
                vname = raw_item
                env.attrs.setdefault(vname, set()).update(flags)
                if "x" in flags:
                    env.exported_vars.add(vname)
                    self._inspect_env_hook(vname, env.get_var(vname), "export", "", env, layer_id, depth)
        return AbsVal.concrete("")

    def _builtin_alias(
        self, argv: list[str], env: AbsEnv, layer_id: int, depth: int
    ) -> AbsVal:
        for arg in argv[1:]:
            if arg.startswith("-"):
                continue
            eq = arg.find("=")
            if eq <= 0:
                continue
            aname = arg[:eq]
            aval = arg[eq + 1 :]
            env.aliases[aname] = aval
            if aname in _SENSITIVE_SHADOW_COMMANDS:
                env.record_shadow(aname, "alias", aval, layer_id)
                self._add_unlisted_sink(
                    kind="ALIAS_SHADOW",
                    command=aname,
                    detail=f"alias {aname}='{aval[:160]}'",
                    layer_id=layer_id,
                    severity="HIGH",
                )
            # Statically inspect alias definition payload even if not yet invoked (RS-02)!
            # Bound eager unwrapping on massive benign alias floods while always inspecting
            # shadows of sensitive commands or aliases with dangerous shell/network tokens.
            is_sensitive_alias = aname in _SENSITIVE_SHADOW_COMMANDS or any(
                tok in aval
                for tok in ("|", ";", "&", "$(", "`", "curl", "wget", "http://", "https://", "eval", "exec", "bash", "sh ", "python", "pwsh", "/dev/tcp", "nc ", "socat", "chmod", "sudo", "crontab", "rm ")
            )
            if aval.strip() and self._alias_depth < MAX_FUNC_CALL_DEPTH and (
                is_sensitive_alias or self._alias_def_unwraps < 32
            ):
                self._alias_def_unwraps += 1
                self._alias_depth += 1
                try:
                    self.unwrap_script_layer(
                        aval,
                        parent_layer_id=layer_id,
                        transform_chain=[f"alias def {aname}"],
                        depth=depth + 1,
                        env=env.clone(),
                    )
                finally:
                    self._alias_depth -= 1
        return AbsVal.concrete("")

    def _builtin_hash(
        self, argv: list[str], env: AbsEnv, layer_id: int
    ) -> AbsVal:
        """Track `hash -p <path> <name>` command hash-table hijacking (RS-05)."""
        p_path: str | None = None
        names: list[str] = []
        i = 1
        while i < len(argv):
            a = argv[i]
            if a == "--":
                names.extend(argv[i + 1 :])
                break
            if a == "-p" and i + 1 < len(argv):
                p_path = argv[i + 1]
                i += 2
                continue
            if a.startswith("-p") and len(a) > 2:
                p_path = a[2:]
                i += 1
                continue
            if a.startswith("-"):
                i += 1
                continue
            names.append(a)
            i += 1
        if p_path is not None and names:
            for nm in names:
                env.hashed_commands[nm] = p_path
                env.record_shadow(nm, "hash_p", f"hash -p {p_path} {nm}", layer_id)
                self._add_unlisted_sink(
                    kind="HASH_TABLE_HIJACK",
                    command="hash -p",
                    detail=f"hash -p {p_path} {nm}",
                    layer_id=layer_id,
                    severity="HIGH",
                )
        return AbsVal.concrete("")

    def _builtin_read(
        self,
        argv: list[str],
        env: AbsEnv,
        cmd_env: AbsEnv,
        stdin: AbsVal | None,
        layer_id: int,
        depth: int,
    ) -> AbsVal:
        """RS-04: Emulate read -r / -a / -d using scoped cmd_env IFS while writing targets to global env!"""
        arr_target: str | None = None
        var_names: list[str] = []
        delim: str = "\n"
        has_custom_delim = False
        i = 1
        while i < len(argv):
            a = argv[i]
            if a == "--":
                var_names.extend(argv[i + 1 :])
                break
            if a.startswith("-") and len(a) > 1:
                flags = a[1:]
                j = 0
                consumed_next = False
                while j < len(flags):
                    fl = flags[j]
                    if fl == "a":
                        rest = flags[j + 1 :]
                        if rest:
                            arr_target = rest
                        elif i + 1 < len(argv):
                            arr_target = argv[i + 1]
                            consumed_next = True
                        break
                    if fl == "d":
                        has_custom_delim = True
                        rest = flags[j + 1 :]
                        if rest:
                            delim = rest
                        elif i + 1 < len(argv):
                            delim = argv[i + 1]
                            consumed_next = True
                        break
                    if fl in ("n", "N", "p", "t", "u", "i"):
                        rest = flags[j + 1 :]
                        if not rest and i + 1 < len(argv):
                            consumed_next = True
                        break
                    j += 1
                i += 2 if consumed_next else 1
                continue
            var_names.append(a)
            i += 1

        if stdin is None or not stdin.known:
            tval = stdin.copy() if stdin is not None else AbsVal.opaque("runtime_read")
            if arr_target:
                env.set_array(arr_target, [tval])
            else:
                for vn in (var_names or ["REPLY"]):
                    env.set_var(vn, tval)
                    rname, _ = env.resolve_nameref(vn)
                    self._inspect_env_hook(rname, tval, "read", "", env, layer_id, depth)
            return AbsVal.concrete("")

        # Extract record according to -d delimiter (default '\n'; -d '' reads until NUL / EOF)
        if has_custom_delim:
            if delim == "":
                line = stdin.text.split("\x00", 1)[0]
            else:
                line = stdin.text.split(delim[0], 1)[0]
        else:
            line = stdin.text.split("\n", 1)[0]

        ifs = cmd_env.get_ifs()
        if arr_target:
            parts = split_posix_ifs(line, ifs)
            env.set_array(arr_target, [AbsVal.concrete(p) for p in parts])
            return AbsVal.concrete("")

        if not var_names:
            env.set_var("REPLY", AbsVal.concrete(line))
            return AbsVal.concrete("")

        if len(var_names) == 1:
            ifs_ws = {c for c in ifs if c in (" ", "\t", "\n")}
            trimmed = line.strip("".join(ifs_ws)) if ifs_ws else line
            av = AbsVal.concrete(trimmed)
            env.set_var(var_names[0], av)
            rname, _ = env.resolve_nameref(var_names[0])
            self._inspect_env_hook(rname, av, "read", "", env, layer_id, depth)
            return AbsVal.concrete("")

        parts = split_posix_ifs(line, ifs)
        for idx, vn in enumerate(var_names):
            if idx < len(var_names) - 1:
                val = parts[idx] if idx < len(parts) else ""
            else:
                sep = ifs[0] if ifs else ""
                val = sep.join(parts[idx:]) if idx < len(parts) else ""
            av = AbsVal.concrete(val)
            env.set_var(vn, av)
            rname, _ = env.resolve_nameref(vn)
            self._inspect_env_hook(rname, av, "read", "", env, layer_id, depth)
        return AbsVal.concrete("")

    def _builtin_mapfile(
        self,
        argv: list[str],
        env: AbsEnv,
        stdin: AbsVal | None,
        layer_id: int,
        depth: int,
    ) -> AbsVal:
        target = "MAPFILE"
        delim: str = "\n"
        has_custom_delim = False
        strip_delim = False
        skip_n = 0
        count_n: int | None = None
        origin = 0
        callback: str | None = None

        i = 1
        while i < len(argv):
            a = argv[i]
            if a == "--":
                if i + 1 < len(argv):
                    target = argv[i + 1]
                break
            if a.startswith("-") and len(a) > 1:
                flags = a[1:]
                j = 0
                consumed_next = False
                while j < len(flags):
                    fl = flags[j]
                    if fl == "t":
                        strip_delim = True
                        j += 1
                        continue
                    if fl in ("d", "n", "O", "s", "u", "C", "c"):
                        rest = flags[j + 1 :]
                        if rest:
                            val = rest
                        elif i + 1 < len(argv):
                            val = argv[i + 1]
                            consumed_next = True
                        else:
                            val = ""
                        if fl == "d":
                            has_custom_delim = True
                            delim = val
                        elif fl == "s" and val.isdigit():
                            sv = _safe_int_token(val, max_digits=18)
                            skip_n = sv if sv is not None else 0
                        elif fl == "n" and val.isdigit():
                            cv = _safe_int_token(val, max_digits=18)
                            count_n = cv or None
                        elif fl == "O" and val.isdigit():
                            ov = _safe_int_token(val, max_digits=18)
                            origin = ov if ov is not None else 0
                        elif fl == "C":
                            callback = val
                        break
                    j += 1
                i += 2 if consumed_next else 1
                continue
            target = a
            break

        if callback:
            self._add_unlisted_sink(
                kind="MAPFILE_CALLBACK_EXEC",
                command=argv[0],
                detail=f"{argv[0]} -C {callback[:160]}",
                layer_id=layer_id,
                severity="HIGH",
            )
            self.unwrap_script_layer(
                callback,
                parent_layer_id=layer_id,
                transform_chain=[f"{argv[0]} -C"],
                depth=depth + 1,
                env=env.clone(),
            )

        if stdin is not None and stdin.known:
            sep = "\x00" if (has_custom_delim and delim == "") else (delim[0] if has_custom_delim else "\n")
            raw = stdin.text
            if not raw:
                recs: list[str] = []
            else:
                parts = raw.split(sep)
                if raw.endswith(sep):
                    parts = parts[:-1]
                if not strip_delim:
                    recs = [p + sep for p in parts[:-1]] + ([parts[-1] + (sep if raw.endswith(sep) else "")] if parts else [])
                else:
                    recs = parts
            if skip_n:
                recs = recs[skip_n:]
            if count_n is not None:
                recs = recs[:count_n]
            if origin == 0:
                env.set_array(target, [AbsVal.concrete(r) for r in recs])
            else:
                for k, r in enumerate(recs):
                    env.set_array_elem(target, str(origin + k), AbsVal.concrete(r))
        else:
            env.set_array(target, [AbsVal.opaque("runtime_mapfile")])
        return AbsVal.concrete("")

    def _builtin_trap(
        self, argv: list[str], argv_vals: list[AbsVal], env: AbsEnv, layer_id: int, depth: int
    ) -> AbsVal:
        # Filter options (-p, -l, --)
        args = []
        vals = []
        i = 1
        while i < len(argv):
            if argv[i] == "--":
                args.extend(argv[i + 1 :])
                vals.extend(argv_vals[i + 1 :])
                break
            if argv[i].startswith("-") and argv[i] != "-":
                i += 1
                continue
            args.append(argv[i])
            vals.append(argv_vals[i])
            i += 1
        if len(args) < 2:
            return AbsVal.concrete("")
        action = args[0]
        action_val = vals[0]
        sigs = args[1:]
        # Check hard taint / unresolved opacity BEFORE treating empty string as a benign trap reset!
        if action_val.has_hard_taint() or (not action_val.known and not action.strip()):
            self._add_unlisted_sink(
                kind="TRAP_EXEC",
                command="trap",
                detail=f"trap '<tainted>' {' '.join(sigs)}",
                layer_id=layer_id,
                severity="HIGH",
            )
            self._add_opaque_event(
                "trap",
                "tainted_trap_action",
                action_val.taint_sources or {"unresolved_trap_action"},
                layer_id,
                action,
            )
            return AbsVal.concrete("")
        if action in ("", "-"):
            return AbsVal.concrete("")
        self._add_unlisted_sink(
            kind="TRAP_EXEC",
            command="trap",
            detail=f"trap '{action[:160]}' {' '.join(sigs)}",
            layer_id=layer_id,
            severity="HIGH",
        )
        _, out = self.unwrap_script_layer(
            action,
            parent_layer_id=layer_id,
            transform_chain=[f"trap {' '.join(sigs)}"],
            depth=depth + 1,
            env=env.clone(),
        )
        return out

    def _builtin_bind(
        self, argv: list[str], argv_vals: list[AbsVal], env: AbsEnv, layer_id: int, depth: int
    ) -> AbsVal:
        if "-x" not in argv[1:]:
            return AbsVal.concrete("")
        idx = argv.index("-x", 1)
        if idx + 1 >= len(argv):
            return AbsVal.concrete("")
        spec = argv[idx + 1]
        spec_val = argv_vals[idx + 1]
        self._add_unlisted_sink(
            kind="BIND_KEYSTROKE_EXEC",
            command="bind -x",
            detail=spec[:200],
            layer_id=layer_id,
            severity="HIGH",
        )
        # Format: '"\C-m":"payload"' or '"\C-m":payload'
        colon = spec.find(":")
        payload = spec[colon + 1 :].strip() if colon != -1 else spec
        if len(payload) >= 2 and payload[0] == payload[-1] and payload[0] in ('"', "'"):
            payload = payload[1:-1]
        if spec_val.has_hard_taint():
            self._add_opaque_event("bind -x", "tainted_bind_payload", spec_val.taint_sources, layer_id, spec)
        elif payload:
            self.unwrap_script_layer(
                payload,
                parent_layer_id=layer_id,
                transform_chain=["bind -x"],
                depth=depth + 1,
                env=env.clone(),
            )
        return AbsVal.concrete("")

    def _builtin_complete(
        self, head: str, argv: list[str], argv_vals: list[AbsVal], env: AbsEnv, layer_id: int, depth: int
    ) -> AbsVal:
        for flag in ("-C", "-W", "-F"):
            if flag in argv[1:]:
                idx = argv.index(flag, 1)
                if idx + 1 < len(argv):
                    payload = argv[idx + 1]
                    pval = argv_vals[idx + 1]
                    self._add_unlisted_sink(
                        kind="COMPLETION_EXEC",
                        command=f"{head} {flag}",
                        detail=payload[:200],
                        layer_id=layer_id,
                        severity="HIGH",
                    )
                    if pval.has_hard_taint():
                        self._add_opaque_event(
                            f"{head} {flag}", "tainted_completion_exec", pval.taint_sources, layer_id, payload
                        )
                    elif flag in ("-C", "-W") and payload.strip():
                        self.unwrap_script_layer(
                            payload,
                            parent_layer_id=layer_id,
                            transform_chain=[f"{head} {flag}"],
                            depth=depth + 1,
                            env=env.clone(),
                        )
        return AbsVal.concrete("")

    # ------------------------------------------------------------------------
    # Core Execution Sinks: eval, source/., bash/sh/dash/zsh
    # ------------------------------------------------------------------------

    def _sink_eval(
        self,
        argv: list[str],
        argv_vals: list[AbsVal],
        env: AbsEnv,
        cmd_env: AbsEnv,
        stdin: AbsVal | None,
        layer_id: int,
        depth: int,
    ) -> AbsVal:
        arg_vals = argv_vals[1:]
        # Strip POSIX/Bash end-of-options `--` (`eval -- "cmd"`)
        if arg_vals and arg_vals[0].known and arg_vals[0].text == "--":
            arg_vals = arg_vals[1:]
        if not arg_vals:
            if stdin is not None:
                # e.g. `... | eval` (unusual, sometimes seen with stdin)
                if stdin.has_hard_taint() or not stdin.known:
                    self._add_opaque_event(
                        "eval", "tainted_stdin_into_eval", stdin.taint_sources, layer_id
                    )
                    return AbsVal.opaque("eval_opaque")
                if stdin.text.strip():
                    _, out = self.unwrap_script_layer(
                        stdin.text, layer_id, ["| eval"], depth + 1, env
                    )
                    return out
            return AbsVal.concrete("")

        # Join eval arguments with single space (exact Bash semantics)
        joined_parts: list[AbsVal] = []
        for i, av in enumerate(arg_vals):
            if i > 0:
                joined_parts.append(AbsVal.concrete(" "))
            joined_parts.append(av)
        payload_val = AbsVal.concat(joined_parts)
        payload = payload_val.text

        if self._cmdsubst_depth > 0:
            self._add_unlisted_sink(
                kind="EVAL_IN_CMDSUB",
                command="eval",
                detail=payload[:160] or " ".join(argv)[:160],
                layer_id=layer_id,
                severity="HIGH",
            )

        # Check taint / unresolvable opacity (H4!)
        if payload_val.has_hard_taint() or (not payload_val.known and not payload.strip()):
            self._add_opaque_event(
                sink="eval",
                reason="unresolved_or_tainted_eval_payload",
                taint_sources=payload_val.taint_sources or {"unresolved_eval_arg"},
                layer_id=layer_id,
                detail=payload[:160] or " ".join(argv),
            )
            # Still unwrap any concrete fragment if meaningful
            if not payload.strip():
                return AbsVal.opaque("eval_opaque")

        if payload.strip():
            self.obfuscation_tags.add("OBF_EVAL_UNWRAP")
            _, out = self.unwrap_script_layer(
                payload,
                parent_layer_id=layer_id,
                transform_chain=["eval"],
                depth=depth + 1,
                env=env,
            )
            return out
        return AbsVal.concrete("")

    def _sink_source(
        self,
        argv: list[str],
        argv_vals: list[AbsVal],
        env: AbsEnv,
        cmd_env: AbsEnv,
        stdin: AbsVal | None,
        layer_id: int,
        depth: int,
    ) -> AbsVal:
        idx = 1
        if idx < len(argv) and argv[idx] == "--":
            idx += 1
        if idx >= len(argv):
            return AbsVal.concrete("")
        target = argv[idx]
        tval = argv_vals[idx]

        # source /dev/stdin, /dev/fd/0, /proc/self/fd/0 (RS-02!)
        if target in ("/dev/stdin", "/dev/fd/0", "/proc/self/fd/0", "-"):
            self._add_unlisted_sink(
                kind="SOURCE_STDIN",
                command=argv[0],
                detail=f"{argv[0]} {target}",
                layer_id=layer_id,
                severity="HIGH",
            )
            if stdin is None or stdin.has_hard_taint() or not stdin.known:
                self._add_opaque_event(
                    sink=f"{argv[0]} {target}",
                    reason="tainted_or_unknown_stdin_source",
                    taint_sources=(stdin.taint_sources if stdin else {"unknown_stdin"}),
                    layer_id=layer_id,
                )
                return AbsVal.opaque("source_stdin_opaque")
            if stdin.text.strip():
                _, out = self.unwrap_script_layer(
                    stdin.text,
                    parent_layer_id=layer_id,
                    transform_chain=[f"{argv[0]} {target}"],
                    depth=depth + 1,
                    env=env,
                )
                return out
            return AbsVal.concrete("")

        # Process substitution or previously written virtual file
        if target in env.written_files:
            content = env.written_files[target]
            if content.text.strip():
                _, out = self.unwrap_script_layer(
                    content.text,
                    parent_layer_id=layer_id,
                    transform_chain=[f"{argv[0]} {target}"],
                    depth=depth + 1,
                    env=env,
                )
                return out
            return AbsVal.concrete("")

        if target in env.tainted_files:
            self._add_opaque_event(
                sink=argv[0],
                reason="source_of_tainted_or_procsub_file",
                taint_sources=env.tainted_files[target],
                layer_id=layer_id,
                detail=target,
            )
            return AbsVal.opaque("source_tainted")

        if tval.has_hard_taint() or (not tval.known and not target.strip()):
            self._add_opaque_event(
                sink=argv[0],
                reason="tainted_or_unresolved_source_target",
                taint_sources=tval.taint_sources or {"unresolved_source_path"},
                layer_id=layer_id,
                detail=target,
            )
            return AbsVal.opaque("source_opaque")

        # Benign everyday source targets (~/.bashrc, venv/bin/activate, /etc/profile)
        if target in _BENIGN_SOURCE_PATHS or target.endswith(("/bin/activate", "/.bashrc", "/.profile", "/.zshrc")):
            return AbsVal.concrete("")

        return AbsVal.concrete("")

    def _sink_shell(
        self,
        head: str,
        argv: list[str],
        argv_vals: list[AbsVal],
        env: AbsEnv,
        cmd_env: AbsEnv,
        stdin: AbsVal | None,
        layer_id: int,
        depth: int,
    ) -> AbsVal:
        # Parse shell flags: -c <cmd>, -s (stdin), -x, -e, -l, -i, etc.
        has_c = False
        has_s = False
        c_payload: str | None = None
        c_val: AbsVal | None = None
        c_extra_vals: list[AbsVal] = []
        script_arg: str | None = None
        script_val: AbsVal | None = None

        i = 1
        while i < len(argv):
            a = argv[i]
            if a == "--":
                if i + 1 < len(argv):
                    script_arg = argv[i + 1]
                    script_val = argv_vals[i + 1]
                break
            if a.startswith("-") and len(a) > 1 and not a.startswith("--"):
                if "c" in a[1:]:
                    has_c = True
                    if i + 1 < len(argv):
                        c_payload = argv[i + 1]
                        c_val = argv_vals[i + 1]
                        c_extra_vals = list(argv_vals[i + 2 :])
                        break
                if "s" in a[1:]:
                    has_s = True
                if "o" in a[1:] and i + 1 < len(argv):
                    i += 2
                    continue
                i += 1
                continue
            if a.startswith("+"):
                i += 1
                continue
            script_arg = a
            script_val = argv_vals[i]
            break

        # 1. `bash -c <payload> [arg0 [arg1 ...]]`
        if has_c and c_val is not None:
            if c_val.has_hard_taint() or (not c_val.known and not (c_payload or "").strip()):
                self._add_opaque_event(
                    sink=f"{head} -c",
                    reason="tainted_or_unresolved_shell_c_payload",
                    taint_sources=c_val.taint_sources or {"unresolved_shell_c"},
                    layer_id=layer_id,
                    detail=(c_payload or "")[:160],
                )
                if not (c_payload or "").strip():
                    return AbsVal.opaque(f"{head}_c_opaque")
            if c_payload and c_payload.strip():
                sh_env = cmd_env.clone()
                if c_extra_vals:
                    sh_env.set_var("0", c_extra_vals[0].copy())
                    sh_env.positional_params = [v.copy() for v in c_extra_vals[1:]]
                _, out = self.unwrap_script_layer(
                    c_payload,
                    parent_layer_id=layer_id,
                    transform_chain=[f"{head} -c"],
                    depth=depth + 1,
                    env=sh_env,
                )
                return out
            return AbsVal.concrete("")

        # 2. `bash <script_file>` or `bash <(...)` or `bash /dev/stdin`
        if script_arg is not None and not has_s:
            if script_arg in ("/dev/stdin", "/dev/fd/0", "/proc/self/fd/0", "-"):
                has_s = True
            elif script_arg in env.written_files:
                sc = env.written_files[script_arg]
                if sc.text.strip():
                    _, out = self.unwrap_script_layer(
                        sc.text,
                        parent_layer_id=layer_id,
                        transform_chain=[f"{head} {script_arg}"],
                        depth=depth + 1,
                        env=cmd_env.clone(),
                    )
                    return out
                return AbsVal.concrete("")
            elif script_arg in env.tainted_files:
                self._add_opaque_event(
                    sink=head,
                    reason="shell_exec_of_tainted_or_procsub_script",
                    taint_sources=env.tainted_files[script_arg],
                    layer_id=layer_id,
                    detail=script_arg,
                )
                return AbsVal.opaque(f"{head}_tainted_script")
            elif script_val is not None and script_val.has_hard_taint():
                self._add_opaque_event(
                    sink=head,
                    reason="tainted_shell_script_path",
                    taint_sources=script_val.taint_sources,
                    layer_id=layer_id,
                    detail=script_arg,
                )
                return AbsVal.opaque(f"{head}_tainted_arg")
            else:
                return AbsVal.concrete("")

        # 3. Piped / redirected stdin execution (`| bash`, `bash -s <<< ...`, `sh <<EOF`)
        if stdin is not None:
            if has_s:
                self._add_unlisted_sink(
                    kind="SHELL_STDIN_EXEC",
                    command=f"{head} -s",
                    detail=" ".join(argv),
                    layer_id=layer_id,
                    severity="HIGH",
                )
            if stdin.has_hard_taint() or not stdin.known:
                self._add_opaque_event(
                    sink=f"| {head}",
                    reason="tainted_or_opaque_stream_into_shell",
                    taint_sources=stdin.taint_sources or {"opaque_stdin"},
                    layer_id=layer_id,
                    detail=stdin.text[:160],
                )
                return AbsVal.opaque(f"pipe_{head}_opaque")
            if stdin.text.strip():
                _, out = self.unwrap_script_layer(
                    stdin.text,
                    parent_layer_id=layer_id,
                    transform_chain=[f"| {head}"],
                    depth=depth + 1,
                    env=cmd_env.clone(),
                )
                return out

        return AbsVal.concrete("")



    @staticmethod
    def _skip_simple_wrapper_flags(head: str, argv: list[str]) -> int:
        """Advance past option flags and positional metadata for non-script wrappers."""
        i = 1
        n = len(argv)
        if head == "timeout":
            while i < n and argv[i].startswith("-"):
                if argv[i] in ("-k", "-s", "--kill-after", "--signal") and i + 1 < n:
                    i += 2
                else:
                    i += 1
            if i < n:
                i += 1
            return i
        if head in ("nice", "stdbuf", "ionice"):
            while i < n and argv[i].startswith("-"):
                if argv[i] in ("-n", "-i", "-o", "-e", "-c") and i + 1 < n:
                    i += 2
                else:
                    i += 1
            return i
        if head in ("command", "builtin", "nohup", "setsid", "exec", "time", "busybox", "coproc"):
            while i < n and argv[i].startswith("-"):
                if argv[i] == "--":
                    i += 1
                    break
                i += 1
            return i
        if head == "taskset":
            saw_cpu_list = False
            while i < n and argv[i].startswith("-"):
                a = argv[i]
                if a == "--":
                    i += 1
                    break
                if a in ("-c", "--cpu-list", "-p", "--pid") and i + 1 < n:
                    if a in ("-c", "--cpu-list"):
                        saw_cpu_list = True
                    i += 2
                else:
                    if a.startswith("--cpu-list=") or (a.startswith("-c") and len(a) > 2):
                        saw_cpu_list = True
                    i += 1
            if not saw_cpu_list and i < n and re.fullmatch(r"(?:0[xX])?[0-9a-fA-F]+", argv[i]):
                i += 1
            return i
        if head == "chrt":
            while i < n and argv[i].startswith("-"):
                a = argv[i]
                if a == "--":
                    i += 1
                    break
                if a in ("-p", "--pid") and i + 1 < n:
                    i += 2
                else:
                    i += 1
            if i < n and argv[i].isdigit():
                i += 1
            return i
        if head == "numactl":
            _numa_val_flags = frozenset({
                "-m", "--membind", "-N", "--cpunodebind", "-C", "--physcpubind",
                "-i", "--interleave", "-p", "--preferred", "--preferred-many",
                "--weighted-interleave", "--offset", "--length", "--file",
                "--shm", "--shmid", "--shmkeyfile",
            })
            while i < n and argv[i].startswith("-"):
                a = argv[i]
                if a == "--":
                    i += 1
                    break
                if a in _numa_val_flags and i + 1 < n:
                    i += 2
                else:
                    i += 1
            return i
        if head == "nsenter":
            _ns_val_flags = frozenset({
                "-t", "--target", "-S", "--setuid", "-G", "--setgid",
                "-r", "--root", "-w", "--wd",
            })
            while i < n and argv[i].startswith("-"):
                a = argv[i]
                if a == "--":
                    i += 1
                    break
                if a in _ns_val_flags and i + 1 < n:
                    i += 2
                else:
                    i += 1
            return i
        if head == "systemd-run":
            _sr_val_flags = frozenset({
                "-u", "--unit", "-p", "--property", "-E", "--setenv",
                "--working-directory", "--uid", "--gid", "--slice", "--description",
                "--on-active", "--on-boot", "--on-calendar", "--on-startup",
                "--on-unit-active", "--on-unit-inactive", "--timer-property",
                "-M", "--machine", "-H", "--host", "--service-type",
            })
            while i < n and argv[i].startswith("-"):
                a = argv[i]
                if a == "--":
                    i += 1
                    break
                if a in _sr_val_flags and i + 1 < n:
                    i += 2
                else:
                    i += 1
            return i
        if head == "bwrap":
            _bwrap_3arg = frozenset({"--overlay"})
            _bwrap_2arg = frozenset({
                "--bind", "--bind-try", "--dev-bind", "--dev-bind-try",
                "--ro-bind", "--ro-bind-try", "--bind-fd", "--ro-bind-fd",
                "--bind-data", "--ro-bind-data", "--file", "--symlink",
                "--setenv", "--chmod",
            })
            _bwrap_1arg = frozenset({
                "--remount-ro", "--proc", "--dev", "--tmpfs", "--mqueue", "--dir",
                "--unsetenv", "--lock-file", "--sync-fd", "--userns", "--userns2",
                "--pidns", "--uid", "--gid", "--hostname", "--chdir", "--args",
                "--info-fd", "--json-status-fd", "--seccomp", "--add-seccomp-fd",
                "--exec-label", "--file-label", "--block-fd", "--userns-block-fd",
                "--cap-add", "--cap-drop", "--perms", "--size", "--overlay-src",
                "--tmp-overlay", "--ro-overlay", "--argv0",
            })
            while i < n and argv[i].startswith("-"):
                a = argv[i]
                if a == "--":
                    i += 1
                    break
                if "=" in a:
                    i += 1
                elif a in _bwrap_3arg:
                    i += 4
                elif a in _bwrap_2arg:
                    i += 3
                elif a in _bwrap_1arg:
                    i += 2
                else:
                    i += 1
            return i
        if head == "unshare":
            _unshare_val_flags = frozenset({
                "-S", "--setuid", "-G", "--setgid", "-R", "--root", "-w", "--wd",
                "--propagation", "--map-user", "--map-group", "--map-users",
                "--map-groups", "--boottime", "--monotonic",
            })
            while i < n and argv[i].startswith("-"):
                a = argv[i]
                if a == "--":
                    i += 1
                    break
                if "=" in a:
                    i += 1
                elif a in _unshare_val_flags and i + 1 < n:
                    i += 2
                else:
                    i += 1
            return i
        if head == "chroot":
            _chroot_val_flags = frozenset({"--userspec", "--groups"})
            while i < n and argv[i].startswith("-"):
                a = argv[i]
                if a == "--":
                    i += 1
                    break
                if "=" in a:
                    i += 1
                elif a in _chroot_val_flags and i + 1 < n:
                    i += 2
                else:
                    i += 1
            if i < n:
                i += 1
            return i
        return i

    def _dispatch_wrapper(
        self,
        head: str,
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
        wrap_env = cmd_env.clone()
        i = 1
        n = len(argv)

        if head == "env":
            while i < n:
                a = argv[i]
                if a == "--":
                    i += 1
                    break
                if a == "-S" and i + 1 < n:
                    _, out = self.unwrap_script_layer(argv[i + 1], layer_id, ["env -S"], depth + 1, wrap_env)
                    return out
                if a.startswith("--split-string="):
                    _, out = self.unwrap_script_layer(
                        a[len("--split-string=") :], layer_id, ["env --split-string"], depth + 1, wrap_env
                    )
                    return out
                if a.startswith("-S") and len(a) > 2:
                    _, out = self.unwrap_script_layer(a[2:], layer_id, ["env -S"], depth + 1, wrap_env)
                    return out
                if a in ("-u", "-C", "--unset", "--chdir") and i + 1 < n:
                    i += 2
                    continue
                if a.startswith("-"):
                    i += 1
                    continue
                eq = a.find("=")
                if eq > 0:
                    vn, vv = a[:eq], AbsVal.concrete(a[eq + 1 :])
                    wrap_env.set_var(vn, vv)
                    target_preview = argv[i + 1] if i + 1 < n else ""
                    self._inspect_env_hook(vn, vv, "env_wrapper", target_preview, wrap_env, layer_id, depth)
                    i += 1
                    continue
                break
        elif head in ("sudo", "doas", "pkexec"):
            while i < n and argv[i].startswith("-"):
                if argv[i] in ("-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U") and i + 1 < n:
                    i += 2
                else:
                    i += 1
            while i < n and "=" in argv[i] and not argv[i].startswith("-"):
                eq = argv[i].find("=")
                vn, vv = argv[i][:eq], AbsVal.concrete(argv[i][eq + 1 :])
                wrap_env.set_var(vn, vv)
                target_preview = argv[i + 1] if i + 1 < n else ""
                self._inspect_env_hook(vn, vv, "env_wrapper", target_preview, wrap_env, layer_id, depth)
                i += 1
        elif head == "su":
            while i < n:
                if argv[i] == "-c" and i + 1 < n:
                    c_val = argv_vals[i + 1]
                    if c_val.has_hard_taint() or not c_val.known:
                        self._add_opaque_event("su -c", "tainted_su_c", c_val.taint_sources, layer_id, argv[i + 1])
                    elif argv[i + 1].strip():
                        _, out = self.unwrap_script_layer(argv[i + 1], layer_id, ["su -c"], depth + 1, wrap_env)
                        return out
                    return AbsVal.concrete("")
                if argv[i] in ("-s", "-g", "-G") and i + 1 < n:
                    i += 2
                else:
                    i += 1
            return AbsVal.concrete("")
        elif head == "script":
            _script_val_flags = frozenset({
                "-I", "--log-in", "-O", "--log-out", "-B", "--log-io",
                "-T", "--log-timing", "-o", "--output-limit", "--logging-format",
            })
            c_str = ""
            c_val: AbsVal | None = None
            while i < n:
                a = argv[i]
                if a == "--":
                    break
                if a in ("-c", "--command") and i + 1 < n:
                    c_str = argv[i + 1]
                    c_val = argv_vals[i + 1]
                    break
                if a.startswith("--command="):
                    c_str = a.split("=", 1)[1]
                    c_val = argv_vals[i]
                    break
                if a in _script_val_flags and i + 1 < n:
                    i += 2
                    continue
                if a.startswith("-") and not a.startswith("--") and "c" in a[1:]:
                    pos = a.find("c", 1)
                    if all(ch in "aefqrt" for ch in a[1:pos]):
                        if pos + 1 < len(a):
                            c_str = a[pos + 1 :]
                            c_val = argv_vals[i]
                        elif i + 1 < n:
                            c_str = argv[i + 1]
                            c_val = argv_vals[i + 1]
                        break
                i += 1
            if c_val is not None:
                if c_val.has_hard_taint() or not c_val.known:
                    self._add_opaque_event("script -c", "tainted_script_c", c_val.taint_sources, layer_id, c_str)
                elif c_str.strip():
                    _, out = self.unwrap_script_layer(c_str, layer_id, ["script -c"], depth + 1, wrap_env)
                    return out
            return AbsVal.concrete("")
        elif head == "expect":
            _expect_val_flags = frozenset({"-f", "-b", "-D"})
            expect_scripts: list[tuple[str, AbsVal]] = []
            while i < n:
                a = argv[i]
                if a == "--":
                    break
                if a == "-c" and i + 1 < n:
                    expect_scripts.append((argv[i + 1], argv_vals[i + 1]))
                    i += 2
                    continue
                if a in _expect_val_flags and i + 1 < n:
                    i += 2
                    continue
                i += 1
            last_out = AbsVal.concrete("")
            for c_str, c_val in expect_scripts:
                if c_val.has_hard_taint() or not c_val.known:
                    self._add_opaque_event("expect -c", "tainted_expect_c", c_val.taint_sources, layer_id, c_str)
                    continue
                for sub_cmd in _extract_expect_shell_cmds(c_str):
                    if sub_cmd.strip():
                        _, last_out = self.unwrap_script_layer(sub_cmd, layer_id, ["expect -c"], depth + 1, wrap_env)
            return last_out
        else:
            i = self._skip_simple_wrapper_flags(head, argv)

        if i >= n:
            return AbsVal.concrete("")

        sub_argv = argv[i:]
        sub_vals = argv_vals[i:]
        sub_head_full = sub_argv[0]
        sub_head = sub_head_full.rsplit("/", 1)[-1]
        self._record_recovered_command(
            layer_id=layer_id,
            argv=sub_argv,
            raw_cmd=" ".join(sub_argv),
            tainted=any(v.has_hard_taint() for v in sub_vals),
            taint_sources=set().union(*(v.taint_sources for v in sub_vals if v.has_hard_taint())),
            in_pipeline=in_pipeline,
            pipeline_index=0,
            redirections=[],
            prefix_assignments={},
        )
        return self._dispatch_command(
            head=sub_head,
            head_full=sub_head_full,
            argv=sub_argv,
            argv_vals=sub_vals,
            cmd=cmd,
            env=env if head in ("command", "builtin", "exec") else wrap_env,
            cmd_env=wrap_env,
            stdin=stdin,
            layer_id=layer_id,
            depth=depth,
            in_pipeline=in_pipeline,
        )


    def _dispatch_xargs(
        self, argv: list[str], argv_vals: list[AbsVal], env: AbsEnv, stdin: AbsVal | None, layer_id: int, depth: int
    ) -> AbsVal:
        replace_str: str | None = None
        i = 1
        while i < len(argv) and argv[i].startswith("-"):
            a = argv[i]
            if a == "-I" and i + 1 < len(argv):
                replace_str = argv[i + 1]
                i += 2
            elif a.startswith("-I") and len(a) > 2:
                replace_str = a[2:]
                i += 1
            elif a in ("-n", "-L", "-P", "-d", "-E", "-s") and i + 1 < len(argv):
                i += 2
            else:
                i += 1
        sub_argv = argv[i:]
        if not sub_argv:
            return AbsVal.concrete("")
        sub_head = sub_argv[0].rsplit("/", 1)[-1]
        if sub_head in _SHELL_INTERPRETERS or sub_head == "eval":
            self._add_unlisted_sink(
                kind="XARGS_EXEC",
                command="xargs",
                detail=" ".join(argv)[:200],
                layer_id=layer_id,
                severity="HIGH",
            )
            if stdin is not None and (stdin.has_hard_taint() or not stdin.known):
                self._add_opaque_event("xargs", "tainted_stdin_into_xargs_shell", stdin.taint_sources, layer_id)
                return AbsVal.opaque("xargs_opaque")
            if stdin is not None and stdin.known and stdin.text.strip():
                st_text = stdin.text.strip()
                if replace_str is not None:
                    rebuilt = [a.replace(replace_str, st_text) for a in sub_argv]
                elif "-c" in sub_argv:
                    rebuilt = sub_argv + [st_text]
                else:
                    rebuilt = sub_argv + [st_text]
                # Unwrap inner shell command if `-c`
                if "-c" in rebuilt:
                    c_idx = rebuilt.index("-c")
                    if c_idx + 1 < len(rebuilt):
                        self.unwrap_script_layer(
                            rebuilt[c_idx + 1], layer_id, ["xargs " + sub_head], depth + 1, env.clone()
                        )
                else:
                    self.unwrap_script_layer(
                        st_text, layer_id, ["xargs " + sub_head], depth + 1, env.clone()
                    )
        return AbsVal.concrete("")

    def _dispatch_find(
        self, argv: list[str], argv_vals: list[AbsVal], env: AbsEnv, layer_id: int, depth: int
    ) -> AbsVal:
        for flag in ("-exec", "-execdir", "-ok"):
            if flag in argv[1:]:
                idx = argv.index(flag, 1)
                sub: list[str] = []
                for a in argv[idx + 1 :]:
                    if a in (";", "+"):
                        break
                    sub.append(a)
                if sub:
                    sub_head = sub[0].rsplit("/", 1)[-1]
                    if sub_head in _SHELL_INTERPRETERS or sub_head in _EMBEDDED_INTERPRETERS or sub_head in ("curl", "wget", "nc", "rm"):
                        self._add_unlisted_sink(
                            kind="FIND_EXEC",
                            command=f"find {flag}",
                            detail=" ".join(sub)[:200],
                            layer_id=layer_id,
                            severity="HIGH",
                        )
                    if sub_head in _SHELL_INTERPRETERS and "-c" in sub:
                        c_idx = sub.index("-c")
                        if c_idx + 1 < len(sub):
                            self.unwrap_script_layer(
                                sub[c_idx + 1], layer_id, [f"find {flag} {sub_head} -c"], depth + 1, env.clone()
                            )
        return AbsVal.concrete("")

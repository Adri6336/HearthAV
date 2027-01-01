# SPDX-License-Identifier: GPL-2.0-only
"""HearthShell Pillar B command stream, codec, remote-fetch, and embedded interpreter handlers."""

from __future__ import annotations

import base64
import re
from typing import Any

import hearthshell_parser as hs_parser
import hearthshell_polyglot_rules as hs_poly_rules
import hearthshell_python_ast as hs_py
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


_CRON_FIVE_FIELD_RE = re.compile(
    r"^\s*(?:[*0-9][*0-9,/\-]*\s+){3}[*0-9A-Za-z,/\-]+\s+[*0-9A-Za-z,/\-]+\s+(?P<cmd>.+?)\s*$"
)
_CRON_SPECIAL_RE = re.compile(
    r"^\s*@(?:reboot|yearly|annually|monthly|weekly|daily|midnight|hourly)\s+(?P<cmd>.+?)\s*$",
    re.IGNORECASE,
)


class _CommandHandlersMixin:
    """Symbolic command evaluators for stream codecs, text tools, curl/wget, and interpreters."""

    def _cmd_crontab(
        self,
        argv: list[str],
        env: AbsEnv,
        stdin: AbsVal | None,
        layer_id: int,
        depth: int,
    ) -> AbsVal:
        """Extract and unwrap shell payloads scheduled via `crontab -` stdin/heredoc or file."""
        flags = {a for a in argv[1:] if a.startswith("-") and a != "-"}
        if any(f in flags for f in ("-l", "-r", "-e")):
            return AbsVal.opaque("unknown_cmd:crontab")

        chunks: list[str] = []
        if stdin is not None and stdin.text and stdin.text.strip():
            chunks.append(stdin.text)
        for tok in argv[1:]:
            if not tok.startswith("-") and tok in env.written_files:
                wf = env.written_files[tok]
                if wf.text and wf.text.strip():
                    chunks.append(wf.text)

        cron_depth = getattr(self, "_cron_eval_depth", 0)
        if chunks and depth < MAX_UNWRAP_LAYERS and cron_depth < 2:
            unwrapped = 0
            self._cron_eval_depth = cron_depth + 1
            try:
                for blob in chunks:
                    for raw_line in blob.splitlines()[:64]:
                        line = raw_line.strip()
                        if not line or line.startswith("#"):
                            continue
                        m = _CRON_SPECIAL_RE.match(line) or _CRON_FIVE_FIELD_RE.match(line)
                        if not m:
                            continue
                        cmd_body = m.group("cmd").strip()
                        if not cmd_body or not self._tick():
                            continue
                        sub_ast = hs_parser.parse_bash(cmd_body)
                        if sub_ast.budget_exceeded:
                            self._add_budget_flag("PARSER_BUDGET_EXCEEDED")
                        self.eval_script(sub_ast, env.clone(), layer_id, depth)
                        unwrapped += 1
                        if unwrapped >= 8:
                            break
                    if unwrapped >= 8:
                        break
            finally:
                self._cron_eval_depth = cron_depth
        return AbsVal.concrete("")

    def _cmd_at_batch(
        self,
        head: str,
        argv: list[str],
        env: AbsEnv,
        stdin: AbsVal | None,
        layer_id: int,
        depth: int,
    ) -> AbsVal:
        """Extract and unwrap shell payloads scheduled via `at`/`batch` stdin or heredoc."""
        cron_depth = getattr(self, "_cron_eval_depth", 0)
        if stdin is not None and stdin.text and stdin.text.strip() and depth < MAX_UNWRAP_LAYERS and cron_depth < 2:
            self._cron_eval_depth = cron_depth + 1
            try:
                if self._tick():
                    sub_ast = hs_parser.parse_bash(stdin.text)
                    if sub_ast.budget_exceeded:
                        self._add_budget_flag("PARSER_BUDGET_EXCEEDED")
                    self.eval_script(sub_ast, env.clone(), layer_id, depth)
            finally:
                self._cron_eval_depth = cron_depth
        return AbsVal.concrete("")

    def _cmd_echo(self, argv: list[str], argv_vals: list[AbsVal]) -> AbsVal:
        no_nl = False
        interpret_esc = False
        i = 1
        while i < len(argv):
            a = argv[i]
            if len(a) >= 2 and a[0] == "-" and all(c in "neE" for c in a[1:]):
                for c in a[1:]:
                    if c == "n":
                        no_nl = True
                    elif c == "e":
                        interpret_esc = True
                    elif c == "E":
                        interpret_esc = False
                i += 1
            else:
                break
        body_vals = argv_vals[i:]
        if any(v.has_hard_taint() for v in body_vals):
            tsrcs = set().union(*(v.taint_sources for v in body_vals if v.has_hard_taint()))
            return AbsVal(
                text=" ".join(v.text for v in body_vals) + ("" if no_nl else "\n"),
                known=False,
                tainted=True,
                taint_sources=tsrcs,
            )
        joined = " ".join(v.text for v in body_vals)
        if interpret_esc:
            joined, stop = _decode_echo_e_escapes(joined)
            if stop:
                no_nl = True
        if not no_nl:
            joined += "\n"
        return AbsVal.concrete(joined)

    def _cmd_printf(
        self, argv: list[str], argv_vals: list[AbsVal], env: AbsEnv, layer_id: int, depth: int
    ) -> AbsVal:
        i = 1
        target_var: str | None = None
        target_val_node: AbsVal | None = None
        if i < len(argv) and argv[i] == "-v" and i + 1 < len(argv):
            target_var = argv[i + 1]
            target_val_node = argv_vals[i + 1]
            i += 2
        elif i < len(argv) and argv[i].startswith("-v") and len(argv[i]) > 2:
            target_var = argv[i][2:]
            target_val_node = argv_vals[i]
            i += 1
        if target_var and _ARITH_EMBED_HINT_RE.search(target_var):
            # RS-02: printf -v 'a[$(...)]' triggers arithmetic subscript execution!
            self._check_arith_string_for_exec(
                target_var, target_val_node, env, layer_id, depth, "printf -v"
            )
        if i < len(argv) and argv[i] == "--":
            i += 1
        if i >= len(argv):
            return AbsVal.concrete("")
        fmt_val = argv_vals[i]
        arg_vals = argv_vals[i + 1 :]
        if fmt_val.has_hard_taint() or any(v.has_hard_taint() for v in arg_vals):
            tsrcs = set(fmt_val.taint_sources)
            for v in arg_vals:
                tsrcs.update(v.taint_sources)
            res = AbsVal(text="", known=False, tainted=True, taint_sources=tsrcs)
        else:
            rendered = _emulate_printf(fmt_val.text, [v.text for v in arg_vals])
            res = AbsVal.concrete(rendered)

        if target_var:
            m_arr = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\[([^\]]+)\]", target_var)
            if m_arr:
                env.set_array_elem(m_arr.group(1), m_arr.group(2), res)
            elif _IDENT_RE.match(target_var):
                env.set_var(target_var, res)
                resolved_var, _ = env.resolve_nameref(target_var)
                self._inspect_env_hook(resolved_var, res, "printf_v", "", env, layer_id, depth)
            return AbsVal.concrete("")
        return res

    def _resolve_cmd_input_stream(
        self,
        argv: list[str],
        env: AbsEnv,
        stdin: AbsVal | None,
        flags_with_arg: tuple[str, ...] = (),
    ) -> AbsVal | None:
        """Resolve input stream for filter/decoder tools from filename / `<(...)` args or stdin."""
        file_args: list[str] = []
        i = 1
        end_opts = False
        while i < len(argv):
            a = argv[i]
            if not end_opts and a == "--":
                end_opts = True
                i += 1
                continue
            if not end_opts and a.startswith("-") and a != "-":
                if a in flags_with_arg and i + 1 < len(argv):
                    i += 2
                    continue
                i += 1
                continue
            file_args.append(a)
            i += 1
        if not file_args:
            return stdin
        parts: list[AbsVal] = []
        for f in file_args:
            if f == "-":
                if stdin is not None:
                    parts.append(stdin.copy())
                else:
                    parts.append(AbsVal.opaque("unknown_stdin"))
            elif f in env.written_files:
                parts.append(env.written_files[f].copy())
            elif f in env.tainted_files:
                parts.append(AbsVal(text="", known=False, tainted=True, taint_sources=set(env.tainted_files[f])))
            else:
                parts.append(AbsVal.opaque(f"host_file:{f}"))
        return AbsVal.concat(parts) if parts else stdin

    def _resolve_sed_input_stream(
        self, argv: list[str], env: AbsEnv, stdin: AbsVal | None
    ) -> AbsVal | None:
        """Resolve sed input stream (skipping -e/-f expr args or the first positional script)."""
        has_e_or_f = False
        file_args: list[str] = []
        seen_script = False
        i = 1
        while i < len(argv):
            a = argv[i]
            if a in ("-e", "-f") and i + 1 < len(argv):
                has_e_or_f = True
                i += 2
                continue
            if a.startswith("-") and a != "-":
                i += 1
                continue
            if not has_e_or_f and not seen_script:
                seen_script = True
                i += 1
                continue
            file_args.append(a)
            i += 1
        if not file_args:
            return stdin
        parts: list[AbsVal] = []
        for f in file_args:
            if f == "-":
                parts.append(stdin.copy() if stdin is not None else AbsVal.opaque("unknown_stdin:sed"))
            elif f in env.written_files:
                parts.append(env.written_files[f].copy())
            elif f in env.tainted_files:
                parts.append(AbsVal(text="", known=False, tainted=True, taint_sources=set(env.tainted_files[f])))
            else:
                parts.append(AbsVal.opaque(f"host_file:{f}"))
        return AbsVal.concat(parts) if parts else stdin

    def _cmd_tee(self, argv: list[str], env: AbsEnv, stdin: AbsVal | None) -> AbsVal:
        """Propagate stdin (tainted or concrete) to every file written by `tee` (RS-06)."""
        append = False
        targets: list[str] = []
        end_opts = False
        for a in argv[1:]:
            if not end_opts and a == "--":
                end_opts = True
                continue
            if not end_opts and a.startswith("-") and a != "-":
                if "a" in a[1:] or a == "--append":
                    append = True
                continue
            targets.append(a)
        for tgt in targets:
            if tgt in ("-", "/dev/null", "/dev/stderr", "/dev/stdout"):
                continue
            if stdin is not None and stdin.has_hard_taint():
                env.tainted_files.setdefault(tgt, set()).update(stdin.taint_sources)
            elif stdin is not None and stdin.known:
                if append and tgt in env.written_files:
                    env.written_files[tgt] = AbsVal.concat([env.written_files[tgt], stdin])
                else:
                    env.written_files[tgt] = stdin.copy()
        return stdin.copy() if stdin is not None else AbsVal.concrete("")

    def _cmd_file_transfer(self, head: str, argv: list[str], env: AbsEnv) -> AbsVal:
        """Propagate tainted/written virtual files across `mv`, `cp`, `ln`, `install` (RS-06)."""
        pos: list[str] = []
        i = 1
        end_opts = False
        while i < len(argv):
            a = argv[i]
            if not end_opts and a == "--":
                end_opts = True
                i += 1
                continue
            if not end_opts and a.startswith("-") and a != "-":
                if a in ("-t", "-m", "-o", "-g", "-S", "--target-directory") and i + 1 < len(argv):
                    i += 2
                    continue
                i += 1
                continue
            pos.append(a)
            i += 1
        if len(pos) >= 2:
            src, dst = pos[-2], pos[-1]
            if src in env.tainted_files:
                env.tainted_files.setdefault(dst, set()).update(env.tainted_files[src])
            if src in env.written_files:
                env.written_files[dst] = env.written_files[src].copy()
        return AbsVal.concrete("")

    def _cmd_awk(
        self,
        head: str,
        argv: list[str],
        env: AbsEnv,
        stdin: AbsVal | None,
        layer_id: int,
        depth: int,
    ) -> AbsVal:
        # Extract awk program & -v vars to unfold system(...), | getline, and print | cmd!
        prog, awk_vars, _ = hs_poly_rules.extract_awk_program_and_vars(argv[1:])
        if prog:
            folded, env_vars = hs_poly_rules.fold_awk_strings(prog, awk_vars)
            resolved_execs, has_unresolved = hs_poly_rules.extract_awk_exec_commands(folded, env_vars)
            if resolved_execs:
                self.obfuscation_tags.add("OBF_AWK_DECODE")
                self._add_unlisted_sink(
                    kind="AWK_SYSTEM_EXEC",
                    command=head,
                    detail="; ".join(cmd for _, cmd in resolved_execs)[:200],
                    layer_id=layer_id,
                    severity="HIGH",
                )
                for kind_lbl, raw_cmd in resolved_execs:
                    decoded_cmd = _decode_printf_escapes(raw_cmd)
                    if decoded_cmd.strip():
                        self.unwrap_script_layer(
                            decoded_cmd,
                            parent_layer_id=layer_id,
                            transform_chain=[f"{head} {kind_lbl}"],
                            depth=depth + 1,
                            env=env.clone(),
                        )
                return AbsVal.concrete("")
            # Dynamic unresolved `system(expr)` or `expr | getline` inside awk -> OPAQUE_DYNAMIC_EXEC!
            if has_unresolved or re.search(r"\bsystem\s*\(", prog):
                self._add_unlisted_sink(
                    kind="AWK_SYSTEM_EXEC",
                    command=head,
                    detail=folded[:200],
                    layer_id=layer_id,
                    severity="HIGH",
                )
                self._add_opaque_event(
                    sink=f"{head} system()",
                    reason="awk_dynamic_system_exec",
                    taint_sources={"awk_dynamic_system"},
                    layer_id=layer_id,
                    detail=folded[:160],
                )
                return AbsVal.opaque(f"awk_system:{head}")

        res = _emulate_awk(stdin.text if (stdin and stdin.known) else "", argv)
        if res is not None:
            self.obfuscation_tags.add("OBF_AWK_DECODE")
            return AbsVal.concrete(res)
        return AbsVal.opaque(f"unknown_cmd:{head}")

    def _cmd_cat(
        self, argv: list[str], argv_vals: list[AbsVal], env: AbsEnv, stdin: AbsVal | None
    ) -> AbsVal:
        file_args = [a for a in argv[1:] if not a.startswith("-") or a == "-"]
        if not file_args or file_args == ["-"]:
            return stdin.copy() if stdin is not None else AbsVal.opaque("unknown_stdin:cat")
        parts: list[AbsVal] = []
        for f in file_args:
            if f == "-":
                parts.append(stdin.copy() if stdin is not None else AbsVal.opaque("unknown_stdin:cat"))
            elif f in env.written_files:
                parts.append(env.written_files[f].copy())
            elif f in env.tainted_files:
                parts.append(AbsVal(text="", known=False, tainted=True, taint_sources=set(env.tainted_files[f])))
            else:
                parts.append(AbsVal.opaque(f"host_file:{f}"))
        return AbsVal.concat(parts)

    def _bytes_to_absval(self, raw: bytes, transform: str, layer_id: int) -> AbsVal:
        if _is_likely_binary(raw):
            atype, ext = _classify_binary_artifact(raw)
            self._add_artifact(raw, artifact_type=atype, ext=ext, source_transform=transform, layer_id=layer_id)
            return AbsVal.concrete(raw.decode("latin-1", errors="replace"), raw_bytes=raw)
        txt = raw.decode("utf-8", errors="replace")
        return AbsVal.concrete(txt, raw_bytes=raw)

    def _cmd_base64(self, argv: list[str], env: AbsEnv, stdin: AbsVal | None, layer_id: int) -> AbsVal:
        is_dec = any(
            a in ("-d", "--decode", "-D") or (a.startswith("-") and not a.startswith("--") and ("d" in a[1:] or "D" in a[1:]))
            for a in argv[1:]
        )
        ignore_garbage = any(
            a in ("-i", "--ignore-garbage") or (a.startswith("-") and not a.startswith("--") and "i" in a[1:])
            for a in argv[1:]
        )
        inp = self._resolve_cmd_input_stream(argv, env, stdin, flags_with_arg=("-w", "--wrap"))
        if not is_dec:
            if inp is not None and inp.known:
                rb = inp.raw_bytes if inp.raw_bytes is not None else inp.text.encode("utf-8", errors="replace")
                return AbsVal.concrete(base64.b64encode(rb).decode("ascii") + "\n")
            return inp.copy() if inp is not None else AbsVal.opaque("unknown_cmd:base64")
        if inp is None:
            return AbsVal.opaque("unknown_stdin:base64")
        if inp.has_hard_taint() or not inp.known:
            return inp.copy()
        dec = _safe_b64decode(inp.text, ignore_garbage=ignore_garbage)
        if dec is None:
            return AbsVal.opaque("base64_decode_failed")
        self.obfuscation_tags.add("OBF_BASE64_DECODE")
        return self._bytes_to_absval(dec, "base64 -d", layer_id)

    def _cmd_base32(self, argv: list[str], env: AbsEnv, stdin: AbsVal | None, layer_id: int) -> AbsVal:
        is_dec = any(
            a in ("-d", "--decode", "-D") or (a.startswith("-") and not a.startswith("--") and ("d" in a[1:] or "D" in a[1:]))
            for a in argv[1:]
        )
        inp = self._resolve_cmd_input_stream(argv, env, stdin, flags_with_arg=("-w", "--wrap"))
        if not is_dec or inp is None:
            return inp.copy() if inp is not None else AbsVal.opaque("unknown_cmd:base32")
        if inp.has_hard_taint() or not inp.known:
            return inp.copy()
        dec = _safe_b32decode(inp.text)
        if dec is None:
            return AbsVal.opaque("base32_decode_failed")
        self.obfuscation_tags.add("OBF_BASE32_DECODE")
        return self._bytes_to_absval(dec, "base32 -d", layer_id)

    def _cmd_openssl(
        self, argv: list[str], argv_vals: list[AbsVal], stdin: AbsVal | None, layer_id: int
    ) -> AbsVal:
        args_set = set(argv[1:])
        is_decrypt = ("-d" in args_set) or ("--decrypt" in args_set)
        is_b64 = ("base64" in args_set) or ("-base64" in args_set) or ("-a" in args_set)
        has_cipher = any(
            a.startswith(("-aes", "-des", "-bf", "-cast", "-rc2", "-rc4", "-chacha", "-camellia", "-aria", "-sm4"))
            or a in ("-pass", "-k", "-K", "-kfile", "-pbkdf2")
            for a in argv[1:]
        )
        # H4: Encrypted openssl stream -> ALWAYS TaintedOpaque (never guessed!)
        if has_cipher:
            tsrcs: set[str] = {"encrypted_stream:openssl"}
            for v in argv_vals[1:]:
                if v.has_hard_taint():
                    tsrcs.update(v.taint_sources)
            if stdin is not None and stdin.has_hard_taint():
                tsrcs.update(stdin.taint_sources)
            return AbsVal(text="", known=False, tainted=True, taint_sources=tsrcs)

        if is_decrypt and is_b64 and stdin is not None:
            if stdin.has_hard_taint() or not stdin.known:
                return stdin.copy()
            dec = _safe_b64decode(stdin.text)
            if dec is not None:
                self.obfuscation_tags.add("OBF_BASE64_DECODE")
                return self._bytes_to_absval(dec, "openssl base64 -d", layer_id)
        return AbsVal.opaque("encrypted_stream:openssl")

    def _cmd_xxd(self, argv: list[str], env: AbsEnv, stdin: AbsVal | None, layer_id: int) -> AbsVal:
        inp = self._resolve_cmd_input_stream(argv, env, stdin, flags_with_arg=("-c", "-g", "-l", "-s", "-o"))
        if inp is None:
            return AbsVal.opaque("unknown_stdin:xxd")
        if inp.has_hard_taint() or not inp.known:
            return inp.copy()
        dec = _emulate_xxd_reverse(inp.text, argv)
        if dec is not None:
            self.obfuscation_tags.add("OBF_HEX_XXD_DECODE")
            return self._bytes_to_absval(dec, "xxd -r", layer_id)
        return AbsVal.opaque("unknown_cmd:xxd")

    def _cmd_decompress(
        self, head: str, argv: list[str], env: AbsEnv, stdin: AbsVal | None, layer_id: int
    ) -> AbsVal:
        is_dec = head in ("gunzip", "zcat", "bunzip2", "bzcat", "unxz", "xzcat", "unlzma", "lzcat") or any(
            a in ("-d", "--decompress", "--uncompress", "-dc", "-cd")
            or (a.startswith("-") and not a.startswith("--") and "d" in a[1:])
            for a in argv[1:]
        )
        inp = self._resolve_cmd_input_stream(argv, env, stdin)
        if not is_dec or inp is None:
            return inp.copy() if inp is not None else AbsVal.opaque(f"unknown_cmd:{head}")
        if inp.has_hard_taint() or not inp.known:
            return inp.copy()

        raw = inp.raw_bytes if inp.raw_bytes is not None else inp.text.encode("latin-1", errors="replace")
        if head in ("gzip", "gunzip", "zcat"):
            kind = "gzip"
            tag = "OBF_GZIP_DECOMPRESS"
        elif head in ("bzip2", "bunzip2", "bzcat"):
            kind = "bzip2"
            tag = "OBF_BZIP2_DECOMPRESS"
        else:
            kind = "lzma"
            tag = "OBF_XZ_LZMA_DECOMPRESS"

        try:
            out_bytes = _safe_decompress_stream(raw, kind)
        except _DecompressionBombError as bomb:
            self._add_budget_flag("DECOMPRESSION_BOMB_DETECTED")
            self.obfuscation_tags.add("OBF_DECOMPRESSION_BOMB")
            self._add_opaque_event(
                sink=head,
                reason="decompression_bomb_detected",
                taint_sources={f"decompression_bomb:{bomb.reason}"},
                layer_id=layer_id,
                detail=f"compressed={bomb.compressed_len}B -> produced>={bomb.produced_len}B",
            )
            return AbsVal.opaque(f"decompression_bomb:{bomb.reason}")
        except Exception:
            return AbsVal.opaque(f"{kind}_decompress_failed")

        self.obfuscation_tags.add(tag)
        return self._bytes_to_absval(out_bytes, f"{head} -d", layer_id)

    def _cmd_slice_stream(self, head: str, argv: list[str], stdin: AbsVal) -> AbsVal:
        n_val = 10
        by_bytes = False
        i = 1
        while i < len(argv):
            a = argv[i]
            if a in ("-n", "-w") and i + 1 < len(argv) and argv[i + 1].lstrip("+-").isdigit():
                try:
                    n_val = min(abs(int(argv[i + 1])), 10_000_000)
                except ValueError:
                    n_val = 10_000_000
                i += 2
            elif a == "-c" and i + 1 < len(argv) and argv[i + 1].lstrip("+-").isdigit():
                by_bytes = True
                try:
                    n_val = min(abs(int(argv[i + 1])), 10_000_000)
                except ValueError:
                    n_val = 10_000_000
                i += 2
            else:
                i += 1
        if head == "head":
            if by_bytes:
                return AbsVal.concrete(stdin.text[:n_val])
            return AbsVal.concrete("\n".join(stdin.text.splitlines()[:n_val]))
        if head == "tail":
            if by_bytes:
                return AbsVal.concrete(stdin.text[-n_val:] if n_val else "")
            return AbsVal.concrete("\n".join(stdin.text.splitlines()[-n_val:] if n_val else []))
        if head == "fold":
            w = max(1, n_val)
            out_l: list[str] = []
            for ln in stdin.text.splitlines():
                for k in range(0, max(1, len(ln)), w):
                    out_l.append(ln[k : k + w])
            return AbsVal.concrete("\n".join(out_l))
        return stdin.copy()

    def _cmd_remote_fetch(self, head: str, argv: list[str], env: AbsEnv) -> AbsVal:
        urls = [a for a in argv[1:] if a.startswith(("http://", "https://", "ftp://", "tftp://"))]
        src_tag = f"remote_fetch:{head}" + (f":{urls[0]}" if urls else "")

        # RS-06: Track downloaded files (`curl`, `wget`, `aria2c`, `axel`, `fetch`, `lwp-download`) in env.tainted_files!
        out_path: str | None = None
        out_dir: str | None = None
        pos_args: list[str] = []
        i = 1
        while i < len(argv):
            a = argv[i]
            if head == "curl":
                if a in ("-o", "--output") and i + 1 < len(argv):
                    out_path = argv[i + 1]
                    i += 2
                    continue
                if a.startswith("--output="):
                    out_path = a.split("=", 1)[1]
                    i += 1
                    continue
                if a.startswith("-o") and len(a) > 2:
                    out_path = a[2:]
                    i += 1
                    continue
                if a in ("-O", "--remote-name") and urls:
                    out_path = urls[0].rsplit("/", 1)[-1] or "index.html"
            elif head == "wget":
                if a in ("-O", "--output-document") and i + 1 < len(argv):
                    out_path = argv[i + 1]
                    i += 2
                    continue
                if a.startswith("--output-document="):
                    out_path = a.split("=", 1)[1]
                    i += 1
                    continue
                if a.startswith("-O") and len(a) > 2:
                    out_path = a[2:]
                    i += 1
                    continue
            elif head == "aria2c":
                if a in ("-o", "--out") and i + 1 < len(argv):
                    out_path = argv[i + 1]
                    i += 2
                    continue
                if a.startswith("--out="):
                    out_path = a.split("=", 1)[1]
                    i += 1
                    continue
                if a.startswith("-o") and len(a) > 2:
                    out_path = a[2:]
                    i += 1
                    continue
                if a in ("-d", "--dir") and i + 1 < len(argv):
                    out_dir = argv[i + 1]
                    i += 2
                    continue
                if a.startswith("--dir="):
                    out_dir = a.split("=", 1)[1]
                    i += 1
                    continue
            elif head in ("axel", "fetch"):
                if a in ("-o", "--output") and i + 1 < len(argv):
                    out_path = argv[i + 1]
                    i += 2
                    continue
                if a.startswith("--output="):
                    out_path = a.split("=", 1)[1]
                    i += 1
                    continue
                if a.startswith("-o") and len(a) > 2:
                    out_path = a[2:]
                    i += 1
                    continue
            elif head == "lwp-download":
                if not a.startswith("-"):
                    pos_args.append(a)
            i += 1

        if head == "lwp-download" and len(pos_args) >= 2 and out_path is None:
            out_path = pos_args[1]
        if out_path is None and head in ("aria2c", "axel", "fetch", "lwp-download") and urls:
            out_path = urls[0].rsplit("/", 1)[-1] or None
        if out_dir and out_path and not out_path.startswith("/"):
            out_path = f"{out_dir.rstrip('/')}/{out_path}"

        if out_path and out_path != "-":
            env.tainted_files.setdefault(out_path, set()).add(src_tag)
            return AbsVal.concrete("")

        return AbsVal.opaque(src_tag)

    def _cmd_embedded_interpreter(
        self,
        head: str,
        argv: list[str],
        argv_vals: list[AbsVal],
        env: AbsEnv,
        stdin: AbsVal | None,
        layer_id: int,
        depth: int,
    ) -> AbsVal:
        lang_map = {
            "python": ("python", "py", "-c"),
            "python2": ("python", "py", "-c"),
            "python3": ("python", "py", "-c"),
            "perl": ("perl", "pl", "-e"),
            "node": ("javascript", "js", "-e"),
            "nodejs": ("javascript", "js", "-e"),
            "ruby": ("ruby", "rb", "-e"),
            "php": ("php", "php", "-r"),
        }
        if hs_py.is_python_command(head):
            lang, ext, inline_flag = ("python", "py", "-c")
        else:
            lang, ext, inline_flag = lang_map[head]

        code: str | None = None
        code_val: AbsVal | None = None
        script_argv: list[AbsVal] = []
        has_module_flag = False
        # Check inline code flag (-c / -e / -r) or module flag (-m)
        i = 1
        while i < len(argv):
            a = argv[i]
            if lang == "python" and a == "-m":
                has_module_flag = True
                break
            if a == inline_flag or (lang == "perl" and a == "-E"):
                if i + 1 < len(argv):
                    code = argv[i + 1]
                    code_val = argv_vals[i + 1]
                    script_argv = list(argv_vals[i + 2 :])
                break
            i += 1

        # Or piped/heredoc stdin into interpreter (`... | python3`, `python3 - <<'EOF'`)
        code_from_stdin = False
        if code is None and not has_module_flag and stdin is not None:
            if stdin.has_hard_taint() or not stdin.known:
                self._add_opaque_event(
                    sink=f"| {head}",
                    reason="tainted_or_opaque_stream_into_interpreter",
                    taint_sources=stdin.taint_sources or {"opaque_stdin"},
                    layer_id=layer_id,
                )
                return AbsVal.opaque(f"pipe_{head}_opaque")
            code = stdin.text
            code_val = stdin
            code_from_stdin = True
            if self.recovered_commands:
                self.recovered_commands[-1]["stdin_text"] = code[:8192]
                if self.obfuscation_tags:
                    self.recovered_commands[-1]["stdin_from_obf"] = True

        if code_val is not None and code_val.has_hard_taint():
            self._add_opaque_event(
                sink=f"{head} {inline_flag}",
                reason="tainted_code_into_interpreter",
                taint_sources=code_val.taint_sources,
                layer_id=layer_id,
                detail=(code or "")[:160],
            )

        if not code or not code.strip():
            # Check if executing a downloaded tainted file (`python3 /tmp/a.py`)
            for a in argv[1:]:
                if a in env.tainted_files:
                    self._add_opaque_event(
                        sink=head,
                        reason="interpreter_exec_of_tainted_file",
                        taint_sources=env.tainted_files[a],
                        layer_id=layer_id,
                        detail=a,
                    )
            return AbsVal.opaque(f"unknown_cmd:{head}")

        # Always extract embedded interpreter script for Pillar D (HearthProbe)!
        self._add_artifact(
            code.encode("utf-8", errors="replace"),
            artifact_type=lang,
            ext=ext,
            source_transform=f"{head} {inline_flag}",
            layer_id=layer_id,
        )

        # Static decode chain emulation
        deep_py: dict[str, Any] | None = None
        if lang == "python":
            st_txt = stdin.text if (stdin and stdin.known and not code_from_stdin) else ""
            st_raw = stdin.raw_bytes if (stdin and stdin.raw_bytes is not None and not code_from_stdin) else st_txt.encode("utf-8", errors="replace")
            ires = _SafePythonStaticEval(st_txt, st_raw, script_argv=script_argv).run(code)
            prefix_env = dict(self.recovered_commands[-1].get("prefix_assignments") or {}) if self.recovered_commands else {}
            deep_py = hs_py.analyze_python_code(
                code,
                env_vars=prefix_env,
                stdin_text=st_txt,
                stdin_bytes=st_raw,
                source_binary=head,
                from_obf_pipe=bool(code_from_stdin and self.obfuscation_tags),
            )
            for lyr in deep_py.get("layers", [])[1:]:
                lyr_code = str(lyr.get("code") or "")
                if lyr_code.strip():
                    self._add_artifact(
                        lyr_code.encode("utf-8", errors="replace"),
                        artifact_type="python",
                        ext="py",
                        source_transform=f"{head} {lyr.get('transform', 'exec()')}",
                        layer_id=layer_id,
                    )
            for sh_p in deep_py.get("embedded_shell_commands", []):
                if sh_p not in ires.exec_shell_payloads:
                    ires.exec_shell_payloads.append(sh_p)
            if "OBF_DECOMPRESSION_BOMB" in (deep_py.get("obfuscation_tags") or []):
                self._add_budget_flag("DECOMPRESSION_BOMB_DETECTED")
                self.obfuscation_tags.add("OBF_DECOMPRESSION_BOMB")
        else:
            ires = _emulate_other_interpreter(lang, code)

        if ires.bomb_error is not None:
            self._add_budget_flag("DECOMPRESSION_BOMB_DETECTED")
            self.obfuscation_tags.add("OBF_DECOMPRESSION_BOMB")
            self._add_opaque_event(
                sink=f"{head} {inline_flag}",
                reason="decompression_bomb_detected",
                taint_sources={f"decompression_bomb:{ires.bomb_error.reason}"},
                layer_id=layer_id,
            )
            return AbsVal.opaque("decompression_bomb")

        self.obfuscation_tags.update(ires.obf_tags)

        for reason in ires.opaque_exec_reasons:
            self._add_opaque_event(
                sink=f"{head} {inline_flag}",
                reason=reason,
                taint_sources={reason},
                layer_id=layer_id,
                detail=code[:160],
            )

        # Unwrap statically recovered shell commands from os.system / system() / execSync()
        for sh_payload in ires.exec_shell_payloads:
            self.unwrap_script_layer(
                sh_payload,
                parent_layer_id=layer_id,
                transform_chain=[f"{head} {inline_flag} -> shell"],
                depth=depth + 1,
                env=env.clone(),
            )

        # Recursively inspect nested exec(decoded_script) up to MAX_UNWRAP_LAYERS
        for sub_lang, sub_code in ires.exec_script_payloads:
            self._add_artifact(
                sub_code.encode("utf-8", errors="replace"),
                artifact_type=sub_lang,
                ext="py" if sub_lang == "python" else ext,
                source_transform=f"{head} exec()",
                layer_id=layer_id,
            )
            if sub_lang == "python" and depth < MAX_UNWRAP_LAYERS:
                sub_res = _SafePythonStaticEval().run(sub_code)
                self.obfuscation_tags.update(sub_res.obf_tags)
                for sh_p in sub_res.exec_shell_payloads:
                    self.unwrap_script_layer(
                        sh_p,
                        parent_layer_id=layer_id,
                        transform_chain=[f"{head} exec() -> shell"],
                        depth=depth + 1,
                        env=env.clone(),
                    )
                for r in sub_res.opaque_exec_reasons:
                    self._add_opaque_event(f"{head} exec()", r, {r}, layer_id, sub_code[:160])

        if ires.stdout_bytes is not None:
            return self._bytes_to_absval(ires.stdout_bytes, f"{head} {inline_flag}", layer_id)
        if ires.stdout_text is not None:
            return AbsVal.concrete(ires.stdout_text)
        return AbsVal.opaque(f"interp_stdout:{head}")

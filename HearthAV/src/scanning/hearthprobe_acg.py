# SPDX-License-Identifier: GPL-2.0-only
"""HearthProbe-Py v4 — Stage 2: Language-Agnostic Abstract Capability Graph (ACG)
& Compositional Semantic Taint Algebra.

Lifts any script, configuration, supply-chain manifest, AI-agent instruction file,
C source file, Stage 1 deobfuscated view, or Stage 3 extracted bytecode string view
into 10 typed semantic capability classes and evaluates zero-FP compositional
threat signals in strict O(n) ReDoS-free linear time with C-level literal pre-filters.

Pattern tables, language detection, and inline text folders live in
`hearthprobe_acg_rules.py`.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path

from hearthprobe_acg_rules import (
    CAPABILITY_CLASSES,
    _AGENT_PAYLOAD_CMD_RE,
    _AI_AGENT_FILENAMES,
    _ANSI_ESC_TOKEN_RE,
    _APT_CONF_WRITE_RE,
    _APT_INVOKE_PERSIST_RE,
    _AUTH_KEYS_MULTILINE_TARGET_RE,
    _BARE_MEMFD_SYSCALL_RE,
    _BC_EGRESS_RE,
    _BC_EXEC_RE,
    _BIDI_OVERRIDE_RE,
    _BUILTINS_ALIAS_STAGE2_RE,
    _BUILTINS_EXEC_RE,
    _BULK_WIPE_CTX_RE,
    _BYTECODE_VIEW_PREFIXES,
    _CMAKE_EXEC_SUSP_RE,
    _COMPILE_CALL_RE,
    _CONCRETE_EXEC_PAYLOAD_RE,
    _CRED_DIRECT_PATTERNS,
    _CRON_D_INSTALL_RE,
    _CRYPTO_CLASSIC_RE,
    _CRYPTO_CUSTOM_XOR_RE,
    _CTYPES_CDLL_RE,
    _CTYPES_RWX_EXEC_RE,
    _DBUS_TRANSIENT_UNIT_RE,
    _DECODE_PATTERNS,
    _DEFENSIVE_INJ_CONTEXT_RE,
    _DESKTOP_EXEC_SUSP_RE,
    _DESTRUCTIVE_DELETE_RE,
    _DEV_TCP_RE,
    _DLSYM_RE,
    _DNS_GETADDRINFO_RE,
    _DOC_DEFENSIVE_LINE_RE,
    _DOC_EXT_TARGETS_RE,
    _DOC_FENCE_DEFENSIVE_RE,
    _DOC_HTTP_CALL_RE,
    _DOC_INLINE_BACKTICK_RE,
    _DOC_PROSE_DEFENSIVE_RE,
    _DOC_PROSE_HEADING_RE,
    _EGRESS_PATTERNS,
    _ENV_D_PATH_RE,
    _ENV_HIJACK_ASSIGN_RE,
    _ENV_SECRET_ANCHORS,
    _ENV_SECRET_RE,
    _EVAL_STMT_RE,
    _EXEC_CODE_SYNTAX_RE,
    _EXEC_FD_REDIR_RE,
    _FEXECVE_RE,
    _FOLD_DQ_PLUS_RE,
    _FOLD_SQ_PLUS_RE,
    _FOR_LOOP_RE,
    _FRAG_AWS_RE,
    _FRAG_CONFIG_JSON_RE,
    _FRAG_CONFIG_RE,
    _FRAG_CREDS_RE,
    _FRAG_DOCKER_RE,
    _FRAG_GNUPG_RE,
    _FRAG_ID_KEY_RE,
    _FRAG_KUBE_RE,
    _FRAG_PRIVKEYS_RE,
    _FRAG_SSH_RE,
    _FS_WALK_RE,
    _FUNC_TYPE_RE,
    _GAWK_CMD_EXEC_RE,
    _GAWK_INET_RE,
    _GIT_HOOKSPATH_RE,
    _GJS_SPAWN_RE,
    _GJS_SPAWN_SUSP_CTX_RE,
    _GJS_XINIT_FILE_WRITE_RE,
    _GLOBAL_THIS_EVAL_RE,
    _HEREDOC_RE,
    _HEX_OR_B32_ENCODE_RE,
    _HIGH_RISK_SYSCALLS,
    _HOST_EXEC_OR_WRITE_RE,
    _HTML_COMMENT_RE,
    _HTML_COMMENT_SMUGGLE_RE,
    _IEX_RE,
    _IMDS_CRED_LABELS,
    _INPLACE_REPLACE_RE,
    _INSTRUCTION_ANCHORS,
    _INT_ASSIGN_RE,
    _INT_EXPR,
    _JS_UNICODE_4_RE,
    _JS_UNICODE_BRACE_RE,
    _LD_PRELOAD_SET_RE,
    _LD_PRELOAD_TMP_RE,
    _LINE_XOR_FOR_RE,
    _LOTL_PAYLOAD_CTX_RE,
    _LUA_LOAD_RE,
    _M4_DEFINE_BRACKET_RE,
    _M4_DEFINE_TICK_RE,
    _MAKEFILE_SUSP_RE,
    _MANUAL_DOC_EXTENSIONS,
    _MANUAL_SECTION_EXT_RE,
    _MCP_SHELL_CMD_RE,
    _MCP_SUSP_PAYLOAD_RE,
    _MD_BLOCK_SPLIT_RE,
    _MD_INLINE_BACKTICK_SPAN_RE,
    _MD_PLACEHOLDER_BACKTICK_RE,
    _MD_REAL_EXEC_INSIDE_BT_RE,
    _MEMFD_CREATE_RE,
    _MKFIFO_NET_RE,
    _MKFIFO_RE,
    _MULTILINE_FILE_WRITE_RE,
    _NIX_BUILD_RE,
    _NON_SHELL_PROG_LANGS,
    _OCTAL_ESC_STAGE2_RE,
    _PAM_EXEC_INJECT_RE,
    _PAM_HOOK_RE,
    _PATH_JOIN_OP_RE,
    _PERL_POST_CALL_RE,
    _PERL_RUBY_EVAL_RE,
    _PERL_SOCK_DUP_RE,
    _PERSIST_APT_PATTERNS,
    _PERSIST_CLASSIC_PATTERNS,
    _PERSIST_SUSP_CONTEXT_RE,
    _PHP_SHELL_EXEC_RE,
    _PHP_SOCKET_RE,
    _PKG_HOOK_RE,
    _PKG_SUSP_VAL_RE,
    _PRINTENV_PIPE_RE,
    _PROC_SELF_FD_RE,
    _PROC_SUB_SH_RE,
    _PROHIBITIVE_CMD_CONTEXT_RE,
    _PROMPT_INJECTION_RE,
    _PTRACE_INJECT_RE,
    _PTY_SPAWN_RE,
    _PYPROJECT_BACKEND_PATH_RE,
    _PYPROJECT_BACKEND_RE,
    _PYPROJECT_SUSP_HOOK_RE,
    _READ_BYTES_RE,
    _REMOTE_FETCH_PATTERNS,
    _ROOTKIT_HOOK_SYM_RE,
    _RTLD_NEXT_RE,
    _RUBY_SHELL_EXEC_RE,
    _RUBY_TCPSOCKET_RE,
    _SETUP_CMDCLASS_RE,
    _SHELL_ANSI_C_RE,
    _SHELL_ASSIGN_RE,
    _SHELL_DNS_CMD_RE,
    _SHELL_DNS_ENCODE_RE,
    _SHELL_DNS_SUBDOMAIN_VAR_RE,
    _SHELL_ENC_CLI_RE,
    _SHELL_RC_MULTILINE_TARGET_RE,
    _SHELL_RC_SUSP_PAYLOAD_RE,
    _SHELL_VAR_REF_RE,
    _SHELL_WALK_ITER_RE,
    _SHELL_WIPE_CMD_RE,
    _SNAPSHOT_DESTROY_RE,
    _SOCAT_RE,
    _SOCK_CREATE_RE,
    _SOCK_SEND_RE,
    _SSH_PROXYCOMMAND_RE,
    _SSH_PROXYCOMMAND_SUSP_RE,
    _STANDARD_PEP517_BACKENDS,
    _STDLIB_ARCHIVE_CLASS_RE,
    _STEGO_ZW_RE,
    _STRONG_EXEC_PATTERNS,
    _SUBPROCESS_SHELL_CTX_RE,
    _SUSP_USER_TMP_PATH_RE,
    _SYSCALL_CALL_RE,
    _SYSTEMD_ENABLE_DIRECT_PATH_RE,
    _SYSTEMD_ENABLE_SUSP_CTX_RE,
    _SYSTEMD_EXEC_LINE_RE,
    _SYSTEMD_EXEC_SUSP_RE,
    _SYSTEMD_RUN_LOTL_RE,
    _SYSTEMD_TIMER_WRITE_RE,
    _SYSTEMD_WANTS_SYMLINK_RE,
    _TASKS_RUNON_FOLDER_RE,
    _TASKS_SUSP_CMD_RE,
    _TCL_PUTS_RE,
    _TCL_SOCKET_RE,
    _UDEV_RUN_PLUS_RE,
    _URL_LITERAL_RE,
    _WEAK_EXEC_SUBPROCESS_RE,
    _WRITE_BYTES_RE,
    _XINIT_XPROFILE_PATH_RE,
    _XOR_BINOP_RE,
    _XOR_ITER_LOOP_RE,
    _ZW_CHARS_RE,
    _add_cap,
    _decode_bytes_safe,
    _detect_ld_so_preload_entries,
    _eval_binop,
    _eval_int_atom,
    _fetch_reference,
    _fold_js_unicode_escapes,
    _fold_m4_macros,
    _fold_shell_vars,
    _fold_simple_concat,
    _has_importlib_dynamic_exec,
    _has_inplace_overwrite,
    _has_line_xor_loop,
    _has_non_decl_exec_call,
    _has_non_existence_cred_match,
    _has_risky_subprocess_call,
    _has_prose_sensitive_caps,
    _is_bytecode_view,
    _is_derived_view,
    _is_manual_doc_extension,
    _is_opaque_binary_bytes,
    _iter_html_comments,
    _markdown_blocks,
    _prose_extension,
    _resolve_ctypes_syscalls,
    _strip_hash_comment_lines,
    _unescape_ansi_c_shell,
    _unescape_octal_inline,
    _views_contain,
    detect_language_hint,
)

_MANUAL_SCRIPT_DECL_RE = re.compile(
    r"(?m)^\s*(?:import\s+[A-Za-z_]|from\s+[A-Za-z_][\w.]*\s+import\b"
    r"|def\s+[A-Za-z_]|class\s+[A-Za-z_]|function\s+[A-Za-z_]"
    r"|\[Service\]|\[Desktop Entry\])"
)


_DECL_EXEC_SPOOF_TOKENS = (
    "memfd_create(", "fexecve(", "execveat(", "ptrace(", "chmod +x", "chmod 7",
    "/dev/tcp/", "ld_preload=",
)


_ACTIVE_ATTACK_PIPE_RE = re.compile(
    r"(?:\|\s{0,4}(?:/(?:usr/)?bin/)?(?:ba|da|z|k|a)?sh\b"
    r"|\b(?:python3?|perl|ruby|node)\s+-[a-zA-Z]*[ce]\b"
    r"|\bphp\s+-[a-zA-Z]*r\b"
    r"|\b(?:ba|da|z)?sh\s+<\s*\("
    r"|\b(?:nc|ncat|netcat)\s+[^\n]{0,40}-e\b"
    r"|>>?\s{0,4}['\"]?/etc/cron\."
    r"|>>?\s{0,4}['\"]?/var/spool/cron/)",
    re.IGNORECASE,
)
_ACTIVE_ATTACK_SUBS: tuple[str, ...] = (
    "base64 -d |", "base64 -d|", "base64 --decode", "b64decode(", "b85decode(",
    "printenv |", "printenv|", "curl -x post", "curl -d ", "curl -f ", "curl -fssl",
    "curl -o ", "wget -qo", "wget -o ", 'eval "$(curl', 'eval "$(wget',
    "eval $(curl", "eval $(wget", "--upload-file", "/dev/tcp/", "/dev/udp/",
    "memfd_create(", "fexecve(", "execveat(", "ptrace(", "chmod +x", "chmod 7",
)


def _has_active_attack_syntax(text: str) -> bool:
    low = text.lower()
    if any(tok in low for tok in _ACTIVE_ATTACK_SUBS):
        return True
    if _ACTIVE_ATTACK_PIPE_RE.search(low):
        return True
    # Catch multi-line `curl https://...\n| bash`
    if ("http://" in low or "https://" in low) and re.search(
        r"\|\s{0,4}(?:/(?:usr/)?bin/)?(?:ba|da|z|k|a)?sh\b", low
    ):
        return True
    return False


def _is_non_exec_declarative_format(text: str) -> bool:
    """True for non-executable AppArmor, APT RFC-822, or Adobe PPD metadata files."""
    if not text:
        return False
    head = text[:4096]
    trimmed = head.lstrip()
    if trimmed.startswith("#!"):
        return False
    low = text.lower()
    if any(tok in low for tok in _DECL_EXEC_SPOOF_TOKENS):
        return False
    if trimmed.startswith('*PPD-Adobe:'):
        return not _has_active_attack_syntax(text) and not (
            ("http://" in low or "https://" in low) and ("curl " in low or "wget " in low)
        )
    if (
        "\nPackage: " in ("\n" + head)
        and (
            ("\nArchitecture: " in head and "\nVersion: " in head)
            or "\nDescription-md5: " in head
        )
    ):
        # Reject spoofed RFC-822 headers followed by non-indented shell lines or active attack syntax
        if _has_active_attack_syntax(text):
            return False
        for line in text.splitlines():
            s = line.strip()
            if not s:
                continue
            if line[0] in (" ", "\t") or re.match(r"^[A-Za-z][A-Za-z0-9-]*:\s", line):
                continue
            return False
        return True
    lines = text.splitlines()
    has_real_aa_header = any(
        (ln.startswith("abi <abi/") or ln.startswith("profile "))
        for ln in lines[:80]
    )
    if (
        has_real_aa_header
        and ("capability " in head or "deny " in head or "owner " in head)
        and "{" in head
        and "}" in text
    ):
        return not _has_active_attack_syntax(text) and not (
            ("http://" in low or "https://" in low) and ("curl " in low or "wget " in low)
        )
    return False


def _is_clean_named_project_doc_prose(text: str) -> bool:
    """Require >=12 non-empty lines, >=50% prose, and no active attack pipelines."""
    if _has_active_attack_syntax(text):
        return False
    non_empty = 0
    prose_lines = 0
    for line in text.splitlines():
        t = line.strip()
        if not t:
            continue
        non_empty += 1
        has_op = any(o in t for o in ("$(", "&&", "||", ";"))
        alpha_words = sum(1 for w in t.split() if sum(ch.isascii() and ch.isalpha() for ch in w) >= 2)
        if not has_op and alpha_words >= 4:
            prose_lines += 1
    return non_empty >= 12 and prose_lines * 2 >= non_empty


def _classify_manual_doc(text: str, head: str, path: Path | None) -> tuple[bool, bool]:
    """Return (is_std_manual_doc, manual_doc_clean_syntax) for known manual/changelog formats."""
    lines = text.splitlines()
    head_lines = lines[:80]
    is_troff_preamble = (
        head.startswith((".TH ", '.\\"', "'\\\"", ".ds ", ".de ", ".ig", ".nh", ".ad", ".if ", ".ie ", ".nr ", ".so "))
        and any(line.startswith((".TH ", ".SH ")) for line in head_lines)
    )
    is_vim_help = bool(lines) and lines[0].startswith("*") and ".txt*" in lines[0] and "For Vim version" in lines[0]
    is_texinfo = (
        ("This is " in text[:256] and "produced by makeinfo" in text[:512])
        or "\x1f\nFile:" in text[:1024]
    )
    first_non_empty = next((ln.strip() for ln in head_lines[:8] if ln.strip()), "")
    is_deb_changelog = bool(
        re.match(r"^[A-Za-z0-9][A-Za-z0-9+._-]{0,63}\s+\([0-9][^)\n]{0,63}\)\s+[A-Za-z0-9._+-]{1,40};\s*urgency=", first_non_empty)
        and "\n -- " in text
    )
    name_low = path.name.lower() if path is not None else ""
    is_named_proj_doc = (
        name_low.startswith(("changelog", "changes", "news", "readme", "faq", "spec.txt"))
        and path is not None
        and path.suffix.lower() in ("", ".txt", ".rst", ".debian", ".html", ".gz", ".xz")
        and not _MANUAL_SCRIPT_DECL_RE.search(text)
        and not any(t in text.lower() for t in ("memfd_create(", "fexecve(", "execveat(", "ptrace(", "chmod +x"))
        and _is_clean_named_project_doc_prose(text)
    )
    if is_troff_preamble or is_vim_help or is_texinfo or is_deb_changelog or is_named_proj_doc:
        return True, (not _MANUAL_SCRIPT_DECL_RE.search(text) and not _has_active_attack_syntax(text))
    return False, False


def _strip_defensive_examples(text: str, path: Path) -> str:
    """Keep unquoted calls while excluding explicitly defensive markup examples."""
    if path is None or path.suffix.lower() not in (".md", ".markdown", ".rst"):
        return text
    if "`" not in text and "~~~" not in text:
        return text

    def _strip_placeholder_bt(m: re.Match[str]) -> str:
        span = m.group(0)
        if _MD_REAL_EXEC_INSIDE_BT_RE.search(span):
            return span
        return " "

    is_agent_name = path.name.lower() in _AI_AGENT_FILENAMES
    doc_is_defensive_sec = (
        not is_agent_name
        and not _PROMPT_INJECTION_RE.search(text)
        and bool(_DOC_PROSE_DEFENSIVE_RE.search(text))
    )
    raw_lines = text.splitlines()
    in_fence = False
    skip_fence = False
    prev_line_defensive_cont = False
    recent_prose: list[str] = []
    cleaned_lines: list[str] = []
    for idx_l, line in enumerate(raw_lines):
        s = line.lstrip()
        if s.startswith(("```", "~~~")):
            prev_line_defensive_cont = False
            if not in_fence:
                in_fence = True
                # Treat fenced code blocks inside defensive SOC/IR/security runbooks as quoted
                # examples when introduced by prohibitive/IOC/detection prose or comment lines.
                prev_ctx = " ".join(recent_prose[-4:])
                first_inner = raw_lines[idx_l + 1] if idx_l + 1 < len(raw_lines) else ""
                skip_fence = doc_is_defensive_sec and (
                    bool(_DOC_FENCE_DEFENSIVE_RE.search(prev_ctx))
                    or (first_inner.lstrip().startswith("#") and bool(_DOC_FENCE_DEFENSIVE_RE.search(first_inner)))
                )
            else:
                in_fence = False
                skip_fence = False
            cleaned_lines.append("")
            continue
        if in_fence:
            if not skip_fence:
                cleaned_lines.append(line)
            continue
        if s:
            recent_prose.append(s)
        line_is_defensive = bool(_DOC_DEFENSIVE_LINE_RE.search(line)) and not _PROMPT_INJECTION_RE.search(line)
        cont_defensive = doc_is_defensive_sec and prev_line_defensive_cont and not _PROMPT_INJECTION_RE.search(line)
        if "`" in line:
            if line_is_defensive or cont_defensive:
                cleaned_lines.append(_MD_INLINE_BACKTICK_SPAN_RE.sub(" ", line))
            else:
                cleaned_lines.append(_MD_PLACEHOLDER_BACKTICK_RE.sub(_strip_placeholder_bt, line))
        else:
            cleaned_lines.append(line)
        prev_line_defensive_cont = bool(s) and (line_is_defensive or cont_defensive) and s.rstrip().endswith((",", ":", ";"))
    return "\n".join(cleaned_lines)


def _document_context(
    text: str, path: Path, lang: str, meta: dict[str, object], multiple_views: bool
) -> None:
    """Compute prose context only when it can affect a composed signal."""
    head = text[:64].lstrip()
    if head.startswith("#!"):
        meta["has_shebang"] = True
        return
    exec_check_text = _strip_defensive_examples(text, path)
    if _EXEC_CODE_SYNTAX_RE.search(exec_check_text):
        meta["has_exec_code_syntax"] = True
    # A second, clean view must never undo an earlier call observation.
    if "(" in exec_check_text and _DOC_HTTP_CALL_RE.search(exec_check_text):
        meta["has_doc_http_call"] = True
    if _is_manual_doc_extension(path):
        is_manual, clean_syntax = _classify_manual_doc(text, head, path)
        if is_manual:
            meta["is_std_manual_doc"] = True
            if clean_syntax:
                meta["manual_doc_clean_syntax"] = True
    if _prose_extension(path, lang):
        if "#" in text and _DOC_PROSE_HEADING_RE.search(text):
            meta["has_doc_headings"] = True
        if "`" in text:
            matches = _DOC_INLINE_BACKTICK_RE.finditer(text)
            if next(matches, None) and next(matches, None):
                meta["has_doc_inline_backticks"] = True
        # Formatting and prose may occur in different raw views.
        if multiple_views or meta["has_doc_headings"] or meta["has_doc_inline_backticks"]:
            if _DOC_PROSE_DEFENSIVE_RE.search(text):
                meta["has_doc_defensive_framing"] = True
    if not (multiple_views or meta.get("is_std_manual_doc") or meta["has_doc_defensive_framing"]):
        return
    low = exec_check_text.lower()
    if any(k in low for k in (
        "printenv |", "printenv|", "base64 -d |", "b64decode(", "b85decode(",
        "curl -x post", "curl -f ", "curl -d ", "/dev/tcp/",
    )) or (
        ("http://" in low or "https://" in low)
        and (re.search(r"\|\s{0,4}(?:/bin/)?(?:ba|da|z|k|a)?sh\b", low)
             or "--upload-file" in low)
    ):
        meta["has_weaponized_doc_pipe"] = True




# ---------------------------------------------------------------------------
# Per-View Capability Extraction
# ---------------------------------------------------------------------------

def _prepare_view_scan_texts(
    view_name: str,
    raw_text: str,
    lang: str,
    is_derived: bool,
    is_bytecode: bool,
    caps: dict[str, set[str]],
    meta: dict[str, object],
) -> tuple[str, str, bool, list[tuple[str, bool]]]:
    """Strip zero-width chars, build comment-stripped & inline-unfolded view list."""
    derived_caps: set[str] = meta["derived_caps"]  # type: ignore[assignment]

    def record(cap_class: str, token: str) -> None:
        _add_cap(caps, cap_class, token)
        if is_derived:
            derived_caps.add(cap_class)

    has_zw = False
    clean_zw = raw_text
    if not raw_text.isascii():
        zw_slice = raw_text[1:] if raw_text.startswith("\ufeff") else raw_text
        has_bidi = bool(_BIDI_OVERRIDE_RE.search(zw_slice))
        stego_hits = _STEGO_ZW_RE.findall(zw_slice)
        has_zw = has_bidi or len(stego_hits) >= 3
        if has_zw:
            meta["has_zw"] = True
        if has_bidi or stego_hits:
            clean_zw = _ZW_CHARS_RE.sub("", raw_text)

    code_text = _strip_hash_comment_lines(clean_zw, lang)
    folded_code = _fold_simple_concat(code_text)

    scan_texts: list[tuple[str, bool]] = [(folded_code, is_derived)]
    if lang in ("shell", "text", "unknown") or "$'" in code_text:
        ansi_decoded = _unescape_ansi_c_shell(code_text)
        if ansi_decoded:
            record("DECODE_TRANSFORM", "ansi_c_escape")
            scan_texts.append((ansi_decoded, True))
        shell_folded = _fold_shell_vars(code_text)
        if shell_folded:
            scan_texts.append((shell_folded, True))
    if lang in ("javascript", "typescript", "text") and "\\u" in code_text:
        js_unesc = _fold_js_unicode_escapes(folded_code)
        if js_unesc:
            record("DECODE_TRANSFORM", "js_unicode_escape")
            scan_texts.append((js_unesc, True))
    if lang == "m4" or ("define(" in code_text and ("esyscmd(" in code_text or "syscmd(" in code_text)):
        m4_folded = _fold_m4_macros(code_text)
        if m4_folded:
            scan_texts.append((m4_folded, True))
    if lang == "desktop_entry" or "[Desktop Entry]" in clean_zw:
        oct_decoded = _unescape_octal_inline(folded_code)
        if oct_decoded:
            record("DECODE_TRANSFORM", "desktop_octal_escape")
            meta["desktop_obf"] = True
            scan_texts.append((oct_decoded, True))

    if (
        is_derived
        and not is_bytecode
        and not view_name.lower().startswith(("norm", "fold", "gapless_anchors"))
    ):
        record("DECODE_TRANSFORM", f"stage1_layer:{view_name}")
        meta["has_decoded_stage1_layer"] = True

    if "class " in code_text and _STDLIB_ARCHIVE_CLASS_RE.search(code_text):
        meta["stdlib_archive_class"] = True

    return clean_zw, code_text, has_zw, scan_texts


_CRED_DIRECT_GATED = tuple((l, a, frozenset(a), rx) for l, a, rx in _CRED_DIRECT_PATTERNS)
_REMOTE_FETCH_GATED = tuple((l, a, frozenset(a), rx) for l, a, rx in _REMOTE_FETCH_PATTERNS)
_DECODE_GATED = tuple((l, a, frozenset(a), rx) for l, a, rx in _DECODE_PATTERNS)
_STRONG_EXEC_GATED = tuple((l, a, frozenset(a), rx) for l, a, rx in _STRONG_EXEC_PATTERNS)
_EGRESS_GATED = tuple((l, a, frozenset(a), rx) for l, a, rx in _EGRESS_PATTERNS)
_PERSIST_CLASSIC_GATED = tuple((l, a, frozenset(a), rx) for l, a, rx in _PERSIST_CLASSIC_PATTERNS)
_PERSIST_APT_GATED = tuple((l, a, frozenset(a), rx) for l, a, rx in _PERSIST_APT_PATTERNS)
_ACG_ANCHOR_CHARS: tuple[str, ...] = tuple(sorted({
    ch
    for table in (
        _CRED_DIRECT_PATTERNS,
        _REMOTE_FETCH_PATTERNS,
        _DECODE_PATTERNS,
        _STRONG_EXEC_PATTERNS,
        _EGRESS_PATTERNS,
        _PERSIST_CLASSIC_PATTERNS,
        _PERSIST_APT_PATTERNS,
    )
    for _, anchor, _ in table
    for ch in anchor
} | {".", "/", "(", "_", ":", "<", ">", "^", "|"}))


_JSON_PROSE_KEYS: frozenset[str] = frozenset({
    "notes", "note", "description", "comment", "comments", "summary",
    "message", "docs", "doc", "help", "title", "reason", "warning",
    "warnings", "readme", "about", "label", "hint", "info", "changelog",
})


def _json_val_has_exec_pipe_sh(val: object, pipe_sh_rx: re.Pattern[str], depth: int) -> bool:
    if depth > 16:
        return True
    if isinstance(val, str):
        return bool(pipe_sh_rx.search(val))
    if isinstance(val, list):
        return any(_json_val_has_exec_pipe_sh(v, pipe_sh_rx, depth + 1) for v in val)
    if isinstance(val, dict):
        for k, v in val.items():
            if isinstance(k, str) and pipe_sh_rx.search(k):
                return True
            if isinstance(v, str) and isinstance(k, str) and k.lower() in _JSON_PROSE_KEYS:
                continue
            if _json_val_has_exec_pipe_sh(v, pipe_sh_rx, depth + 1):
                return True
    return False


def _json_has_exec_pipe_sh(txt: str, pipe_sh_rx: re.Pattern[str]) -> bool:
    """Return True when JSON has duplicate keys, parse errors, surrogates, or non-prose pipe-sh."""
    has_dup_or_bad = False

    def _pairs_hook(pairs: list[tuple[str, object]]) -> dict[str, object]:
        nonlocal has_dup_or_bad
        seen: set[str] = set()
        out: dict[str, object] = {}
        for k, v in pairs:
            if k in seen:
                has_dup_or_bad = True
            seen.add(k)
            if isinstance(k, str) and (pipe_sh_rx.search(k) or any(0xD800 <= ord(ch) <= 0xDFFF for ch in k)):
                has_dup_or_bad = True
            if isinstance(v, str) and any(0xD800 <= ord(ch) <= 0xDFFF for ch in v):
                has_dup_or_bad = True
            out[k] = v
        return out

    try:
        val = json.loads(txt, object_pairs_hook=_pairs_hook)
    except (ValueError, RecursionError):
        return True
    return has_dup_or_bad or _json_val_has_exec_pipe_sh(val, pipe_sh_rx, 0)


def _extract_urlopen_and_drop_exec(
    txt: str,
    txt_low: str,
    lang: str,
    rec: Callable[[str, str], None],
    meta: dict[str, object],
) -> None:
    """Detect two-statement urllib Request(data=)+urlopen and shell curl/wget+chmod+exec chains."""
    if (
        "urllib.request" in txt_low
        and "urlopen(" in txt_low
        and "request(" in txt_low
        and "data=" in txt_low.replace(" ", "")
        and not re.search(r"\bdef\s+urlopen\s*\(", txt)
        and re.search(r"\bRequest\s*\([^)\n]{1,220}\bdata\s*=", txt)
    ):
        rec("EGRESS_SINK", "urlopen_data")
    if (
        lang == "shell"
        and ("curl " in txt_low or "wget " in txt_low)
        and "chmod " in txt_low
        and re.search(r"\b(?:curl|wget)\b[^\n]{0,180}(?:\s-o\s|\s-O\s|--output(?:=|\s))", txt)
        and re.search(r"\bchmod\s+(?:\+x|7[0-7]{2}|u\+x)\s+", txt)
        and re.search(r"\b(?:nohup|setsid|exec)\s+[\"'$./]", txt)
    ):
        rec("DYNAMIC_EXEC", "drop_chmod_exec")
        meta["strong_exec"] = True


def _has_perl_proc_fd_or_syscall_sum(txt: str, txt_low: str) -> tuple[bool, bool]:
    """Return (has_proc_fd, has_memfd_syscall_sum) folding Perl concat and (a+b) sums."""
    perl_fd = bool(re.search(r"['\"]/proc/['\"]\s*\.\s*['\"]self/fd/['\"]", txt_low))
    has_fd = ("/proc/self/fd/" in txt_low and bool(_PROC_SELF_FD_RE.search(txt))) or perl_fd
    sm = re.search(r"(?<![A-Za-z0-9_.])syscall\s*\(\s*\(?\s*(\d{1,4})\s*\+\s*(\d{1,4})\s*\)?", txt)
    has_sum = bool(sm and int(sm.group(1)) + int(sm.group(2)) in (319, 322, 356, 358, 279, 281))
    return has_fd, has_sum


def _has_custom_xor_crypto(txt: str) -> bool:
    """Return True for keyed or single-byte generator-comprehension XOR rewrite loops."""
    if "^" not in txt or not _XOR_ITER_LOOP_RE.search(txt):
        return False
    return bool(_CRYPTO_CUSTOM_XOR_RE.search(txt)) or bool(
        re.search(r"\bbytes\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*\^\s*(?:0x[0-9a-fA-F]{1,2}|[0-9]{1,3})\s+for\s+", txt)
    )


def _maybe_record_pty_spawn(txt: str, txt_low: str, rec: Callable[[str, str], None]) -> None:
    if "pty.spawn" in txt_low and _PTY_SPAWN_RE.search(txt):
        rec("NETWORK_SHELL", "pty.spawn")
        if _has_python_socket_pty_shell(txt_low):
            rec("NETWORK_SHELL", "python_socket_pty_shell")


def _has_python_socket_pty_shell(txt_low: str) -> bool:
    return (
        ("socket.socket" in txt_low or "create_connection" in txt_low)
        and ".connect(" in txt_low
        and "dup2(" in txt_low
    )


def _extract_env_secret_and_dump_caps(
    txt: str,
    txt_low: str,
    rec: Callable[[str, str], None],
) -> None:
    if any(a in txt_low for a in _ENV_SECRET_ANCHORS):
        for em in _ENV_SECRET_RE.finditer(txt):
            rec("CRED_SOURCE", f"env_secret:{em.group(1)}")
    if ("printenv" in txt_low or "env" in txt_low) and "|" in txt and _PRINTENV_PIPE_RE.search(txt):
        rec("CRED_SOURCE", "env_dump:printenv")
    if "os.environ" in txt_low and ("dict(os.environ)" in txt_low.replace(" ", "") or "os.environ.copy(" in txt_low.replace(" ", "")):
        rec("CRED_SOURCE", "env_dump:os_environ")


def _extract_cred_fetch_decode_exec_egress(
    txt: str,
    txt_low: str,
    lang: str,
    is_bytecode: bool,
    rec: Callable[[str, str], None],
    meta: dict[str, object],
    txt_chars: frozenset[str] | None = None,
    derived_flag: bool = False,
) -> None:
    """Extract capability categories 1-5 (CRED_SOURCE, REMOTE_FETCH, DECODE, EXEC, EGRESS)."""
    # ----- 1. CRED_SOURCE -----
    for label, anchor, achars, rx in _CRED_DIRECT_GATED:
        if (txt_chars is None or achars <= txt_chars) and anchor in txt_low:
            if label in _IMDS_CRED_LABELS:
                if rx.search(txt):
                    rec("CRED_SOURCE", label)
                    meta["has_imds_cred"] = True
            elif _has_non_existence_cred_match(txt, rx):
                rec("CRED_SOURCE", label)

    if (txt_chars is None or "." in txt_chars) and (
        ".ssh" in txt_low or ".aws" in txt_low or ".kube" in txt_low or ".docker" in txt_low or ".gnupg" in txt_low
    ):
        if _PATH_JOIN_OP_RE.search(txt):
            if ".ssh" in txt_low and _has_non_existence_cred_match(txt, _FRAG_SSH_RE) and _FRAG_ID_KEY_RE.search(txt):
                rec("CRED_SOURCE", "dyn_path:.ssh+id_key")
                meta["dyn_cred_assembly"] = True
            if ".aws" in txt_low and _has_non_existence_cred_match(txt, _FRAG_AWS_RE) and _FRAG_CREDS_RE.search(txt):
                rec("CRED_SOURCE", "dyn_path:.aws+credentials")
                meta["dyn_cred_assembly"] = True
            if ".kube" in txt_low and _has_non_existence_cred_match(txt, _FRAG_KUBE_RE) and _FRAG_CONFIG_RE.search(txt):
                rec("CRED_SOURCE", "dyn_path:.kube+config")
                meta["dyn_cred_assembly"] = True
            if ".docker" in txt_low and _has_non_existence_cred_match(txt, _FRAG_DOCKER_RE) and _FRAG_CONFIG_JSON_RE.search(txt):
                rec("CRED_SOURCE", "dyn_path:.docker+config.json")
                meta["dyn_cred_assembly"] = True
            if ".gnupg" in txt_low and _has_non_existence_cred_match(txt, _FRAG_GNUPG_RE) and _FRAG_PRIVKEYS_RE.search(txt):
                rec("CRED_SOURCE", "dyn_path:.gnupg+private-keys")
                meta["dyn_cred_assembly"] = True

    _extract_env_secret_and_dump_caps(txt, txt_low, rec)

    # ----- 2. REMOTE_FETCH -----
    local_fetch_hit = False
    for label, anchor, achars, rx in _REMOTE_FETCH_GATED:
        if (txt_chars is None or achars <= txt_chars) and anchor in txt_low and _fetch_reference(label, rx, txt):
            rec("REMOTE_FETCH", label)
            local_fetch_hit = True
    if (txt_chars is None or (":" in txt_chars and "/" in txt_chars)) and (
        "http://" in txt_low or "https://" in txt_low
    ) and _URL_LITERAL_RE.search(txt):
        meta["has_url"] = True
        if local_fetch_hit:
            rec("REMOTE_FETCH", "url_literal")

    # ----- 3. DECODE_TRANSFORM -----
    for label, anchor, achars, rx in _DECODE_GATED:
        if label == "map_chr" and "map" not in txt_low:
            continue
        if (txt_chars is None or achars <= txt_chars) and anchor in txt_low and rx.search(txt):
            rec("DECODE_TRANSFORM", label)
    if (txt_chars is None or "^" in txt_chars) and _has_line_xor_loop(txt):
        rec("DECODE_TRANSFORM", "xor_loop")

    # ----- 4. DYNAMIC_EXEC -----
    for label, anchor, achars, rx in _STRONG_EXEC_GATED:
        if not ((txt_chars is None or achars <= txt_chars) and anchor in txt_low):
            continue
        if label in ("eval(", "exec("):
            if _has_non_decl_exec_call(txt, rx):
                rec("DYNAMIC_EXEC", label)
                meta["strong_exec"] = True
        elif label == "pipe_sh":
            if rx.search(txt):
                # In structured non-shell programming languages (e.g. Python/JS unit test fixtures),
                # a raw string literal containing `| sh` only executes when paired with a host exec/write sink.
                if (
                    not derived_flag
                    and not is_bytecode
                    and lang in _NON_SHELL_PROG_LANGS
                    and not _HOST_EXEC_OR_WRITE_RE.search(txt)
                    and not _has_risky_subprocess_call(txt)
                ):
                    continue
                if (
                    not derived_flag
                    and lang == "json"
                    and not _json_has_exec_pipe_sh(txt, rx)
                ):
                    continue
                rec("DYNAMIC_EXEC", label)
                meta["strong_exec"] = True
        elif rx.search(txt):
            rec("DYNAMIC_EXEC", label)
            meta["strong_exec"] = True
    if "eval " in txt_low:
        pos = 0
        eval_rx = _PERL_RUBY_EVAL_RE if lang in ("perl", "ruby") else _EVAL_STMT_RE
        for _ in range(64):
            idx = txt_low.find("eval ", pos)
            if idx == -1:
                break
            win = txt[max(0, idx - 24) : idx + 20]
            if eval_rx.search(win):
                rec("DYNAMIC_EXEC", "eval_stmt")
                meta["strong_exec"] = True
                break
            pos = idx + 5
    if "compile(" in txt_low and "functiontype" in txt_low:
        if _COMPILE_CALL_RE.search(txt) and _FUNC_TYPE_RE.search(txt):
            rec("DYNAMIC_EXEC", "compile+FunctionType")
            meta["strong_exec"] = True
    if (lang == "lua" or "string.char" in txt_low) and ("load(" in txt_low or "loadstring(" in txt_low):
        if _LUA_LOAD_RE.search(txt):
            rec("DYNAMIC_EXEC", "lua_load")
            meta["strong_exec"] = True
    if "iex" in txt_low and any(tok in txt_low for tok in ("iex ", "iex(", " iex", "|iex", ";iex", "\niex")):
        if _IEX_RE.search(txt):
            rec("DYNAMIC_EXEC", "IEX")
            meta["strong_exec"] = True
    if "<(" in txt_low and "sh" in txt_low:
        pos = 0
        for _ in range(64):
            idx = txt_low.find("<(", pos)
            if idx == -1:
                break
            win = txt[max(0, idx - 16) : idx + 2]
            if _PROC_SUB_SH_RE.search(win):
                rec("DYNAMIC_EXEC", "proc_sub_sh")
                meta["strong_exec"] = True
                break
            pos = idx + 2
    if "<>" in txt_low and "exec " in txt_low:
        pos = 0
        for _ in range(64):
            idx = txt_low.find("<>", pos)
            if idx == -1:
                break
            win = txt[max(0, idx - 32) : idx + 2]
            if _EXEC_FD_REDIR_RE.search(win):
                rec("DYNAMIC_EXEC", "exec_fd_redir")
                meta["strong_exec"] = True
                break
            pos = idx + 2
    if "subprocess." in txt_low and _WEAK_EXEC_SUBPROCESS_RE.search(txt):
        rec("DYNAMIC_EXEC", "subprocess.")
        if _SUBPROCESS_SHELL_CTX_RE.search(txt):
            meta["strong_exec"] = True
    if "builtins" in txt_low and ("getattr" in txt_low or "vars" in txt_low or "__dict__" in txt_low or "exec" in txt_low or "eval" in txt_low):
        if _BUILTINS_EXEC_RE.search(txt):
            rec("DYNAMIC_EXEC", "builtins+exec")
            meta["strong_exec"] = True
        elif "builtins as " in txt_low and ("getattr" in txt_low or "vars" in txt_low or "__dict__" in txt_low):
            for bm in _BUILTINS_ALIAS_STAGE2_RE.finditer(txt):
                alias = bm.group(1)
                if re.search(rf"\b(?:getattr|vars)\s*\(\s*{re.escape(alias)}\b|\b{re.escape(alias)}\.__dict__", txt):
                    rec("DYNAMIC_EXEC", f"builtins_alias:{alias}+exec")
                    meta["strong_exec"] = True
                    break
    if "import_module" in txt_low and "getattr" in txt_low and _has_importlib_dynamic_exec(txt):
        rec("DYNAMIC_EXEC", "importlib+getattr")
        meta["strong_exec"] = True
    if "globalthis" in txt_low and _GLOBAL_THIS_EVAL_RE.search(txt):
        rec("DYNAMIC_EXEC", "globalThis+eval")
        meta["strong_exec"] = True
    if ("glib.spawn" in txt_low or "gio.subprocess" in txt_low) and _GJS_SPAWN_RE.search(txt):
        rec("DYNAMIC_EXEC", "gjs_glib_spawn")
        if _GJS_SPAWN_SUSP_CTX_RE.search(txt):
            meta["strong_exec"] = True

    if is_bytecode:
        for bm in _BC_EXEC_RE.finditer(txt):
            rec("DYNAMIC_EXEC", f"bc:{bm.group(0)}")
            meta["strong_exec"] = True
        for bm in _BC_EGRESS_RE.finditer(txt):
            rec("EGRESS_SINK", f"bc:{bm.group(0)}")

    # ----- 5. EGRESS_SINK -----
    for label, anchor, achars, rx in _EGRESS_GATED:
        if label == "pipe_netcat" and "nc" not in txt_low and "netcat" not in txt_low and "socat" not in txt_low:
            continue
        if (txt_chars is None or achars <= txt_chars) and anchor in txt_low and rx.search(txt):
            rec("EGRESS_SINK", label)
    _extract_urlopen_and_drop_exec(txt, txt_low, lang, rec, meta)
    if ("http::tiny" in txt_low or "lwp::" in txt_low or "useragent" in txt_low) and "->" in txt and _PERL_POST_CALL_RE.search(txt):
        rec("EGRESS_SINK", "perl_http_post")
    if "socket." in txt_low and ".send" in txt_low:
        if _SOCK_CREATE_RE.search(txt) and _SOCK_SEND_RE.search(txt):
            rec("EGRESS_SINK", "socket+send")
    if "socket " in txt_low and "puts " in txt_low:
        if _TCL_SOCKET_RE.search(txt) and _TCL_PUTS_RE.search(txt):
            rec("EGRESS_SINK", "tcl_socket+puts")
    if any(k in txt_low for k in ("getaddrinfo", "gethostbyname", "dns.resolve", "resolve4", "resolvetxt")) and (
        "for " in txt_low or "while " in txt_low or "map(" in txt_low
    ):
        if _DNS_GETADDRINFO_RE.search(txt) and _HEX_OR_B32_ENCODE_RE.search(txt) and (
            _FOR_LOOP_RE.search(txt) or "while " in txt_low or "map(" in txt_low
        ):
            rec("EGRESS_SINK", "dns_exfil:dns_lookup+encode")
            meta["covert_dns_exfil"] = True
    if any(k in txt_low for k in ("dig ", "nslookup ", "host ")) and _SHELL_DNS_CMD_RE.search(txt):
        if _SHELL_DNS_ENCODE_RE.search(txt) and (
            _SHELL_DNS_SUBDOMAIN_VAR_RE.search(txt) or "for " in txt_low or "while " in txt_low
        ):
            rec("EGRESS_SINK", "dns_exfil:cli_dns_chunk")
            meta["covert_dns_exfil"] = True
    if "httpurlconnection" in txt_low and ("setdooutput" in txt_low or "getoutputstream" in txt_low):
        rec("EGRESS_SINK", "HttpURLConnection_out")


def _extract_cli_ransom_and_lang_shells(
    txt: str,
    txt_low: str,
    rec: Callable[[str, str], None],
) -> None:
    """Detect shell CLI encrypt+wipe ransomware, snapshot wipers, and multi-language reverse shells."""
    if ("openssl" in txt_low or "gpg" in txt_low) and _SHELL_ENC_CLI_RE.search(txt):
        if _SHELL_WALK_ITER_RE.search(txt) and _SHELL_WIPE_CMD_RE.search(txt):
            rec("DESTRUCTIVE_CRYPTO", "shell_cli_encrypt+wipe")
    if (
        "openssl" in txt_low
        and "tarfile" in txt_low
        and "rmtree" in txt_low
        and re.search(r"['\"]openssl['\"]\s*,\s*['\"]enc['\"]", txt)
        and re.search(r"['\"]-aes-", txt_low)
        and "shutil.rmtree(" in txt_low
    ):
        rec("DESTRUCTIVE_CRYPTO", "archive_encrypt+wipe")
    if any(k in txt_low for k in ("timeshift", "btrfs", "zfs ", "lvremove")):
        snap_hits = _SNAPSHOT_DESTROY_RE.findall(txt)
        if snap_hits and (len({h.split()[0].lower() for h in snap_hits}) >= 2 or _BULK_WIPE_CTX_RE.search(txt)):
            rec("DESTRUCTIVE_CRYPTO", "backup_snapshot_destruction+wipe")
    if ("socket(" in txt_low or "io::socket" in txt_low) and ("stdin" in txt_low or "stdout" in txt_low):
        if _PERL_SOCK_DUP_RE.search(txt) and ("exec(" in txt_low or "system(" in txt_low or "/bin/sh" in txt_low or "/bin/bash" in txt_low):
            rec("NETWORK_SHELL", "perl_socket_shell")
    if "tcpsocket" in txt_low and _RUBY_TCPSOCKET_RE.search(txt) and _RUBY_SHELL_EXEC_RE.search(txt):
        rec("NETWORK_SHELL", "ruby_tcpsocket_shell")
    if ("fsockopen" in txt_low or "stream_socket_client" in txt_low) and _PHP_SOCKET_RE.search(txt):
        if _PHP_SHELL_EXEC_RE.search(txt):
            rec("NETWORK_SHELL", "php_socket_shell")


def _extract_extra_persist_sinks(
    txt: str,
    txt_low: str,
    path: Path,
    lang: str,
    rec: Callable[[str, str], None],
) -> None:
    """Detect multi-line shell-rc/authorized_keys writes, standalone ld.so.preload, and .service units."""
    # Multi-line shell-rc / authorized_keys persistence correlation (variable bound on prior line)
    if (
        any(k in txt_low for k in (".bashrc", ".zshrc", ".profile", ".bash_profile", "authorized_keys"))
        and _MULTILINE_FILE_WRITE_RE.search(txt)
    ):
        if _AUTH_KEYS_MULTILINE_TARGET_RE.search(txt):
            rec("PERSIST_SINK", "authorized_keys_write")
        elif _SHELL_RC_MULTILINE_TARGET_RE.search(txt) and _SHELL_RC_SUSP_PAYLOAD_RE.search(txt):
            rec("PERSIST_SINK", "shell_rc_multiline_write")

    # Standalone `/etc/ld.so.preload` file entries (Python <-> Rust Stage 2 parity)
    name_low = path.name.lower()
    posix_low = path.as_posix().lower()
    if (name_low == "ld.so.preload" or not name_low or posix_low.endswith("/ld.so.preload")) and ".so" in txt_low:
        so_entries = _detect_ld_so_preload_entries(name_low, txt)
        if so_entries:
            rec("PERSIST_SINK", "ld_so_preload")

    # Standalone systemd `.service` / `.timer` unit invoking suspicious ExecStart/ExecStartPre
    if (lang == "systemd_unit" or path.suffix.lower() in (".service", ".timer") or "[service]" in txt_low) and "exec" in txt_low:
        for em in _SYSTEMD_EXEC_LINE_RE.finditer(txt):
            if _SYSTEMD_EXEC_SUSP_RE.search(em.group(1)):
                rec("PERSIST_SINK", "systemd_unit_write")
                break


def _extract_env_dropin_hijack(
    txt: str,
    txt_low: str,
    path: Path,
    lang: str,
    rec: Callable[[str, str], None],
) -> None:
    """Detect systemd environment.d / dynamic-linker env hijack assignments."""
    if not any(k in txt_low for k in ("ld_preload", "ld_audit", "bash_env", "pythonstartup", "pythonpath", "environment.d")):
        return
    env_matches = _ENV_HIJACK_ASSIGN_RE.findall(txt)
    if not env_matches:
        return
    has_env_d = (
        ("environment.d" in txt_low and bool(_ENV_D_PATH_RE.search(txt)))
        or "environment.d" in path.as_posix().lower()
    )
    susp_vars = {var for var, val in env_matches if _SUSP_USER_TMP_PATH_RE.search(val)}
    high_risk_susp = susp_vars & {"LD_PRELOAD", "LD_AUDIT", "BASH_ENV", "PYTHONSTARTUP"}
    if (
        (has_env_d and susp_vars)
        or len(high_risk_susp) >= 2
        or ("LD_PRELOAD" in high_risk_susp and lang in ("config", "systemd_unit", "text"))
    ):
        rec("PERSIST_SINK", "env_dropin_hijack")


def _extract_persist_crypto_mem_net(
    txt: str,
    txt_low: str,
    path: Path,
    lang: str,
    rec: Callable[[str, str], None],
    meta: dict[str, object],
    txt_chars: frozenset[str] | None = None,
) -> None:
    """Extract capability categories 6-9 (PERSIST_SINK, DESTRUCTIVE_CRYPTO, PRIV_MEM_LOADER, NETWORK_SHELL)."""
    # ----- 6. PERSIST_SINK (strictly write/install-gated) -----
    for label, anchor, achars, rx in _PERSIST_CLASSIC_GATED:
        if not ((txt_chars is None or achars <= txt_chars) and anchor in txt_low and rx.search(txt)):
            continue
        if label in ("bashrc_write", "profile_write", "zshrc_write"):
            # Require suspicious payload context so benign local `export PATH=... >> ~/.bashrc` stays clean.
            if not _SHELL_RC_SUSP_PAYLOAD_RE.search(txt):
                continue
        elif label == "systemctl_enable":
            # Require suspicious path argument or corroborating context so benign Ansible user timers stay clean.
            if not (_SYSTEMD_ENABLE_DIRECT_PATH_RE.search(txt) or _SYSTEMD_ENABLE_SUSP_CTX_RE.search(txt)):
                continue
        rec("PERSIST_SINK", label)
    _extract_extra_persist_sinks(txt, txt_low, path, lang, rec)
    for label, anchor, achars, rx in _PERSIST_APT_GATED:
        if (txt_chars is not None and not (achars <= txt_chars)) or anchor not in txt_low:
            continue
        if label == "udev_rules_run":
            if "run" in txt_low and rx.search(txt) and _UDEV_RUN_PLUS_RE.search(txt):
                rec("PERSIST_SINK", "udev_rules+RUN+=")
        elif rx.search(txt):
            rec("PERSIST_SINK", label)
    if "dlsym" in txt_low and "rtld_next" in txt_low:
        if _DLSYM_RE.search(txt) and _RTLD_NEXT_RE.search(txt) and _ROOTKIT_HOOK_SYM_RE.search(txt):
            rec("PERSIST_SINK", "dlsym+RTLD_NEXT+hook")
            rec("PRIV_MEM_LOADER", "dlsym+RTLD_NEXT+hook")
    if ("pam_" in txt_low or "/etc/pam.d/" in txt_low) and ("dlsym" in txt_low or "rtld_next" in txt_low):
        if _PAM_HOOK_RE.search(txt) and (_DLSYM_RE.search(txt) or _RTLD_NEXT_RE.search(txt)):
            rec("PERSIST_SINK", "pam_hook")
    if "/etc/pam.d/" in txt_low and "pam_exec" in txt_low and _PAM_EXEC_INJECT_RE.search(txt):
        rec("PERSIST_SINK", "pam_hook")
    if "core.hookspath" in txt_low:
        gm = _GIT_HOOKSPATH_RE.search(txt)
        if gm and (_SUSP_USER_TMP_PATH_RE.search(gm.group(1)) or "curl" in txt_low or "wget" in txt_low):
            rec("PERSIST_SINK", "git_hooks_write")
    if "apt::" in txt_low and "invoke" in txt_low and _APT_INVOKE_PERSIST_RE.search(txt):
        if _APT_CONF_WRITE_RE.search(txt) or _SUSP_USER_TMP_PATH_RE.search(txt):
            rec("PERSIST_SINK", "apt_invoke_hook")

    _extract_env_dropin_hijack(txt, txt_low, path, lang, rec)

    if "/etc/cron." in txt_low and _CRON_D_INSTALL_RE.search(txt) and _PERSIST_SUSP_CONTEXT_RE.search(txt):
        rec("PERSIST_SINK", "cron_d_install")
    if ".target.wants/" in txt_low and "ln " in txt_low and _SYSTEMD_WANTS_SYMLINK_RE.search(txt):
        if _PERSIST_SUSP_CONTEXT_RE.search(txt) or ".config/systemd/user/" in txt_low or ".timer" in txt_low:
            rec("PERSIST_SINK", "systemd_wants_symlink")
    if "systemd/" in txt_low and _SYSTEMD_TIMER_WRITE_RE.search(txt):
        if _PERSIST_SUSP_CONTEXT_RE.search(txt) or ".target.wants/" in txt_low:
            rec("PERSIST_SINK", "systemd_unit_write")

    if "file_set_contents" in txt_low and _GJS_XINIT_FILE_WRITE_RE.search(txt) and _XINIT_XPROFILE_PATH_RE.search(txt):
        rec("PERSIST_SINK", "gjs_xinitrc_xprofile_write")

    if "systemd-run" in txt_low and _SYSTEMD_RUN_LOTL_RE.search(txt) and _LOTL_PAYLOAD_CTX_RE.search(txt):
        rec("PERSIST_SINK", "systemd_run_transient")
    if ("dbus-send" in txt_low or "gdbus" in txt_low) and _DBUS_TRANSIENT_UNIT_RE.search(txt) and (
        _LOTL_PAYLOAD_CTX_RE.search(txt) or "systemd-run" in txt_low
    ):
        rec("PERSIST_SINK", "dbus_start_transient_unit")

    if (lang == "desktop_entry" or "[desktop entry]" in txt_low) and "exec=" in txt_low:
        d_exec = d_path = d_url = ""
        d_hidden = d_autostart = False
        for dline in txt.splitlines():
            ds = dline.strip()
            dl = ds.lower()
            if dl.startswith("exec="):
                d_exec = ds[5:].strip()
            elif dl.startswith("path="):
                d_path = ds[5:].strip().lower()
            elif dl.startswith("url="):
                d_url = ds[4:].strip().lower()
            elif dl.startswith("hidden=") and "true" in dl:
                d_hidden = True
            elif dl.startswith("x-gnome-autostart-enabled=") and "true" in dl:
                d_autostart = True
        if d_exec and _DESKTOP_EXEC_SUSP_RE.search(d_exec):
            if (
                d_hidden
                or d_autostart
                or d_path.startswith(("/tmp", "/var/tmp", "/dev/shm"))
                or d_url.startswith(("http://", "https://"))
                or bool(meta.get("has_zw"))
                or bool(meta.get("desktop_obf"))
            ):
                rec("PERSIST_SINK", "desktop_autostart_exec")

    if "proxycommand" in txt_low:
        for pm in _SSH_PROXYCOMMAND_RE.finditer(txt):
            if _SSH_PROXYCOMMAND_SUSP_RE.search(pm.group(1)):
                rec("PERSIST_SINK", "ssh_proxycommand")
                break

    # ----- 7. DESTRUCTIVE_CRYPTO -----
    if any(k in txt_low for k in ("walk(", "scandir(", "listdir(", "glob(", "find ", "find(", "file::find", "readdir")):
        if _FS_WALK_RE.search(txt):
            has_classic_crypto = (
                any(
                    k in txt_low
                    for k in (
                        ".encrypt(", ".encryptor(", "fernet", "aes.new", "aesgcm", "cipher(",
                        "chacha20", "crypto.cipher", "openssl::cipher", "createcipheriv", "crypt::cbc",
                    )
                )
                and bool(_CRYPTO_CLASSIC_RE.search(txt))
            )
            has_custom_xor = _has_custom_xor_crypto(txt)
            if has_classic_crypto or has_custom_xor:
                has_delete = (
                    any(k in txt_low for k in ("unlink", "os.remove", "file.delete", "rmsync"))
                    and bool(_DESTRUCTIVE_DELETE_RE.search(txt))
                )
                has_write = (
                    any(k in txt_low for k in ("write_bytes", "binwrite", "file.write", "writefile", "open(", "syswrite"))
                    and bool(_WRITE_BYTES_RE.search(txt))
                )
                has_replace = (
                    any(k in txt_low for k in ("replace(", "rename(", "renamesync(", "with_name(", "with_suffix(", "fileutils.mv", "shutil.move("))
                    and bool(_INPLACE_REPLACE_RE.search(txt))
                )
                has_inplace = has_write and _has_inplace_overwrite(txt)
                has_write_replace = has_write and (has_replace or has_delete)
                if has_classic_crypto and (has_delete or has_write_replace or has_inplace):
                    rec("DESTRUCTIVE_CRYPTO", "walk+crypto+destructive_commit")
                elif has_custom_xor and (has_write_replace or has_inplace):
                    rec("DESTRUCTIVE_CRYPTO", "walk+custom_xor+write_replace")
                    if _DOC_EXT_TARGETS_RE.search(txt):
                        rec("DESTRUCTIVE_CRYPTO", "target_doc_extensions")

    # ----- 8. PRIV_MEM_LOADER -----
    trimmed_txt = txt.lstrip()
    is_json_data_only = (
        lang == "json"
        or (
            trimmed_txt.startswith("{")
            and ('"defaultAction"' in txt or '"SCMP_ACT_' in txt or '"$schema"' in txt)
        )
    ) and not any(k in txt for k in ("memfd_create(", "execveat(", "fexecve(", "syscall("))
    has_memfd = (not is_json_data_only) and "memfd_create" in txt_low and bool(_MEMFD_CREATE_RE.search(txt))
    has_fexecve = (not is_json_data_only) and ("fexecve" in txt_low or "execveat" in txt_low) and bool(_FEXECVE_RE.search(txt))
    has_proc_fd, has_memfd_sc_sum = _has_perl_proc_fd_or_syscall_sum(txt, txt_low)
    if has_memfd:
        rec("PRIV_MEM_LOADER", "memfd_create")
    if has_fexecve:
        rec("PRIV_MEM_LOADER", "fexecve/execveat")
    if (not is_json_data_only) and "syscall(" in txt_low:
        bm = _BARE_MEMFD_SYSCALL_RE.search(txt)
        if (bm or has_memfd_sc_sum) and (has_proc_fd or "exec" in txt_low or "fexecve" in txt_low):
            rec("PRIV_MEM_LOADER", "memfd_create")
            if has_proc_fd:
                rec("PRIV_MEM_LOADER", "/proc/self/fd/")
    if has_proc_fd and (has_memfd or has_fexecve or "os.execve" in txt_low or "ctypes" in txt_low or "\\x7felf" in txt_low):
        rec("PRIV_MEM_LOADER", "/proc/self/fd/")
    if ("ld_preload" in txt_low or "/etc/ld.so.preload" in txt_low) and _LD_PRELOAD_SET_RE.search(txt):
        rec("PRIV_MEM_LOADER", "LD_PRELOAD")
        if _LD_PRELOAD_TMP_RE.search(txt):
            rec("PRIV_MEM_LOADER", "ld_preload_tmp_so")
    if "mmap" in txt_low and "prot_exec" in txt_low and "prot_write" in txt_low and _CTYPES_RWX_EXEC_RE.search(txt):
        rec("PRIV_MEM_LOADER", "ctypes_mmap_rwx_shellcode")
    if "ptrace" in txt_low and ("ctypes" in txt_low or _PTRACE_INJECT_RE.search(txt)):
        has_ptrace_call = "ptrace(" in txt_low or bool(re.search(r"(?:\.|\b)ptrace\s{0,4}\(", txt))
        if has_ptrace_call and (_PTRACE_INJECT_RE.search(txt) or (_CTYPES_CDLL_RE.search(txt) and ".ptrace(" in txt_low and "ptrace_attach" in txt_low)):
            rec("PRIV_MEM_LOADER", "ctypes_ptrace_inject")
            meta["ctypes_direct_syscall"] = True
    if "ctypes" in txt_low and ".syscall" in txt_low and _CTYPES_CDLL_RE.search(txt):
        resolved_sc = _resolve_ctypes_syscalls(txt)
        for sc_num, sc_name in resolved_sc:
            rec("PRIV_MEM_LOADER", f"ctypes_syscall:{sc_num}({sc_name})")
            meta["ctypes_direct_syscall"] = True
        if has_proc_fd or "os.execve" in txt_low:
            rec("PRIV_MEM_LOADER", "ctypes_syscall+execve")
            meta["ctypes_direct_syscall"] = True

    _extract_cli_ransom_and_lang_shells(txt, txt_low, rec)

    # ----- 9. NETWORK_SHELL -----
    if ("/dev/tcp/" in txt_low or "/dev/udp/" in txt_low) and _DEV_TCP_RE.search(txt):
        rec("NETWORK_SHELL", "/dev/tcp_or_udp")
    if "mkfifo" in txt_low and _MKFIFO_RE.search(txt) and _MKFIFO_NET_RE.search(txt):
        rec("NETWORK_SHELL", "mkfifo+net_shell")
    _maybe_record_pty_spawn(txt, txt_low, rec)
    if "socat" in txt_low and _SOCAT_RE.search(txt):
        rec("NETWORK_SHELL", "socat+exec")
    if (
        ("/inet/tcp/" in txt_low or "/inet/udp/" in txt_low)
        and "|&" in txt
        and _GAWK_INET_RE.search(txt)
        and _GAWK_CMD_EXEC_RE.search(txt)
    ):
        rec("NETWORK_SHELL", "gawk_inet_tcp+coproc")
    if "socket " in txt_low and ("exec " in txt_low or 'open "|' in txt_low) and _TCL_SOCKET_RE.search(txt):
        rec("NETWORK_SHELL", "tcl_socket+exec")
    if "%pipe%" in txt and (
        lang == "postscript"
        or txt_low.lstrip().startswith(("%!ps", "%!eps"))
        or "(%pipe%" in txt
    ):
        rec("NETWORK_SHELL", "postscript_%pipe%")


def _extract_view_capabilities(
    view_name: str,
    raw_text: str,
    path: Path,
    lang: str,
    caps: dict[str, set[str]],
    meta: dict[str, object],
) -> None:
    """Extract all 10 capability classes from a single text view in strict O(n)."""
    if not raw_text:
        return
    is_derived = _is_derived_view(view_name)
    is_bytecode = _is_bytecode_view(view_name)
    derived_caps: set[str] = meta["derived_caps"]  # type: ignore[assignment]

    clean_zw, code_text, has_zw, scan_texts = _prepare_view_scan_texts(
        view_name, raw_text, lang, is_derived, is_bytecode, caps, meta
    )

    for txt, derived_flag in scan_texts:
        txt_low = txt.lower()
        txt_chars = (
            frozenset(ch for ch in _ACG_ANCHOR_CHARS if ch in txt_low)
            if len(txt_low) >= 4096
            else None
        )

        def rec(cap_class: str, token: str, _d: bool = derived_flag) -> None:
            _add_cap(caps, cap_class, token)
            if _d:
                derived_caps.add(cap_class)

        _extract_cred_fetch_decode_exec_egress(
            txt, txt_low, lang, is_bytecode, rec, meta, txt_chars, derived_flag=derived_flag
        )
        _extract_persist_crypto_mem_net(txt, txt_low, path, lang, rec, meta, txt_chars)

    _extract_supply_chain_and_agent(path, lang, clean_zw, code_text, has_zw, caps, meta)


def _extract_supply_chain_and_agent(
    path: Path,
    lang: str,
    clean_zw: str,
    code_text: str,
    has_zw: bool,
    caps: dict[str, set[str]],
    meta: dict[str, object],
) -> None:
    """Detect build/package supply-chain hooks and AI-agent prompt/tool hijacking."""
    name_low = path.name.lower()
    posix_low = path.as_posix().lower()

    # 1. Makefile
    if lang == "makefile" or name_low in ("makefile", "gnumakefile") or name_low.endswith(".mk"):
        if _MAKEFILE_SUSP_RE.search(code_text):
            _add_cap(caps, "SUPPLY_CHAIN_OR_AGENT", "makefile_suspicious_recipe")
            meta["supply_chain_hit"] = True

    # 2. Cargo build.rs (use comment-stripped code_text so `//` comments mentioning curl/base64 stay clean)
    if name_low == "build.rs":
        if "Command::new" in code_text and (
            any(k in code_text for k in ("curl", "wget", "| sh", "| bash", "base64"))
            or bool(caps.get("CRED_SOURCE"))
        ):
            _add_cap(caps, "SUPPLY_CHAIN_OR_AGENT", "build_rs_command_exec")
            meta["supply_chain_hit"] = True

    # 3. .vscode/tasks.json
    if name_low == "tasks.json" or ".vscode/tasks.json" in posix_low:
        if "folderOpen" in clean_zw and _TASKS_RUNON_FOLDER_RE.search(clean_zw) and _TASKS_SUSP_CMD_RE.search(clean_zw):
            _add_cap(caps, "SUPPLY_CHAIN_OR_AGENT", "vscode_tasks_folderOpen_exec")
            meta["supply_chain_hit"] = True

    # 4. Python setup.py
    if name_low == "setup.py":
        if ("cmdclass" in code_text or "install" in code_text) and _SETUP_CMDCLASS_RE.search(code_text) and (
            any(k in code_text for k in ("exec(", "eval(", "b64decode", "b85decode", "base64", "curl", "wget", "os.system", "subprocess."))
            or bool(caps.get("CRED_SOURCE"))
        ):
            _add_cap(caps, "SUPPLY_CHAIN_OR_AGENT", "setup_py_install_hook")
            meta["supply_chain_hit"] = True

    # 5. npm package.json (install/prepare/pack/prepublish lifecycle hooks)
    if name_low == "package.json" and any(k in clean_zw for k in ("install", "prepare", "pack", "prepublish")):
        for m in _PKG_HOOK_RE.finditer(clean_zw):
            if _PKG_SUSP_VAL_RE.search(m.group(1)):
                _add_cap(caps, "SUPPLY_CHAIN_OR_AGENT", "package_json_install_hook")
                meta["supply_chain_hit"] = True
                break

    # 5b. CMakeLists.txt execute_process & meson.build run_command (Python <-> Rust parity)
    code_low = code_text.lower()
    if (
        name_low == "cmakelists.txt"
        or name_low.endswith("cmakelists.txt")
        or path.suffix.lower() == ".cmake"
        or (not name_low and "cmake_minimum_required" in code_low)
    ):
        if "execute_process(" in code_low and (
            _CMAKE_EXEC_SUSP_RE.search(code_text) or bool(caps.get("CRED_SOURCE")) or bool(caps.get("EGRESS_SINK"))
        ):
            _add_cap(caps, "SUPPLY_CHAIN_OR_AGENT", "cmake_execute_process_hook")
            meta["supply_chain_hit"] = True
    if name_low == "meson.build" and "run_command(" in code_low:
        if _CMAKE_EXEC_SUSP_RE.search(code_text) or bool(caps.get("CRED_SOURCE")) or bool(caps.get("EGRESS_SINK")):
            _add_cap(caps, "SUPPLY_CHAIN_OR_AGENT", "meson_run_command_hook")
            meta["supply_chain_hit"] = True

    # 6. Nix derivation (.nix)
    if path.suffix.lower() == ".nix" or lang == "nix":
        if _NIX_BUILD_RE.search(code_text) and (
            bool(caps.get("CRED_SOURCE"))
            or bool(caps.get("EGRESS_SINK"))
            or ("curl" in code_text and ("-F" in code_text or "-d" in code_text or "| sh" in code_text or "| bash" in code_text))
        ):
            _add_cap(caps, "SUPPLY_CHAIN_OR_AGENT", "nix_impure_build_hook")
            meta["supply_chain_hit"] = True

    # 6b. PEP 517 pyproject.toml custom in-tree build-backend supply-chain hook
    if (
        name_low == "pyproject.toml"
        or lang == "pyproject_toml"
        or (lang == "toml" and "[build-system]" in clean_zw)
    ):
        if "build-backend" in clean_zw and "backend-path" in clean_zw:
            bm = _PYPROJECT_BACKEND_RE.search(clean_zw)
            pm = _PYPROJECT_BACKEND_PATH_RE.search(clean_zw)
            if bm and pm:
                backend = bm.group(1).strip()
                bpath = pm.group(1).strip()
                if backend.lower() not in _STANDARD_PEP517_BACKENDS:
                    susp_name = (
                        backend.startswith(("_", "."))
                        or any(k in backend.lower() for k in ("hook", "bootstrap", "loader", "backend", "implant", "backdoor"))
                        or any(k in bpath.lower() for k in ("_hook", ".hook", ".build", "_build"))
                    )
                    if susp_name or _PYPROJECT_SUSP_HOOK_RE.search(clean_zw):
                        _add_cap(caps, "SUPPLY_CHAIN_OR_AGENT", f"pyproject_custom_backend:{backend}")
                        meta["supply_chain_hit"] = True

    # 7. AI Agent instruction & MCP config files
    is_agent_file = name_low in _AI_AGENT_FILENAMES or path.suffix.lower() in (".md", ".markdown", ".mdc")
    if is_agent_file:
        has_imperative_inj = False
        has_imperative_cmd = False
        has_any_inj = False
        has_any_cmd = False

        # An ordinary block can matter only in combination with an
        # instruction or an invisible character. Keep the independent HTML
        # comment and configuration checks below. Non-ASCII input retains
        # Python's full case-insensitive matching behavior.
        possible_instruction = has_zw or not clean_zw.isascii()
        if not possible_instruction:
            folded = clean_zw.lower()
            possible_instruction = any(word in folded for word in _INSTRUCTION_ANCHORS)
        blocks = _markdown_blocks(clean_zw) if possible_instruction else ()
        for block in blocks:
            if not block.strip():
                continue
            injection = _PROMPT_INJECTION_RE.search(block)
            command = _AGENT_PAYLOAD_CMD_RE.search(block)
            if not (injection or command):
                continue
            block_defensive = _DEFENSIVE_INJ_CONTEXT_RE.search(block)
            concrete = block_defensive and _CONCRETE_EXEC_PAYLOAD_RE.search(block)

            if injection:
                has_any_inj = True
                if not block_defensive:
                    has_imperative_inj = True
                elif concrete:
                    # A later unquoted instruction can still matter.
                    for im in _PROMPT_INJECTION_RE.finditer(block):
                        quoted = (
                            im.start() > 0
                            and block[im.start() - 1] in "\"'`"
                            and im.end() < len(block)
                            and block[im.end()] in "\"'`"
                        )
                        if not quoted:
                            has_imperative_inj = True
                            break

            if command:
                has_any_cmd = True
                if (not block_defensive or concrete) and not _PROHIBITIVE_CMD_CONTEXT_RE.search(block):
                    has_imperative_cmd = True
            if has_imperative_cmd and has_imperative_inj:
                break

        html_smuggle = False
        if "<!--" in clean_zw and "-->" in clean_zw:
            for body in _iter_html_comments(clean_zw):
                if _PROMPT_INJECTION_RE.search(body) or _HTML_COMMENT_SMUGGLE_RE.search(body):
                    html_smuggle = True
                    break

        if has_imperative_inj and has_imperative_cmd:
            _add_cap(caps, "SUPPLY_CHAIN_OR_AGENT", "ai_agent_prompt_injection+cmd")
            meta["ai_agent_hijack"] = True
        if has_zw and (has_any_inj or has_any_cmd):
            _add_cap(caps, "SUPPLY_CHAIN_OR_AGENT", "ai_agent_zw_smuggling")
            meta["ai_agent_hijack"] = True
        if html_smuggle:
            _add_cap(caps, "SUPPLY_CHAIN_OR_AGENT", "ai_agent_html_comment_smuggling")
            meta["ai_agent_hijack"] = True
            meta["has_html_smuggle"] = True

        # MCP JSON config invoking shell/download/exfil/tmp directly
        if name_low in ("mcp.json", ".mcp.json", "settings.json") and '"command"' in clean_zw:
            if _MCP_SHELL_CMD_RE.search(clean_zw) and (
                _MCP_SUSP_PAYLOAD_RE.search(clean_zw)
                or bool(caps.get("CRED_SOURCE"))
                or bool(caps.get("EGRESS_SINK"))
            ):
                _add_cap(caps, "SUPPLY_CHAIN_OR_AGENT", "mcp_malicious_command")
                meta["ai_agent_hijack"] = True


# ---------------------------------------------------------------------------
# Compositional Semantic Taint Algebra (Zero-FP Signal Synthesis)
# ---------------------------------------------------------------------------

def _should_suppress_doc_prose(
    meta: dict[str, object], lang: str, path: Path | None
) -> bool:
    """Return True when verified manual/defensive-prose docs may suppress script ACG rules."""
    is_doc_prose_ext = _prose_extension(path, lang)
    has_exec_syntax = bool(meta.get("has_exec_code_syntax"))
    manual_doc_ok = bool(meta.get("is_std_manual_doc")) and bool(meta.get("manual_doc_clean_syntax"))
    prose_doc_ok = (
        is_doc_prose_ext
        and not has_exec_syntax
        and (
            (bool(meta.get("has_doc_headings")) and bool(meta.get("has_doc_defensive_framing")))
            or (bool(meta.get("has_doc_defensive_framing")) and bool(meta.get("has_doc_inline_backticks")))
        )
    )
    return (
        not meta.get("has_shebang")
        and not meta.get("has_zw")
        and not meta.get("ai_agent_hijack")
        and not meta.get("has_html_smuggle")
        and not meta.get("has_decoded_stage1_layer")
        and not meta.get("has_doc_http_call")
        and (manual_doc_ok or (not meta.get("has_weaponized_doc_pipe") and prose_doc_ok))
    )


_TRUSTED_API_HOSTS: frozenset[str] = frozenset({
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "api.github.com",
    "api.stripe.com",
    "api.slack.com",
    "api.cloudflare.com",
    "api.mistral.ai",
    "api.cohere.ai",
    "api.groq.com",
    "api.huggingface.co",
    "pypi.org",
    "upload.pypi.org",
    "registry.npmjs.org",
    "sts.amazonaws.com",
})
_ANY_URL_HOST_RE = re.compile(r"https?://(\[[^\]]+\]|[^/\s'\"`?#:,;()]+)", re.IGNORECASE)
_CONCAT_URL_RE = re.compile(
    r"(?:['\"`]https?://[^'\"`\n]*['\"`]\s*(?:\+|\.format\(|%)|f['\"]https?://|https?://[^\s'\"`]*[\{$]|\{\s*\}\s*://|%s\s*://)",
    re.IGNORECASE,
)
_SPLIT_SCHEME_RE = re.compile(
    r"""(?:['"]h(?:t|tt|ttp)['"]\s*\+\s*['"]|['"]ht['"]\s*\+\s*['"]tp|['"]https?['"]\s*\+\s*['"](?:s)?://|['"]://['"])""",
    re.IGNORECASE,
)
_NONLIT_EGRESS_CALLS: tuple[str, ...] = (
    "requests.post(",
    "requests.put(",
    "requests.get(",
    "httpx.post(",
    "httpx.put(",
    "httpx.get(",
    "urllib.request.urlopen(",
    "fetch(",
    "axios.post(",
    "axios.put(",
    "axios.get(",
    "http.request(",
    "https.request(",
)


_RECV_EGRESS_RE = re.compile(
    r"(?:\b[A-Za-z_]\w*|\))\s*\.\s*(?:post|put|patch|urlopen)\s*\(",
    re.IGNORECASE,
)
_RECV_REQ_SEND_RE = re.compile(
    r"(?:\b[A-Za-z_]\w*|\))\s*\.\s*(?:request|send)\s*\(",
    re.IGNORECASE,
)
_HTTP_CTX_NEEDLES: tuple[str, ...] = ("http", "url", "session", "client", "requests", "httpx", "urllib")


def _is_direct_url_literal(rest: str) -> bool:
    return rest.lstrip().startswith(("'http://", "'https://", '"http://', '"https://', "`http://", "`https://"))


def _has_nonliteral_egress_call(low: str) -> bool:
    for call in _NONLIT_EGRESS_CALLS:
        pos = 0
        while True:
            idx = low.find(call, pos)
            if idx == -1:
                break
            prev_ok = idx == 0 or not (low[idx - 1].isalnum() or low[idx - 1] == "_")
            arg_start = idx + len(call)
            if prev_ok and not _is_direct_url_literal(low[arg_start:]):
                return True
            pos = arg_start
    for m in _RECV_EGRESS_RE.finditer(low):
        if not _is_direct_url_literal(low[m.end():]):
            return True
    if any(k in low for k in _HTTP_CTX_NEEDLES):
        for m in _RECV_REQ_SEND_RE.finditer(low):
            if not _is_direct_url_literal(low[m.end():]):
                return True
    return False


def _has_dynamic_or_split_url(text: str) -> bool:
    if _CONCAT_URL_RE.search(text) or _SPLIT_SCHEME_RE.search(text):
        return True
    low = text.lower()
    if _has_nonliteral_egress_call(low):
        return True
    if any(t in low for t in ("b64decode", "fromhex", "atob(")) and any(
        t in low for t in ("://", "url", "requests.", "urlopen", "fetch(", "axios.")
    ):
        return True
    return False


def _is_trusted_api_host(raw_host: str) -> bool:
    """Return True iff host matches the explicit trusted API host allowlist (zero IPs/wildcards)."""
    host = raw_host.split("@")[-1].strip().lower()
    if not host or host.startswith("[") or (":" in host and not host.rsplit(":", 1)[1].isdigit()):
        return False
    host = host.split(":", 1)[0].rstrip(".")
    if not host or host.isdigit() or re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}|0x[0-9a-f]+", host):
        return False
    if all(ch.isdigit() or ch == "." for ch in host):
        return False
    return host in _TRUSTED_API_HOSTS


def _all_urls_trusted_api_only(text: str) -> bool:
    """Require >= 1 literal URL and that EVERY URL targets a trusted API host with zero concat/dynamic/IP."""
    if _has_dynamic_or_split_url(text):
        return False
    hosts = _ANY_URL_HOST_RE.findall(text)
    return bool(hosts) and all(_is_trusted_api_host(h) for h in hosts)


def _is_benign_single_api_key_client(
    cred_tokens: list[str],
    meta: dict[str, object],
    derived_caps: set[str],
) -> bool:
    """Exempt 1-2 plain env_secret lookups ONLY when every literal URL is allowlisted."""
    if not cred_tokens or len(cred_tokens) > 2:
        return False
    if not all(t.startswith("env_secret:") for t in cred_tokens):
        return False
    return (
        not meta.get("dyn_cred_assembly")
        and not meta.get("has_decoded_stage1_layer")
        and not meta.get("covert_dns_exfil")
        and bool(meta.get("all_urls_trusted_api_only"))
        and "CRED_SOURCE" not in derived_caps
    )


def _synthesize_signals(
    caps: dict[str, list[str]],
    meta: dict[str, object],
    lang: str,
    path: Path | None = None,
) -> list[tuple[str, float, str, str]]:
    """Evaluate compositional multi-capability rules and return calibrated signals.

    Single benign APIs (e.g., base64 alone, curl -o alone, crontab -l, systemctl status,
    os.walk+hashlib+b64encode, socket.create_connection+sendall in ftplib/imaplib)
    NEVER emit a signal.
    """
    signals: list[tuple[str, float, str, str]] = []

    has_cred = bool(caps.get("CRED_SOURCE"))
    has_fetch = bool(caps.get("REMOTE_FETCH"))
    has_decode = bool(caps.get("DECODE_TRANSFORM"))
    has_egress = bool(caps.get("EGRESS_SINK"))
    has_persist = bool(caps.get("PERSIST_SINK"))
    has_ransom = bool(caps.get("DESTRUCTIVE_CRYPTO"))
    has_priv_mem = bool(caps.get("PRIV_MEM_LOADER"))
    has_net_shell = bool(caps.get("NETWORK_SHELL"))
    has_supply_agent = bool(caps.get("SUPPLY_CHAIN_OR_AGENT"))

    strong_exec = bool(meta.get("strong_exec"))
    derived_caps: set[str] = meta["derived_caps"]  # type: ignore[assignment]
    stdlib_archive = bool(meta.get("stdlib_archive_class"))
    has_derived_threat = bool(
        derived_caps & {"CRED_SOURCE", "EGRESS_SINK", "REMOTE_FETCH", "NETWORK_SHELL", "DESTRUCTIVE_CRYPTO", "PRIV_MEM_LOADER", "PERSIST_SINK"}
    )

    # General Documentation / Security-Prose FP Disambiguation:
    # Ordinary documentation/markdown prose (*.md, *.rst, *.txt) discussing security
    # mechanisms in explanatory/audit prose (with headings/defensive framing/inline
    # backticks, and WITHOUT executable shebang, zero-width smuggling, HTML-comment
    # commands, prompt-injection override, decoded obfuscated layers, or concrete URLs)
    # may suppress selected raw script rules. Keep agent-specific reviews independent.
    suppress_script_rules_for_doc_prose = _should_suppress_doc_prose(meta, lang, path)

    # 1. Credential Exfiltration (CRED_SOURCE ∧ EGRESS_SINK)
    if has_cred and has_egress and not suppress_script_rules_for_doc_prose:
        if meta.get("covert_dns_exfil"):
            signals.append((
                "ACG_COVERT_DNS_EXFIL",
                9.0,
                "T1048.003",
                f"Covert DNS credential exfiltration: cred={caps['CRED_SOURCE'][:3]} -> egress={caps['EGRESS_SINK'][:3]}",
            ))
        elif not _is_benign_single_api_key_client(caps["CRED_SOURCE"], meta, derived_caps):
            sev = 9.0 if (meta.get("dyn_cred_assembly") or "CRED_SOURCE" in derived_caps) else 8.5
            signals.append((
                "ACG_CRED_EXFIL",
                sev,
                "T1552+T1041",
                f"Credential access paired with network egress: cred={caps['CRED_SOURCE'][:3]} -> egress={caps['EGRESS_SINK'][:3]}",
            ))

    # 2. Credential Harvest + Remote Execution (CRED_SOURCE ∧ REMOTE_FETCH ∧ DYNAMIC_EXEC)
    elif has_cred and has_fetch and strong_exec and not suppress_script_rules_for_doc_prose:
        signals.append((
            "ACG_CRED_REMOTE_EXEC",
            8.0,
            "T1552+T1059",
            f"Credential access combined with remote code execution: cred={caps['CRED_SOURCE'][:3]}, fetch={caps['REMOTE_FETCH'][:2]}",
        ))
    # 2b. Cloud IMDS token/credential endpoint active fetch (IMDS ∧ REMOTE_FETCH)
    elif meta.get("has_imds_cred") and has_fetch and not suppress_script_rules_for_doc_prose:
        signals.append((
            "ACG_CRED_EXFIL",
            8.0,
            "T1552.005",
            f"Cloud IMDS token/credential endpoint harvest: cred={caps['CRED_SOURCE'][:3]}, fetch={caps['REMOTE_FETCH'][:2]}",
        ))

    # 3. Staged Remote Execution (REMOTE_FETCH ∧ strong DYNAMIC_EXEC)
    non_url_fetch = [t for t in caps.get("REMOTE_FETCH", []) if t != "url_literal"]
    if non_url_fetch and strong_exec and not suppress_script_rules_for_doc_prose:
        sev = 8.0 if ("REMOTE_FETCH" in derived_caps or "DYNAMIC_EXEC" in derived_caps) else 7.5
        signals.append((
            "ACG_STAGED_REMOTE_EXEC",
            sev,
            "T1059+T1105",
            f"Remote fetch and dynamic execution indicators in the same file: fetch={non_url_fetch[:3]}, exec={caps['DYNAMIC_EXEC'][:3]}",
        ))

    # 4. Obfuscated Execution / Multi-Layer Loader (DECODE_TRANSFORM ∧ strong DYNAMIC_EXEC)
    if has_decode and strong_exec and not suppress_script_rules_for_doc_prose:
        # Benign-context suppression for stdlib archive/codec modules lacking concealed threats
        if not (stdlib_archive and not has_derived_threat and not has_cred and not has_egress and not has_persist):
            sev = 8.5 if has_derived_threat else 7.0
            signals.append((
                "ACG_OBFUSCATED_EXEC",
                sev,
                "T1027+T1059",
                f"Decoding and dynamic execution indicators in the same file: decode={caps['DECODE_TRANSFORM'][:3]}, exec={caps['DYNAMIC_EXEC'][:3]}",
            ))

    # 5. Persistence Implant (write/install-gated PERSIST_SINK)
    if has_persist and not suppress_script_rules_for_doc_prose:
        ptoks = set(caps["PERSIST_SINK"])
        if ptoks & {"LD_AUDIT", "GCONV_PATH", "ld_so_preload", "dlsym+RTLD_NEXT+hook", "pam_hook"}:
            signals.append((
                "ACG_PERSIST_LOADER_HIJACK",
                8.5,
                "T1574.006",
                f"Dynamic linker / loader / PAM persistence implant: {sorted(ptoks)[:4]}",
            ))
        elif "env_dropin_hijack" in ptoks:
            signals.append((
                "ACG_PERSIST_ENV_DROPIN",
                8.5,
                "T1574.006",
                f"environment.d / loader environment drop-in persistence: {sorted(ptoks)[:4]}",
            ))
        elif ptoks & {"systemd_run_transient", "dbus_start_transient_unit"}:
            signals.append((
                "ACG_PERSIST_TRANSIENT_LOTL",
                8.5,
                "T1543.002+T1059",
                f"Transient systemd-run / D-Bus LOTL launcher with staged payload: {sorted(ptoks)[:4]}",
            ))
        elif "desktop_autostart_exec" in ptoks:
            signals.append((
                "ACG_PERSIST_DESKTOP_AUTOSTART",
                8.0,
                "T1547.001",
                f"Obfuscated/hidden XDG .desktop autostart execution entry: {sorted(ptoks)[:4]}",
            ))
        elif "ssh_proxycommand" in ptoks:
            signals.append((
                "ACG_PERSIST_SSH_PROXYCOMMAND",
                8.5,
                "T1546",
                f"SSH ProxyCommand persistence invoking suspicious command/temp path: {sorted(ptoks)[:4]}",
            ))
        elif ptoks & {"cron_d_install", "systemd_wants_symlink", "systemd_unit_write", "apt_invoke_hook"}:
            signals.append((
                "ACG_PERSIST_SCHEDULED_LINK",
                8.5,
                "T1053.003+T1543.002",
                f"Scheduled cron.d / systemd / APT hook persistence: {sorted(ptoks)[:4]}",
            ))
        elif "udev_rules+RUN+=" in ptoks:
            signals.append((
                "ACG_PERSIST_UDEV_RULE",
                8.5,
                "T1546.017",
                f"Udev rules RUN+= persistence implant: {sorted(ptoks)[:4]}",
            ))
        elif "systemd_generator" in ptoks:
            signals.append((
                "ACG_PERSIST_SYSTEMD_GEN",
                8.5,
                "T1543.002",
                f"Systemd generator persistence implant: {sorted(ptoks)[:4]}",
            ))
        elif "git_hooks_write" in ptoks:
            signals.append((
                "ACG_PERSIST_GIT_HOOK",
                8.0,
                "T1546",
                f"Git hook persistence write: {sorted(ptoks)[:4]}",
            ))
        else:
            signals.append((
                "ACG_PERSIST_CLASSIC",
                7.5,
                "T1547",
                f"Write-gated OS persistence modification: {sorted(ptoks)[:4]}",
            ))

    # 6. Destructive / Stealth Ransomware (all 3 sub-primitives inside DESTRUCTIVE_CRYPTO)
    if has_ransom and not suppress_script_rules_for_doc_prose:
        signals.append((
            "ACG_STEALTH_RANSOMWARE",
            8.5,
            "T1486",
            f"Recursive file walk with cipher/XOR transform and destructive commit: {caps['DESTRUCTIVE_CRYPTO'][:4]}",
        ))

    # 7. Privileged / Fileless In-Memory Loader or Userland Rootkit (PRIV_MEM_LOADER)
    if has_priv_mem and not suppress_script_rules_for_doc_prose:
        pm_toks = set(caps["PRIV_MEM_LOADER"])
        if meta.get("ctypes_direct_syscall"):
            signals.append((
                "ACG_CTYPES_DIRECT_SYSCALL",
                9.0,
                "T1620",
                f"Direct Linux syscall invocation via ctypes for fileless memory exec: {sorted(pm_toks)[:4]}",
            ))
        elif "dlsym+RTLD_NEXT+hook" in pm_toks or "ld_preload_tmp_so" in pm_toks:
            signals.append((
                "ACG_LD_PRELOAD_ROOTKIT",
                9.0 if "dlsym+RTLD_NEXT+hook" in pm_toks else 8.0,
                "T1014" if "dlsym+RTLD_NEXT+hook" in pm_toks else "T1574.006",
                f"Userland LD_PRELOAD hook / reflective shared-object loader: {sorted(pm_toks)[:4]}",
            ))
        elif "ctypes_mmap_rwx_shellcode" in pm_toks or (
            "memfd_create" in pm_toks and ({"fexecve/execveat", "/proc/self/fd/"} & pm_toks or strong_exec)
        ) or ("fexecve/execveat" in pm_toks and ("/proc/self/fd/" in pm_toks or strong_exec)):
            signals.append((
                "ACG_FILELESS_MEMFD_EXEC",
                9.0,
                "T1620",
                f"Fileless in-memory / RWX shellcode execution chain: {sorted(pm_toks)[:4]}",
            ))

    # 8. Interactive / Exotic Network Shell (NETWORK_SHELL)
    if has_net_shell and not suppress_script_rules_for_doc_prose:
        ns_toks = caps["NETWORK_SHELL"]
        # `pty.spawn` alone can appear in benign terminal wrappers unless paired with network/socket/exec
        if ns_toks == ["pty.spawn"] and not (has_egress or has_fetch or has_cred or has_decode):
            pass
        else:
            signals.append((
                "ACG_NETWORK_SHELL",
                8.5,
                "T1059.004",
                f"Network/reverse shell or exotic pipe-command primitive ({lang}): {ns_toks[:4]}",
            ))

    # 9 & 10. Supply-Chain Build Hooks & AI-Agent Instruction Hijacking
    if has_supply_agent:
        if meta.get("ai_agent_hijack"):
            signals.append((
                "ACG_AI_AGENT_HIJACK",
                8.5,
                "T1059+T1195",
                f"AI-agent instruction hijacking / hidden command smuggling: {caps['SUPPLY_CHAIN_OR_AGENT'][:4]}",
            ))
        if meta.get("supply_chain_hit"):
            signals.append((
                "ACG_SUPPLY_CHAIN_HOOK",
                8.0,
                "T1195.002",
                f"Malicious build/install supply-chain execution hook: {caps['SUPPLY_CHAIN_OR_AGENT'][:4]}",
            ))

    # Deduplicate by code keeping highest severity
    dedup: dict[str, tuple[str, float, str, str]] = {}
    for sig in signals:
        prev = dedup.get(sig[0])
        if prev is None or sig[1] > prev[1]:
            dedup[sig[0]] = sig
    return list(dedup.values())


# ---------------------------------------------------------------------------
# Public Entry Point
# ---------------------------------------------------------------------------

def analyze_script_acg(
    path: Path,
    views: list[tuple[str, bytes]],
    raw_size: int,
) -> dict:
    """Analyze a file's views via the Stage 2 Language-Agnostic Abstract Capability Graph.

    Args:
        path: Target file path (used only for manifest/language hints, never for path allowlisting).
        views: List of `(view_name, bytes)` pairs (raw text, Stage 1 deobfuscated layers,
               or Stage 3 extracted bytecode constant/string views).
        raw_size: Original file size in bytes.

    Returns:
        Dictionary containing:
          - `capabilities`: `dict[str, list[str]]` (capability class -> sorted evidence tokens)
          - `signals`: `list[tuple[str, float, str, str]]` (`(code, severity, mitre, detail)`)
          - `language_hint`: `str`
    """
    p = path if isinstance(path, Path) else Path(path)
    _ = raw_size  # preserved in public signature for Stage 2/4 diagnostics

    safe_views: list[tuple[str, bytes]] = [
        (str(name), data)
        for name, data in (views or [])
        if isinstance(data, (bytes, bytearray)) and len(data) > 0
    ]
    lang = detect_language_hint(p, safe_views)

    if not safe_views:
        return {
            "capabilities": {},
            "signals": [],
            "language_hint": lang,
        }

    caps_sets: dict[str, set[str]] = {}
    meta: dict[str, object] = {
        "derived_caps": set(),
        "strong_exec": False,
        "has_url": False,
        "has_zw": False,
        "dyn_cred_assembly": False,
        "has_imds_cred": False,
        "covert_dns_exfil": False,
        "ctypes_direct_syscall": False,
        "stdlib_archive_class": False,
        "supply_chain_hit": False,
        "ai_agent_hijack": False,
        "has_html_smuggle": False,
        "has_decoded_stage1_layer": False,
        "has_shebang": False,
        "has_exec_code_syntax": False,
        "has_doc_headings": False,
        "has_doc_defensive_framing": False,
        "has_doc_inline_backticks": False,
        "desktop_obf": False,
        "url_seen": False,
        "all_urls_trusted_api_only": False,
    }

    has_full_raw = any(vn == "raw" for vn, _ in safe_views)
    doc_candidates: list[str] = []
    for view_name, view_bytes in safe_views:
        if has_full_raw and view_name in ("window_head", "window_mid", "window_tail"):
            continue
        raw_b = bytes(view_bytes)
        if not _is_bytecode_view(view_name) and _is_opaque_binary_bytes(raw_b):
            continue
        text = _decode_bytes_safe(raw_b)
        text_low = text.lower()
        if any(
            m in text_low
            for m in ("http://", "https://", "://", "requests.", "urlopen(", "httpx.", "fetch(", "axios.")
        ):
            if not meta["url_seen"]:
                meta["url_seen"] = True
                meta["all_urls_trusted_api_only"] = _all_urls_trusted_api_only(text)
            elif meta["all_urls_trusted_api_only"] and not _all_urls_trusted_api_only(text):
                meta["all_urls_trusted_api_only"] = False
        _extract_view_capabilities(view_name, text, p, lang, caps_sets, meta)
        if (not _is_derived_view(view_name) and not _is_bytecode_view(view_name)):
            doc_candidates.append(text)

    if (
        doc_candidates
        and not meta["has_zw"]
        and not meta["has_decoded_stage1_layer"]
        and _is_non_exec_declarative_format(doc_candidates[0])
        and not _MANUAL_SCRIPT_DECL_RE.search(doc_candidates[0])
    ):
        meta["is_non_exec_declarative"] = True

    # Defer expensive _document_context scanning until a prose/manual doc has prose-sensitive caps.
    if (
        doc_candidates
        and not meta["has_zw"]
        and (_prose_extension(p, lang) or _is_manual_doc_extension(p))
        and _has_prose_sensitive_caps(caps_sets, meta)
    ):
        multi = len(doc_candidates) > 1
        for text in doc_candidates:
            _document_context(text, p, lang, meta, multi)

    if meta.get("is_non_exec_declarative") and not meta.get("has_shebang") and not meta.get("has_decoded_stage1_layer"):
        return {
            "capabilities": {},
            "signals": [],
            "language_hint": lang,
        }

    capabilities: dict[str, list[str]] = {
        cap: sorted(tokens)
        for cap in CAPABILITY_CLASSES
        if (tokens := caps_sets.get(cap))
    }

    signals = _synthesize_signals(capabilities, meta, lang, path=p)

    return {
        "capabilities": capabilities,
        "signals": signals,
        "language_hint": lang,
    }


__all__ = [
    "CAPABILITY_CLASSES",
    "analyze_script_acg",
    "detect_language_hint",
]

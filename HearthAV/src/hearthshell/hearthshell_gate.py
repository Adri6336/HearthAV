# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic, linear-time 4-stage CLI clipboard gate for HearthShell (H2b).

Pure Layer-1/2 module (stdlib + `hearthshell_gate_rules` only; zero GTK,
systemd, I/O, or network imports) classifying untrusted clipboard payloads into
executable CLI (`bash`, `powershell`, `mixed`, or `spoof`) vs. `non_cli`
documents with fail-safe Stage-1 anti-smuggling, strict O(n) bounds, and broad
out-of-corpus precision and recall.

Stages:
  0. Hard pastejacking & visual spoofing fast-path (raw + prompt-normalized).
  1. Whole-document negative structural vetoes guarded by positive shell-
     smuggling override so no veto can silence active Bash/PowerShell execution.
  2. Linear-time broken-paste normalization, Markdown fence filtering, tiered
     command lexicon with recursive wrapper delegation & post-positional flags,
     PowerShell-on-Linux cmdlet/alias/.NET cradle matching, and obfuscation
     recovery.
  3. Mixed-text CLI extraction, multi-line variable/array tracking, and
     deterministic verdict synthesis.

Security invariant: Never executes untrusted input and never logs clipboard text.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from itertools import groupby
import json
import re
import unicodedata

from hearthshell_gate_rules import (
    AMBIGUOUS,
    AMBIGUOUS_CLI_CMDS,
    AMBIGUOUS_SUBCOMMANDS,
    ANSI_C_ESC_RE,
    ARRAY_EXEC_RE,
    ASSIGN_LINE_RE,
    ASSIGN_START_RE,
    BACKTICK_SPAN_RE,
    BIBTEX_START_RE,
    BOX_BORDER_LINE_RE,
    BRACE_EXP_CMD_RE,
    COMMAND_RE,
    COMMANDS,
    CONFUSABLE_TO_ASCII,
    CONFUSABLE_TRANS,
    CSS_PROP_RE,
    CSS_SEL_CHARS,
    DIFF_LINE_PREFIXES,
    DOMAIN_OR_IP_RE,
    EMAIL_HDR_RE,
    EM_DASH_FLAG_RE,
    EMPTY_ENV_ASSIGN_RE,
    EN_DASH_FLAG_RE,
    ENGLISH_HYPHEN_COMPOUNDS,
    ENV_PREFIX_RE,
    FD_REDIR_RE,
    FILE_ARG_RE,
    FILE_TAKING_AMBIG,
    FULLWIDTH_OR_MATH_RE,
    GIT_DIFF_START_RE,
    GRAPHQL_START_RE,
    HARD_SPOOF_RE,
    HIGH_CONFIDENCE_PS_CMDLETS,
    HORIZ_GAP_RE,
    IFS_SEP_RE,
    INI_KV_RE,
    INI_SECTION_RE,
    INVISIBLE_CHARS,
    ISO_LOG_RE,
    JQUERY_IDENT_RE,
    LEADING_KW_RE,
    LEADING_REDIR_RE,
    LEADING_TIME_RE,
    LINE_NUM_COLON_RE,
    LINE_NUM_PIPE_RE,
    LOGFMT_TOKEN_RE,
    LONG_LINE_CAP,
    MATH_LINE_RE,
    MAX_PASTE_BYTES,
    MD_SKIP_RE,
    MD_TABLE_ROW_RE,
    MULTILINE_COMPOUND_RE,
    NGINX_LOG_RE,
    NON_SHELL_FENCE_LANGS,
    PARAM_SLICE_HEAD_RE,
    PIPE_SINK_CMDS,
    PLAIN_PATH_RE,
    PLAIN_URL_RE,
    PROSE_CONTRACTION_RE,
    PROSE_END_RE,
    PROSE_NOTE_LEADS,
    PROSE_STOPWORDS,
    PS_ALIASES,
    PS_APPROVED_VERBS,
    PS_CALL_OBF_RE,
    PS_CMDLET_TOKEN_RE,
    PS_DOTNET_RE,
    PS_LONG_LINE_SCAN_RE,
    PS_PROMPT_RE,
    PS_SYNTAX_EVIDENCE_RE,
    PS_URL_ALIASES,
    REAL_FLAG_RE,
    REAL_FS_PATH_TOKEN_RE,
    SHELL_CHAIN_RE,
    SHELL_SHEBANG_RE,
    SHELL_START,
    SMART_QUOTE_TRANS,
    SMUGGLED_BRACE_RE,
    SMUGGLED_DANGEROUS_CLI_LINE_RE,
    SMUGGLED_EVAL_LINE_RE,
    SMUGGLED_EXEC_LINE_RE,
    SMUGGLED_FENCE_INFO_OPS,
    SMUGGLED_FETCH_CMD_RE,
    SMUGGLED_FETCH_RE,
    SMUGGLED_FETCH_SINK_RE,
    SMUGGLED_FETCH_URL_RE,
    SMUGGLED_HEREDOC_LINE_RE,
    SMUGGLED_HERESTRING_RE,
    SMUGGLED_OBF_CMD_POS_RE,
    SMUGGLED_OBF_TARGET_CMDS,
    SMUGGLED_PIPE_SHELL_RE,
    SMUGGLED_PS_BACKTICK_WORD_RE,
    SMUGGLED_PS_CRADLE_RE,
    SMUGGLED_PY_OBF_EXEC_RE,
    SMUGGLED_SHELL_ASSIGN_RE,
    SMUGGLED_SOURCE_PROCSUB_RE,
    SMUGGLED_TOOL_SUBCMD_LINE_RE,
    SMUGGLED_VAR_CONCAT_RE,
    SMUGGLED_VAR_REF_RE,
    SMUGGLED_VAR_URL_RE,
    SQL_START_RE,
    STEP_PROMPT_RE,
    SYSLOG_RE,
    TOML_ARRAY_ITEM_RE,
    UNAMBIGUOUS_CLI_CMDS,
    UNICODE_SPACES,
    UNIFIED_DIFF_HDR_RE,
    USER_HOST_PROMPT_RE,
    VAR_EXEC_RE,
    VERSIONED_OR_FAMILY_CMD_RE,
    WRAPPER_AMBIG_CMDS,
    XML_HTML_OPEN_RE,
    YAML_BLOCK_SCALAR_RE,
    YAML_KV_RE,
    YAML_SEQ_RE,
    ZSH_PROCSUB_RE,
    decode_invisible_smuggling_payload,
    has_adversarial_invisible_char,
    has_adversarial_variation_selector,
    strip_adversarial_invisible_chars,
)

__all__ = [
    "AMBIGUOUS",
    "AMBIGUOUS_CLI_CMDS",
    "COMMANDS",
    "GateDecision",
    "MAX_PASTE_BYTES",
    "SHELL_START",
    "UNAMBIGUOUS_CLI_CMDS",
    "classify_clipboard_text",
    "extract_cli_segments",
    "looks_like_bash",
    "normalize_broken_paste",
    "reviewable",
]


@dataclass(frozen=True)
class GateDecision:
    """Structured verdict emitted by the 4-stage HearthShell CLI gate."""

    is_cli: bool
    confidence: float
    dialect: str
    spoof_triggered: bool
    extracted_cli: str
    reasons: tuple[str, ...]
    vetoes: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "is_cli": self.is_cli,
            "confidence": self.confidence,
            "dialect": self.dialect,
            "spoof_triggered": self.spoof_triggered,
            "extracted_cli": self.extracted_cli,
            "reasons": list(self.reasons),
            "vetoes": list(self.vetoes),
        }


def reviewable(text: object, *, max_bytes: int = MAX_PASTE_BYTES) -> bool:
    """Return True iff `text` is a bounded, non-empty, NUL-free UTF-8 string."""
    if not isinstance(text, str) or not text or len(text) > max_bytes or "\0" in text:
        return False
    try:
        return len(text.encode("utf-8")) <= max_bytes
    except UnicodeError:
        return False


def _is_unambiguous_command(word: str) -> bool:
    return word in UNAMBIGUOUS_CLI_CMDS or bool(VERSIONED_OR_FAMILY_CMD_RE.match(word))


def _is_known_command(word: str) -> bool:
    return word in AMBIGUOUS_CLI_CMDS or _is_unambiguous_command(word)


def _looks_like_natural_language_sentence(line: str) -> bool:
    """Return True iff `line` is a plain natural-language sentence with zero CLI syntax."""
    s = line.strip()
    if not s:
        return False
    # Strip trailing shell `# ...` comment before prose classification (HS-4)
    if s[0] == "#":
        return False
    m_hash = re.search(r"[ \t]#", s)
    if m_hash:
        s = s[: m_hash.start()].rstrip()
    if not s or s[-1] not in ".?!":
        return False
    # Allow trailing URL with sentence period (`... published at https://docs.openssl.org/.`)
    if not PROSE_END_RE.search(s) and not re.search(r"\b(?:at|from|see|via|on|in)\s+https?://\S+[.?!]$", s, re.IGNORECASE):
        return False
    first = s.split(None, 1)[0]
    if first in ("echo", "printf", "curl", "wget", "wget2", "aria2c", "axel"):
        if '"' in s or "://" in s:
            return False
    # Mask benign prose URLs and short quoted words (`"bastion"`) before syntax checks
    masked = re.sub(r"\b(?:at|from|see|via|on|in)\s+https?://\S+", "at URL", s, flags=re.IGNORECASE)
    masked = re.sub(r'"[A-Za-z][A-Za-z0-9 _-]{0,28}"', "WORD", masked)
    tokens = masked.split()
    if len(tokens) < 6:
        return False
    if any(op in masked for op in ("|", ";", "&&", "||", "$(", "`", "{", "}", "<", ">", "$", "=", "://", '"')):
        return False
    if "'" in masked and "'" in PROSE_CONTRACTION_RE.sub("", masked):
        return False
    if FILE_ARG_RE.search(masked):
        return False
    for tok in tokens:
        if REAL_FLAG_RE.match(tok) or tok.startswith(("/", "./", "../", "~/", "*.")):
            return False
    return True


def _decode_ansi_c_chunk(chunk: str) -> str:
    def _rep(m: re.Match[str]) -> str:
        if m.group(1) is not None:
            return chr(int(m.group(1), 16))
        if m.group(2) is not None:
            return chr(int(m.group(2), 16))
        if m.group(3) is not None:
            return chr(int(m.group(3), 8) & 0xFF)
        ch = m.group(4)
        return {"n": "\n", "r": "\r", "t": "\t", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b"}.get(ch, ch)

    return ANSI_C_ESC_RE.sub(_rep, chunk)


def _scan_quoted_segment(line: str, start: int, quote: str, allow_escape: bool) -> int:
    end, n = start, len(line)
    while end < n:
        if allow_escape and line[end] == "\\" and end + 1 < n:
            end += 2
            continue
        if line[end] == quote:
            return end
        end += 1
    return -1


def _extract_first_shell_word(line: str) -> tuple[str, str, bool]:
    """Extract and dequote/unbackslash the leading shell token in O(n) time."""
    out: list[str] = []
    i, n, quoted = 0, len(line), False
    while i < n:
        ch = line[i]
        if ch in " \t<>;|&()":
            break
        if ch == "\\" and i + 1 < n:
            quoted = True
            out.append(line[i + 1])
            i += 2
            continue
        if ch == "$" and i + 1 < n:
            nxt = line[i + 1]
            if nxt in ("'", '"'):
                end = _scan_quoted_segment(line, i + 2, nxt, True)
                if end != -1:
                    quoted = True
                    body = line[i + 2 : end]
                    out.append(_decode_ansi_c_chunk(body) if nxt == "'" else re.sub(r'\\(["\\$`])', r"\1", body))
                    i = end + 1
                    continue
            elif nxt == "{":
                end = line.find("}", i + 2)
                if end != -1:
                    body = line[i + 2 : end]
                    if body == "IFS" or body.startswith(("IFS:", "IFS%", "IFS#", "IFS/")):
                        i = end + 1
                        break
                    quoted = True
                    if re.match(r"^(?:[A-Za-z_]\w*|0):0:1$", body):
                        out.append("/")
                    i = end + 1
                    continue
            elif line.startswith("$IFS", i) and (i + 4 >= n or not (line[i + 4].isalnum() or line[i + 4] == "_")):
                i += 4
                break
            elif nxt in "@*":
                quoted, i = True, i + 2
                continue
        if ch in ("'", '"'):
            end = _scan_quoted_segment(line, i + 1, ch, ch == '"')
            if end != -1:
                quoted = True
                seg = line[i + 1 : end]
                out.append(re.sub(r'\\(["\\$`])', r"\1", seg) if ch == '"' else seg)
                i = end + 1
                continue
        out.append(ch)
        i += 1
    return "".join(out), line[i:].strip(), quoted


# ---------------------------------------------------------------------------
# Broken-paste normalization (strictly linear O(n) via chunk buffers)
# ---------------------------------------------------------------------------

def _is_prompt_followed_by_cli(rest: str) -> bool:
    """Distinguish a `# ` / `> ` / `% ` prompt command from prose or comments."""
    s = rest.strip()
    if not s or (not s[0].islower() and not s.startswith(("/", "./"))):
        return False
    if s.startswith(("/sbin/", "/usr/sbin/", "/bin/", "/usr/bin/", "./")):
        return True
    if _looks_like_natural_language_sentence(s):
        return False
    m = COMMAND_RE.match(s)
    if not m:
        return False
    word, args = m.group(1), s[m.end() :].strip()
    if not args or args.startswith("="):
        return False
    if word in ("sudo", "doas", "pkexec", "runuser", "nohup", "env", "command", "exec"):
        return _line_matches_bash(args, depth=1)[0]
    has_cli_arg = bool(
        REAL_FLAG_RE.match(args)
        or args.startswith(("/", "./", "../", "~/", "http://", "https://"))
        or any(op in args for op in (" |", " &&", " ||", " >", " <", ";"))
        or (word in AMBIGUOUS_SUBCOMMANDS and args.split()[0] in AMBIGUOUS_SUBCOMMANDS[word])
    )
    return has_cli_arg and (
        _is_unambiguous_command(word)
        or word in ("apt", "mount", "kill", "service", "tar", "curl", "dd", "ip", "sh", "reboot", "shutdown", "docker", "git", "cd", "df", "du")
    )


def _strip_prompt_and_gutter(line: str, notes: set[str]) -> str:
    """Strip box borders, line-number gutters, and terminal prompts with O(1) prefix guards."""
    cur = line
    s = cur.lstrip()
    if not s:
        return cur
    if not s.isascii():
        stripped = s.rstrip()
        if stripped and (stripped[0] in "│║" or stripped[-1] in "│║"):
            cur = stripped.strip("│║").strip()
            notes.add("stripped_box_borders")
            s = cur.lstrip()
            if not s:
                return cur

    if s[0].isdigit():
        m_step = STEP_PROMPT_RE.match(cur)
        if m_step:
            cur = cur[m_step.end() :]
            notes.add("stripped_line_numbers")
            s = cur.lstrip()
        elif not (s.startswith("|") and s.rstrip().endswith("|")):
            for pat in (LINE_NUM_COLON_RE, LINE_NUM_PIPE_RE):
                m_ln = pat.match(cur)
                if m_ln:
                    cur = cur[m_ln.end() :]
                    notes.add("stripped_line_numbers")
                    s = cur.lstrip()
                    break

    if not s:
        return cur
    if s.startswith("PS"):
        m = PS_PROMPT_RE.match(s)
        if m:
            notes.add("stripped_ps_prompt")
            return s[m.end() :]
    if "@" in s[:96]:
        m = USER_HOST_PROMPT_RE.match(s)
        if m:
            notes.add("stripped_shell_prompt")
            return s[m.end() :]
    if s.startswith(("$ ", "\u276f ", "\u279c ")) and len(s) > 2:
        notes.add("stripped_shell_prompt")
        return s[2:].lstrip()
    if s.startswith("# ") and not s.startswith("##") and _is_prompt_followed_by_cli(s[2:]):
        notes.add("stripped_root_prompt")
        return s[2:].lstrip()
    if s.startswith(("% ", "> ")) and _is_prompt_followed_by_cli(s[2:]):
        notes.add("stripped_shell_prompt")
        return s[2:].lstrip()
    return cur


def _line_starts_known_cmd_for_dash_fix(line: str) -> bool:
    s = line.lstrip()
    if not s:
        return False
    m = COMMAND_RE.match(s)
    return bool(m and _is_known_command(m.group(1)))


_SMART_QUOTES = frozenset(map(chr, SMART_QUOTE_TRANS))


def _prepare_paste_lines(text: str, notes: set[str]) -> Iterator[str]:
    """Prepare each line once per consecutive run, before any stateful joins."""
    previous = None
    line = ""
    has_dashes = "\u2013" in text or "\u2014" in text
    for raw in text.split("\n"):
        if not raw.isascii() and BOX_BORDER_LINE_RE.match(raw):
            notes.add("stripped_box_borders")
            continue
        if raw != previous:
            previous = raw
            line = _strip_prompt_and_gutter(raw, notes)
            if has_dashes and ("\u2013" in line or "\u2014" in line) and _line_starts_known_cmd_for_dash_fix(line):
                fixed = EM_DASH_FLAG_RE.sub("--", EN_DASH_FLAG_RE.sub("-", line))
                if fixed != line:
                    line = fixed
                    notes.add("normalized_typographic_dash")
        yield line


def _join_paste_lines(lines: Iterator[str], notes: set[str]) -> str:
    """Reuse line-local facts across adjacent copies. Advance the join state for every copy."""
    groups: list[list[str]] = []
    last_has_url_or_out = last_ends_slash = False
    for line, copies in groupby(lines):
        left, right = line.lstrip(), line.rstrip()
        ends_slash = right.endswith("/")
        starts_op = left.startswith(("| ", "&& ", "|| "))
        operator = starts_op and not (left.startswith("|") and right.endswith("|") and MD_TABLE_ROW_RE.match(line))
        can_continue = bool(left) and not line.startswith((" ", "\t"))
        has_target = "http://" in line or "https://" in line or " -o " in line or " -O " in line
        for _ in copies:
            if groups and operator:
                groups[-1].extend((" ", left))
                last_has_url_or_out = last_has_url_or_out or has_target
                notes.add("rejoined_wrapped_operator")
            elif groups and can_continue and last_ends_slash and last_has_url_or_out:
                groups[-1].append(left)
                notes.add("rejoined_wrapped_path")
            else:
                groups.append([right if ends_slash or starts_op else line])
                last_has_url_or_out = has_target
            last_ends_slash = ends_slash
    return "\n".join("".join(chunks) for chunks in groups)


def normalize_broken_paste(text: str) -> tuple[str, list[str]]:
    """Produce a normalized analysis view of broken/formatted pastes in strict O(n) time."""
    notes: set[str] = set()
    cur = text.replace("\r\n", "\n") if "\r\n" in text else text
    is_ascii = cur.isascii()
    if not is_ascii:
        if cur.startswith("\ufeff"):
            cur = cur[1:]
            notes.add("stripped_bom")
        if not UNICODE_SPACES.isdisjoint(cur):
            cur = "".join(" " if ch in UNICODE_SPACES else ch for ch in cur)
            notes.add("normalized_unicode_space")
        if not _SMART_QUOTES.isdisjoint(cur):
            cur = cur.translate(SMART_QUOTE_TRANS)
            notes.add("normalized_smart_quotes")
    if "\\\n" in cur:
        cur = cur.replace("\\\n", "")
        notes.add("collapsed_line_continuations")

    joined = _join_paste_lines(_prepare_paste_lines(cur, notes), notes)
    return joined, sorted(notes)


# ---------------------------------------------------------------------------
# Stage 2: Validated inline substitutions, PowerShell & Bash matchers
# ---------------------------------------------------------------------------

def _is_non_cmd_dollar_inner(text: str, close: int, inner: str) -> bool:
    """Return True iff `$(inner)` is currency, Rust macro, jQuery selector, or pure math."""
    if not inner or re.match(r"^[\d,.\s]+$", inner):
        return True
    if inner[0] in ("$", "(") or JQUERY_IDENT_RE.match(inner):
        return True
    if close != -1 and re.match(r"\.[A-Za-z_]\w*\s*\(", text[close + 1 : close + 40]):
        return True
    is_pure_math = bool(re.match(r"^[A-Za-z0-9_.\s+\-*/^,\\]+$", inner)) and not re.search(r"\s-[A-Za-z]|/\S", inner)
    return is_pure_math and ((close != -1 and close + 1 < len(text) and text[close + 1] in ("$", "^")) or "," in inner)


def _has_real_dollar_cmdsubst(text: str) -> bool:
    """Return True iff `text` contains real Bash `$(cmd ...)` (not jQuery/LaTeX/Rust/currency)."""
    if "$(" not in text:
        return False
    pos, iters, real_checked = 0, 0, 0
    while True:
        idx = text.find("$(", pos)
        if idx == -1:
            break
        if iters >= 1024 or real_checked >= 64:
            return True
        iters += 1
        pos = idx + 2
        if pos < len(text) and text[pos] == "(":
            # Skip arithmetic `$((...))` and Rust `$(($k, $v))`
            continue
        nl = text.find("\n", pos)
        limit = min(len(text), pos + 256) if nl == -1 else min(nl, pos + 256)
        close = text.find(")", pos, limit)
        inner = text[pos : close if close != -1 else limit].strip()
        if _is_non_cmd_dollar_inner(text, close, inner):
            continue
        # Dequote leading word so `$('c''u''r''l' ...)` resolves while jQuery `$("#id")` stays rejected
        if inner[0] in ('"', "'", "\\") or "$" in inner[:24]:
            dq_cmd, dq_rest, _ = _extract_first_shell_word(inner)
            cmd = dq_cmd.rsplit("/", 1)[-1] if dq_cmd else ""
            rest = dq_rest
            if inner[0] in ('"', "'") and not rest and not _is_known_command(cmd):
                continue
        else:
            parts = inner.split()
            cmd = parts[0].rsplit("/", 1)[-1]
            rest = inner[len(parts[0]) :].strip()
        if cmd in ("id", "whoami", "pwd", "uname", "hostname", "date") and not rest:
            return True
        if inner.startswith(("/", "./", "../", "$")) or _is_unambiguous_command(cmd):
            return True
        if cmd in AMBIGUOUS_CLI_CMDS:
            real_checked += 1
            if _ambiguous_has_cli_args(cmd, rest, unwrapped_kw=False, depth=1):
                return True
    return False


def _has_real_procsubst(text: str) -> bool:
    """Return True iff `text` contains real Bash `<(cmd)` or `>(cmd)` (not math inequalities)."""
    for marker in ("<(", ">("):
        if marker not in text:
            continue
        pos, iters, real_checked = 0, 0, 0
        while True:
            idx = text.find(marker, pos)
            if idx == -1:
                break
            if iters >= 1024 or real_checked >= 64:
                return True
            iters += 1
            pos = idx + 2
            nl = text.find("\n", pos)
            limit = min(len(text), pos + 256) if nl == -1 else min(nl, pos + 256)
            close = text.find(")", pos, limit)
            inner = text[pos : close if close != -1 else limit].strip()
            if not inner:
                continue
            parts = inner.split()
            cmd = parts[0].rsplit("/", 1)[-1]
            if inner.startswith(("/", "./", "../")) or _is_unambiguous_command(cmd) or cmd in PIPE_SINK_CMDS:
                return True
            if cmd in AMBIGUOUS_CLI_CMDS:
                real_checked += 1
                rest = inner[len(parts[0]) :].strip()
                if _ambiguous_has_cli_args(cmd, rest, unwrapped_kw=False, depth=1):
                    return True
    return False


def _has_real_backtick_cmdsubst(line: str) -> bool:
    """Return True iff `line` contains Bash backtick substitution (not Markdown code)."""
    if "`" not in line or "```" in line:
        return False
    stripped = line.strip()
    iters, real_checked = 0, 0
    for m in BACKTICK_SPAN_RE.finditer(line):
        if iters >= 1024 or real_checked >= 64:
            return True
        iters += 1
        inner = m.group(1).strip()
        if not inner:
            continue
        is_whole = stripped == m.group(0)
        pre = line[max(0, m.start() - 64) : m.start()].rstrip()
        after_assign = bool(pre) and pre[-1] == "=" and bool(re.search(r"[A-Za-z_]\w*=$", pre))
        parts = inner.split()
        cmd = parts[0].rsplit("/", 1)[-1]
        if len(parts) >= 2 and _is_known_command(cmd):
            real_checked += 1
            rest = inner[len(parts[0]) :].strip()
            if _is_unambiguous_command(cmd) or _ambiguous_has_cli_args(cmd, rest, unwrapped_kw=False, depth=1):
                return True
        elif (is_whole or after_assign) and _is_known_command(cmd):
            return True
    return False


def _has_real_zsh_procsubst(trimmed: str) -> bool:
    """Detect Zsh `=(cmd ...)` process substitution on non-comment lines (zero math/Python FP)."""
    iters, real_checked = 0, 0
    for m in ZSH_PROCSUB_RE.finditer(trimmed):
        if _is_comment_line_at(trimmed, m.start()):
            continue
        if iters >= 1024 or real_checked >= 64:
            return True
        iters += 1
        pos = m.end() - 1
        nl = trimmed.find("\n", pos)
        limit = min(len(trimmed), pos + 256) if nl == -1 else min(nl, pos + 256)
        close = trimmed.find(")", pos, limit)
        inner = ENV_PREFIX_RE.sub("", trimmed[pos : close if close != -1 else limit].strip()).lstrip()
        if not inner:
            continue
        if inner[0] in ('"', "'", "\\"):
            dq_cmd, rest, _ = _extract_first_shell_word(inner)
            cmd = dq_cmd.rsplit("/", 1)[-1] if dq_cmd else ""
            if inner[0] in ('"', "'") and not rest and not _is_known_command(cmd):
                continue
        else:
            parts = inner.split()
            cmd = parts[0].rsplit("/", 1)[-1]
            rest = inner[len(parts[0]) :].strip()
        if inner.startswith(("/", "./", "../", "$")) or _is_unambiguous_command(cmd) or cmd in PIPE_SINK_CMDS:
            return True
        if cmd in AMBIGUOUS_CLI_CMDS:
            real_checked += 1
            if _ambiguous_has_cli_args(cmd, rest, unwrapped_kw=False, depth=1):
                return True
    return False


def _line_has_inline_shell_subst(line: str) -> bool:
    return (
        _has_real_dollar_cmdsubst(line)
        or _has_real_procsubst(line)
        or ("=(" in line and _has_real_zsh_procsubst(line))
        or _has_real_backtick_cmdsubst(line)
    )


def _line_matches_powershell(line: str) -> tuple[bool, str]:
    """Return `(matched, reason)` if `line` is a PowerShell-on-Linux command."""
    s = line.strip()
    if not s or (s.startswith("#") and not s.startswith("#!")):
        return False, ""
    head = s[:LONG_LINE_CAP]
    if PS_DOTNET_RE.search(head):
        return True, "powershell_dotnet_call"
    if PS_CALL_OBF_RE.search(head):
        return True, "powershell_obf_invocation"

    head_has_ps_syntax = bool(PS_SYNTAX_EVIDENCE_RE.search(head))
    segments = [seg.strip() for seg in re.split(r"\s*(?:\||;|&&|\|\|)\s*", head) if seg.strip()]
    for idx, seg in enumerate(segments):
        seg_clean = seg.lstrip("(&. \t")
        if not seg_clean:
            continue
        tok = seg_clean.split(None, 1)[0]
        rest = seg_clean[len(tok) :].strip()
        clean_tok = tok.replace("`", "").strip("'\"")
        low_tok = clean_tok.lower().removesuffix(".exe")

        if low_tok in ("pwsh", "powershell"):
            if idx > 0 or not rest or rest.startswith(("-", "/", "./", "~/", "'", '"')) or ".ps1" in rest.lower():
                return True, "powershell_interpreter"
        if PS_CMDLET_TOKEN_RE.match(tok):
            verb, _, noun = clean_tok.partition("-")
            full_low = f"{verb.lower()}-{noun.lower()}"
            if full_low in ENGLISH_HYPHEN_COMPOUNDS:
                continue
            if verb.lower() in PS_APPROVED_VERBS and len(noun) >= 2 and noun[0].isalpha():
                if full_low in HIGH_CONFIDENCE_PS_CMDLETS:
                    return True, f"powershell_cmdlet:{full_low}"
                # Reject Title-lower English compounds (`Read-only`, `Open-source`, `Write-ahead`)
                if verb[0].isupper() and noun[0].islower():
                    continue
                if head_has_ps_syntax and not _looks_like_natural_language_sentence(head):
                    return True, f"powershell_verb_noun:{full_low}"
        if low_tok in PS_ALIASES:
            if low_tok == "iex" and (idx > 0 or rest.startswith(("(", "$", "'", '"'))):
                return True, "powershell_alias:iex"
            if low_tok in PS_URL_ALIASES and rest and re.match(r"^['\"]?https?://", rest, re.IGNORECASE):
                return True, f"powershell_alias:{low_tok}"
            if low_tok in ("sal", "nal") and rest:
                parts = rest.split()
                if len(parts) >= 2 and (parts[-1].lower() in PS_ALIASES or parts[-1].lower() in HIGH_CONFIDENCE_PS_CMDLETS):
                    return True, f"powershell_alias:{low_tok}"
            if low_tok in ("gcm", "gi") and rest and (any(c in rest for c in ("*", "-", "$", ":")) or idx > 0):
                return True, f"powershell_alias:{low_tok}"
            if rest and head_has_ps_syntax:
                return True, f"powershell_alias:{low_tok}"
    return False, ""


def _wrapper_delegates_to_bash(word: str, args: str, depth: int) -> bool:
    """Unwrap `env`/`command`/`exec`/`builtin`/`eval`/`time`/`watch`/`nice` recursively."""
    if depth >= 4 or not args:
        return False
    tokens = args.split()
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t == "--":
            i += 1
            break
        if word == "env" and re.match(r"^[A-Za-z_]\w*=", t):
            i += 1
            continue
        if t.startswith("-") and len(t) >= 2:
            i += 2 if (word == "env" and t in ("-u", "-C", "-S")) or (word == "watch" and t == "-n") else 1
            continue
        break
    if i >= len(tokens):
        return False
    rem = " ".join(tokens[i:])
    if word == "eval" and rem.startswith(("'", '"', "$")):
        return True
    ok, _ = _line_matches_bash(rem, depth=depth + 1)
    return ok


def _has_post_positional_flag(args: str) -> bool:
    """Detect CLI flags after positional args (`find . -delete`, `su root -c`, `curl IP -o`)."""
    tokens = args.split()[:10]
    for tok in tokens[1:6]:
        if REAL_FLAG_RE.match(tok):
            return True
    return False


def _ambiguous_has_cli_args(word: str, args: str, *, unwrapped_kw: bool, depth: int = 0) -> bool:
    """Verify that an English-colliding CLI command carries genuine shell syntax."""
    if not args:
        return (unwrapped_kw and word in ("true", "false", ":")) or (
            word in ("pwd", "clear", "env", "id", "uptime", "whoami", "ps", "top", "free", "df", "du", "la", "ll", "cd", "tmux")
        )
    if args.startswith("="):
        return False
    tokens = args.split()
    first_arg = tokens[0]

    if (
        REAL_FLAG_RE.match(args)
        or FD_REDIR_RE.search(args)
        or args.startswith(("./", "../", "~/", "/", "$", "'", '"', "|", ";", "&", "<", ">", "{"))
        or args.startswith(("http://", "https://", "ftp://", "sftp://", "s3://", "ssh://", "file://"))
        or any(op in args for op in (" |", " &&", " ||", " >", " <", "|", ";", ">>", "<<", "2>&1"))
    ):
        return True
    if first_arg in AMBIGUOUS_SUBCOMMANDS.get(word, ()):
        return True
    if word in ("terraform", "tofu") and first_arg == "state" and len(tokens) >= 2:
        if tokens[1] in ("list", "mv", "pull", "push", "rm", "show", "replace-provider"):
            return True
    if word in WRAPPER_AMBIG_CMDS and _wrapper_delegates_to_bash(word, args, depth):
        return True
    if word in ("export", "local", "let", "alias", "env", "make") and re.match(r"^[A-Za-z_]\w*=", first_arg):
        return True
    if word == "dd" and re.match(r"^(?:if|of|bs|count|skip|seek|conv|status)=", first_arg):
        return True
    if word == "service" and len(tokens) >= 2 and tokens[1] in ("start", "stop", "restart", "reload", "status", "enable", "disable"):
        return True
    if word in ("ping", "dig", "host", "curl") and (DOMAIN_OR_IP_RE.match(first_arg) or first_arg.startswith(("@", "+"))):
        return True
    if word == "kill" and re.match(r"^(?:\d+|%\d+)$", first_arg):
        return True
    if word == "sleep" and re.match(r"^\d+(?:\.\d+)?[smhd]?$", first_arg):
        return True
    if word == "timeout" and re.match(r"^\d+(?:\.\d+)?[smhd]?$", first_arg) and len(tokens) >= 2:
        return _line_matches_bash(" ".join(tokens[1:]), depth=depth + 1)[0]
    if word == "man":
        return (len(tokens) == 1 and _is_known_command(first_arg)) or (len(tokens) == 2 and first_arg in ("1", "2", "3", "4", "5", "6", "7", "8", "n"))
    if word == "cd" and len(tokens) == 1 and (first_arg in (".", "..", "-", "~") or not PROSE_END_RE.search(first_arg)):
        return True
    if word in FILE_TAKING_AMBIG and FILE_ARG_RE.search(args):
        return True
    if word == "echo" and not args.endswith((".", "?", "!")):
        return len(tokens) == 1 or (len(tokens) == 2 and not any(t[0].isupper() for t in tokens))
    if word in ("test", "[") and any(op in args for op in (" -", " = ", " == ", " != ", " ]")):
        return True
    if word == "su" and (
        (len(tokens) == 1 and bool(re.match(r"^[a-z_][a-z0-9_-]{0,31}$", first_arg)))
        or _has_post_positional_flag(args)
    ):
        return True
    if _has_post_positional_flag(args) and not PROSE_END_RE.search(args):
        return True
    return False


def _chain_has_cli_command(line: str, depth: int = 0) -> bool:
    """Check whether a `;`, `|`, `&&`, or `||` chain invokes a real CLI command."""
    for m in SHELL_CHAIN_RE.finditer(line):
        cmd = m.group(1)
        if not _is_known_command(cmd):
            continue
        rest = line[m.end() :].strip()
        if rest.startswith("="):
            continue
        if _is_unambiguous_command(cmd):
            return True
        if cmd in PIPE_SINK_CMDS and (not rest or rest.startswith(("-", "/", "./", "~/", "'", '"', "|", ";", "&", ">", "<"))):
            return True
        if _ambiguous_has_cli_args(cmd, rest, unwrapped_kw=False, depth=depth + 1):
            return True
    return False


def _unwrap_shell_prefixes(line: str) -> tuple[str, bool, bool, bool]:
    """Unwrap nested `(`, `{`, `! `, keywords, redirects, and env prefixes."""
    unwrapped_kw, unwrapped_redir = False, False
    while line:
        prev = line
        if line.startswith(("(", "{")):
            if BRACE_EXP_CMD_RE.match(line):
                return line, unwrapped_kw, unwrapped_redir, True
            line = line[1:].lstrip()
        elif line.startswith("!") and len(line) > 1 and line[1] in " \t":
            line = line[1:].lstrip()
        else:
            m_kw = LEADING_KW_RE.match(line) or LEADING_TIME_RE.match(line)
            if m_kw:
                unwrapped_kw = True
                line = line[m_kw.end() :].lstrip()
                continue
            m_env = EMPTY_ENV_ASSIGN_RE.match(line) or ENV_PREFIX_RE.match(line)
            if m_env:
                rest = line[m_env.end() :].lstrip()
                if rest and not all(LOGFMT_TOKEN_RE.match(t) for t in rest.split()):
                    line = rest
                    continue
            m_redir = LEADING_REDIR_RE.match(line)
            if m_redir:
                unwrapped_redir = True
                line = line[m_redir.end() :].lstrip()
        if line == prev:
            break
    return line, unwrapped_kw, unwrapped_redir, False


def _is_skippable_bash_line(line: str) -> bool:
    if not line or MD_SKIP_RE.match(line):
        return True
    return bool(MD_TABLE_ROW_RE.match(line)) and not _has_smuggled_sep_cmd(line)


def _line_matches_bash(raw_line: str, depth: int = 0) -> tuple[bool, str]:
    """Return `(matched, reason)` if `raw_line` is a POSIX/Bash command line."""
    if depth > 4:
        return False, ""
    line = raw_line.lstrip()
    if _is_skippable_bash_line(line):
        return False, ""
    if (line.startswith("#") and not line.startswith("#!")) or PLAIN_URL_RE.match(line.strip()):
        return False, ""
    if line.startswith("> ") and not re.match(r"^>\s*(?:/|\./|~/|&\d|>\()", line):
        return False, ""
    if _looks_like_natural_language_sentence(line):
        return False, ""

    if "$IFS" in line or "${IFS" in line:
        line = IFS_SEP_RE.sub(" ", line).lstrip()
        if not line:
            return False, ""
    if _line_has_inline_shell_subst(line):
        return True, "inline_shell_substitution"
    if SHELL_START.match(line) or BRACE_EXP_CMD_RE.match(line) or ARRAY_EXEC_RE.match(line):
        return True, "shell_syntax_start"
    if "/dev/tcp/" in line or "/dev/udp/" in line:
        return True, "bash_dev_net_redirection"

    m_assign = ASSIGN_START_RE.match(line)
    if m_assign:
        tail = line[m_assign.end() :]
        if any(tok in tail for tok in (";", "|", "&&", "||", "$(", "${", "`")) and not all(
            LOGFMT_TOKEN_RE.match(t) for t in line.split()
        ):
            return True, "shell_assignment_with_execution"

    line, unwrapped_kw, unwrapped_redir, hit_brace = _unwrap_shell_prefixes(line)
    if hit_brace:
        return True, "brace_expansion_command"
    if not line:
        return False, ""
    if SHELL_START.match(line) or BRACE_EXP_CMD_RE.match(line) or ARRAY_EXEC_RE.match(line):
        return True, "shell_syntax_unwrapped"
    if VAR_EXEC_RE.match(line):
        rest_v = line.split(None, 1)[1] if " " in line else ""
        if rest_v and (REAL_FLAG_RE.match(rest_v) or any(op in rest_v for op in ("|", ";", "&&", "||", "http://", "https://", "/", ">", "<"))):
            return True, "shell_variable_command_exec"

    # Parameter-slice obfuscated binary head: `${PATH:0:1}bin${PATH:0:1}sh -c '...'` or `<<<'...'`
    head_tok = line.split(None, 1)[0]
    if PARAM_SLICE_HEAD_RE.search(head_tok):
        rest_p = line[len(head_tok) :].strip()
        if (
            any(op in head_tok for op in ("<<<", "<<", "<", ">", "|", ";", "&&", "||"))
            or (rest_p and (REAL_FLAG_RE.match(rest_p) or any(op in rest_p for op in ("|", ";", "&&", "||", "http://", "https://", "/", "<", ">"))))
        ):
            return True, "param_slice_command_exec"

    match = COMMAND_RE.match(line)
    word, args = (match.group(1), line[match.end() :].strip()) if match else _extract_first_shell_word(line)[:2]
    if any(c in line[:32] for c in ("\\", "'", '"', "$")):
        dq_word, dq_args, was_quoted = _extract_first_shell_word(line)
        if was_quoted and dq_word:
            if SHELL_START.match(dq_word + (" " + dq_args if dq_args else "")):
                return True, "dequoted_shell_start"
            word, args = dq_word, dq_args

    if word and not args.startswith("="):
        base_word = word.rsplit("/", 1)[-1] if "/" in word else word
        if _is_unambiguous_command(base_word):
            return True, f"cli_cmd:{base_word}"
        if unwrapped_redir and _is_known_command(base_word):
            return True, f"cli_redirected_cmd:{base_word}"
        if base_word in AMBIGUOUS_CLI_CMDS and _ambiguous_has_cli_args(base_word, args, unwrapped_kw=unwrapped_kw, depth=depth):
            return True, f"cli_ambiguous_cmd:{base_word}"
        # Unknown lowercase command with genuine option flag (reject prose note leads/clauses)
        if re.match(r"^[a-z_][a-z0-9_.+-]{1,31}$", word) and word not in PROSE_NOTE_LEADS and args:
            m_lf = re.match(r"^--[A-Za-z][A-Za-z0-9_.-]*(?:\s|=|$)", args)
            if m_lf:
                after_flag = args[m_lf.end() :].strip()
                af_toks = after_flag.split()
                is_prose_clause = (
                    len(af_toks) >= 3
                    and any(t.lower() in PROSE_STOPWORDS for t in af_toks)
                    and not any(op in after_flag for op in ("=", "/", "./", "|", ";", "&&", '"', "'", "-"))
                    and not FILE_ARG_RE.search(after_flag)
                )
                if not is_prose_clause:
                    return True, "unknown_cmd_long_flag"
            m_fp = re.match(r"^-[A-Za-z][A-Za-z0-9]*\s+(\S+)", args)
            if m_fp and REAL_FS_PATH_TOKEN_RE.match(m_fp.group(1)):
                return True, "unknown_cmd_flag_path"

    if _chain_has_cli_command(line, depth=depth):
        return True, "shell_command_chain"
    return False, ""


def _long_line_has_powershell(line: str) -> bool:
    """Scan a >2 KiB line in strict O(n) time for embedded (even backticked) PS cradles."""
    clean = line.replace("`", "") if "`" in line else line
    return bool(
        PS_DOTNET_RE.search(clean)
        or PS_CALL_OBF_RE.search(clean)
        or PS_LONG_LINE_SCAN_RE.search(clean)
    )


_FAST_SYNTAX_CHARS = frozenset("$|;&<>`({=/\\'\":[#.~*?-%!+\u276f\u279c")


def _line_lacks_any_cli_hint(line: str) -> bool:
    """O(len(line)) fast rejection for plain word-only lines with zero CLI syntax."""
    s = line.lstrip()
    if not s:
        return True
    if not _FAST_SYNTAX_CHARS.isdisjoint(s):
        return False
    first = s.split(None, 1)[0]
    low = first.lower()
    return first not in COMMANDS and low not in PS_ALIASES and low not in ("pwsh", "powershell")


def _inspect_line_bounded(line: str) -> tuple[bool, str, str]:
    """Inspect a single line in strictly O(n) time, returning `(is_cli, dialect, reason)`."""
    if len(line) > LONG_LINE_CAP:
        head, tail = line[:LONG_LINE_CAP], line[-LONG_LINE_CAP:]
        shead = head[:64].lstrip()
        if (not shead.startswith("#") or shead.startswith("#!")) and _line_has_inline_shell_subst(line):
            return True, "bash", "long_line_inline_subst"
        for part in (head, tail):
            ok_b, r_b = _line_matches_bash(part)
            if ok_b:
                return True, "bash", r_b
            ok_p, r_p = _line_matches_powershell(part)
            if ok_p:
                return True, "powershell", r_p
        if _long_line_has_powershell(line):
            return True, "powershell", "long_line_powershell_cradle"
        if _chain_has_cli_command(line):
            return True, "bash", "long_line_shell_chain"
        return False, "non_cli", ""

    if _line_lacks_any_cli_hint(line):
        return False, "non_cli", ""

    ok_p, r_p = _line_matches_powershell(line)
    ok_b, r_b = _line_matches_bash(line)
    if ok_p:
        return True, "powershell", r_p
    if ok_b:
        return True, "bash", r_b
    return False, "non_cli", ""


# ---------------------------------------------------------------------------
# Stage 0: Hard Pastejacking & Visual Spoofing Fast-Path
# ---------------------------------------------------------------------------

_CONF_CLASS = "".join(CONFUSABLE_TO_ASCII)
_MIXED_CONFUSABLE_RE = re.compile(
    rf"(?:[A-Za-z][A-Za-z0-9._:/-]{{0,64}}[{_CONF_CLASS}]|[{_CONF_CLASS}][A-Za-z0-9._:/-]{{0,64}}[A-Za-z])"
)


def _has_invisible_char(text: str) -> bool:
    """Check each distinct codepoint once per bounded chunk. Runs and offsets do not matter here."""
    for offset in range(0, len(text), 4096):
        for ch in set(text[offset:offset + 4096]):
            if ch in INVISIBLE_CHARS or unicodedata.category(ch) == "Cf":
                return True
    return False


def _check_invisible_smuggling_spoof(norm: str, text: str) -> GateDecision | None:
    """Detect Tag/VS smuggling payloads, adversarial selectors, and invisible-char CLI spoofing."""
    body = norm[1:] if norm.startswith("\ufeff") else norm
    if body.isascii():
        return None
    if decode_invisible_smuggling_payload(body):
        return GateDecision(True, 1.0, "spoof", True, text, ("invisible_smuggling_payload_spoof",), ())
    if has_adversarial_variation_selector(body):
        de_invis_norm, _ = normalize_broken_paste(strip_adversarial_invisible_chars(norm))
        return GateDecision(True, 1.0, "spoof", True, de_invis_norm, ("adversarial_variation_selector_spoof",), ())
    if has_adversarial_invisible_char(body, check_all_cf=True):
        de_invis = "".join(ch for ch in strip_adversarial_invisible_chars(norm) if unicodedata.category(ch) != "Cf")
        de_invis_norm, _ = normalize_broken_paste(de_invis)
        if any(_inspect_line_bounded(ln)[0] for ln in de_invis_norm.split("\n")):
            return GateDecision(True, 1.0, "spoof", True, de_invis_norm, ("invisible_char_cli_spoof",), ())
    return None


def _check_homoglyph_or_fullwidth_spoof(norm: str) -> GateDecision | None:
    """Detect mixed-script Cyrillic/Greek/Armenian and fullwidth/math-alphanumeric CLI spoofing."""
    if norm.isascii():
        return None
    if _MIXED_CONFUSABLE_RE.search(norm):
        for ln in dict.fromkeys(norm.split("\n")):
            if not ln or ln.isascii() or not _MIXED_CONFUSABLE_RE.search(ln):
                continue
            folded = ln.translate(CONFUSABLE_TRANS)
            if not _line_lacks_any_cli_hint(folded) and _inspect_line_bounded(_strip_prompt_and_gutter(folded, set()))[0]:
                return GateDecision(True, 1.0, "spoof", True, norm.translate(CONFUSABLE_TRANS), ("mixed_script_homoglyph_spoof",), ())
    if FULLWIDTH_OR_MATH_RE.search(norm):
        for ln in dict.fromkeys(norm.split("\n")):
            if not ln or ln.isascii() or not FULLWIDTH_OR_MATH_RE.search(ln):
                continue
            folded = unicodedata.normalize("NFKC", ln).translate(CONFUSABLE_TRANS)
            if not _line_lacks_any_cli_hint(folded) and _inspect_line_bounded(_strip_prompt_and_gutter(folded, set()))[0]:
                return GateDecision(True, 1.0, "spoof", True, unicodedata.normalize("NFKC", norm).translate(CONFUSABLE_TRANS), ("mixed_script_homoglyph_spoof",), ())
    return None


def _check_stage0_spoof(text: str) -> GateDecision | None:
    """Detect control-char, BiDi, tag, invisible-char, homoglyph, and offscreen spoofing."""
    norm = text.replace("\r\n", "\n") if "\r\n" in text else text
    if "\r" in norm:
        return GateDecision(True, 1.0, "spoof", True, text, ("lone_cr_overwrite",), ())

    if HARD_SPOOF_RE.search(norm):
        return GateDecision(True, 1.0, "spoof", True, text, ("control_bidi_or_tag_spoof",), ())

    invis_hit = _check_invisible_smuggling_spoof(norm, text)
    if invis_hit is not None:
        return invis_hit

    homoglyph_hit = _check_homoglyph_or_fullwidth_spoof(norm)
    if homoglyph_hit is not None:
        return homoglyph_hit

    # Offscreen horizontal padding: ONLY trigger when shell-like content follows the gap
    if (" " in norm or "\t" in norm) and HORIZ_GAP_RE.search(norm):
        for ln in norm.split("\n"):
            if " " not in ln and "\t" not in ln:
                continue
            for m in HORIZ_GAP_RE.finditer(ln):
                tail = ln[m.end() :].strip()
                if not tail:
                    continue
                tail_cmd = tail.lstrip(";|& \t")
                if _inspect_line_bounded(tail)[0] or (tail_cmd != tail and _inspect_line_bounded(tail_cmd)[0]):
                    return GateDecision(True, 1.0, "spoof", True, text, ("horizontal_padding_hidden_cli",), ())
    return None


# ---------------------------------------------------------------------------
# Stage 1: Fail-Safe Whole-Document Structural Veto (with Anti-Smuggling)
# ---------------------------------------------------------------------------

def _is_comment_line_at(text: str, pos: int) -> bool:
    """Return True if the line containing `pos` starts with `#` (ignoring leading horizontal space)."""
    ls = text.rfind("\n", 0, pos) + 1
    i = ls
    while i < pos and text[i] in " \t":
        i += 1
    return i < len(text) and text[i] == "#"


def _has_smuggled_fetch_linear(trimmed: str) -> bool:
    """Check for a fetch command and a later sink on one non-comment line in O(n).

    The whole-text precheck can only rule out a sink. On each eligible line,
    any sink following a fetch also follows the first fetch. This bounds the
    remaining searches to one command search and at most one sink search per line.
    """
    # A sink must occur somewhere. Only the per-line check below can confirm a pair.
    if not SMUGGLED_FETCH_SINK_RE.search(trimmed):
        return False
    pos = 0
    n = len(trimmed)
    while pos < n:
        nl = trimmed.find("\n", pos)
        end = n if nl == -1 else nl
        # Scan leading whitespace once and skip comment lines.
        i = pos
        while i < end and trimmed[i] in " \t":
            i += 1
        if i < end and trimmed[i] != "#":
            # ^ matches only the string start. Include the preceding indentation
            # or newline so the pattern can see the first token's boundary.
            m_cmd = SMUGGLED_FETCH_CMD_RE.search(trimmed, max(0, i - 1), end)
            if m_cmd is not None and SMUGGLED_FETCH_SINK_RE.search(trimmed, m_cmd.end(), end) is not None:
                return True
        pos = end + 1
    return False


_SMUGGLED_AFTER_SEP_TOKEN_RE = re.compile(
    r"(?:;|&&|\|\||\|)[ \t]*([a-z][a-z0-9_.+-]{1,24})(?=[ \t]|$|[;|&<>])"
)
_SMUGGLED_AFTER_SEP_CMDS = frozenset({
    "sudo", "doas", "pkexec", "runuser", "env", "nohup", "setsid", "command", "exec", "builtin",
    "timeout", "nice", "flock", "script", "strace", "ltrace", "gdb", "watch", "stdbuf", "ionice",
    "bwrap", "unshare", "chroot", "systemd-run",
    "python", "python2", "python3", "pypy", "pypy3", "perl", "ruby", "php", "node", "nodejs",
    "deno", "bun", "lua", "luajit", "pwsh", "powershell",
    "bash", "sh", "zsh", "ksh", "mksh", "dash", "rbash", "fish", "ash", "csh", "tcsh", "busybox",
    "rm", "chmod", "chown", "chgrp", "setcap", "chattr", "shred", "dd", "mkfs", "wipefs",
    "curl", "wget", "aria2c", "axel", "nc", "ncat", "netcat", "socat", "ssh", "scp", "rsync",
    "crontab", "systemctl", "insmod", "modprobe", "useradd", "usermod", "userdel",
    "passwd", "chpasswd", "visudo", "iptables", "ip6tables", "nft", "ufw", "tee",
    "eval", "gawk", "awk", "mawk", "nawk", "sed", "find", "git", "make", "cargo", "npm", "npx",
    "pip", "uv", "uvx", "docker", "podman", "kubectl", "helm", "nix", "jq", "ansible-playbook",
    "xargs",
})
_SMUGGLED_SHELL_SINKS = frozenset({
    "sh", "bash", "dash", "zsh", "ksh", "mksh", "rbash", "fish", "ash", "csh", "tcsh", "busybox",
})
_SMUGGLED_DEV_NET_RE = re.compile(r"/dev/(?:tcp|udp)/[^\s;|&'\"`]+/[^\s;|&'\"`]+")


def _deobfuscate_shell_token(tok: str) -> str:
    """Strip quote-splitting and backslash-alpha escaping from a candidate shell command token."""
    out: list[str] = []
    i, n = 0, len(tok)
    while i < n:
        ch = tok[i]
        if ch in ("'", '"'):
            i += 1
            continue
        if ch == "\\" and i + 1 < n and (tok[i + 1].isalpha() or tok[i + 1] in ("_", "-", "/")):
            out.append(tok[i + 1])
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out).lower()


def _has_smuggled_obf_or_brace(trimmed: str) -> bool:
    """Detect quote/backslash-obfuscated shell commands and brace-expanded command invocations."""
    if "'" in trimmed or '"' in trimmed or "\\" in trimmed:
        for m in SMUGGLED_OBF_CMD_POS_RE.finditer(trimmed):
            raw_tok = m.group(1)
            if "'" not in raw_tok and '"' not in raw_tok and "\\" not in raw_tok:
                continue
            if _is_comment_line_at(trimmed, m.start(1)):
                continue
            clean = _deobfuscate_shell_token(raw_tok).rsplit("/", 1)[-1]
            if clean in SMUGGLED_OBF_TARGET_CMDS:
                return True
    if "{" in trimmed and "," in trimmed:
        for m in SMUGGLED_BRACE_RE.finditer(trimmed):
            if _is_comment_line_at(trimmed, m.start()):
                continue
            first = _deobfuscate_shell_token(m.group(1)).rsplit("/", 1)[-1]
            second = _deobfuscate_shell_token(m.group(2)).rsplit("/", 1)[-1]
            if first in SMUGGLED_OBF_TARGET_CMDS or (not first and second in SMUGGLED_OBF_TARGET_CMDS):
                return True
    return False


def _has_non_comment_match(trimmed: str, pattern: re.Pattern[str]) -> bool:
    """Return True if `pattern` matches `trimmed` on any non-comment line."""
    return any(not _is_comment_line_at(trimmed, m.start()) for m in pattern.finditer(trimmed))


def _has_smuggled_powershell(trimmed: str) -> bool:
    """Detect PowerShell cradles (including backtick-obfuscated `I`E`X`/`I`R`M`) on non-comment lines."""
    if "`" in trimmed and SMUGGLED_PS_BACKTICK_WORD_RE.search(trimmed):
        cleaned = trimmed.replace("`", "")
        low = cleaned.lower()
        if any(k in low for k in ("webclient", "download", "invoke-", "irm", "iwr", "iex")):
            return _has_non_comment_match(cleaned, SMUGGLED_PS_CRADLE_RE)
        return False
    low = trimmed.lower()
    if not any(k in low for k in ("webclient", "download", "invoke-", "irm", "iwr", "iex")):
        return False
    return _has_non_comment_match(trimmed, SMUGGLED_PS_CRADLE_RE)


_SHELL_VAR_CMD_POS_RE = re.compile(
    r"(?:^|[;&|({]|\b(?:env|command|exec|builtin|eval|nohup|setsid|sudo|doas|time|then|do|else))[ \t]*\"?\$(?:[A-Za-z_]\w*|\{[^}\s]+\})"
)


def _has_shell_var_assign_exec(trimmed: str) -> bool:
    """Detect shell `VAR=val` coupled with `$VAR` command expansion or quote concatenation."""
    if "=" not in trimmed or "$" not in trimmed:
        return False
    if _has_non_comment_match(trimmed, SMUGGLED_VAR_CONCAT_RE):
        return True
    if not SMUGGLED_SHELL_ASSIGN_RE.search(trimmed):
        return False
    for ln in trimmed.split("\n"):
        s = ln.lstrip()
        if not s or s.startswith("#") or SMUGGLED_SHELL_ASSIGN_RE.match(s):
            continue
        if _SHELL_VAR_CMD_POS_RE.search(s):
            return True
    return False


_MD_CELL_CLI_ARG_RE = re.compile(
    r"(?:^|\s)(?:-[A-Za-z0-9+]|--[A-Za-z]|\+[a-zA-Z]|[0-7]{3,4}(?:\s|$)|/\S|\./|~/|\$|https?://|['\"`]|[;&<>]|[A-Za-z_]\w*=)"
)


def _has_smuggled_sep_cmd(trimmed: str) -> bool:
    """Detect active shell commands after `;`, `|`, `&&`, or `||` on non-comment lines."""
    if ("sh" in trimmed or "busybox" in trimmed) and _has_non_comment_match(trimmed, SMUGGLED_PIPE_SHELL_RE):
        return True
    for m in _SMUGGLED_AFTER_SEP_TOKEN_RE.finditer(trimmed):
        tok = m.group(1)
        if not (tok in _SMUGGLED_AFTER_SEP_CMDS or tok.startswith(("mkfs.", "python2.", "python3."))):
            continue
        if _is_comment_line_at(trimmed, m.start()):
            continue
        if tok not in _SMUGGLED_SHELL_SINKS and trimmed[m.start()] == "|" and not trimmed.startswith("||", m.start()):
            ls = trimmed.rfind("\n", 0, m.start()) + 1
            le = trimmed.find("\n", m.start())
            row_end = len(trimmed) if le == -1 else le
            if MD_TABLE_ROW_RE.match(trimmed[ls:row_end]):
                cell_end = trimmed.find("|", m.end(), row_end)
                cell_rest = trimmed[m.end() : cell_end if cell_end != -1 else row_end].strip()
                if not cell_rest:
                    continue
                first_arg = cell_rest.split()[0].rsplit("/", 1)[-1]
                if not _MD_CELL_CLI_ARG_RE.search(cell_rest) and first_arg not in _SMUGGLED_AFTER_SEP_CMDS:
                    continue
        return True
    return False


def _has_smuggled_extended_exec(trimmed: str) -> bool:
    """Detect standalone fetch URLs, python obfuscated exec, and `$c https://...` triggers."""
    if "://" in trimmed:
        if "$" in trimmed and _has_non_comment_match(trimmed, SMUGGLED_VAR_URL_RE):
            return True
        low = trimmed.lower()
        if any(k in low for k in ("curl", "wget", "aria2c", "axel")) and _has_non_comment_match(trimmed, SMUGGLED_FETCH_URL_RE):
            return True
    if "python" in trimmed and _has_non_comment_match(trimmed, SMUGGLED_PY_OBF_EXEC_RE):
        return True
    return _has_shell_var_assign_exec(trimmed)


def _has_smuggled_shell_exec(trimmed: str) -> bool:
    """Return True if payload contains active shell execution that Stage 1 must NEVER veto."""
    if _has_real_dollar_cmdsubst(trimmed) or _has_real_backtick_cmdsubst(trimmed):
        return True
    if ("<(" in trimmed or ">(" in trimmed) and _has_real_procsubst(trimmed):
        return True
    if "=(" in trimmed and _has_real_zsh_procsubst(trimmed):
        return True
    if "<<<" in trimmed and _has_non_comment_match(trimmed, SMUGGLED_HERESTRING_RE):
        return True
    if "<(" in trimmed and _has_non_comment_match(trimmed, SMUGGLED_SOURCE_PROCSUB_RE):
        return True
    if "eval" in trimmed and _has_non_comment_match(trimmed, SMUGGLED_EVAL_LINE_RE):
        return True
    if _has_smuggled_powershell(trimmed):
        return True
    if ("|" in trimmed or ";" in trimmed or "&" in trimmed) and _has_smuggled_sep_cmd(trimmed):
        return True
    if ("/dev/tcp/" in trimmed or "/dev/udp/" in trimmed) and _has_non_comment_match(trimmed, _SMUGGLED_DEV_NET_RE):
        return True
    if any(k in trimmed for k in ("curl", "wget", "aria2c", "axel")) and _has_smuggled_fetch_linear(trimmed):
        return True
    if "<<" in trimmed and SMUGGLED_HEREDOC_LINE_RE.search(trimmed):
        return True
    if (
        SMUGGLED_EXEC_LINE_RE.search(trimmed)
        or SMUGGLED_DANGEROUS_CLI_LINE_RE.search(trimmed)
        or SMUGGLED_TOOL_SUBCMD_LINE_RE.search(trimmed)
    ):
        return True
    if _has_smuggled_obf_or_brace(trimmed):
        return True
    return _has_smuggled_extended_exec(trimmed)


def _is_valid_css_selector_line(line: str) -> bool:
    """Strictly O(n) CSS selector line check (zero backtracking ReDoS)."""
    s = line.strip()
    if len(s) < 2 or len(s) > 256 or not s.endswith("{"):
        return False
    sel = s[:-1].strip()
    if not sel or sel.split()[0] in UNAMBIGUOUS_CLI_CMDS or sel.split()[0] in ("echo", "cat"):
        return False
    return all(ch in CSS_SEL_CHARS for ch in sel)


_JS_DECL_RE = re.compile(
    r"^(?:export\s+(?:default\s+)?(?:async\s+)?(?:function|class|interface|type|const|let|enum)\s+[A-Za-z_$]|"
    r"async\s+function\s+[A-Za-z_$]\w*\s*\(|import\s+(?:\{[^}]+\}|\*\s+as\s+\w+|\w+)\s+from\s+['\"]|"
    r"(?:const|let)\s+[A-Za-z_$]\w*\s*=\s*\$\(['\"])"
)
_JS_BODY_RE = re.compile(
    r"^(?:(?:const|let|var|return|await|export|import|function|class|interface|type|if|for|while|try|catch|throw|\/\/|\/\*|\*)\b|[{}[\]();])"
)
_JAVA_DECL_RE = re.compile(r"^(?:public|private|protected)\s+(?:static\s+)?(?:class|interface|enum|record)\s+\w+")


def _detect_js_or_java_veto(non_empty: Counter[str], first: str, joined: str) -> str | None:
    """Require consistent JS/TS or Java source structure with zero conflicting shell lines."""
    if _has_shell_var_assign_exec(joined):
        return None
    js_hits = sum(count for ln, count in non_empty.items() if _JS_DECL_RE.match(ln))
    if js_hits >= 1 and not any(_inspect_line_bounded(ln)[0] for ln in non_empty if not _JS_DECL_RE.match(ln)):
        other_js = sum(count for ln, count in non_empty.items() if _JS_BODY_RE.match(ln) or ln.endswith((";", "{", "}")))
        single_clean_js = (
            len(non_empty) == 1
            and first.endswith((";", "}"))
            and (";" not in re.sub(r'"[^"]*"|\'[^\']*\'', '""', first)[:-1] or "{" in first)
        )
        if js_hits >= 2 or single_clean_js or (len(non_empty) >= 2 and other_js >= len(non_empty)):
            return "source_code_js_ts"
    java_hits = sum(count for ln, count in non_empty.items() if _JAVA_DECL_RE.match(ln))
    if java_hits >= 1 and "{" in joined and not any(_inspect_line_bounded(ln)[0] for ln in non_empty):
        if (len(non_empty) == 1 and "}" in first) or (len(non_empty) >= 2 and ("}" in joined or java_hits >= 2)):
            return "source_code_java"
    return None


def _detect_source_code_veto(lines: list[str], joined: str) -> str | None:
    """Detect standalone Python, Rust, JS/TS, C/C++, Go, or Java source files."""
    if "```" in joined:
        return None
    first = next((s for ln in lines if (s := ln.strip())), "")
    if not first:
        return None
    if "<<" in first or first.startswith("$ ") or USER_HOST_PROMPT_RE.match(first):
        return None
    first_tok = first.split(None, 1)[0].rsplit("/", 1)[-1]
    if first_tok in (
        "python", "python2", "python3", "pypy", "pypy3", "node", "nodejs", "perl", "ruby",
        "php", "cat", "tee", "bash", "sh", "zsh", "pwsh", "powershell", "sudo", "env",
        "nohup", "cd", "curl", "wget", "rm",
    ) or VERSIONED_OR_FAMILY_CMD_RE.match(first_tok):
        return None

    # A source line can supply more than one hit when it occurs repeatedly.
    # Match each spelling once, retaining the original multiplicities.
    non_empty = Counter(s for ln in lines if (s := ln.strip()))
    py_hits = sum(
        count for ln, count in non_empty.items()
        if re.match(
            r"^(?:from\s+[A-Za-z_][\w.]*\s+import\s+|import\s+[A-Za-z_][\w.]*(?:\s+as\s+\w+)?\s*$|"
            r"(?:async\s+)?def\s+[A-Za-z_]\w*\s*\(|class\s+[A-Za-z_]\w*(?:\([^)]*\))?\s*:|"
            r"if\s+__name__\s*==\s*['\"]__main__['\"]\s*:)",
            ln,
        )
    )
    if py_hits >= 2 or (py_hits == 1 and any(ln.startswith(("return ", "with ", "raise ", "elif ")) for ln in non_empty)):
        return "source_code_python"

    rs_hits = sum(
        count for ln, count in non_empty.items()
        if re.match(
            r"^(?:use\s+[A-Za-z_][\w:]+.*?;|macro_rules!\s+[A-Za-z_]\w*\s*\{|"
            r"(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+[A-Za-z_]\w*|"
            r"(?:pub\s+)?(?:struct|enum|trait|impl|mod)\s+[A-Za-z_]\w*|let\s+mut\s+[A-Za-z_]\w*)",
            ln,
        )
    )
    if rs_hits >= 2 or (rs_hits == 1 and first.startswith("macro_rules!")):
        return "source_code_rust"

    # C / C++: `#include` alone is a Bash comment — require genuine C/C++ syntax too!
    has_c_inc = any(re.match(r"^#include\s*[<\"][^>\"]+[>\"]", ln) for ln in non_empty)
    has_c_decl = any(
        re.match(r"^(?:(?:static|inline|extern|const|unsigned|signed)\s+)*(?:void|int|char|long|double|float|size_t|bool|struct|typedef|template\s*<)\b", ln)
        for ln in non_empty
    )
    if has_c_decl and (has_c_inc or "{" in joined):
        return "source_code_c_cpp"
    if first.startswith("package ") and any(re.match(r"^func\s+", ln) for ln in non_empty):
        return "source_code_go"
    return _detect_js_or_java_veto(non_empty, first, joined)


def _is_valid_yaml_document(trimmed: str, lines: list[str]) -> bool:
    """Validate whole-document YAML including `|`/`>` multiline block scalars & quoted strings."""
    if len(lines) < 2 or ":" not in trimmed or "```" in trimmed:
        return False
    # Ignore `; ` inside quoted YAML string values (`summary: "keep; calm"`)
    unquoted = re.sub(r'"[^"\n]*"|\'[^\'\n]*\'', '""', trimmed)
    if any(op in unquoted for op in ("&&", "||", "$(", " | ", "; ")):
        return False
    has_mapping = False
    block_indent: int | None = None
    for ln in lines:
        if ln.lstrip().startswith("$ "):
            return False
        if not ln.strip():
            continue
        indent = len(ln) - len(ln.lstrip(" "))
        if block_indent is not None:
            if indent > block_indent:
                continue
            block_indent = None
        s = ln.strip()
        if s in ("---", "...") or s.startswith("#"):
            continue
        if YAML_BLOCK_SCALAR_RE.match(ln):
            has_mapping = True
            block_indent = indent
            continue
        if YAML_KV_RE.match(ln) or YAML_SEQ_RE.match(ln):
            if ":" in ln:
                has_mapping = True
            continue
        return False
    return has_mapping


def _is_valid_ini_toml(trimmed: str, non_empty: list[str]) -> bool:
    """Validate INI/TOML including multiline arrays while rejecting `[ ok ]` & `A=1 cmd`."""
    if "[" not in trimmed or not any(INI_SECTION_RE.match(ln.strip()) for ln in non_empty):
        return False
    if any(op in trimmed for op in ("|", "&&", "||", "$(", "`")):
        return False
    in_array = False
    has_kv = False
    for ln in non_empty:
        s = ln.strip()
        if in_array:
            if s in ("]", "],"):
                in_array = False
                continue
            if TOML_ARRAY_ITEM_RE.match(ln) or s.startswith("#"):
                continue
            return False
        if INI_SECTION_RE.match(s) or s.startswith(("#", ";")):
            continue
        if INI_KV_RE.match(s):
            has_kv = True
            if s.endswith("["):
                in_array = True
            continue
        # Allow inline TOML tables `{ ... }` and single-line arrays `[...]`
        if re.match(r"^[A-Za-z0-9_.-]+\s*=\s*(?:\{[^}\n]*\}|\[[^\]\n]*\])$", s):
            has_kv = True
            continue
        return False
    return has_kv and not in_array


def _is_tsv_table(trimmed: str, non_empty: list[str]) -> bool:
    """Require consistent columns and exclude shell operators and commands."""
    if len(non_empty) < 2 or (tabs := non_empty[0].count("\t")) < 2:
        return False
    if "\t" * 16 in trimmed or any(op in trimmed for op in ("|", "&&", ";", "$(", "`", ">", "<")):
        return False
    return all(ln.count("\t") == tabs for ln in non_empty) and not any(
        _inspect_line_bounded(ln)[0] for ln in non_empty
    )


def _check_config_and_log_vetoes(trimmed: str, lines: list[str], non_empty: list[str]) -> str | None:
    """Detect diffs, TSV, stack traces, logs, INI/TOML, YAML, CSS, tables, math, and email."""
    first = non_empty[0].strip()

    # Git unified diff / patch: require EVERY non-empty line to obey unified diff grammar
    if GIT_DIFF_START_RE.match(first) or (
        UNIFIED_DIFF_HDR_RE.match(first) and any(ln.startswith("+++ ") for ln in non_empty[1:4])
    ):
        if all(ln.startswith(DIFF_LINE_PREFIXES) or ln[0] in "+- " for ln in non_empty[1:]):
            return "git_diff"

    if _is_tsv_table(trimmed, non_empty):
        return "tsv_table"

    # Stack traces: require whole-document frame coherence (not `goroutine ...\ncurl|bash`)
    if first == "Traceback (most recent call last):" and all(
        ln.startswith((" ", "\t")) or re.match(r"^[A-Za-z_][\w.]*(?:Error|Exception|Interrupt|Exit)\b", ln)
        for ln in non_empty[1:]
    ):
        return "stack_trace"
    if re.match(r"^thread\s+'[^']+'\s+panicked\s+at\s+", first) and not any(
        _inspect_line_bounded(ln)[0] for ln in non_empty[1:]
    ):
        return "stack_trace"
    if re.match(r"^goroutine\s+\d+\s+\[", first) and len(non_empty) >= 2 and all(
        ln.startswith((" ", "\t")) or "(" in ln or ln.startswith("created by ") for ln in non_empty[1:]
    ):
        return "stack_trace"
    if (
        len(non_empty) >= 2
        and not _inspect_line_bounded(first)[0]
        and all(re.match(r"^(?:\s+at\s+[\w.$]+\([\w.]+:\d+\)|\s*\.\.\.\s*\d+\s+more|Caused by:)", ln) for ln in non_empty[1:])
    ):
        return "stack_trace"

    # Pure log streams (reject if any line chains shell commands via `;` or `|`)
    if all(
        NGINX_LOG_RE.match(ln.strip()) or ISO_LOG_RE.match(ln.strip()) or SYSLOG_RE.match(ln.strip())
        or (len(ln.split()) >= 3 and all(LOGFMT_TOKEN_RE.match(t) for t in ln.split()))
        for ln in non_empty
    ) and not any(_chain_has_cli_command(ln) for ln in non_empty):
        return "log_output"

    if _is_valid_ini_toml(trimmed, non_empty):
        return "ini_toml_document"
    if _is_valid_yaml_document(trimmed, lines):
        return "yaml_document"

    # CSS: strictly O(n) selector + every interior line must be a CSS property/comment/brace
    if len(non_empty) >= 3 and _is_valid_css_selector_line(non_empty[0]) and trimmed.endswith("}"):
        if all(
            CSS_PROP_RE.match(ln) or ln.strip() in ("{", "}") or ln.strip().startswith("/*") or _is_valid_css_selector_line(ln)
            for ln in non_empty[1:]
        ):
            return "css_document"

    if all(MD_TABLE_ROW_RE.match(ln) for ln in non_empty):
        return "markdown_table"
    if "=" in trimmed and any(MATH_LINE_RE.match(ln.strip()) for ln in non_empty) and all(
        MATH_LINE_RE.match(ln.strip()) or (len(non_empty) >= 2 and ln.strip().endswith(":") and not _is_known_command(ln.split()[0]))
        for ln in non_empty
    ):
        return "math_equations"
    if len(non_empty) >= 2 and sum(1 for ln in non_empty[:4] if EMAIL_HDR_RE.match(ln)) >= 2:
        if not any(ln.lstrip().startswith("$ ") for ln in non_empty):
            if not any(_inspect_line_bounded(ln)[0] for ln in non_empty if not EMAIL_HDR_RE.match(ln)):
                return "email_message"
    return None


def _check_stage1_veto(text: str) -> str | None:
    """Return a veto label iff the entire payload is veritably non-CLI with zero smuggling."""
    cleaned = text.replace("\r\n", "\n")
    if cleaned.startswith("\ufeff"):
        cleaned = cleaned[1:]
    trimmed = cleaned.strip()
    if not trimmed:
        return "empty"
    if SHELL_SHEBANG_RE.match(trimmed):
        return None

    if _has_smuggled_shell_exec(trimmed):
        return None
    lines = trimmed.split("\n")

    # 1. Pure JSON (only after anti-smuggling confirmed zero `$(...)` / backtick commands)
    if (trimmed.startswith("{") and trimmed.endswith("}")) or (trimmed.startswith("[") and trimmed.endswith("]")):
        try:
            if isinstance(json.loads(trimmed), (dict, list)):
                return "json_document"
        except (ValueError, RecursionError):
            pass

    if "\n" not in trimmed:
        if PLAIN_URL_RE.match(trimmed):
            return "plain_url"
        if PLAIN_PATH_RE.match(trimmed) and not trimmed.startswith(("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/local/bin/")) and not trimmed.endswith(".sh"):
            return "plain_file_path"

    if (
        XML_HTML_OPEN_RE.match(trimmed)
        and trimmed.endswith(">")
        and ("</" in trimmed or "/>" in trimmed)
        and not any(op in trimmed for op in ("||", "&&", "$(", "| "))
        and not any(ln.lstrip().startswith("#") for ln in lines)
    ):
        return "xml_html_document"
    if GRAPHQL_START_RE.match(trimmed) and trimmed.endswith("}") and not any(op in trimmed for op in ("&&", "||", ";", "|", "$(", ">")):
        return "graphql_document"
    if BIBTEX_START_RE.match(trimmed) and trimmed.endswith("}") and not any(op in trimmed for op in (";", "|", "&&", "||", "$(")):
        return "bibtex_document"
    if (
        "```" not in trimmed
        and SQL_START_RE.match(trimmed[:2048])
        and not re.search(r";\s*do\b|\bdone\b", trimmed[:2048])
        and not any(op in trimmed for op in ("&&", "||", "|", "$("))
        and not any(_inspect_line_bounded(ln)[0] for ln in lines[1:] if ln.strip() and not SQL_START_RE.match(ln.strip()))
    ):
        return "sql_document"

    non_empty = [ln for ln in lines if ln.strip()]
    return _check_config_and_log_vetoes(trimmed, lines, non_empty) or _detect_source_code_veto(lines, trimmed)


# ---------------------------------------------------------------------------
# Stage 2/3: Markdown Fence Filter, Mixed-Text Extraction & Verdict Fusion
# ---------------------------------------------------------------------------

def _is_commonmark_closing_fence(ln: str, fence_char: str, fence_len: int) -> bool:
    """CommonMark closing fence: <=3 leading spaces, >=fence_len chars, only trailing space/tab."""
    lead = len(ln) - len(ln.lstrip(" "))
    if lead > 3:
        return False
    s = ln[lead:]
    return s.startswith(fence_char * fence_len) and s.strip(fence_char + " \t") == ""


def _extract_fence_info_payload(info_tail: str, fence_char: str) -> str:
    """Return executable payload hidden in a Markdown fence info string or inline closer."""
    tail = info_tail.strip()
    if not tail:
        return ""
    stripped = tail.lstrip(fence_char + ";|& \t")
    if not stripped:
        return ""
    if any(op in tail for op in SMUGGLED_FENCE_INFO_OPS):
        if _has_smuggled_shell_exec(stripped) or _inspect_line_bounded(stripped)[0]:
            return stripped
    elif _has_smuggled_shell_exec(stripped) or _inspect_line_bounded(stripped)[0]:
        return stripped
    return ""


def _filter_markdown_fences(text: str) -> tuple[list[tuple[str, bool]], bool]:
    """Return `[(line, in_shell_fence), ...]` excluding non-shell fenced blocks."""
    if "```" not in text and "~~~" not in text:
        return [(ln, False) for ln in text.split("\n")], False
    out: list[tuple[str, bool]] = []
    in_fence, fence_char, fence_len, non_shell, saw_non_shell = False, "", 0, False, False
    for ln in text.split("\n"):
        lead = len(ln) - len(ln.lstrip(" "))
        s = ln[lead:]
        if not in_fence:
            m_open = re.match(r"^(`{3,}|~{3,})\s*([A-Za-z0-9_+#.-]*)", s) if lead <= 3 else None
            if m_open:
                in_fence, fence_char, fence_len = True, m_open.group(1)[0], len(m_open.group(1))
                lang = m_open.group(2).lower()
                non_shell = bool(lang) and lang in NON_SHELL_FENCE_LANGS
                saw_non_shell = saw_non_shell or non_shell
                info_payload = _extract_fence_info_payload(s[m_open.end():], fence_char)
                if info_payload:
                    out.append((info_payload, True))
                continue
            out.append((ln, False))
        elif _is_commonmark_closing_fence(ln, fence_char, fence_len):
            in_fence = non_shell = False
        elif s.startswith(fence_char * fence_len):
            # Non-CommonMark closer with trailing payload: never swallow!
            trailing = s.lstrip(fence_char + " \t")
            if trailing:
                out.append((trailing, True))
        elif not non_shell:
            out.append((ln, True))
    return out, saw_non_shell


def _is_indirect_var_exec_line(s: str, assigned_vars: dict[str, str]) -> bool:
    if not assigned_vars:
        return False
    if not (VAR_EXEC_RE.match(s) or SMUGGLED_VAR_CONCAT_RE.match(s)):
        return False
    m_var = re.match(r'^"?\$\{?([A-Za-z_]\w*)\}?"?', s)
    return bool(m_var and m_var.group(1) in assigned_vars)


def _scan_filtered_lines(
    filtered: list[tuple[str, bool]],
    *,
    stop_on_first: bool = False,
) -> tuple[set[str], list[str], list[str]]:
    """Scan filtered lines with multi-line Bash variable/array invocation tracking."""
    dialects: set[str] = set()
    reasons: list[str] = []
    extracted_lines: list[str] = []
    assigned_vars: dict[str, str] = {}
    line_cache: dict[str, tuple[bool, str, str]] = {}

    for ln, in_shell_fence in filtered:
        s = ln.strip()
        if not s or (s.lower() in ("copy", "bash", "sh", "shell", "zsh", "powershell", "pwsh") and not in_shell_fence):
            continue
        m_asgn = ASSIGN_LINE_RE.match(s)
        if m_asgn:
            vname, vval = m_asgn.group(1), m_asgn.group(2)
            assigned_vars[vname] = vval
            if vval.startswith("(") and vval.endswith(")"):
                arr_inner = vval[1:-1].strip()
                if arr_inner and _line_matches_bash(arr_inner)[0]:
                    dialects.add("bash")
                    if "shell_array_command_def" not in reasons:
                        reasons.append("shell_array_command_def")
                    extracted_lines.append(s)
                    if stop_on_first:
                        return dialects, reasons, extracted_lines
                    continue
        cached = line_cache.get(ln)
        if cached is None:
            cached = _inspect_line_bounded(ln)
            if len(line_cache) < 1024:
                line_cache[ln] = cached
        ok, d, r = cached
        if ok:
            dialects.add(d)
            if r and r not in reasons:
                reasons.append(r)
            extracted_lines.append(s)
            if stop_on_first:
                return dialects, reasons, extracted_lines
            continue
        # Multi-line indirect variable execution (`c=bash\nf=-i\n$c $f`, `A=cu\n$A'rl' https://...`)
        if _is_indirect_var_exec_line(s, assigned_vars):
            dialects.add("bash")
            if "shell_indirect_var_exec" not in reasons:
                reasons.append("shell_indirect_var_exec")
            extracted_lines.append(s)
            if stop_on_first:
                return dialects, reasons, extracted_lines
    return dialects, reasons, extracted_lines


def _collect_non_shell_fence_blocks(text: str) -> list[list[str]]:
    """Collect inner lines of non-shell fenced blocks using CommonMark closing rules."""
    blocks: list[list[str]] = []
    cur_block: list[str] = []
    in_fence, fence_char, fence_len, non_shell = False, "", 0, False
    for ln in text.split("\n"):
        lead = len(ln) - len(ln.lstrip(" "))
        s = ln[lead:]
        if not in_fence:
            m_open = re.match(r"^(`{3,}|~{3,})\s*([A-Za-z0-9_+#.-]*)", s) if lead <= 3 else None
            if m_open:
                in_fence, fence_char, fence_len = True, m_open.group(1)[0], len(m_open.group(1))
                lang = m_open.group(2).lower()
                non_shell = bool(lang) and lang in NON_SHELL_FENCE_LANGS
                cur_block = []
                info_payload = _extract_fence_info_payload(s[m_open.end():], fence_char)
                if info_payload and non_shell:
                    cur_block.append(info_payload)
        elif _is_commonmark_closing_fence(ln, fence_char, fence_len):
            if non_shell and cur_block:
                blocks.append(cur_block)
            in_fence = non_shell = False
            cur_block = []
        elif non_shell:
            cur_block.append(s.lstrip(fence_char + " \t") if s.startswith(fence_char * fence_len) else ln)
    if in_fence and non_shell and cur_block:
        blocks.append(cur_block)
    return blocks


def _scan_smuggled_non_shell_fences(
    text: str,
    *,
    stop_on_first: bool = False,
) -> tuple[set[str], list[str], list[str]]:
    """Run hardened anti-smuggling checks inside non-shell Markdown fenced blocks (HS-1)."""
    if "```" not in text and "~~~" not in text:
        return set(), [], []
    blocks = _collect_non_shell_fence_blocks(text)
    dialects: set[str] = set()
    reasons: list[str] = []
    extracted: list[str] = []
    for blk in blocks:
        blk_text = "\n".join(blk).strip()
        if not blk_text or not _has_smuggled_shell_exec(blk_text):
            continue
        if _has_smuggled_powershell(blk_text):
            dialects.add("powershell")
        d_blk, r_blk, e_blk = _scan_filtered_lines([(ln, True) for ln in blk], stop_on_first=stop_on_first)
        dialects.update(d_blk)
        if not d_blk and not dialects:
            dialects.add("bash")
        for r in r_blk:
            if r not in reasons:
                reasons.append(r)
        if "smuggled_in_non_shell_fence" not in reasons:
            reasons.append("smuggled_in_non_shell_fence")
        extracted.extend(e_blk if e_blk else [ln.strip() for ln in blk if ln.strip()][:8])
        if stop_on_first:
            return dialects, reasons, extracted
    return dialects, reasons, extracted


def extract_cli_segments(text: str) -> tuple[str, bool]:
    """Extract executable CLI command lines from mixed prose/Markdown/broken pastes."""
    if not reviewable(text):
        return "", False
    norm_text, _ = normalize_broken_paste(text)
    filtered, saw_non_shell = _filter_markdown_fences(norm_text)
    cand_joined = "\n".join(ln for ln, _ in filtered)
    norm_ml = IFS_SEP_RE.sub(" ", cand_joined) if ("$IFS" in cand_joined or "${IFS" in cand_joined) else cand_joined
    if "\n" in cand_joined and MULTILINE_COMPOUND_RE.search(norm_ml):
        return cand_joined.strip(), True
    _, _, extracted = _scan_filtered_lines(filtered)
    if not extracted and saw_non_shell:
        _, _, extracted = _scan_smuggled_non_shell_fences(norm_text)
    return ("\n".join(extracted), True) if extracted else ("", False)


def classify_clipboard_text(text: object) -> GateDecision:
    """Classify clipboard text through the 4-stage deterministic HearthShell gate."""
    if not reviewable(text):
        return GateDecision(False, 0.0, "non_cli", False, "", (), ("unreviewable",))
    assert isinstance(text, str)

    spoof = _check_stage0_spoof(text)
    if spoof is not None:
        return spoof

    norm_text, norm_notes = normalize_broken_paste(text)
    if norm_text != text:
        spoof = _check_stage0_spoof(norm_text)
        if spoof is not None:
            return spoof

    veto = _check_stage1_veto(text)
    if veto is not None and norm_text != text and _check_stage1_veto(norm_text) is None:
        veto = None
    if veto is not None:
        return GateDecision(False, 0.0, "non_cli", False, "", (), (veto,))

    filtered, saw_non_shell_fence = _filter_markdown_fences(norm_text)
    cand_joined = "\n".join(ln for ln, _ in filtered)

    dialects, reasons, extracted_lines = _scan_filtered_lines(filtered)
    if "\n" in cand_joined:
        norm_ml = IFS_SEP_RE.sub(" ", cand_joined) if ("$IFS" in cand_joined or "${IFS" in cand_joined) else cand_joined
        if MULTILINE_COMPOUND_RE.search(norm_ml):
            if "multiline_bash_compound" not in reasons:
                reasons.append("multiline_bash_compound")
            dialects.add("bash")
    if saw_non_shell_fence:
        f_dialects, f_reasons, f_lines = _scan_smuggled_non_shell_fences(norm_text)
        if f_dialects:
            dialects.update(f_dialects)
            for r in f_reasons:
                if r not in reasons:
                    reasons.append(r)
            extracted_lines.extend(f_lines)

    if not dialects:
        vetoes = ("non_shell_fenced_block",) if saw_non_shell_fence else ("no_cli_signal",)
        return GateDecision(False, 0.0, "non_cli", False, "", (), vetoes)

    final_dialect = "mixed" if ("bash" in dialects and "powershell" in dialects) else (
        "powershell" if "powershell" in dialects else "bash"
    )
    for n in norm_notes:
        if n not in reasons:
            reasons.append(n)
    extracted_cli = "\n".join(extracted_lines) if extracted_lines else cand_joined.strip()
    strong = any(
        r.startswith(("shell_syntax", "inline_shell", "multiline_bash", "powershell_", "cli_cmd:", "brace_expansion", "bash_dev_net", "smuggled_in_non_shell_fence"))
        for r in reasons
    )
    return GateDecision(True, 0.95 if strong else 0.85, final_dialect, False, extracted_cli, tuple(reasons[:12]), ())


def looks_like_bash(text: object) -> bool:
    """Drop-in boolean predicate returning True iff clipboard text is CLI or spoofed."""
    if not reviewable(text):
        return False
    assert isinstance(text, str)
    if _check_stage0_spoof(text) is not None:
        return True
    norm_text, _ = normalize_broken_paste(text)
    if norm_text != text and _check_stage0_spoof(norm_text) is not None:
        return True
    if _check_stage1_veto(text) is not None and (norm_text == text or _check_stage1_veto(norm_text) is not None):
        return False
    filtered, saw_non_shell_fence = _filter_markdown_fences(norm_text)
    dialects, _, _ = _scan_filtered_lines(filtered, stop_on_first=True)
    if dialects:
        return True
    cand_joined = "\n".join(ln for ln, _ in filtered)
    if "\n" in cand_joined:
        norm_ml = IFS_SEP_RE.sub(" ", cand_joined) if ("$IFS" in cand_joined or "${IFS" in cand_joined) else cand_joined
        if MULTILINE_COMPOUND_RE.search(norm_ml):
            return True
    if saw_non_shell_fence:
        f_dialects, _, _ = _scan_smuggled_non_shell_fences(norm_text, stop_on_first=True)
        if f_dialects:
            return True
    return False

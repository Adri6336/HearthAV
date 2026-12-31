# SPDX-License-Identifier: GPL-2.0-only
"""HearthShell Pillar A Bash word decomposition, quoting, ANSI-C, and expansion scanners."""

from __future__ import annotations

from itertools import repeat
import re

from hearthshell_ast import (
    AnsiCQuotedPart,
    ArithSubstPart,
    BraceExpansionPart,
    CmdSubstPart,
    DoubleQuotedPart,
    GlobPart,
    LiteralPart,
    LocaleQuotedPart,
    MAX_AST_DEPTH,
    ProcSubstPart,
    SingleQuotedPart,
    VarExpansionPart,
    Word,
    _ASSIGN_NAME_RE,
    _IDENT_RE,
    _ParseContext,
)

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
            child_ast = ctx.parse_sub_script(inner_cmd, depth + 1)
            embedded.append(CmdSubstPart(raw=raw_cs, style="dollar", body_ast=child_ast))
            i = close_i + 1 if closed else n
            continue
        if ch == "`":
            close_i, inner_cmd, closed = _scan_backtick(expr, i, False, ctx)
            raw_bt = expr[i : close_i + 1] if closed else expr[i:]
            child_ast = ctx.parse_sub_script(inner_cmd, depth + 1)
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

    while i < n and not ctx.budget_exceeded:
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
                child_ast = ctx.parse_sub_script(inner_cmd, depth + 1)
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
            child_ast = ctx.parse_sub_script(inner_cmd, depth + 1)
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


def _precompute_valid_braces(raw: str) -> set[int]:
    """Identify opening '{' indices that can form Bash brace expansions in O(n) time."""
    valid: set[int] = set()
    # Stack entries: [open_idx, has_top_level_comma, has_range_dots]
    stack: list[list[Any]] = []
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch in (" ", "\t", "\n"):
            stack.clear()
        elif ch == "{":
            stack.append([i, False, False])
        elif ch == "," and stack:
            stack[-1][1] = True
        elif ch == "." and stack and i + 1 < n and raw[i + 1] == ".":
            stack[-1][2] = True
            i += 2
            continue
        elif ch == "}" and stack:
            open_idx, has_comma, has_dots = stack.pop()
            if has_comma or has_dots:
                valid.add(open_idx)
            elif stack and has_dots:
                stack[-1][2] = True
        i += 1
    return valid


def _scan_brace_part(
    raw: str, i: int, valid_braces: set[int] | None
) -> tuple[BraceExpansionPart | None, int, set[int]]:
    """Try parsing a Bash brace expansion at ``i`` using O(n)-precomputed candidates."""
    if valid_braces is None:
        valid_braces = _precompute_valid_braces(raw)
    brace = _try_parse_brace_expansion(raw, i) if i in valid_braces else None
    if brace is not None:
        end_b, items = brace
        return BraceExpansionPart(raw=raw[i : end_b + 1], items=items), end_b + 1, valid_braces
    return None, i + 1, valid_braces


def _scan_bracket_part(
    raw: str, i: int, rbracket_exhausted: bool
) -> tuple[GlobPart | None, int, bool]:
    """Try parsing a bracket glob at ``i`` with O(1) short-circuit once ``]`` is absent."""
    if not rbracket_exhausted:
        end_br = raw.find("]", i + 1)
        if end_br == -1:
            return None, i + 1, True
        if end_br > i + 1 and not any(c in raw[i + 1 : end_br] for c in " \t\n"):
            return GlobPart(raw[i : end_br + 1]), end_br + 1, False
    return None, i + 1, rbracket_exhausted


_ADJACENT_QUOTES = re.compile(r"'{2,}")


def _scan_single_quotes(
    src: str, pos: int, ctx: _ParseContext, parts: list[Any] | None = None
) -> int:
    """Consume adjacent quotes, preserving every part, even an empty or unclosed one."""
    n = len(src)
    while pos < n and src[pos] == "'":
        run = _ADJACENT_QUOTES.match(src, pos)
        if run:
            # Only complete pairs are empty parts. Leave an odd final quote
            # to open the next part, which may contain text or be unclosed.
            pairs = (run.end() - pos) // 2
            if parts is not None:
                parts.extend(map(SingleQuotedPart, repeat("", pairs)))
            pos += 2 * pairs
            continue
        end = src.find("'", pos + 1)
        if end == -1:
            ctx.add_anomaly("UNCLOSED_SINGLE_QUOTE")
            end = n
        if parts is not None:
            parts.append(SingleQuotedPart(src[pos + 1 : end]))
        pos = end + 1
    return min(n, pos)


_WORD_SPECIAL_RE = re.compile(r"""[\\'"$`<>=*?\[]""")
_WORD_WITH_BRACES_RE = re.compile(_WORD_SPECIAL_RE.pattern + r"|\{")


def _word_markers(raw: str) -> re.Pattern[str]:
    """Only a closed list or range could require the full brace scanner."""
    if "{" in raw and "}" in raw and ("," in raw or ".." in raw):
        return _WORD_WITH_BRACES_RE
    return _WORD_SPECIAL_RE


def _decompose_word(raw: str, depth: int, ctx: _ParseContext) -> Word:
    """Decompose a raw Bash word into typed WordPart nodes."""
    if not raw or ctx.budget_exceeded:
        return Word(raw=raw, parts=[])
    markers = _word_markers(raw)
    if markers.search(raw) is None:
        return Word(raw=raw, parts=[LiteralPart(raw)])
    parts: list[Any] = []
    lit: list[str] = []
    valid_braces: set[int] | None = None
    rbracket_exhausted = False
    i = 0
    n = len(raw)

    def flush_lit() -> None:
        if lit:
            parts.append(LiteralPart("".join(lit)))
            lit.clear()

    while i < n and not ctx.budget_exceeded:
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
            i = _scan_single_quotes(raw, i, ctx, parts)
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
        if (ch in ("<", ">") or (ch == "=" and i == 0)) and i + 1 < n and raw[i + 1] == "(":
            flush_lit()
            close_i, closed = _scan_balanced_paren(raw, i + 1, ctx)
            raw_ps = raw[i : close_i + 1] if closed else raw[i:]
            inner_cmd = raw[i + 2 : close_i] if closed else raw[i + 2 :]
            child_ast = ctx.parse_sub_script(inner_cmd, depth + 1)
            parts.append(ProcSubstPart(raw=raw_ps, direction="<" if ch == "=" else ch, body_ast=child_ast))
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
                child_ast = ctx.parse_sub_script(inner_cmd, depth + 1)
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
            child_ast = ctx.parse_sub_script(inner_cmd, depth + 1)
            parts.append(CmdSubstPart(raw=raw_bt, style="backtick", body_ast=child_ast))
            i = close_i + 1 if closed else n
            continue
        if ch == "{" and markers is _WORD_WITH_BRACES_RE:
            bpart, i, valid_braces = _scan_brace_part(raw, i, valid_braces)
            if bpart is not None:
                flush_lit()
                parts.append(bpart)
            else:
                lit.append(ch)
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
            gpart, i, rbracket_exhausted = _scan_bracket_part(raw, i, rbracket_exhausted)
            if gpart is not None:
                flush_lit()
                parts.append(gpart)
            else:
                lit.append(ch)
            continue
        stop = markers.search(raw, i + 1)
        end = stop.start() if stop else n
        lit.append(raw[i:end])
        i = end

    flush_lit()
    return Word(raw=raw, parts=parts)


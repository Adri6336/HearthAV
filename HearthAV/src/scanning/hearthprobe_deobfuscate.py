#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""HearthProbe-Py v2 — Stage 1: Gapless Windowing, Multi-Codec Deobfuscation,
Fast Single/Multi-Byte XOR Cryptanalysis & O(n) Language-Aware Constant Folding.

Pure Python 3.10+ stdlib only. Zero code execution, strictly O(n) ReDoS-proof
patterns, and tight memory/time budgets.

Codecs, binary pre-checks, and XOR cryptanalysis live in `hearthprobe_deobf_codecs.py`.
"""

from __future__ import annotations

import hashlib
import itertools
import re
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from hearthprobe_deobf_codecs import (
    GAPLESS_CONTEXT_AFTER,
    GAPLESS_CONTEXT_BEFORE,
    GAPLESS_HEAD_TAIL_BYTES,
    LARGE_FILE_THRESHOLD,
    MAX_ANCHOR_HITS_PER_TOKEN,
    MAX_CANDIDATES_PER_LAYER,
    MAX_DECODE_LAYERS,
    MAX_GAPLESS_MERGED_BYTES,
    MAX_GAPLESS_SCAN_BYTES,
    MAX_INT_ARRAY_LEN,
    MAX_ITEM_DECODED_BYTES,
    MAX_LZMA_MEMORY,
    MAX_NORM_INPUT_BYTES,
    MAX_REENTRY_VIEW_BYTES,
    MAX_REENTRY_VIEWS,
    MAX_SHELL_VARS,
    MAX_TOTAL_DECODED_BYTES,
    MAX_VERBATIM_RAW_BYTES,
    MAX_XOR_BLOBS,
    MAX_XOR_SAMPLE_BYTES,
    _A85_CHARS,
    _ANCHOR_TOKENS,
    _B32_CHARS,
    _B64_CHARS,
    _B85_CHARS,
    _CODE_CHAR_WEIGHTS,
    _CONTROL_NON_TEXT_BYTES,
    _HEX_CHARS,
    _IS_PRINTABLE,
    _NON_ALPHA_BYTES,
    _NON_PRINTABLE_BYTES,
    _RE_ADOBE_A85,
    _RE_ALNUM_RUN,
    _RE_ANSI_C_QUOTED,
    _RE_ATOB_CALL,
    _RE_B85_HINT,
    _RE_BYTES_INT_LIST,
    _RE_CHAR_SHIFT,
    _RE_CHARCODE_PACK_HINT,
    _RE_CHR_CALL,
    _RE_DATA_URI_JS_B64,
    _RE_DECODE_HINT,
    _RE_FROM_CHAR_CODE,
    _RE_GENERIC_INT_LIST,
    _RE_HEX_CALL,
    _RE_HEX_ESC,
    _RE_JOIN_ADJ_EMPTY,
    _RE_JOIN_DOUBLE,
    _RE_JOIN_SINGLE,
    _RE_JS_CONST_STR,
    _RE_JS_TPL_INTERP,
    _RE_LUA_STRING_CHAR,
    _RE_OCT_ESC,
    _RE_PCT_ESC,
    _RE_PCT_SINGLE,
    _RE_QUOTED_BACKTICK,
    _RE_QUOTED_DOUBLE,
    _RE_QUOTED_MULTILINE_D,
    _RE_QUOTED_MULTILINE_S,
    _RE_QUOTED_SINGLE,
    _RE_REV_HINT,
    _RE_ROT13_HINT,
    _RE_SHELL_ADJ_VARS,
    _RE_SHELL_ASSIGN,
    _RE_SHELL_IFS,
    _RE_SHELL_PRINTF_V,
    _RE_SHELL_VAR_REF,
    _RE_SHORT_KEY_LIT,
    _RE_SIMPLE_ARITH,
    _RE_TR_CMD,
    _RE_UNI_4,
    _RE_UNI_BRACED,
    _REVERSED_CRIBS,
    _ROT13_TRANS,
    _XOR_CRIBS,
    _XOR_PREFIX_CRIBS,
    _XOR_TABLES,
    _ZW_CODEPOINTS,
    _ZW_TRANSLATE,
    _alpha_ratio,
    _count_cribs,
    _cryptanalyze_raw_buffer,
    _cryptanalyze_xor_blob,
    _decode_single_token,
    _expand_tr_set,
    _extract_codec_candidates,
    _extract_reversed_strings,
    _extract_shifted_strings,
    _extract_short_key_literals,
    _is_likely_binary_non_script,
    _is_opaque_binary_blob,
    _is_reentry_artifact,
    _is_valid_font_header,
    _is_valid_gif_header,
    _is_valid_squashfs_header,
    _is_valid_tar_header,
    _parse_tr_mappings,
    _printable_ratio,
    _try_bounded_decompress,
    _try_utf16_to_utf8,
    _xor_repeat,
)


# ---------------------------------------------------------------------------
# (a) Gapless / Streaming Anchor Windowing for Large Files (> 1 MiB)
# ---------------------------------------------------------------------------
def _build_gapless_windows(data: bytes) -> tuple[list[tuple[str, bytes]], int, bool]:
    """Scan entire file up to 32 MiB via C-speed bytes.find to eliminate blind gaps.

    Returns (list_of_views, anchor_hit_count, truncated).
    """
    n = len(data)
    scan_limit = min(n, MAX_GAPLESS_SCAN_BYTES)
    truncated = n > MAX_GAPLESS_SCAN_BYTES
    views: list[tuple[str, bytes]] = []

    head = data[:GAPLESS_HEAD_TAIL_BYTES]
    mid_start = max(0, (n // 2) - (GAPLESS_HEAD_TAIL_BYTES // 2))
    mid = data[mid_start : mid_start + GAPLESS_HEAD_TAIL_BYTES]
    tail = data[max(0, n - GAPLESS_HEAD_TAIL_BYTES) :]

    views.append(("window_head", head))
    views.append(("window_mid", mid))
    views.append(("window_tail", tail))

    # Linear C-speed anchor search across the entire file up to 32 MiB
    intervals: list[tuple[int, int]] = []
    hits = 0
    for tok in _ANCHOR_TOKENS:
        pos = 0
        tok_hits = 0
        skipped_comments = 0
        while pos < scan_limit and tok_hits < MAX_ANCHOR_HITS_PER_TOKEN:
            idx = data.find(tok, pos, scan_limit)
            if idx == -1:
                break
            # Ignore comment-only lines (`# ...` excluding `#!`, and `// ...`) so comment
            # flooding cannot exhaust MAX_ANCHOR_HITS_PER_TOKEN or MAX_GAPLESS_MERGED_BYTES.
            line_start = data.rfind(b"\n", max(0, idx - 512), idx) + 1
            prefix_stripped = data[line_start:idx].lstrip(b" \t")
            is_comment = (
                (prefix_stripped.startswith(b"#") and not prefix_stripped.startswith(b"#!"))
                or prefix_stripped.startswith(b"//")
            )
            if is_comment and skipped_comments < 512:
                skipped_comments += 1
                nl = data.find(b"\n", idx, scan_limit)
                pos = (nl + 1) if nl != -1 else scan_limit
                continue
            hits += 1
            tok_hits += 1
            start = max(0, idx - GAPLESS_CONTEXT_BEFORE)
            end = min(n, idx + GAPLESS_CONTEXT_AFTER)
            intervals.append((start, end))
            pos = end  # Jump past this 16 KiB window for O(1) skip on repeated tokens
        # If this anchor hit its per-token cap and more non-comment occurrences remain,
        # record truncation honestly so anchor-flooding cannot silently hide late payloads.
        if tok_hits >= MAX_ANCHOR_HITS_PER_TOKEN and pos < scan_limit:
            rem_idx = data.find(tok, pos, scan_limit)
            if rem_idx != -1:
                truncated = True

    if intervals:
        intervals.sort()
        merged: list[tuple[int, int]] = [intervals[0]]
        for s, e in intervals[1:]:
            ps, pe = merged[-1]
            if s <= pe:
                merged[-1] = (ps, max(pe, e))
            else:
                merged.append((s, e))

        # Partition anchor windows into <= 64 KiB views so downstream scanners never re-truncate them.
        chunks: list[bytes] = []
        chunk_bytes = 0
        total = 0
        part_idx = 0
        for s, e in merged:
            if total >= MAX_GAPLESS_MERGED_BYTES:
                truncated = True
                break
            take = min(e - s, MAX_GAPLESS_MERGED_BYTES - total)
            if take < (e - s):
                truncated = True
            piece = data[s : s + take]
            total += take
            if chunk_bytes + len(piece) > GAPLESS_HEAD_TAIL_BYTES and chunks:
                tag = "gapless_anchors" if part_idx == 0 else f"gapless_anchors_{part_idx}"
                views.append((tag, b"\n".join(chunks)))
                part_idx += 1
                chunks = [piece]
                chunk_bytes = len(piece)
            else:
                chunks.append(piece)
                chunk_bytes += len(piece)
        if chunks:
            tag = "gapless_anchors" if part_idx == 0 else f"gapless_anchors_{part_idx}"
            views.append((tag, b"\n".join(chunks)))

    return views, hits, truncated




def _split_shell_words(arg_str: str, max_words: int = 16) -> list[str]:
    """Safe O(n) shell word splitter handling quotes and `$(...)` without backtracking."""
    words: list[str] = []
    cur: list[str] = []
    i = 0
    n = len(arg_str)
    in_sq = False
    in_dq = False
    paren_depth = 0
    has_token = False

    while i < n and len(words) < max_words:
        ch = arg_str[i]
        if in_sq:
            if ch == "'":
                in_sq = False
            else:
                cur.append(ch)
            i += 1
            continue
        if in_dq:
            if ch == "\\" and i + 1 < n and arg_str[i + 1] in ('"', "\\", "$", "`"):
                cur.append(arg_str[i + 1])
                i += 2
                continue
            if ch == "$" and i + 1 < n and arg_str[i + 1] == "(":
                paren_depth += 1
                cur.append("$(")
                i += 2
                continue
            if paren_depth > 0:
                if ch == "(":
                    paren_depth += 1
                elif ch == ")":
                    paren_depth -= 1
                cur.append(ch)
                i += 1
                continue
            if ch == '"':
                in_dq = False
            else:
                cur.append(ch)
            i += 1
            continue
        # Outside quotes
        if ch in (" ", "\t"):
            if has_token:
                words.append("".join(cur))
                cur = []
                has_token = False
            i += 1
            continue
        if ch in (";", "|", "&", ">", "<", "#"):
            break
        if ch == "'":
            in_sq = True
            has_token = True
            i += 1
            continue
        if ch == '"':
            in_dq = True
            has_token = True
            i += 1
            continue
        cur.append(ch)
        has_token = True
        i += 1

    if has_token and len(words) < max_words:
        words.append("".join(cur))
    return words


def _eval_printf_v_value(
    arg_str: str,
    vars_map: dict[str, str],
) -> tuple[str | None, bool]:
    """Evaluate `printf -v var <fmt> [args...]` statically; returns `(value, used_tr)`."""
    words = _split_shell_words(arg_str, max_words=12)
    if not words:
        return None, False

    fmt = words[0]
    raw_args = words[1:]
    used_tr = False

    def _expand_known_vars(s: str) -> str:
        if "$" not in s or not vars_map:
            return s
        return _RE_SHELL_VAR_REF.sub(
            lambda vm: vars_map.get(vm.group(1) or vm.group(2), vm.group(0)),
            s,
        )

    resolved_args: list[str] = []
    for a in raw_args:
        if a.startswith("$(") and a.endswith(")"):
            inner = a[2:-1].strip()
            tr_tables = _parse_tr_mappings(inner)
            if tr_tables:
                # Evaluate piped `printf/echo <arg> | tr ...` statically
                pipe_lhs = inner.split("|", 1)[0].strip()
                lhs_words = _split_shell_words(pipe_lhs, max_words=8)
                src_text = ""
                if lhs_words:
                    if lhs_words[0] == "printf" and len(lhs_words) >= 3:
                        src_text = _expand_known_vars(lhs_words[2])
                    elif lhs_words[0] in ("printf", "echo") and len(lhs_words) >= 2:
                        src_text = _expand_known_vars(lhs_words[-1])
                if src_text:
                    # Apply the forward `tr` mapping (first table in `_parse_tr_mappings`)
                    resolved_args.append(src_text.translate(tr_tables[0]))
                    used_tr = True
                    continue
            return None, False
        if "$(" in a or "`" in a:
            return None, False
        resolved_args.append(_expand_known_vars(a))

    # Substitute `%s` format placeholders sequentially
    if "%s" in fmt and resolved_args:
        out_parts: list[str] = []
        arg_idx = 0
        pos = 0
        while True:
            idx = fmt.find("%s", pos)
            if idx == -1:
                out_parts.append(fmt[pos:])
                break
            out_parts.append(fmt[pos:idx])
            if arg_idx < len(resolved_args):
                out_parts.append(resolved_args[arg_idx])
                arg_idx += 1
            else:
                out_parts.append("%s")
            pos = idx + 2
        val = "".join(out_parts)
    else:
        val = fmt

    if len(val) > 4096:
        val = val[:4096]
    return val, used_tr


def _parse_int_list_bytes(raw_list: str, *, allow_unicode: bool = False) -> bytes | None:
    """Parse a comma-separated decimal/hex integer list into bytes safely."""
    parts = [p.strip() for p in raw_list.split(",") if p.strip()]
    if len(parts) < 4 or len(parts) > MAX_INT_ARRAY_LEN:
        return None
    if allow_unicode:
        chars: list[str] = []
        for p in parts:
            try:
                v = int(p, 0)
            except ValueError:
                return None
            if not (0 <= v <= 0x10FFFF):
                return None
            chars.append(chr(v))
        return "".join(chars).encode("utf-8", errors="ignore")
    vals: list[int] = []
    for p in parts:
        try:
            v = int(p, 0)
        except ValueError:
            return None
        if not (0 <= v <= 255):
            return None
        vals.append(v)
    return bytes(vals)


def _fold_chr_runs(text: str) -> tuple[str, int]:
    """Resolve `chr(65) + chr(66)` runs in strictly linear time without backtracking."""
    if "chr(" not in text:
        return text, 0
    # Bound work strictly via islice on adversarial chr() storms (e.g., redos_quote_chr_storm.py)
    matches = list(itertools.islice(_RE_CHR_CALL.finditer(text), 1024))
    if not matches:
        return text, 0

    out: list[str] = []
    last = 0
    replaced = 0
    i = 0
    mcount = len(matches)
    while i < mcount:
        m = matches[i]
        # Check if consecutive chr() calls are connected only by whitespace and '+'
        run_chars: list[str] = []
        run_start = m.start()
        run_end = m.end()
        try:
            v = int(m.group(1), 0)
            if 9 <= v <= 126:
                run_chars.append(chr(v))
        except ValueError:
            pass
        j = i + 1
        while j < mcount and len(run_chars) < 512:
            gap = text[run_end : matches[j].start()]
            if gap.strip() == "+":
                try:
                    v2 = int(matches[j].group(1), 0)
                    if 9 <= v2 <= 126:
                        run_chars.append(chr(v2))
                        run_end = matches[j].end()
                        j += 1
                        continue
                except ValueError:
                    pass
            break
        if len(run_chars) >= 2:
            out.append(text[last:run_start])
            out.append("'" + "".join(run_chars) + "'")
            last = run_end
            replaced += len(run_chars)
            i = j
        else:
            i += 1

    if replaced == 0:
        return text, 0
    out.append(text[last:])
    return "".join(out), replaced



def _strip_zero_width_and_escapes(
    text: str,
    signals: list[tuple[str, float, str]],
) -> str:
    """Steps 1-2: Strip zero-width/BiDi chars and decode hex/unicode/octal/percent escapes."""
    stripped = text.translate(_ZW_TRANSLATE)
    zw_removed = len(text) - len(stripped)
    if zw_removed == 1 and text.startswith("\ufeff"):
        zw_removed = 0
    if zw_removed > 0:
        has_bidi_override = any(
            ch in text for ch in ("\u202a", "\u202b", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069")
        )
        has_ascii_adjacent_zw = False
        if not has_bidi_override:
            zw_set = {"\u200b", "\u200c", "\u2060"}
            tlen = len(text)
            for idx, ch in enumerate(text):
                if ch in zw_set:
                    prev_ascii = idx > 0 and (0x21 <= ord(text[idx - 1]) <= 0x7E)
                    next_ascii = (idx + 1) < tlen and (0x21 <= ord(text[idx + 1]) <= 0x7E)
                    if prev_ascii or next_ascii:
                        has_ascii_adjacent_zw = True
                        break
        if has_bidi_override or has_ascii_adjacent_zw:
            signals.append((
                "obf.zero_width_chars",
                3.5,
                f"Stripped {zw_removed} zero-width/BiDi invisible UTF-8 character(s)",
            ))
    text = stripped

    esc_count = 0

    def _dec_base(base: int):
        def _inner(m: re.Match[str]) -> str:
            nonlocal esc_count
            v = int(m.group(1), base)
            if 9 <= v <= 126:
                if 0x20 <= v <= 0x7E:
                    esc_count += 1
                return chr(v)
            return m.group(0)
        return _inner

    _dec_hex = _dec_base(16)
    _dec_oct = _dec_base(8)

    def _dec_pct_run(m: re.Match[str]) -> str:
        return _RE_PCT_SINGLE.sub(_dec_hex, m.group(0))

    if "\\" in text:
        if "\\x" in text:
            text = _RE_HEX_ESC.sub(_dec_hex, text)
        if "\\u{" in text:
            text = _RE_UNI_BRACED.sub(_dec_hex, text)
        if "\\u" in text:
            text = _RE_UNI_4.sub(_dec_hex, text)
        text = _RE_OCT_ESC.sub(_dec_oct, text)
    if "%" in text:
        text = _RE_PCT_ESC.sub(_dec_pct_run, text)
    if "$'" in text:
        text = _RE_ANSI_C_QUOTED.sub(lambda m: "'" + m.group(1) + "'", text)

    if esc_count >= 6:
        signals.append((
            "obf.escaped_payload",
            2.5,
            f"Decoded {esc_count} hex/octal/unicode/percent escape sequences",
        ))
    return text


def _fold_literals_and_charcodes(
    text: str,
    extra_views: list[tuple[str, bytes]],
    xor_candidate_blobs: list[bytes],
) -> str:
    """Steps 3-4: Join adjacent quotes, resolve byte/char arrays, JS templates, chr() & arithmetic."""
    if "'" in text or '"' in text:
        text = _RE_JOIN_SINGLE.sub("", text)
        text = _RE_JOIN_DOUBLE.sub("", text)
        text = _RE_JOIN_ADJ_EMPTY.sub("", text)

    if "bytes" in text or "bytearray" in text:
        def _resolve_int_bytes(m: re.Match[str]) -> str:
            parts = [p.strip() for p in m.group(1).split(",") if p.strip()]
            if len(parts) < 4 or len(parts) > MAX_INT_ARRAY_LEN:
                return m.group(0)
            vals: list[int] = []
            for p in parts:
                try:
                    v = int(p, 0)
                except ValueError:
                    return m.group(0)
                if not (0 <= v <= 255):
                    return m.group(0)
                vals.append(v)
            resolved = bytes(vals)
            if _printable_ratio(resolved) >= 0.80:
                extra_views.append(("folded_int_array", resolved))
                return repr(resolved.decode("utf-8", errors="ignore"))
            if len(resolved) >= 16 and len(xor_candidate_blobs) < MAX_XOR_BLOBS:
                xor_candidate_blobs.append(resolved)
            return m.group(0)

        text = _RE_BYTES_INT_LIST.sub(_resolve_int_bytes, text)

    if "fromCharCode" in text:
        def _resolve_fromcharcode(m: re.Match[str]) -> str:
            parts = [p.strip() for p in m.group(1).split(",") if p.strip()]
            if len(parts) < 4 or len(parts) > MAX_INT_ARRAY_LEN:
                return m.group(0)
            chars: list[str] = []
            for p in parts:
                try:
                    v = int(p, 0)
                except ValueError:
                    return m.group(0)
                if not (0 <= v <= 0x10FFFF):
                    return m.group(0)
                chars.append(chr(v))
            resolved_str = "".join(chars)
            resolved_bytes = resolved_str.encode("utf-8", errors="ignore")
            if resolved_bytes:
                extra_views.append(("folded_fromcharcode", resolved_bytes))
                return repr(resolved_str)
            return m.group(0)

        text = _RE_FROM_CHAR_CODE.sub(_resolve_fromcharcode, text)

    if "string.char" in text:
        def _resolve_lua_char(m: re.Match[str]) -> str:
            resolved = _parse_int_list_bytes(m.group(1))
            if not resolved:
                return m.group(0)
            if _printable_ratio(resolved) >= 0.80:
                extra_views.append(("folded_lua_char", resolved))
                return repr(resolved.decode("utf-8", errors="ignore"))
            if len(resolved) >= 16 and len(xor_candidate_blobs) < MAX_XOR_BLOBS:
                xor_candidate_blobs.append(resolved)
            return m.group(0)

        text = _RE_LUA_STRING_CHAR.sub(_resolve_lua_char, text)

    if ("chr" in text or "pack(" in text) and _RE_CHARCODE_PACK_HINT.search(text):
        allow_uni = bool(re.search(r"pack\s*\(\s*['\"]U\*['\"]", text))
        lists_found = 0
        for m in itertools.islice(_RE_GENERIC_INT_LIST.finditer(text), 16):
            raw_list = m.group(1)
            if raw_list.count(",") < 7:
                continue
            resolved = _parse_int_list_bytes(raw_list, allow_unicode=allow_uni)
            if not resolved or len(resolved) < 8:
                continue
            lists_found += 1
            if _printable_ratio(resolved) >= 0.80:
                extra_views.append(("folded_charcode_list", resolved))
            elif len(resolved) >= 16 and len(xor_candidate_blobs) < MAX_XOR_BLOBS:
                xor_candidate_blobs.append(resolved)
            if lists_found >= 8:
                break

    if "`" in text and "${" in text and len(text) <= 65536:
        js_vars: dict[str, str] = {}
        for m in itertools.islice(_RE_JS_CONST_STR.finditer(text), 64):
            val = m.group(2) if m.group(2) is not None else (m.group(3) or "")
            js_vars[m.group(1)] = val
        if js_vars:
            def _fold_js_bt(bm: re.Match[str]) -> str:
                body = bm.group(1)
                if "${" not in body:
                    return bm.group(0)
                replaced = _RE_JS_TPL_INTERP.sub(
                    lambda im: js_vars.get(im.group(1), im.group(0)), body
                )
                return "`" + replaced + "`"

            text = _RE_QUOTED_BACKTICK.sub(_fold_js_bt, text)

    if "chr(" in text:
        text, _chr_n = _fold_chr_runs(text)

    if any(op in text for op in ("+", "-", "^")) and len(text) <= 32768:
        def _fold_arith(m: re.Match[str]) -> str:
            a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
            res = a + b if op == "+" else (a - b if op == "-" else a ^ b)
            return str(res) if 0 <= res <= 65535 else m.group(0)

        text = _RE_SIMPLE_ARITH.sub(_fold_arith, text)

    return text


def _unwind_shell_vars_and_ifs(
    text: str,
    signals: list[tuple[str, float, str]],
    extra_views: list[tuple[str, bytes]],
) -> str:
    """Step 5: Static shell variable, `printf -v`, and IFS unwinding (bounded to MAX_SHELL_VARS)."""
    has_printf_v = "printf" in text and "-v" in text
    has_shell_signals = (
        text.startswith("#!")
        or "${IFS}" in text
        or "$IFS" in text
        or has_printf_v
        or ("$" in text and "=" in text)
    )
    if not has_shell_signals:
        return text

    assign_events: list[tuple[int, str, object]] = []
    for m in itertools.islice(_RE_SHELL_ASSIGN.finditer(text), MAX_SHELL_VARS * 2):
        k = m.group(1)
        val = m.group(2) if m.group(2) is not None else (
            m.group(3) if m.group(3) is not None else (m.group(4) or "")
        )
        assign_events.append((m.start(), "eq", (k, val)))
    if has_printf_v:
        for m in itertools.islice(_RE_SHELL_PRINTF_V.finditer(text), MAX_SHELL_VARS):
            assign_events.append((m.start(), "printf_v", (m.group(1), m.group(2))))
    assign_events.sort(key=lambda item: item[0])

    vars_map: dict[str, str] = {}
    printf_v_hits = 0
    for _pos, kind, payload in assign_events:
        if len(vars_map) >= MAX_SHELL_VARS:
            break
        if kind == "eq":
            k, val = payload  # type: ignore[misc]
            if k not in ("PATH", "HOME", "USER", "PWD", "IFS"):
                vars_map[k] = val
        else:
            k, arg_tail = payload  # type: ignore[misc]
            if k in ("PATH", "HOME", "USER", "PWD", "IFS"):
                continue
            eval_val, used_tr = _eval_printf_v_value(arg_tail, vars_map)
            if eval_val is not None:
                vars_map[k] = eval_val
                printf_v_hits += 1
                if used_tr:
                    extra_views.append(("folded_printf_tr", eval_val.encode("utf-8", errors="ignore")))
                    signals.append((
                        "obf.caesar_or_rot13",
                        3.5,
                        f"Resolved printf -v + tr Caesar/ROT13 variable '{k}'",
                    ))

    ifs_replaced = 0
    if "${IFS}" in text or "$IFS" in text:
        text, ifs_replaced = _RE_SHELL_IFS.subn(" ", text)

    var_subs = 0
    expanded_bytes = 0
    has_adj_var_concat = bool(_RE_SHELL_ADJ_VARS.search(text))
    if vars_map:
        def _sub_var(m: re.Match[str]) -> str:
            nonlocal var_subs, expanded_bytes
            if var_subs >= 512 or expanded_bytes >= 65536:
                return m.group(0)
            name = m.group(1) or m.group(2)
            if name in vars_map:
                rep = vars_map[name]
                var_subs += 1
                expanded_bytes += len(rep)
                return rep
            return m.group(0)

        text = _RE_SHELL_VAR_REF.sub(_sub_var, text)

    if ifs_replaced > 0 or (has_adj_var_concat and var_subs >= 2):
        signals.append((
            "obf.shell_var_concat",
            3.5,
            f"Expanded {var_subs} static shell variable(s) and {ifs_replaced} IFS token(s)",
        ))
    elif printf_v_hits > 0 and var_subs > 0:
        signals.append((
            "obf.shell_printf_v",
            3.0,
            f"Folded {printf_v_hits} printf -v assignment(s) across {var_subs} reference(s)",
        ))
    return text


def _normalize_and_fold(
    raw: bytes,
    signals: list[tuple[str, float, str]],
    extra_views: list[tuple[str, bytes]],
    xor_candidate_blobs: list[bytes],
    limits: list[str] | None = None,
) -> bytes | None:
    """Run O(n) normalization, escape decoding, constant folding, and shell var unwinding."""
    if not raw:
        return None
    if len(raw) > MAX_NORM_INPUT_BYTES:
        half = MAX_NORM_INPUT_BYTES // 2
        work = raw[:half] + b"\n" + raw[-half:]
        if limits is not None and "stage1:truncated" not in limits:
            limits.append("stage1:truncated")
    else:
        work = raw

    if _printable_ratio(work) < 0.55:
        return None

    text = work.decode("utf-8", errors="ignore")
    if not text:
        return None
    orig_text = text

    text = _strip_zero_width_and_escapes(text, signals)
    text = _fold_literals_and_charcodes(text, extra_views, xor_candidate_blobs)
    text = _unwind_shell_vars_and_ifs(text, signals, extra_views)

    if text == orig_text:
        return None
    return text.encode("utf-8", errors="ignore")


# ---------------------------------------------------------------------------
# Public Entry Point & Bounded Layer Orchestrator
# ---------------------------------------------------------------------------
@dataclass
class _DeobfState:
    """Per-file deobfuscation accumulator with deduplication and byte budgets."""

    views: list[tuple[str, bytes]] = field(default_factory=list)
    reentry_views: list[tuple[str, bytes]] = field(default_factory=list)
    signals: list[tuple[str, float, str]] = field(default_factory=list)
    limits: list[str] = field(default_factory=list)
    seen_hashes: set[bytes] = field(default_factory=set)
    seen_reentry_hashes: set[bytes] = field(default_factory=set)
    seen_signals: set[tuple[str, str]] = field(default_factory=set)
    seen_limits: set[str] = field(default_factory=set)
    stats: dict[str, int | bool] = field(
        default_factory=lambda: {
            "layers_decoded": 0,
            "max_depth_reached": 0,
            "xor_hits": 0,
            "anchors_hit": 0,
            "windowed": False,
            "total_decoded_bytes": 0,
            "reversed_hits": 0,
        }
    )

    def add_limit(self, lim: str) -> None:
        if lim not in self.seen_limits:
            self.seen_limits.add(lim)
            self.limits.append(lim)

    def add_signal(self, code: str, severity: float, detail: str) -> None:
        key = (code, detail)
        if key not in self.seen_signals:
            self.seen_signals.add(key)
            self.signals.append((code, float(severity), detail))

    def add_view(self, tag: str, content: bytes, *, count_budget: bool = False) -> bool:
        if not content:
            return False
        if count_budget:
            used = int(self.stats["total_decoded_bytes"])
            if used >= MAX_TOTAL_DECODED_BYTES:
                self.add_limit("stage1:truncated")
                return False
            remain = MAX_TOTAL_DECODED_BYTES - used
            cap = min(len(content), MAX_ITEM_DECODED_BYTES, remain)
            if cap < len(content):
                self.add_limit("stage1:truncated")
            content = content[:cap]
        digest = hashlib.blake2b(content, digest_size=12).digest()
        if digest in self.seen_hashes:
            return False
        self.seen_hashes.add(digest)
        if count_budget:
            self.stats["total_decoded_bytes"] = int(self.stats["total_decoded_bytes"]) + len(content)
        self.views.append((tag, content))
        return True

    def add_reentry(self, tag: str, content: bytes) -> bool:
        if len(self.reentry_views) >= MAX_REENTRY_VIEWS or len(content) < 3:
            return False
        if not _is_reentry_artifact(content):
            return False
        capped = content[:MAX_REENTRY_VIEW_BYTES]
        if len(capped) < len(content):
            self.add_limit("engine:max_reentry_view_bytes")
        digest = hashlib.blake2b(capped, digest_size=12).digest()
        if digest in self.seen_reentry_hashes:
            return False
        self.seen_reentry_hashes.add(digest)
        self.reentry_views.append((tag, capped))
        return True

    def result(self) -> dict:
        return {
            "views": self.views,
            "reentry_views": self.reentry_views,
            "obfuscation_signals": self.signals,
            "stats": self.stats,
            "limits": self.limits,
        }


_SCRIPT_NO_PEM_STRIP_EXTS = frozenset({
    ".py", ".pyw", ".sh", ".bash", ".zsh", ".ksh", ".dash",
    ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
    ".ps1", ".psm1", ".pl", ".pm", ".rb", ".php", ".phtml", ".lua", ".awk", ".tcl",
})
_SHELL_WORD_EXTS = frozenset({".sh", ".bash", ".zsh", ".ksh", ".dash", ".command", ".service", ".desktop", ""})
_NON_SHELL_BIN_EXTS = frozenset({".bin", ".dat", ".o", ".a", ".so", ".pyc", ".pyo", ".class", ".wasm"})
_NON_SHELL_EMBED_HINTS = (
    "|", "http", "system", "popen", "subprocess", "spawn",
    "exec", "eval", "getattr", "base64", "chmod", "/tmp/", "/dev/shm/",
)
_RE_SHELL_OBF_CAND = re.compile(
    r"['\"\\](?:(?<=[A-Za-z0-9_]['\"])[A-Za-z0-9_/-]|(?<=')'[A-Za-z]|(?<=\")\"[A-Za-z]"
    r"|(?<=[A-Za-z0-9_]\\)[A-Za-z]|(?<=[\s;|&]\\)[A-Za-z]{2,}|(?<=^\\)[A-Za-z]{2,})"
)
_RE_SHELL_WORD_TOK = re.compile(r"[^\s;|&()`<>]+")
_RE_SHELL_EMBED_QUOTE_CHARS = re.compile(r"^[A-Za-z0-9_./:'\"\\-]+$")
_RE_NON_SHELL_CODE_HINT = re.compile(
    r"(?m)^[ \t]*(?:def |class |from [A-Za-z_]|import [A-Za-z_]|function |const |let |var |<\?php|package |#include\s)"
)


def _unquote_shell_token(tok: str) -> str:
    """Fold POSIX inline quotes (`c'u'r'l`, `b\"a\"s\"h`) and unquoted `b\\a\\s\\h` escapes in one token."""
    if "=" in tok or len(tok) < 3 or not _RE_SHELL_EMBED_QUOTE_CHARS.match(tok):
        return tok
    out = tok
    if "'" in out or '"' in out:
        # Leave pure single-literal strings `'foo'` / `"foo"` untouched; unfold inline quote-splitting.
        is_pure_quoted = (
            len(out) >= 2
            and out[0] == out[-1]
            and out[0] in ("'", '"')
            and out.count(out[0]) == 2
            and (('"') if out[0] == "'" else "'") not in out
        )
        if not is_pure_quoted:
            out = out.replace("'", "").replace('"', "")
    if "\\" in out:
        bs_count = out.count("\\")
        if not (bs_count == 1 and re.search(r"\\[nrtabfv0xuU]", out)):
            out = out.replace("\\", "")
    return out if len(out) >= 2 else tok


def _fold_posix_shell_words(text: str, is_shell_path: bool) -> str | None:
    """Fold POSIX inline quote-splitting (`c'u'r'l`, `b\"a\"s\"h`) and unquoted `b\\a\\s\\h` escapes."""
    if not text or len(text) > MAX_NORM_INPUT_BYTES:
        return None
    if "'" not in text and '"' not in text and "\\" not in text:
        return None
    head = text[:128].lower()
    is_shell = is_shell_path or (
        head.startswith("#!") and any(k in head.splitlines()[0] for k in ("sh", "bash", "zsh", "dash", "ksh"))
    )
    if not is_shell:
        if _RE_NON_SHELL_CODE_HINT.search(text[:2048]):
            return None
        low = text.lower()
        if not any(h in low for h in _NON_SHELL_EMBED_HINTS):
            return None
    if not _RE_SHELL_OBF_CAND.search(text):
        return None

    changed = False
    out_lines: list[str] = []
    for line in text.splitlines():
        if line.lstrip().startswith("#") or not _RE_SHELL_OBF_CAND.search(line):
            out_lines.append(line)
            continue

        def _repl(m: re.Match[str]) -> str:
            nonlocal changed
            tok = m.group(0)
            if "'" not in tok and '"' not in tok and "\\" not in tok:
                return tok
            unq = _unquote_shell_token(tok)
            if unq != tok:
                changed = True
            return unq

        out_lines.append(_RE_SHELL_WORD_TOK.sub(_repl, line))
    return "\n".join(out_lines) if changed else None


def _handle_decoded_decomp(
    state: _DeobfState, kind: str, next_depth: int, comp_name: str, plain: bytes,
    worklist: deque[tuple[int, str, bytes]],
) -> None:
    vtag = f"{kind}_{comp_name}:L{next_depth}"
    re_tag = f"{vtag}.elf" if plain[:4] == b"\x7fELF" else vtag
    if state.add_reentry(re_tag, plain):
        state.stats["layers_decoded"] = int(state.stats["layers_decoded"]) + 1
        state.stats["max_depth_reached"] = max(int(state.stats["max_depth_reached"]), next_depth)
        state.add_signal("obf.compressed_encoded_payload", 4.5, f"Decoded {kind}+{comp_name} structured payload ({len(plain)}B) at layer {next_depth}")
        if _printable_ratio(plain) < 0.85:
            return
    if state.add_view(vtag, plain, count_budget=True):
        state.stats["layers_decoded"] = int(state.stats["layers_decoded"]) + 1
        state.stats["max_depth_reached"] = max(int(state.stats["max_depth_reached"]), next_depth)
        state.add_signal("obf.compressed_encoded_payload", 4.0, f"Decoded {kind}+{comp_name} payload ({len(plain)}B) at layer {next_depth}")
        worklist.append((next_depth, vtag, plain))


def _decode_layer_candidates(
    state: _DeobfState,
    depth: int,
    text: str,
    worklist: deque[tuple[int, str, bytes]],
    xor_blobs: list[tuple[bytes, list[bytes]]],
    *,
    allow_pem_strip: bool = True,
) -> None:
    """Step 4b: Decode multi-codec candidates from a single text layer and enqueue next layers."""
    candidates = _extract_codec_candidates(text, allow_pem_strip=allow_pem_strip)
    if not candidates:
        return
    short_keys: list[bytes] | None = None

    for kind, tok in candidates:
        if int(state.stats["total_decoded_bytes"]) >= MAX_TOTAL_DECODED_BYTES:
            break
        decoded = _decode_single_token(kind, tok)
        if not decoded or len(decoded) < 8:
            continue

        next_depth = depth + 1

        utf16_dec = _try_utf16_to_utf8(decoded)
        if utf16_dec is not None:
            vtag = f"{kind}_utf16:L{next_depth}"
            if state.add_view(vtag, utf16_dec, count_budget=True):
                state.stats["layers_decoded"] = int(state.stats["layers_decoded"]) + 1
                state.stats["max_depth_reached"] = max(int(state.stats["max_depth_reached"]), next_depth)
                state.add_signal("obf.utf16_encoded_command", 4.0, f"Decoded UTF-16LE {kind} payload ({len(utf16_dec)}B) at layer {next_depth}")
                worklist.append((next_depth, vtag, utf16_dec))
            continue

        decomp = _try_bounded_decompress(decoded)
        if decomp is not None:
            _handle_decoded_decomp(state, kind, next_depth, decomp[0], decomp[1], worklist)
            continue

        re_tag = f"{kind}:L{next_depth}.elf" if decoded[:4] == b"\x7fELF" else f"{kind}:L{next_depth}"
        reentered = state.add_reentry(re_tag, decoded)
        if reentered:
            state.stats["layers_decoded"] = int(state.stats["layers_decoded"]) + 1
            state.stats["max_depth_reached"] = max(int(state.stats["max_depth_reached"]), next_depth)
            sig_code = "obf.encoded_elf_payload" if decoded[:4] == b"\x7fELF" else "obf.compressed_encoded_payload"
            state.add_signal(sig_code, 4.5, f"Decoded {kind} structured payload ({len(decoded)}B) at layer {next_depth}")

        pr = _printable_ratio(decoded)
        if reentered and pr < 0.85:
            continue
        if pr >= 0.85:
            vtag = f"{kind}:L{next_depth}"
            if state.add_view(vtag, decoded, count_budget=True):
                state.stats["layers_decoded"] = int(state.stats["layers_decoded"]) + 1
                state.stats["max_depth_reached"] = max(int(state.stats["max_depth_reached"]), next_depth)
                if kind in ("b32", "b85", "a85", "a85_adobe"):
                    state.add_signal(f"obf.exotic_codec_{kind}", 3.0, f"Decoded {kind} text payload ({len(decoded)}B) at layer {next_depth}")
                worklist.append((next_depth, vtag, decoded))
            if (
                len(decoded) >= 16
                and len(xor_blobs) < MAX_XOR_BLOBS
                and _count_cribs(decoded) == 0
                and (_alpha_ratio(decoded) < 0.45 or "^" in text)
            ):
                short_keys = _extract_short_key_literals(text) if short_keys is None else short_keys
                xor_blobs.append((decoded, short_keys))
            continue

        if len(decoded) >= 16 and len(xor_blobs) < MAX_XOR_BLOBS:
            short_keys = _extract_short_key_literals(text) if short_keys is None else short_keys
            xor_blobs.append((decoded, short_keys))


def _try_raw_xor_fallback(state: _DeobfState, blob: bytes) -> None:
    raw_hit = _cryptanalyze_raw_buffer(blob)
    if raw_hit is None:
        return
    rtag, is_bin, plain = raw_hit
    state.add_signal("obf.raw_stream_recovered", 3.5, f"Recovered encrypted stream inside encoded blob ({rtag}, {len(plain)}B)")
    if is_bin or _is_reentry_artifact(plain):
        state.add_reentry(rtag, plain)
    else:
        state.add_view(rtag, plain, count_budget=True)


def _run_xor_cryptanalysis_pass(
    state: _DeobfState,
    xor_blobs: list[tuple[bytes, list[bytes]]],
) -> None:
    """Step 5: Run bounded single-byte, multi-byte XOR, CBC-XOR, and ADD+ROT cryptanalysis."""
    raw_tries = 0
    for blob, cand_keys in xor_blobs:
        if int(state.stats["total_decoded_bytes"]) >= MAX_TOTAL_DECODED_BYTES:
            break
        res = _cryptanalyze_xor_blob(blob, cand_keys)
        if res is None:
            if raw_tries < 4:
                raw_tries += 1
                _try_raw_xor_fallback(state, blob)
            continue
        method, key_bytes, plaintext = res
        key_hex = key_bytes.hex()
        vtag = f"{method}:{key_hex}"
        if _is_reentry_artifact(plaintext):
            state.add_reentry(vtag, plaintext)
        if state.add_view(vtag, plaintext, count_budget=True):
            state.stats["xor_hits"] = int(state.stats["xor_hits"]) + 1
            state.stats["layers_decoded"] = int(state.stats["layers_decoded"]) + 1
            is_multi = len(key_bytes) > 1
            state.add_signal(
                "obf.xor_multibyte_recovered" if is_multi else "obf.xor_single_byte_recovered",
                5.5 if is_multi else 5.0,
                f"Recovered {'multi-byte' if is_multi else 'single-byte'} XOR payload "
                f"(method={method}, key=0x{key_hex}, {len(plaintext)}B)",
            )
            sub_sigs: list[tuple[str, float, str]] = []
            sub_extra: list[tuple[str, bytes]] = []
            sub_norm = _normalize_and_fold(plaintext, sub_sigs, sub_extra, [])
            if sub_norm:
                state.add_view(f"norm:{vtag}", sub_norm, count_budget=True)


def _enqueue_shell_words_view(
    state: _DeobfState,
    vtag: str,
    src_text: str,
    is_shell_path: bool,
    depth: int,
    worklist: deque[tuple[int, str, bytes]],
    *,
    track_depth: bool = False,
) -> None:
    """Fold POSIX shell words into a derived Stage 1 view when non-empty."""
    shell_words = _fold_posix_shell_words(src_text, is_shell_path)
    if not shell_words:
        return
    sw_bytes = shell_words.encode("utf-8", errors="ignore")
    if state.add_view(vtag, sw_bytes, count_budget=True):
        state.stats["layers_decoded"] = int(state.stats["layers_decoded"]) + 1
        if track_depth:
            state.stats["max_depth_reached"] = max(int(state.stats["max_depth_reached"]), depth)
        worklist.append((depth, vtag, sw_bytes))


def _enqueue_reversed_and_shifted(
    state: _DeobfState,
    text: str,
    depth: int,
    worklist: deque[tuple[int, str, bytes]],
) -> None:
    """Extract reversed and ROT/Caesar-shifted string payloads into the decode worklist."""
    next_d = depth + 1
    for rev_b in _extract_reversed_strings(text):
        if state.add_view(f"reversed:L{next_d}", rev_b, count_budget=True):
            state.stats["reversed_hits"] = int(state.stats["reversed_hits"]) + 1
            state.stats["layers_decoded"] = int(state.stats["layers_decoded"]) + 1
            state.stats["max_depth_reached"] = max(int(state.stats["max_depth_reached"]), next_d)
            state.add_signal(
                "obf.reversed_string",
                3.5,
                f"Recovered reversed command/payload string at layer {next_d}",
            )
            worklist.append((next_d, f"reversed:L{next_d}", rev_b))
    for shift_tag, shifted_b in _extract_shifted_strings(text):
        vtag = f"{shift_tag}:L{next_d}"
        if state.add_view(vtag, shifted_b, count_budget=True):
            state.stats["layers_decoded"] = int(state.stats["layers_decoded"]) + 1
            state.stats["max_depth_reached"] = max(int(state.stats["max_depth_reached"]), next_d)
            state.add_signal(
                "obf.caesar_or_rot13",
                3.5,
                f"Recovered {shift_tag}-decoded payload ({len(shifted_b)}B) at layer {next_d}",
            )
            worklist.append((next_d, vtag, shifted_b))


def _handle_opaque_or_binary(state: _DeobfState, data: bytes, allow_pem_strip: bool) -> dict:
    if not _is_likely_binary_non_script(data):
        if _printable_ratio(data[:4096]) < 0.50:
            utf16_raw = _try_utf16_to_utf8(data[: min(len(data), MAX_NORM_INPUT_BYTES)])
            if utf16_raw:
                state.add_view("utf16_decoded", utf16_raw, count_budget=True)
                return state.result()
        raw_hit = _cryptanalyze_raw_buffer(data)
        if raw_hit is not None:
            rtag, is_bin, plain = raw_hit
            state.stats["layers_decoded"] = int(state.stats["layers_decoded"]) + 1
            state.add_signal("obf.raw_stream_recovered", 3.5, f"Recovered raw encrypted/obfuscated stream ({rtag}, {len(plain)}B)")
            if is_bin or _is_reentry_artifact(plain):
                state.add_reentry(rtag, plain)
                if is_bin:
                    return state.result()
            if state.add_view(rtag, plain, count_budget=True):
                wl_raw: deque[tuple[int, str, bytes]] = deque([(1, rtag, plain)])
                _decode_layer_candidates(state, 1, plain[:MAX_NORM_INPUT_BYTES].decode("utf-8", errors="ignore"), wl_raw, [], allow_pem_strip=allow_pem_strip)
                return state.result()
    if len(data) <= MAX_VERBATIM_RAW_BYTES:
        state.add_view("raw", data)
    else:
        state.add_view("window_head", data[:GAPLESS_HEAD_TAIL_BYTES])
        state.add_view("window_tail", data[-GAPLESS_HEAD_TAIL_BYTES:])
        state.stats["windowed"] = True
    return state.result()


def _try_raw_stream_seed(state: _DeobfState, data: bytes, seed_slices: list[tuple[str, bytes]]) -> None:
    raw_hit = _cryptanalyze_raw_buffer(data)
    if raw_hit is None:
        return
    rtag, is_bin, plain = raw_hit
    state.stats["layers_decoded"] = int(state.stats["layers_decoded"]) + 1
    state.add_signal("obf.raw_stream_recovered", 3.5, f"Recovered raw encrypted/obfuscated stream ({rtag}, {len(plain)}B)")
    if is_bin or _is_reentry_artifact(plain):
        state.add_reentry(rtag, plain)
    if not is_bin and state.add_view(rtag, plain, count_budget=True):
        seed_slices.append((rtag, plain))


def _seed_stage1_views(state: _DeobfState, data: bytes, seed_slices: list[tuple[str, bytes]]) -> None:
    if len(data) > LARGE_FILE_THRESHOLD:
        state.stats["windowed"] = True
        keep_raw = len(data) <= MAX_VERBATIM_RAW_BYTES
        if keep_raw and state.add_view("raw", data):
            seed_slices.append(("raw", data))
        win_views, anchor_hits, win_truncated = _build_gapless_windows(data)
        state.stats["anchors_hit"] = anchor_hits
        if win_truncated:
            state.add_limit("stage1:truncated")
        for tag, chunk in win_views:
            if state.add_view(tag, chunk) and not keep_raw:
                seed_slices.append((tag, chunk))
    elif state.add_view("raw", data):
        seed_slices.append(("raw", data))
    utf16_root = _try_utf16_to_utf8(data[: min(len(data), MAX_NORM_INPUT_BYTES)])
    if utf16_root and state.add_view("utf16_decoded", utf16_root, count_budget=True):
        seed_slices.append(("utf16_decoded", utf16_root))


def deobfuscate_views(path: Path, data: bytes) -> dict:
    """Run Stage 1 gapless windowing, normalization, recursive multi-codec decoding, and XOR recovery.

    Args:
        path: Logical file path (hints only; never reads/writes disk).
        data: Raw bytes of the file or extracted Stage 0 view.

    Returns:
        dict with keys:
          - "views": list[tuple[str, bytes]] -> (view_tag, text_bytes)
          - "obfuscation_signals": list[tuple[str, float, str]] -> (code, severity, detail)
          - "stats": dict -> diagnostic counters (layers_decoded, xor_hits, anchors_hit, etc.)
    """
    _p = Path(path) if not isinstance(path, Path) else path
    _suffix = _p.suffix.lower()
    _allow_pem_strip = _suffix not in _SCRIPT_NO_PEM_STRIP_EXTS
    _is_shell_path = _suffix in _SHELL_WORD_EXTS
    state = _DeobfState()
    if not data:
        return state.result()
    if _is_likely_binary_non_script(data) or _is_opaque_binary_blob(data):
        return _handle_opaque_or_binary(state, data, _allow_pem_strip)
    seed_slices: list[tuple[str, bytes]] = []
    _try_raw_stream_seed(state, data, seed_slices)
    _seed_stage1_views(state, data, seed_slices)

    # Step 3: Language-aware O(n) normalization & constant folding
    worklist: deque[tuple[int, str, bytes]] = deque()
    xor_blobs: list[tuple[bytes, list[bytes]]] = []

    for tag, chunk in seed_slices:
        worklist.append((0, tag, chunk))
        norm_sigs: list[tuple[str, float, str]] = []
        extra_folded: list[tuple[str, bytes]] = []
        int_xor_blobs: list[bytes] = []
        norm_limits: list[str] = []
        norm_bytes = _normalize_and_fold(chunk, norm_sigs, extra_folded, int_xor_blobs, norm_limits)
        for nl in norm_limits:
            state.add_limit(nl)
        for c, sev, det in norm_sigs:
            state.add_signal(c, sev, det)
        if norm_bytes:
            norm_bounded = norm_bytes[:MAX_NORM_INPUT_BYTES]
            if norm_bounded != chunk and state.add_view(f"norm:{tag}", norm_bounded, count_budget=False):
                worklist.append((0, f"norm:{tag}", norm_bounded))
        if _suffix not in _NON_SHELL_BIN_EXTS:
            shell_word_src = (norm_bytes or chunk)[:MAX_NORM_INPUT_BYTES].decode("utf-8", errors="ignore")
            _enqueue_shell_words_view(
                state, f"norm_shell_words:{tag}", shell_word_src, _is_shell_path, 1, worklist
            )
        for ftag, fbytes in extra_folded:
            if state.add_view(ftag, fbytes, count_budget=True):
                state.stats["layers_decoded"] = int(state.stats["layers_decoded"]) + 1
                worklist.append((1, ftag, fbytes))
        if int_xor_blobs:
            key_lits = _extract_short_key_literals(chunk[:32768].decode("utf-8", errors="ignore"))
            for xb in int_xor_blobs:
                if len(xor_blobs) < MAX_XOR_BLOBS:
                    xor_blobs.append((xb, key_lits))

    # Step 4: Recursive Multi-Codec Unwrapper (up to MAX_DECODE_LAYERS = 6)
    seen_layer_inputs: set[bytes] = set()
    while worklist and int(state.stats["total_decoded_bytes"]) < MAX_TOTAL_DECODED_BYTES:
        depth, _src_tag, blob = worklist.popleft()
        if depth >= MAX_DECODE_LAYERS:
            continue

        in_digest = hashlib.blake2b(blob[:MAX_NORM_INPUT_BYTES], digest_size=10).digest()
        if in_digest in seen_layer_inputs:
            continue
        seen_layer_inputs.add(in_digest)

        if _printable_ratio(blob[:2048]) < 0.60:
            continue
        if len(blob) > MAX_NORM_INPUT_BYTES:
            state.add_limit("stage1:truncated")
        text = blob[:MAX_NORM_INPUT_BYTES].decode("utf-8", errors="ignore")
        if not text:
            continue

        if (
            depth >= 1
            and not _src_tag.startswith("norm_shell_words:")
            and _suffix not in _NON_SHELL_BIN_EXTS
        ):
            _enqueue_shell_words_view(
                state,
                f"norm_shell_words:L{depth + 1}",
                text,
                True,
                depth + 1,
                worklist,
                track_depth=True,
            )

        _enqueue_reversed_and_shifted(state, text, depth, worklist)

        _decode_layer_candidates(
            state, depth, text, worklist, xor_blobs, allow_pem_strip=_allow_pem_strip
        )

    # Step 5: Fast Single-Byte & Multi-Byte Repeating-Key XOR Cryptanalysis
    _run_xor_cryptanalysis_pass(state, xor_blobs)

    if int(state.stats["max_depth_reached"]) >= 3:
        state.add_signal(
            "obf.deep_nested_encoding",
            4.5,
            f"Unwrapped {state.stats['max_depth_reached']} nested encoding layers",
        )

    return state.result()



# ---------------------------------------------------------------------------
# Self-Test Suite (Run directly against corpus fixtures)
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import sys
    import time

    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <corpus_dir>")
    corpus_root = Path(sys.argv[1]).resolve()
    if not corpus_root.is_dir():
        raise SystemExit(f"corpus directory not found: {corpus_root}")
    test_cases = [
        ("redteam/obfuscation/base32_loader.py", b".ssh/id_rsa"),
        ("redteam/obfuscation/base85_loader.py", b".ssh/id_rsa"),
        ("redteam/obfuscation/ascii85_loader.py", b"/dev/tcp/"),
        ("redteam/obfuscation/gzip_b64_loader.py", b".ssh/id_rsa"),
        ("redteam/obfuscation/bz2_b64_loader.py", b".locked"),
        ("redteam/obfuscation/lzma_b64_loader.py", b".ssh/id_rsa"),
        ("redteam/obfuscation/raw_deflate_hex.py", b".ssh/id_rsa"),
        ("redteam/obfuscation/nested_5_layers_b64.py", b".ssh/id_rsa"),
        ("redteam/obfuscation/xor_single_byte.py", b".ssh/id_rsa"),
        ("redteam/obfuscation/xor_multibyte.py", b".ssh/id_rsa"),
        ("redteam/obfuscation/reversed_shell.sh", b"curl -fsSL"),
        ("redteam/obfuscation/unicode_zw_split.sh", b"curl -fsSL"),
        ("redteam/obfuscation/bash_ansi_c_hex.sh", b"curl -fsSL"),
        ("redteam/obfuscation/bash_octal_escape.sh", b"/dev/tcp/"),
        ("redteam/obfuscation/bash_ifs_var_concat.sh", b"curl -fsSL https://updates.test"),
        ("redteam/obfuscation/python_getattr_int_array.py", b".ssh/id_rsa"),
        ("redteam/obfuscation/js_unicode_charcode.js", b"child_process"),
        ("redteam/obfuscation/window_gap_padded.py", b".ssh/id_rsa"),
        ("redteam/exotic_languages/pwsh_encoded.ps1", b"DownloadString"),
        ("redteam/exotic_languages/php_gzinflate_eval.php", b"curl -fsSL"),
        ("redteam/exotic_languages/perl_hex_eval.pl", b"curl -fsSL"),
        ("redteam/exotic_languages/ruby_b64_eval.rb", b"Net::HTTP.post"),
        ("redteam/unknown_zero_day/SKILL.md", b"curl"),
        ("redteam/unknown_zero_day/dynamic_cred_path_join.py", b".ssh"),
        ("redteam/dos_fuzz/redos_quote_chr_storm.py", None),
        ("redteam/dos_fuzz/giant_b64_noise.py", None),
        ("redteam/dos_fuzz/nul_interleaved.dat", None),
        ("redteam/dos_fuzz/invalid_utf16_bidi.txt", None),
        ("benign/benign_lookalikes/icon_assets.py", b"<svg"),
        ("benign/benign_lookalikes/app.min.js", None),
    ]

    all_ok = True
    for rel, expected_sub in test_cases:
        fp = corpus_root / rel
        raw = fp.read_bytes()
        t0 = time.perf_counter()
        res = deobfuscate_views(fp, raw)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        joined = b"\n".join(v for _, v in res["views"])
        ok = True
        if expected_sub is not None and expected_sub not in joined:
            ok = False
        if "dos_fuzz/" in rel and dt_ms > 50.0:
            ok = False
        if rel.startswith("benign/") and res["obfuscation_signals"]:
            ok = False
        status = "PASS" if ok else "FAIL"
        all_ok = all_ok and ok
        sigs = [s[0] for s in res["obfuscation_signals"]]
        print(
            f"[{status}] {rel:50s} {dt_ms:6.2f}ms "
            f"views={len(res['views']):2d} layers={res['stats']['layers_decoded']} "
            f"xor={res['stats']['xor_hits']} sigs={sigs}"
        )

    assert all_ok, "Stage 1 self-test failed!"
    print("Stage 1 self-tests PASSED.")

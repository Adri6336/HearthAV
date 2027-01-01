# SPDX-License-Identifier: GPL-2.0-only
"""GRUB, kernel-cmdline BPF LSM configuration, HearthWall mode checks, and user autostart cleanup."""
from contextlib import suppress
import os
from pathlib import Path
import re
import stat

import setup_core as core

_GRUB_KEY_RE = re.compile(r"^([ \t]*(?:export[ \t]+)?)(GRUB_CMDLINE_LINUX(?:_DEFAULT)?)=(.*)$")
_LSM_LIST_RE = re.compile(r"^[a-z0-9_]+(,[a-z0-9_]+)*$")
_LSM_ITEM_RE = re.compile(r"^[a-z0-9_]+$")
_UNSUPPORTED_PARAM_EXP_RE = re.compile(r"\$\{[^}]*(?:\}|$)")
_SAFE_BRACE_VAR_RE = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*(?::?[-=])?\}$")


def _tokenize_cmdline(raw):
    """Split a kernel cmdline into tokens matching Linux lib/cmdline.c::next_arg() (fail closed on unclosed quote)."""
    tokens = []
    cur = []
    in_quote = False
    for ch in raw:
        if ch == '"':
            in_quote = not in_quote
            cur.append(ch)
            continue
        if not in_quote and ch in (" ", "\t", "\n", "\r"):
            if cur:
                tokens.append("".join(cur))
                cur = []
            continue
        cur.append(ch)
    if in_quote:
        raise ValueError("Unclosed double quote in kernel cmdline")
    if cur:
        tokens.append("".join(cur))
    return tokens


def _parse_lsm_token(tok):
    """Parse unquoted lsm=..., value-quoted lsm=\"...\", or token-quoted \"lsm=...\" with strict item validation."""
    if tok.startswith('lsm="') and tok.endswith('"') and len(tok) >= 6:
        style, inner = "val_quote", tok[5:-1]
    elif tok.startswith('"lsm=') and tok.endswith('"') and len(tok) >= 6:
        style, inner = "full_quote", tok[5:-1]
    elif tok.startswith("lsm=") and '"' not in tok and "'" not in tok:
        style, inner = "plain", tok[4:]
    else:
        return None
    if '"' in inner or "'" in inner:
        return None
    items = [x for x in inner.split(",") if x]
    if any(not _LSM_ITEM_RE.fullmatch(x) for x in items):
        return None
    return style, items


def _is_lsm_token(tok):
    """True for a top-level lsm= kernel argument (plain or kernel-quoted)."""
    return _parse_lsm_token(tok) is not None


def _lsm_items(tok):
    parsed = _parse_lsm_token(tok)
    return parsed[1] if parsed is not None else []


def _format_lsm_token(style, items):
    joined = ",".join(items)
    if style == "val_quote":
        return f'lsm="{joined}"'
    if style == "full_quote":
        return f'"lsm={joined}"'
    return f"lsm={joined}"


def _append_bpf_to_lsm_token(old_tok, target_lsm):
    """Append bpf cleanly to an existing lsm= token without double commas, preserving quote style."""
    parsed = _parse_lsm_token(old_tok)
    if parsed is None:
        return f"lsm={target_lsm}"
    style, items = parsed
    if not items:
        return _format_lsm_token(style, [x for x in target_lsm.split(",") if x])
    if "bpf" not in items:
        items.append("bpf")
    return _format_lsm_token(style, items)


def _remove_bpf_from_lsm_token(old_tok):
    """Remove bpf from an lsm= token preserving quote style, or return None if empty."""
    parsed = _parse_lsm_token(old_tok)
    if parsed is None:
        return None
    style, items = parsed
    rem = [x for x in items if x != "bpf"]
    return _format_lsm_token(style, rem) if rem else None


def _parse_grub_assignment(line):
    """Parse one /etc/default/grub assignment line safely (quote- & comment-aware)."""
    stripped = line.rstrip("\r\n")
    eol = line[len(stripped):]
    m = _GRUB_KEY_RE.match(stripped)
    if not m:
        return None
    indent, key, rhs = m.groups()
    if rhs.startswith(('"', "'")):
        quote = rhs[0]
        i = 1
        end = -1
        while i < len(rhs):
            ch = rhs[i]
            if quote == '"' and ch == "\\" and i + 1 < len(rhs):
                i += 2
                continue
            if ch == quote:
                end = i
                break
            i += 1
        if end < 0:
            raise ValueError(f"Unclosed quote in {key}")
        val = rhs[1:end]
        suffix = rhs[end + 1:]
        s_strip = suffix.lstrip(" \t")
        if s_strip and not s_strip.startswith("#"):
            raise ValueError(f"Unsupported trailing syntax after quote in {key}")
        if "$(" in val or "`" in val:
            raise ValueError(f"Unsupported shell expansion in {key}")
        return indent, key, quote, val, suffix, eol
    if any(ch in rhs for ch in ('"', "'", "$", "`", ";", "&", "|", "<", ">", "(", ")")) or rhs.rstrip().endswith("\\"):
        raise ValueError(f"Unsupported unquoted syntax in {key}")
    raw_val, hash_ch, comment = rhs.partition("#")
    val = raw_val.strip()
    if any(ch in val for ch in (" ", "\t")):
        raise ValueError(f"Unsupported unquoted whitespace in {key}")
    if hash_ch:
        lead = raw_val[len(raw_val.rstrip(" \t")):] or " "
        suffix = f"{lead}#{comment}"
    else:
        suffix = ""
    return indent, key, '"', val, suffix, eol


def _escape_grub_dquote(val):
    """Encode an individual lsm= token safely for POSIX double quotes."""
    out = []
    for ch in val:
        if ch in ("\\", '"', "$", "`"):
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def _tokenize_grub_spans(quote, val):
    """Return [(decoded_kernel_token, raw_start, raw_end)] preserving raw GRUB spans byte-for-byte."""
    spans = []
    cur = []
    tok_start = None
    in_kquote = False
    i = 0
    n = len(val)
    while i < n:
        ch = val[i]
        if quote == '"' and ch == "\\" and i + 1 < n and val[i + 1] in ('"', "\\", "$", "`"):
            dec = val[i + 1]
            if tok_start is None:
                tok_start = i
            if dec == '"':
                in_kquote = not in_kquote
            cur.append(dec)
            i += 2
            continue
        if ch == '"':
            if tok_start is None:
                tok_start = i
            in_kquote = not in_kquote
            cur.append(ch)
            i += 1
            continue
        if not in_kquote and ch in (" ", "\t"):
            if tok_start is not None:
                spans.append(("".join(cur), tok_start, i))
                cur = []
                tok_start = None
            i += 1
            continue
        if tok_start is None:
            tok_start = i
        cur.append(ch)
        i += 1
    if in_kquote:
        raise ValueError("Unclosed double quote in kernel cmdline")
    if tok_start is not None:
        spans.append(("".join(cur), tok_start, n))
    return spans


def _encode_grub_token(quote, tok):
    return _escape_grub_dquote(tok) if quote == '"' else tok


def _remove_span(val, start, end):
    """Surgically remove one token span [start:end] plus one adjacent space, preserving all other bytes."""
    if start > 0 and val[start - 1] in (" ", "\t"):
        return val[: start - 1] + val[end:]
    if end < len(val) and val[end] in (" ", "\t"):
        return val[:start] + val[end + 1 :]
    return val[:start] + val[end:]


def _append_grub_token(quote, val, tok):
    encoded = _encode_grub_token(quote, tok)
    if not val:
        return encoded
    if val[-1] in (" ", "\t"):
        return val + encoded
    return val + " " + encoded


def _has_unescaped_prefix(val, pos):
    bs = 0
    while pos - 1 - bs >= 0 and val[pos - 1 - bs] == "\\":
        bs += 1
    return bs % 2 == 0


def _validate_grub_param_expansions(quote, val, key):
    """Fail closed on non-empty conditional/alternate POSIX ${var:...} expansions in double-quoted GRUB values (RC-58)."""
    if quote != '"':
        return
    for m in _UNSUPPORTED_PARAM_EXP_RE.finditer(val):
        if not _has_unescaped_prefix(val, m.start()):
            continue
        if not _SAFE_BRACE_VAR_RE.fullmatch(m.group(0)):
            raise ValueError(f"Unsupported POSIX parameter expansion in {key}")


def _grub_var_ref_matches(quote, val, var_name):
    """Return unescaped empty-payload pass-through expansion matches ($var, ${var}, ${var:-}, ${var-}, ${var:=}, ${var=})."""
    if quote != '"':
        return []
    pattern = re.compile(
        rf"\$(?:\{{{re.escape(var_name)}(?::?[-=])?\}}|{re.escape(var_name)}(?![A-Za-z0-9_]))"
    )
    return [m for m in pattern.finditer(val) if _has_unescaped_prefix(val, m.start())]


def _references_grub_var(quote, val, var_name):
    """True if double-quoted GRUB value contains an unescaped pass-through expansion of var_name."""
    return bool(_grub_var_ref_matches(quote, val, var_name))


def _grub_effective_assigns(lines):
    """Return effective contributing assignment chains for each GRUB_CMDLINE_LINUX* variable (RC-62)."""
    chains = {}
    for idx, line in enumerate(lines):
        if line.lstrip(" \t").startswith("#") or not line.strip():
            continue
        if re.match(r"^[ \t]*(?:export[ \t]+)?GRUB_CMDLINE_LINUX(?:_DEFAULT)?\+=", line):
            raise ValueError("Unsupported GRUB_CMDLINE_LINUX += append assignment")
        parsed = _parse_grub_assignment(line)
        if parsed is None:
            continue
        key, quote, val = parsed[1], parsed[2], parsed[3]
        _validate_grub_param_expansions(quote, val, key)
        other_key = "GRUB_CMDLINE_LINUX_DEFAULT" if key == "GRUB_CMDLINE_LINUX" else "GRUB_CMDLINE_LINUX"
        if _references_grub_var(quote, val, other_key):
            raise ValueError(f"Unsupported cross-variable expansion {other_key} in {key}")
        if key in chains and _references_grub_var(quote, val, key):
            chains[key].append((idx, parsed))
        else:
            chains[key] = [(idx, parsed)]
    return chains


def _expand_grub_chain_lsm(key, chain):
    """Return lsm= token hits [(key, idx, parsed, tok, s, e)] in exact positional /bin/sh expansion order (RC-57, RC-58, RC-62)."""
    expanded = []
    for idx, parsed in chain:
        quote, val = parsed[2], parsed[3]
        spans = _tokenize_grub_spans(quote, val)
        refs = _grub_var_ref_matches(quote, val, key)
        if not refs:
            expanded = [(key, idx, parsed, tok, s, e) for tok, s, e in spans if _is_lsm_token(tok)]
            continue
        span_bounds = {(s, e) for _tok, s, e in spans}
        for ref in refs:
            if (ref.start(), ref.end()) not in span_bounds:
                raise ValueError(f"Unsupported embedded or quoted self-reference in {key}")
        next_expanded = []
        ref_i = 0
        for tok, s, e in spans:
            while ref_i < len(refs) and refs[ref_i].end() <= s:
                next_expanded.extend(expanded)
                ref_i += 1
            if ref_i < len(refs) and refs[ref_i].start() == s and refs[ref_i].end() == e:
                next_expanded.extend(expanded)
                ref_i += 1
            elif _is_lsm_token(tok):
                next_expanded.append((key, idx, parsed, tok, s, e))
        while ref_i < len(refs):
            next_expanded.extend(expanded)
            ref_i += 1
        expanded = next_expanded
    return expanded


def _edit_grub_bpf_lsm(text, target_lsm):
    """Add bpf to /etc/default/grub cleanly, honoring self-referencing positional chains, quoting, and byte preservation."""
    if not _LSM_LIST_RE.fullmatch(target_lsm) or "bpf" not in target_lsm.split(","):
        raise ValueError("Invalid LSM list")
    lines = text.splitlines(keepends=True)
    chains = _grub_effective_assigns(lines)

    # Effective kernel order: GRUB_CMDLINE_LINUX expanded chain followed by GRUB_CMDLINE_LINUX_DEFAULT expanded chain.
    combined_lsm = []
    for k in ("GRUB_CMDLINE_LINUX", "GRUB_CMDLINE_LINUX_DEFAULT"):
        combined_lsm.extend(_expand_grub_chain_lsm(k, chains.get(k, ())))

    if combined_lsm and "bpf" in _lsm_items(combined_lsm[-1][3]):
        return "ALREADY", text, {"action": "preexisting"}, combined_lsm[-1][3]

    if combined_lsm:
        _edit_key, idx, (indent, key, quote, val, suffix, eol), old_tok, s, e = combined_lsm[-1]
        new_tok = _append_bpf_to_lsm_token(old_tok, target_lsm)
        new_val = val[:s] + _encode_grub_token(quote, new_tok) + val[e:]
        lines[idx] = f"{indent}{key}={quote}{new_val}{quote}{suffix}{eol or chr(10)}"
        state = {"action": "appended_bpf", "key": key, "previous_token": old_tok, "new_token": new_tok}
        return "UPDATED", "".join(lines), state, new_tok

    for preferred in ("GRUB_CMDLINE_LINUX_DEFAULT", "GRUB_CMDLINE_LINUX"):
        if preferred in chains:
            idx, (indent, key, quote, val, suffix, eol) = chains[preferred][-1]
            # Validate quotes fail-closed before appending.
            _tokenize_grub_spans(quote, val)
            added_tok = f"lsm={target_lsm}"
            new_val = _append_grub_token(quote, val, added_tok)
            lines[idx] = f"{indent}{key}={quote}{new_val}{quote}{suffix}{eol or chr(10)}"
            state = {"action": "added_token", "key": key, "added_token": added_tok}
            return "UPDATED", "".join(lines), state, added_tok

    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    added_tok = f"lsm={target_lsm}"
    lines.append(f'GRUB_CMDLINE_LINUX_DEFAULT="{added_tok}"\n')
    state = {"action": "added_line", "key": "GRUB_CMDLINE_LINUX_DEFAULT", "added_token": added_tok}
    return "UPDATED", "".join(lines), state, added_tok


def _revert_grub_bpf_lsm(text, state):
    """Surgically revert ONLY HearthAV's BPF LSM edit in /etc/default/grub, preserving untouched bytes."""
    if not isinstance(state, dict) or state.get("action") in (None, "preexisting"):
        return False, text, None
    action = state.get("action")
    target_key = state.get("key")
    if target_key not in ("GRUB_CMDLINE_LINUX", "GRUB_CMDLINE_LINUX_DEFAULT"):
        return False, text, None
    lines = text.splitlines(keepends=True)
    chains = _grub_effective_assigns(lines)
    chain = chains.get(target_key)
    if not chain:
        return False, text, None

    if action in ("added_token", "added_line"):
        added = state.get("added_token", "")
        for idx, (indent, key, quote, val, suffix, eol) in reversed(chain):
            spans = _tokenize_grub_spans(quote, val)
            exact_hits = [(tok, s, e) for tok, s, e in spans if added and tok == added]
            if exact_hits:
                _tok, s, e = exact_hits[-1]
                new_val = _remove_span(val, s, e)
                if action == "added_line" and not new_val.strip() and not suffix.strip():
                    lines.pop(idx)
                else:
                    lines[idx] = f"{indent}{key}={quote}{new_val}{quote}{suffix}{eol or chr(10)}"
                return True, "".join(lines), ("remove", added)
            lsm_hits = [(tok, s, e) for tok, s, e in spans if _is_lsm_token(tok) and "bpf" in _lsm_items(tok)]
            if lsm_hits:
                old_tok, s, e = lsm_hits[-1]
                restored = _remove_bpf_from_lsm_token(old_tok)
                if restored:
                    new_val = val[:s] + _encode_grub_token(quote, restored) + val[e:]
                    grubby_info = ("replace", restored)
                else:
                    new_val = _remove_span(val, s, e)
                    grubby_info = ("remove", old_tok)
                if action == "added_line" and not new_val.strip() and not suffix.strip():
                    lines.pop(idx)
                else:
                    lines[idx] = f"{indent}{key}={quote}{new_val}{quote}{suffix}{eol or chr(10)}"
                return True, "".join(lines), grubby_info
    elif action == "appended_bpf":
        prev_tok = state.get("previous_token", "")
        new_tok = state.get("new_token", "")
        expanded = _expand_grub_chain_lsm(target_key, chain)
        for _k, idx, (indent, key, quote, val, suffix, eol), old_tok, s, e in reversed(expanded):
            if "bpf" not in _lsm_items(old_tok):
                continue
            if old_tok == new_tok and _is_lsm_token(prev_tok):
                new_val = val[:s] + _encode_grub_token(quote, prev_tok) + val[e:]
                grubby_info = ("replace", prev_tok)
            else:
                restored = _remove_bpf_from_lsm_token(old_tok)
                if restored:
                    new_val = val[:s] + _encode_grub_token(quote, restored) + val[e:]
                    grubby_info = ("replace", restored)
                else:
                    new_val = _remove_span(val, s, e)
                    grubby_info = ("remove", old_tok)
            lines[idx] = f"{indent}{key}={quote}{new_val}{quote}{suffix}{eol or chr(10)}"
            return True, "".join(lines), grubby_info
    return False, text, None


def _cmdline_active_lines(lines):
    """Return [(idx, eol, tokens)] for non-comment, non-blank lines in /etc/kernel/cmdline."""
    active = []
    for idx, raw in enumerate(lines):
        stripped = raw.rstrip("\r\n")
        eol = raw[len(stripped):]
        if not stripped.strip() or stripped.lstrip(" \t").startswith("#"):
            continue
        active.append((idx, eol, _tokenize_cmdline(stripped)))
    return active


def _edit_cmdline_bpf_lsm(text, target_lsm):
    """Add bpf to pure systemd-boot /etc/kernel/cmdline cleanly (multiline-, comment-, and quote-aware)."""
    if not _LSM_LIST_RE.fullmatch(target_lsm) or "bpf" not in target_lsm.split(","):
        raise ValueError("Invalid LSM list")
    lines = text.splitlines(keepends=True)
    active = _cmdline_active_lines(lines)
    lsm_hits = []
    for idx, eol, tokens in active:
        for ti, tok in enumerate(tokens):
            if _is_lsm_token(tok):
                lsm_hits.append((idx, eol, tokens, ti, tok))
    if lsm_hits and "bpf" in _lsm_items(lsm_hits[-1][4]):
        return "ALREADY", text, {"action": "preexisting"}, lsm_hits[-1][4]
    if lsm_hits:
        idx, eol, tokens, ti, old_tok = lsm_hits[-1]
        new_tok = _append_bpf_to_lsm_token(old_tok, target_lsm)
        tokens[ti] = new_tok
        lines[idx] = " ".join(tokens) + (eol or "\n")
        state = {"action": "appended_bpf", "previous_token": old_tok, "new_token": new_tok}
        return "UPDATED", "".join(lines), state, new_tok
    added_tok = f"lsm={target_lsm}"
    if active:
        idx, eol, tokens = active[-1]
        tokens.append(added_tok)
        lines[idx] = " ".join(tokens) + (eol or "\n")
    else:
        if lines and not lines[-1].endswith("\n"):
            lines[-1] += "\n"
        lines.append(added_tok + "\n")
    state = {"action": "added_token", "added_token": added_tok}
    return "UPDATED", "".join(lines), state, added_tok


def _revert_cmdline_bpf_lsm(text, state):
    """Surgically revert ONLY HearthAV's BPF LSM edit in /etc/kernel/cmdline (preserving comments/lines)."""
    if not isinstance(state, dict) or state.get("action") in (None, "preexisting"):
        return False, text
    lines = text.splitlines(keepends=True)
    active = _cmdline_active_lines(lines)
    action = state.get("action")
    for idx, eol, tokens in reversed(active):
        if action == "added_token":
            added = state.get("added_token", "")
            if added and added in tokens:
                rev_i = len(tokens) - 1 - tokens[::-1].index(added)
                tokens.pop(rev_i)
                if tokens:
                    lines[idx] = " ".join(tokens) + (eol or "\n")
                else:
                    lines.pop(idx)
                return True, "".join(lines)
            lsm_idxs = [i for i, t in enumerate(tokens) if _is_lsm_token(t) and "bpf" in _lsm_items(t)]
            if lsm_idxs:
                ti = lsm_idxs[-1]
                restored = _remove_bpf_from_lsm_token(tokens[ti])
                if restored:
                    tokens[ti] = restored
                    lines[idx] = " ".join(tokens) + (eol or "\n")
                else:
                    tokens.pop(ti)
                    if tokens:
                        lines[idx] = " ".join(tokens) + (eol or "\n")
                    else:
                        lines.pop(idx)
                return True, "".join(lines)
        elif action == "appended_bpf":
            prev_tok = state.get("previous_token", "")
            new_tok = state.get("new_token", "")
            lsm_idxs = [i for i, t in enumerate(tokens) if _is_lsm_token(t) and "bpf" in _lsm_items(t)]
            if lsm_idxs:
                ti = lsm_idxs[-1]
                if tokens[ti] == new_tok and _is_lsm_token(prev_tok):
                    tokens[ti] = prev_tok
                    lines[idx] = " ".join(tokens) + (eol or "\n")
                else:
                    restored = _remove_bpf_from_lsm_token(tokens[ti])
                    if restored:
                        tokens[ti] = restored
                        lines[idx] = " ".join(tokens) + (eol or "\n")
                    else:
                        tokens.pop(ti)
                        if tokens:
                            lines[idx] = " ".join(tokens) + (eol or "\n")
                        else:
                            lines.pop(idx)
                return True, "".join(lines)
    return False, text


def _edit_bls_entry_bpf_lsm(text, target_lsm):
    """Add bpf to a Boot Loader Specification (/boot/loader/entries/*.conf) entry safely."""
    if not _LSM_LIST_RE.fullmatch(target_lsm) or "bpf" not in target_lsm.split(","):
        raise ValueError("Invalid LSM list")
    lines = text.splitlines(keepends=True)
    opt_indices = [
        i for i, ln in enumerate(lines)
        if ln.strip() and not ln.lstrip().startswith("#") and ln.split()[0] == "options"
    ]
    if not opt_indices:
        raise ValueError("BLS boot entry has no options line")
    lsm_hits = []
    for idx in opt_indices:
        raw_body = lines[idx].rstrip("\r\n").lstrip()
        rest = raw_body[len("options"):].lstrip(" \t")
        tokens = _tokenize_cmdline(rest)
        for ti, tok in enumerate(tokens):
            if _is_lsm_token(tok):
                lsm_hits.append((idx, ti, tok))
    if lsm_hits and "bpf" in _lsm_items(lsm_hits[-1][2]):
        return "ALREADY", text, {"action": "preexisting"}, lsm_hits[-1][2]
    if lsm_hits:
        idx, ti, old_tok = lsm_hits[-1]
        raw = lines[idx]
        eol = "\r\n" if raw.endswith("\r\n") else ("\n" if raw.endswith("\n") else "")
        raw_body = raw.rstrip("\r\n").lstrip()
        rest = raw_body[len("options"):].lstrip(" \t")
        tokens = _tokenize_cmdline(rest)
        new_tok = _append_bpf_to_lsm_token(old_tok, target_lsm)
        tokens[ti] = new_tok
        lines[idx] = "options " + " ".join(tokens) + (eol or "\n")
        state = {"action": "appended_bpf", "previous_token": old_tok, "new_token": new_tok}
        return "UPDATED", "".join(lines), state, new_tok
    idx = opt_indices[-1]
    raw = lines[idx]
    eol = "\r\n" if raw.endswith("\r\n") else ("\n" if raw.endswith("\n") else "")
    raw_body = raw.rstrip("\r\n").lstrip()
    rest = raw_body[len("options"):].lstrip(" \t")
    tokens = _tokenize_cmdline(rest)
    added_tok = f"lsm={target_lsm}"
    tokens.append(added_tok)
    lines[idx] = "options " + " ".join(tokens) + (eol or "\n")
    state = {"action": "added_token", "added_token": added_tok}
    return "UPDATED", "".join(lines), state, added_tok


def _revert_bls_entry_bpf_lsm(text, state):
    """Surgically revert ONLY HearthAV's BPF LSM edit in a BLS loader entry."""
    if not isinstance(state, dict) or state.get("action") in (None, "preexisting"):
        return False, text
    lines = text.splitlines(keepends=True)
    opt_indices = [
        i for i, ln in enumerate(lines)
        if ln.strip() and not ln.lstrip().startswith("#") and ln.split()[0] == "options"
    ]
    if not opt_indices:
        return False, text
    action = state.get("action")
    for idx in reversed(opt_indices):
        raw = lines[idx]
        eol = "\r\n" if raw.endswith("\r\n") else ("\n" if raw.endswith("\n") else "")
        raw_body = raw.rstrip("\r\n").lstrip()
        rest = raw_body[len("options"):].lstrip(" \t")
        tokens = _tokenize_cmdline(rest)
        if action == "added_token":
            added = state.get("added_token", "")
            if added and added in tokens:
                rev_i = len(tokens) - 1 - tokens[::-1].index(added)
                tokens.pop(rev_i)
                lines[idx] = "options " + " ".join(tokens) + (eol or "\n")
                return True, "".join(lines)
            lsm_idxs = [i for i, t in enumerate(tokens) if _is_lsm_token(t) and "bpf" in _lsm_items(t)]
            if lsm_idxs:
                ti = lsm_idxs[-1]
                restored = _remove_bpf_from_lsm_token(tokens[ti])
                if restored:
                    tokens[ti] = restored
                else:
                    tokens.pop(ti)
                lines[idx] = "options " + " ".join(tokens) + (eol or "\n")
                return True, "".join(lines)
        elif action == "appended_bpf":
            prev_tok = state.get("previous_token", "")
            new_tok = state.get("new_token", "")
            lsm_idxs = [i for i, t in enumerate(tokens) if _is_lsm_token(t) and "bpf" in _lsm_items(t)]
            if lsm_idxs:
                ti = lsm_idxs[-1]
                if tokens[ti] == new_tok and _is_lsm_token(prev_tok):
                    tokens[ti] = prev_tok
                else:
                    restored = _remove_bpf_from_lsm_token(tokens[ti])
                    if restored:
                        tokens[ti] = restored
                    else:
                        tokens.pop(ti)
                lines[idx] = "options " + " ".join(tokens) + (eol or "\n")
                return True, "".join(lines)
    return False, text


def wall_options():
    """Preview only. The privileged transaction checks the live kernel again."""
    uncertain = False
    try:
        lsms = Path("/sys/kernel/security/lsm").read_text(encoding="ascii").strip()
        if lsms and "bpf" not in lsms.split(","):
            return ("off",), ("HearthWall needs BPF LSM, which is inactive on this boot. "
                              "Choose Off for HearthWall. HearthGate can run separately.")
        uncertain = not lsms
    except (OSError, UnicodeError):
        uncertain = True
    try:
        if Path("/sys/fs/selinux/enforce").read_text(encoding="ascii").strip() == "1":
            return ("off", "shadow"), ("Linux manages the firewall while SELinux is enforcing. "
                                      "For HearthWall, choose Off or Observe only.")
    except FileNotFoundError:
        pass
    except (OSError, UnicodeError):
        uncertain = True
    return core.WALL_MODES, ("Administrator setup will check BPF LSM and firewall support."
                             if uncertain else None)

def _cleanup_user_bpf_autostart():
    """Safely remove user-owned post-reboot BPF LSM autostart trigger files."""
    uid = os.getuid()
    cfg_bases = [Path.home() / ".config"]
    xdg_cfg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    if xdg_cfg and Path(xdg_cfg).is_absolute():
        cfg_bases.append(Path(xdg_cfg))
    cache_bases = [Path.home() / ".cache"]
    xdg_cache = os.environ.get("XDG_CACHE_HOME", "").strip()
    if xdg_cache and Path(xdg_cache).is_absolute():
        cache_bases.append(Path(xdg_cache))
    targets = [
        *(base / "autostart/hearthav-activate-bpf-lsm.desktop" for base in cfg_bases),
        *(base / "hearthav-installer/activate-bpf-lsm.sh" for base in cache_bases),
    ]
    seen = set()
    for p in targets:
        key = str(p)
        if key in seen:
            continue
        seen.add(key)
        try:
            st = p.lstat()
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode) and st.st_uid == uid and st.st_nlink == 1:
            with suppress(OSError):
                p.unlink()

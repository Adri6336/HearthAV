# SPDX-License-Identifier: GPL-2.0-only
"""GRUB, kernel-cmdline BPF LSM configuration, HearthWall mode checks, and user autostart cleanup."""
from contextlib import suppress
import os
from pathlib import Path
import re
import stat

import setup_core as core

_GRUB_KEY_RE = re.compile(r"^([ \t]*)(GRUB_CMDLINE_LINUX(?:_DEFAULT)?)=(.*)$")
_LSM_LIST_RE = re.compile(r"^[a-z0-9_]+(,[a-z0-9_]+)*$")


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
        if not in_quote and ch in (" ", "\t"):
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
    """Parse unquoted lsm=..., value-quoted lsm=\"...\", or token-quoted \"lsm=...\" per lib/cmdline.c::next_arg()."""
    if tok.startswith('lsm="') and tok.endswith('"') and len(tok) >= 6:
        inner = tok[5:-1]
        if '"' in inner or "'" in inner:
            return None
        return "val_quote", [x for x in inner.split(",") if x]
    if tok.startswith('"lsm=') and tok.endswith('"') and len(tok) >= 6:
        inner = tok[5:-1]
        if '"' in inner or "'" in inner:
            return None
        return "full_quote", [x for x in inner.split(",") if x]
    if tok.startswith("lsm=") and '"' not in tok and "'" not in tok:
        return "plain", [x for x in tok[4:].split(",") if x]
    return None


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
    if any(ch in rhs for ch in ('"', "'", "$", "`", ";")) or rhs.rstrip().endswith("\\"):
        raise ValueError(f"Unsupported unquoted syntax in {key}")
    raw_val, hash_ch, comment = rhs.partition("#")
    val = raw_val.strip()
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


def _edit_grub_bpf_lsm(text, target_lsm):
    """Add bpf to /etc/default/grub cleanly, honoring last-assignment, quoting, and exact raw-byte preservation."""
    if not _LSM_LIST_RE.fullmatch(target_lsm) or "bpf" not in target_lsm.split(","):
        raise ValueError("Invalid LSM list")
    lines = text.splitlines(keepends=True)
    last_assign = {}
    for idx, line in enumerate(lines):
        if line.lstrip(" \t").startswith("#") or not line.strip():
            continue
        parsed = _parse_grub_assignment(line)
        if parsed is not None:
            last_assign[parsed[1]] = (idx, parsed)

    # Effective kernel order: GRUB_CMDLINE_LINUX followed by GRUB_CMDLINE_LINUX_DEFAULT.
    combined_lsm = []
    for k in ("GRUB_CMDLINE_LINUX", "GRUB_CMDLINE_LINUX_DEFAULT"):
        if k in last_assign:
            _, parsed = last_assign[k]
            spans = _tokenize_grub_spans(parsed[2], parsed[3])
            for ti, (tok, _s, _e) in enumerate(spans):
                if _is_lsm_token(tok):
                    combined_lsm.append((k, ti, tok))

    if combined_lsm and "bpf" in _lsm_items(combined_lsm[-1][2]):
        return "ALREADY", text, {"action": "preexisting"}, combined_lsm[-1][2]

    if combined_lsm:
        edit_key = combined_lsm[-1][0]
        idx, (indent, key, quote, val, suffix, eol) = last_assign[edit_key]
        spans = _tokenize_grub_spans(quote, val)
        lsm_spans = [(tok, s, e) for tok, s, e in spans if _is_lsm_token(tok)]
        old_tok, s, e = lsm_spans[-1]
        new_tok = _append_bpf_to_lsm_token(old_tok, target_lsm)
        new_val = val[:s] + _encode_grub_token(quote, new_tok) + val[e:]
        lines[idx] = f"{indent}{key}={quote}{new_val}{quote}{suffix}{eol or chr(10)}"
        state = {"action": "appended_bpf", "key": key, "previous_token": old_tok, "new_token": new_tok}
        return "UPDATED", "".join(lines), state, new_tok

    for preferred in ("GRUB_CMDLINE_LINUX_DEFAULT", "GRUB_CMDLINE_LINUX"):
        if preferred in last_assign:
            idx, (indent, key, quote, val, suffix, eol) = last_assign[preferred]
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
    last_idx = None
    last_parsed = None
    for idx, line in enumerate(lines):
        if line.lstrip(" \t").startswith("#") or not line.strip():
            continue
        parsed = _parse_grub_assignment(line)
        if parsed is not None and parsed[1] == target_key:
            last_idx, last_parsed = idx, parsed
    if last_idx is None:
        return False, text, None
    indent, key, quote, val, suffix, eol = last_parsed
    spans = _tokenize_grub_spans(quote, val)
    changed = False
    grubby_info = None
    new_val = val

    if action in ("added_token", "added_line"):
        added = state.get("added_token", "")
        exact_hits = [(tok, s, e) for tok, s, e in spans if added and tok == added]
        if exact_hits:
            _tok, s, e = exact_hits[-1]
            new_val = _remove_span(val, s, e)
            changed = True
            grubby_info = ("remove", added)
        else:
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
                changed = True
        if changed:
            if action == "added_line" and not new_val.strip() and not suffix.strip():
                lines.pop(last_idx)
            else:
                lines[last_idx] = f"{indent}{key}={quote}{new_val}{quote}{suffix}{eol or chr(10)}"
    elif action == "appended_bpf":
        prev_tok = state.get("previous_token", "")
        new_tok = state.get("new_token", "")
        lsm_hits = [(tok, s, e) for tok, s, e in spans if _is_lsm_token(tok) and "bpf" in _lsm_items(tok)]
        if lsm_hits:
            old_tok, s, e = lsm_hits[-1]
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
            lines[last_idx] = f"{indent}{key}={quote}{new_val}{quote}{suffix}{eol or chr(10)}"
            changed = True
    return changed, "".join(lines), grubby_info


def _edit_cmdline_bpf_lsm(text, target_lsm):
    """Add bpf to pure systemd-boot /etc/kernel/cmdline cleanly (quote-aware)."""
    if not _LSM_LIST_RE.fullmatch(target_lsm) or "bpf" not in target_lsm.split(","):
        raise ValueError("Invalid LSM list")
    tokens = _tokenize_cmdline(text.strip())
    lsm_idxs = [i for i, t in enumerate(tokens) if _is_lsm_token(t)]
    if lsm_idxs and "bpf" in _lsm_items(tokens[lsm_idxs[-1]]):
        return "ALREADY", text, {"action": "preexisting"}, tokens[lsm_idxs[-1]]
    if lsm_idxs:
        ti = lsm_idxs[-1]
        old_tok = tokens[ti]
        new_tok = _append_bpf_to_lsm_token(old_tok, target_lsm)
        tokens[ti] = new_tok
        state = {"action": "appended_bpf", "previous_token": old_tok, "new_token": new_tok}
        return "UPDATED", " ".join(tokens) + "\n", state, new_tok
    added_tok = f"lsm={target_lsm}"
    tokens.append(added_tok)
    state = {"action": "added_token", "added_token": added_tok}
    return "UPDATED", " ".join(tokens) + "\n", state, added_tok


def _revert_cmdline_bpf_lsm(text, state):
    """Surgically revert ONLY HearthAV's BPF LSM edit in /etc/kernel/cmdline."""
    if not isinstance(state, dict) or state.get("action") in (None, "preexisting"):
        return False, text
    tokens = _tokenize_cmdline(text.strip())
    action = state.get("action")
    changed = False
    if action == "added_token":
        added = state.get("added_token", "")
        if added and added in tokens:
            rev_i = len(tokens) - 1 - tokens[::-1].index(added)
            tokens.pop(rev_i)
            changed = True
        else:
            lsm_idxs = [i for i, t in enumerate(tokens) if _is_lsm_token(t) and "bpf" in _lsm_items(t)]
            if lsm_idxs:
                ti = lsm_idxs[-1]
                restored = _remove_bpf_from_lsm_token(tokens[ti])
                if restored:
                    tokens[ti] = restored
                else:
                    tokens.pop(ti)
                changed = True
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
            changed = True
    return changed, (" ".join(tokens) + "\n") if tokens else ""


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

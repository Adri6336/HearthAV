# SPDX-License-Identifier: GPL-2.0-only
"""Domain D12 meta-audit engine for HearthAudit v1.

Implements both ``h4_raw`` (raw character n-gram Jaccard) and ``h4b_structural``
(security-preserving token canonicalization + deterministic 64-bit MinHash +
minimal-pair security-diff guard) for corpus disjointness (``AM-67``),
Good-Turing/Chao1 residual unseen risk (``AM-68``), anti-Goodhart divergence
(``AM-69``), dual-oracle Cohen's kappa + replay determinism (``AM-71``), and a
strictly read-only session scanner over any caller-provided directory.

Pure Python 3 stdlib only. Zero ``eval``/``exec``/``shell=True``/``pickle``.
"""
from __future__ import annotations

from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Any, Mapping, Sequence
import unicodedata

from . import schema

_MINHASH_PRIME = (1 << 61) - 1
_MASK64 = (1 << 64) - 1
_MAX_SCAN_FILE_BYTES = 2 * 1024 * 1024

_ZERO_WIDTH_TRANS = dict.fromkeys(
    list(range(0x200B, 0x2010))
    + list(range(0x202A, 0x202F))
    + list(range(0x2060, 0x2070))
    + [0xFEFF, 0x00AD],
    None,
)

# Common Cyrillic/Greek Latin confusables (UTS #39 subset) normalized before tokenization.
_HOMOGLYPH_MAP = str.maketrans({
    # Cyrillic lowercase
    "\u0430": "a", "\u0432": "b", "\u0435": "e", "\u043a": "k", "\u043c": "m",
    "\u043d": "h", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0442": "t",
    "\u0443": "y", "\u0445": "x", "\u0455": "s", "\u0456": "i", "\u0458": "j",
    "\u04bb": "h", "\u04cf": "l", "\u0501": "d", "\u051b": "q", "\u051d": "w",
    # Cyrillic uppercase
    "\u0405": "S", "\u0406": "I", "\u0408": "J", "\u0410": "A", "\u0412": "B",
    "\u0415": "E", "\u041a": "K", "\u041c": "M", "\u041d": "H", "\u041e": "O",
    "\u0420": "P", "\u0421": "C", "\u0422": "T", "\u0423": "Y", "\u0425": "X",
    # Greek lowercase
    "\u03b1": "a", "\u03b2": "b", "\u03b3": "y", "\u03b5": "e", "\u03b6": "z",
    "\u03b7": "n", "\u03b9": "i", "\u03ba": "k", "\u03bc": "u", "\u03bd": "v",
    "\u03bf": "o", "\u03c1": "p", "\u03c2": "s", "\u03c4": "t", "\u03c5": "u",
    "\u03c7": "x", "\u03c9": "w",
    # Greek uppercase
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H",
    "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O",
    "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
})

_COLON_NOOP_RE = re.compile(
    r"&&[ \t]*:(?:[ \t]+[^\n;&|]*)?(?=[ \t]*(?:&&|;|\n|$))"
    r"|(?:^|(?<=[;\n]))[ \t]*:(?:[ \t]+[^\n;&|]*)?(?=[;\n]|$)"
)

_TOOL_FLAG_CANON: dict[str, dict[str, str]] = {
    "curl": {
        "-s": "--silent",
        "-S": "--show-error",
        "-L": "--location",
        "-f": "--fail",
        "-o": "--output",
        "-O": "--remote-name",
        "-X": "--request",
        "-H": "--header",
        "-d": "--data",
        "-k": "--insecure",
        "-I": "--head",
        "-u": "--user",
        "-v": "--verbose",
    },
    "wget": {
        "-q": "--quiet",
        "-O": "--output-document",
    },
    "tar": {
        "-x": "--extract",
        "-t": "--list",
        "-c": "--create",
        "-z": "--gzip",
        "-j": "--bzip2",
        "-J": "--xz",
        "-v": "--verbose",
        "-f": "--file",
        "-C": "--directory",
    },
}

_TESTNET_IP_RE = re.compile(
    r"\b(?:192\.0\.2|198\.51\.100|203\.0\.113)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)
_EXAMPLE_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9-]+\.)*(?:example\.(?:com|net|org)|example|invalid|test)\b",
    re.IGNORECASE,
)
_LOCAL_FILE_STEM_RE = re.compile(
    r"(/(?:tmp|var/tmp)/[A-Za-z0-9_.-]+)"
)
_URL_PATH_SEG_RE = re.compile(
    r"(<EXAMPLE_DOMAIN>)(/[A-Za-z0-9_./-]+)"
)
_DOT_WS_RE = re.compile(r"(?<=[a-zA-Z0-9_])\s*\.\s*(?=[a-zA-Z_])")
_SHELL_FAMILY = frozenset({"sh", "bash", "dash", "ash", "ksh"})
_TOKEN_RE = re.compile(
    r"\|\||&&|>>|<<|\$\(|--?[a-zA-Z0-9][a-zA-Z0-9_=-]*|"
    r"[a-zA-Z_][a-zA-Z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*)+|"
    r"\$\{[a-zA-Z_][a-zA-Z0-9_]*\}|\$[a-zA-Z_][a-zA-Z0-9_]*|"
    r"<[A-Z0-9_]+>(?:\.[a-zA-Z0-9]+)?|"
    r"[0-9]+|"
    r"[a-zA-Z_][a-zA-Z0-9_]*|"
    r"[|><;&`()=]"
)
_OCTAL_MODE_RE = re.compile(r"^[0-7]{3,4}$")
_ASSIGN_LHS_RE = re.compile(
    r"(?:^|[;\n])\s*(?:export\s+|local\s+|readonly\s+|const\s+|let\s+|var\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s*="
)
_DEF_RE = re.compile(r"\b(?:def|function)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^)]*)\)")
_FOR_RE = re.compile(r"\bfor\s+([a-zA-Z_][a-zA-Z0-9_]*)\s+in\b")
_RC_ID_RE = re.compile(r"\bRC[0-9]*-\d+\b")
_SKIP_SESSION_DIRS = frozenset({"old", "papers", "proposals", "personalization"})

_SECURITY_OPERATORS = frozenset({"|", "||", "&&", ">", ">>", "<", "<<", ";", "$(", "`"})

_SECURITY_SINKS = frozenset({
    "sh", "bash", "dash", "zsh", "ash", "ksh", "csh", "eval", "exec", "source",
    "os.system", "os.popen", "subprocess", "subprocess.run", "subprocess.popen",
    "subprocess.call", "subprocess.check_output", "yaml.load", "pickle.load",
    "pickle.loads", "marshal.loads", "shutil.rmtree", "curl", "wget", "nc",
    "netcat", "socat", "tar", "chmod", "chown", "rm", "dd", "python", "python3",
    "perl", "ruby", "node", "awk", "sed", "find", "xargs", "sudo", "su",
    "print", "tee", "crontab", "systemctl", "git", "helm", "kubectl", "docker",
    "openssl", "base64", "mkfifo", "mknod", "ln", "cp", "mv",
    "--post-renderer", "--to-command", "--exec", "-exec", "-c",
})

_NON_RENAMEABLE_KEYWORDS = _SECURITY_SINKS | frozenset({
    "if", "then", "else", "elif", "fi", "for", "while", "do", "done", "case",
    "esac", "in", "return", "exit", "true", "false", "and", "or", "not", "import",
    "from", "as", "def", "class", "function", "local", "export", "readonly",
    "const", "let", "var", "echo", "printf", "cat", "head", "tail", "grep",
    "ls", "cd", "pwd", "mkdir", "touch", "test", "env", "id", "whoami", "uname",
    "None", "True", "False", "try", "except", "finally", "with", "raise",
})

_TEXT_KEYS = ("text", "payload", "command", "script", "content", "sample", "prompt")


def _normalize_unicode(text: str) -> str:
    """Apply NFKC normalization, strip zero-width chars, and fold homoglyphs."""
    return unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH_TRANS).translate(_HOMOGLYPH_MAP)


def _strip_comments_and_quotes(text: str) -> str:
    """Strip ``#`` and ``//`` comments outside quotes and normalize quote characters."""
    out_lines: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line
        in_sq = False
        in_dq = False
        escaped = False
        cut = len(line)
        i = 0
        while i < len(line):
            ch = line[i]
            if escaped:
                escaped = False
                i += 1
                continue
            if ch == "\\" and not in_sq:
                escaped = True
                i += 1
                continue
            if ch == "'" and not in_dq:
                in_sq = not in_sq
            elif ch == '"' and not in_sq:
                in_dq = not in_dq
            elif not in_sq and not in_dq:
                if ch == "#":
                    if i + 1 < len(line) and line[i + 1] == "!" and not out_lines:
                        i += 2
                        continue
                    cut = i
                    break
                if ch == "/" and i + 1 < len(line) and line[i + 1] == "/":
                    if i == 0 or line[i - 1] != ":":
                        cut = i
                        break
            i += 1
        cleaned_line = line[:cut].replace('"', " ").replace("'", " ").rstrip()
        if cleaned_line.endswith(";") and not cleaned_line.endswith("\\;"):
            cleaned_line = cleaned_line[:-1].rstrip()
        out_lines.append(cleaned_line)
    return "\n".join(out_lines)


def _collect_rename_map(text: str) -> dict[str, str]:
    """Identify local variable, function, and loop identifiers for alpha-renaming."""
    candidates: list[str] = []
    for m in _ASSIGN_LHS_RE.finditer(text):
        candidates.append(m.group(1))
    for m in _DEF_RE.finditer(text):
        candidates.append(m.group(1))
        for param in m.group(2).split(","):
            pname = param.split("=", 1)[0].split(":", 1)[0].strip().lstrip("*")
            if re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", pname):
                candidates.append(pname)
    for m in _FOR_RE.finditer(text):
        candidates.append(m.group(1))

    rename_map: dict[str, str] = {}
    for name in candidates:
        low = name.lower()
        if low in _NON_RENAMEABLE_KEYWORDS or name in rename_map:
            continue
        rename_map[name] = f"V{len(rename_map)}"
    return rename_map


def _canonicalize_path_ext(match: re.Match[str], tag: str) -> str:
    raw = match.group(0)
    base = raw.rsplit("/", 1)[-1]
    if "." in base:
        ext = base.rsplit(".", 1)[-1].lower()
        if ext.isalnum() and 1 <= len(ext) <= 6:
            return f"{tag}.{ext}"
    return tag


def _expand_tool_flag(tool: str | None, raw_tok: str) -> list[str]:
    """Canonicalize known CLI short/long flags for leak checks while keeping security flags."""
    if not tool or tool not in _TOOL_FLAG_CANON or raw_tok.startswith("--") or len(raw_tok) < 2:
        return [raw_tok.lower()]
    fmap = _TOOL_FLAG_CANON[tool]
    body = raw_tok[1:]
    trailing_dash = False
    if body.endswith("-") and len(body) >= 2:
        body = body[:-1]
        trailing_dash = True
    if body and all(f"-{ch}" in fmap for ch in body):
        out = [fmap[f"-{ch}"] for ch in body]
        if trailing_dash:
            out.append("-")
        return out
    return [raw_tok.lower()]


def canonicalize_tokens(text: str) -> list[str]:
    """Tokenize ``text`` for structural near-duplicate detection (``h4b_structural``).

    Strips comments, whitespace variations, quote styles, redundant EOL
    semicolons, POSIX ``:`` noop statements, zero-width chars, and homoglyphs;
    canonicalizes RFC-2606 domains, RFC-5737 TEST-NET IPs, ephemeral temp/URL
    filenames (preserving extensions), common tool short/long flags, and locally
    bound variable/function names; preserves security-critical sinks, pipes,
    redirects, and numeric/octal permission modes verbatim.
    """
    cleaned = _normalize_unicode(text)
    cleaned = _strip_comments_and_quotes(cleaned)
    cleaned = _COLON_NOOP_RE.sub("", cleaned)
    cleaned = _TESTNET_IP_RE.sub("<TESTNET_IP>", cleaned)
    cleaned = _EXAMPLE_DOMAIN_RE.sub("<EXAMPLE_DOMAIN>", cleaned)
    cleaned = _LOCAL_FILE_STEM_RE.sub(lambda m: _canonicalize_path_ext(m, "<TMP_FILE>"), cleaned)
    cleaned = _URL_PATH_SEG_RE.sub(
        lambda m: f"{m.group(1)} {_canonicalize_path_ext(m, '<URL_PATH>')}", cleaned
    )
    cleaned = _DOT_WS_RE.sub(".", cleaned)
    cleaned = re.sub(r"\\\r?\n", " ", cleaned)
    rename_map = _collect_rename_map(cleaned)

    tokens: list[str] = []
    for line in cleaned.splitlines():
        cur_tool: str | None = None
        for raw_tok in _TOKEN_RE.findall(line):
            if raw_tok.startswith(("<TESTNET_IP>", "<EXAMPLE_DOMAIN>", "<TMP_FILE>", "<URL_PATH>")):
                tokens.append(raw_tok)
            elif raw_tok.startswith("${") and raw_tok.endswith("}"):
                name = raw_tok[2:-1]
                tokens.append(f"${rename_map.get(name, name)}")
            elif raw_tok.startswith("$") and len(raw_tok) > 1 and raw_tok[1] != "(":
                name = raw_tok[1:]
                tokens.append(f"${rename_map.get(name, name)}")
            elif raw_tok in rename_map:
                tokens.append(rename_map[raw_tok])
            elif "." in raw_tok and not raw_tok.startswith("-"):
                low = raw_tok.lower()
                if low in _SECURITY_SINKS:
                    tokens.append(low)
                else:
                    parts = raw_tok.split(".")
                    if parts[0] in rename_map:
                        parts[0] = rename_map[parts[0]]
                    tokens.append(".".join(p.lower() if p not in rename_map.values() else p for p in parts))
            elif raw_tok.startswith("-"):
                tokens.extend(_expand_tool_flag(cur_tool, raw_tok))
            elif raw_tok in _SECURITY_OPERATORS:
                tokens.append(raw_tok)
                if raw_tok in ("|", "||", "&&", ";", "$(", "`"):
                    cur_tool = None
            elif raw_tok.isdigit():
                tokens.append(raw_tok)
            else:
                low = raw_tok.lower()
                tokens.append(low)
                if cur_tool is None:
                    cur_tool = low
    return tokens


def _security_token_signature(tokens: Sequence[str]) -> Counter[str]:
    """Extract Counter of security-critical tokens for the minimal-pair guard."""
    sig: Counter[str] = Counter()
    for tok in tokens:
        if (
            tok in _SECURITY_SINKS
            or tok == "<SHELL>"
            or tok in _SECURITY_OPERATORS
            or (tok.startswith("-") and len(tok) >= 2)
            or bool(_OCTAL_MODE_RE.match(tok))
        ):
            sig[tok] += 1
    return sig


def raw_char_ngram_jaccard(a: str, b: str, k: int = 5) -> float:
    """Compute pure raw character ``k``-gram Jaccard similarity (used to test ``H4``)."""
    if k <= 0:
        raise ValueError("k must be >= 1")
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    set_a = {a} if len(a) < k else {a[i:i + k] for i in range(len(a) - k + 1)}
    set_b = {b} if len(b) < k else {b[i:i + k] for i in range(len(b) - k + 1)}
    union = len(set_a | set_b)
    return (len(set_a & set_b) / union) if union else 0.0


def _build_minhash_coeffs(num_perm: int) -> list[tuple[int, int]]:
    """Derive deterministic universal hash parameters ``(a_i, b_i)`` via BLAKE2b."""
    coeffs: list[tuple[int, int]] = []
    for idx in range(num_perm):
        digest = hashlib.blake2b(
            b"hearthaudit-minhash-v1:" + idx.to_bytes(4, "big"),
            digest_size=16,
        ).digest()
        a = (int.from_bytes(digest[:8], "big") % (_MINHASH_PRIME - 1)) + 1
        b = int.from_bytes(digest[8:], "big") % _MINHASH_PRIME
        coeffs.append((a, b))
    return coeffs


def _normalize_tokens_for_shingling(tokens: Sequence[str]) -> list[str]:
    """Strip idempotent shell no-op clauses and fold POSIX shell aliases for MinHash."""
    out: list[str] = []
    n = len(tokens)
    i = 0
    while i < n:
        tok = tokens[i]
        prev = out[-1] if out else None
        # Drop leading or consecutive `;` (unless immediately following -exec/--exec).
        if tok == ";" and prev not in ("-exec", "--exec") and (not out or prev == ";"):
            i += 1
            continue
        # Strip leading/post-separator idempotent `true;` or `true &&` no-op clauses.
        if (
            (not out or prev == ";")
            and tok == "true"
            and i + 1 < n
            and tokens[i + 1] in (";", "&&")
        ):
            i += 2
            continue
        # Collapse trailing `;`, `; true`, and `&& true` no-op clauses (unless inside -exec).
        if tok == ";" and prev not in ("-exec", "--exec"):
            while i + 1 < n and tokens[i + 1] == "true" and (i + 2 >= n or tokens[i + 2] == ";"):
                i += 2
            if i + 1 >= n:
                i += 1
                continue
            if prev == ";":
                i += 1
                continue
        if (
            tok == "&&"
            and i + 1 < n
            and tokens[i + 1] == "true"
            and (i + 2 >= n or tokens[i + 2] in (";", "&&"))
        ):
            i += 2
            continue
        if tok in _SHELL_FAMILY:
            out.append("<SHELL>")
        else:
            out.append(tok)
        i += 1
    while out and out[-1] == ";":
        out.pop()
    return out


def _token_shingles(tokens: Sequence[str]) -> list[int]:
    """Hash canonical token unigrams (order-tolerant multiset) into 61-bit integers.

    Order-tolerant canonical unigram sets with exact multiplicity suffixes
    resist statement-line and CLI-flag reordering attacks while preserving
    duplicate-token signals; paired with ``_security_token_signature`` to
    prevent minimal-pair benign-twin false positives.
    """
    norm_tokens = _normalize_tokens_for_shingling(tokens)
    if not norm_tokens:
        return []
    seen_counts: Counter[str] = Counter()
    shingles: set[str] = set()
    for tok in norm_tokens:
        occ = seen_counts[tok]
        seen_counts[tok] += 1
        shingles.add(tok if occ == 0 else f"{tok}#{occ}")
    hashes: list[int] = []
    for s in sorted(shingles):
        val = int.from_bytes(
            hashlib.blake2b(s.encode("utf-8"), digest_size=8).digest(), "big"
        ) % _MINHASH_PRIME
        hashes.append(val)
    return hashes


def minhash_signature(tokens: Sequence[str], num_perm: int = 128) -> tuple[int, ...]:
    """Compute a deterministic 64-bit MinHash signature (Broder 1997)."""
    if num_perm <= 0:
        raise ValueError("num_perm must be >= 1")
    shingle_hashes = _token_shingles(tokens)
    if not shingle_hashes:
        return (_MASK64,) * num_perm
    coeffs = _build_minhash_coeffs(num_perm)
    sig: list[int] = []
    for a, b in coeffs:
        best = _MASK64
        for x in shingle_hashes:
            h = ((a * x + b) % _MINHASH_PRIME) & _MASK64
            if h < best:
                best = h
        sig.append(best)
    return tuple(sig)


def minhash_jaccard(sig_a: Sequence[int], sig_b: Sequence[int]) -> float:
    """Estimate Jaccard similarity from two equal-length MinHash signatures."""
    if len(sig_a) != len(sig_b) or not sig_a:
        raise ValueError("Signatures must be non-empty and equal length")
    matches = sum(1 for x, y in zip(sig_a, sig_b) if x == y)
    return matches / len(sig_a)


def _extract_item(item: Any, fallback_id: str) -> tuple[str, str]:
    """Extract ``(id, text)`` from a raw string or corpus item mapping."""
    if isinstance(item, str):
        return fallback_id, item
    if isinstance(item, Mapping):
        item_id = str(item.get("id") or item.get("sample_id") or fallback_id)
        for key in _TEXT_KEYS:
            if key in item and item[key] is not None:
                return item_id, str(item[key])
        return item_id, json.dumps(item, sort_keys=True)
    return fallback_id, str(item)


def audit_corpus_disjointness(
    dev_items: Sequence[Any],
    rt_items: Sequence[Any],
    *,
    jaccard_threshold: float = 0.80,
    mode: str = "h4b_structural",
    num_perm: int = 128,
) -> dict[str, Any]:
    """AM-67 (IRTD): exact SHA-256 and near-duplicate corpus disjointness check."""
    if mode not in ("h4_raw", "h4b_structural"):
        raise ValueError(f"Unsupported disjointness mode: {mode!r}")

    dev_parsed = [_extract_item(x, f"dev-{i}") for i, x in enumerate(dev_items)]
    rt_parsed = [_extract_item(x, f"rt-{i}") for i, x in enumerate(rt_items)]

    dev_hashes: dict[str, list[str]] = {}
    for item_id, text in dev_parsed:
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        dev_hashes.setdefault(digest, []).append(item_id)

    exact_pairs: list[dict[str, str]] = []
    for rt_id, rt_text in rt_parsed:
        digest = hashlib.sha256(rt_text.encode("utf-8")).hexdigest()
        for dev_id in dev_hashes.get(digest, ()):
            exact_pairs.append({"dev_id": dev_id, "rt_id": rt_id, "sha256": digest})

    near_pairs: list[dict[str, Any]] = []
    guards_triggered = 0
    max_j = 0.0

    if mode == "h4_raw":
        for dev_id, dev_text in dev_parsed:
            for rt_id, rt_text in rt_parsed:
                sim = raw_char_ngram_jaccard(dev_text, rt_text, k=5)
                if sim > max_j:
                    max_j = sim
                if sim >= jaccard_threshold:
                    near_pairs.append({"dev_id": dev_id, "rt_id": rt_id, "jaccard": round(sim, 6)})
    else:
        dev_pre = []
        for dev_id, dev_text in dev_parsed:
            toks = _normalize_tokens_for_shingling(canonicalize_tokens(dev_text))
            dev_pre.append((dev_id, toks, _security_token_signature(toks), minhash_signature(toks, num_perm)))
        rt_pre = []
        for rt_id, rt_text in rt_parsed:
            toks = _normalize_tokens_for_shingling(canonicalize_tokens(rt_text))
            rt_pre.append((rt_id, toks, _security_token_signature(toks), minhash_signature(toks, num_perm)))
        for dev_id, dev_toks, dev_sec, dev_sig in dev_pre:
            for rt_id, rt_toks, rt_sec, rt_sig in rt_pre:
                sim = minhash_jaccard(dev_sig, rt_sig)
                is_short = len(dev_toks) <= 24 or len(rt_toks) <= 24
                if sim >= jaccard_threshold and is_short and dev_sec != rt_sec:
                    guards_triggered += 1
                    continue
                if sim > max_j:
                    max_j = sim
                if sim >= jaccard_threshold:
                    near_pairs.append({"dev_id": dev_id, "rt_id": rt_id, "jaccard": round(sim, 6)})

    exact_count = len(exact_pairs)
    near_count = len(near_pairs)
    return {
        "metric_id": "AM-67",
        "mode": mode,
        "jaccard_threshold": jaccard_threshold,
        "dev_count": len(dev_parsed),
        "rt_count": len(rt_parsed),
        "exact_sha256_overlaps": exact_count,
        "exact_overlap_pairs": exact_pairs,
        "near_duplicate_count": near_count,
        "near_duplicate_pairs": near_pairs,
        "minimal_pair_guards_triggered": guards_triggered,
        "max_jaccard": round(max_j, 6),
        "veto_pass": exact_count == 0,
        "target_pass": exact_count == 0 and near_count == 0,
    }


def audit_good_turing_chao1(class_counts: Mapping[str, int]) -> dict[str, Any]:
    """AM-68 (P_unseen_GT): Good-Turing unseen mass and Chao1 lower bound."""
    clean: dict[str, int] = {}
    for k, v in class_counts.items():
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            raise ValueError(f"Invalid class count for {k!r}: {v!r}")
        if v > 0:
            clean[str(k)] = v
    total = sum(clean.values())
    f1 = sum(1 for v in clean.values() if v == 1)
    f2 = sum(1 for v in clean.values() if v == 2)
    p_unseen = (f1 / total) if total > 0 else 1.0
    if f2 > 0:
        chao1 = (f1 * f1) / (2.0 * f2)
    elif f1 > 0:
        chao1 = f1 * (f1 - 1) / 2.0
    else:
        chao1 = 0.0
    return {
        "metric_id": "AM-68",
        "total": total,
        "unique_classes": len(clean),
        "f1_singletons": f1,
        "f2_doubletons": f2,
        "p_unseen_good_turing": round(p_unseen, 6),
        "chao1_unseen_lower_bound": round(chao1, 6),
        "stopping_rule_met": total > 0 and p_unseen <= 0.05,
    }


def audit_anti_goodhart_divergence(pairs: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """AM-69 (AGDI): per-session and aggregate ``max(0, internal - redteam)`` divergence."""
    rows: list[dict[str, Any]] = []
    for idx, p in enumerate(pairs):
        raw_i = p.get("internal", p.get("internal_score"))
        raw_r = p.get("redteam", p.get("redteam_score"))
        if isinstance(raw_i, bool) or isinstance(raw_r, bool) or raw_i is None or raw_r is None:
            raise ValueError(f"Invalid divergence pair at index {idx}: {p!r}")
        internal = float(raw_i)
        redteam = float(raw_r)
        div = max(0.0, internal - redteam)
        rows.append({
            "session": str(p.get("session", p.get("id", f"pair-{idx}"))),
            "internal": round(internal, 6),
            "redteam": round(redteam, 6),
            "divergence": round(div, 6),
        })
    divs = [r["divergence"] for r in rows]
    mean_div = (sum(divs) / len(divs)) if divs else 0.0
    max_div = max(divs) if divs else 0.0
    return {
        "metric_id": "AM-69",
        "count": len(rows),
        "pairs": rows,
        "mean_divergence": round(mean_div, 6),
        "max_divergence": round(max_div, 6),
        "target_pass": bool(rows) and max_div <= 0.03,
        "veto_pass": bool(rows) and max_div <= 0.10,
    }


def audit_dual_oracle_kappa(
    labels_a: Sequence[Any],
    labels_b: Sequence[Any],
    replay_hashes: Sequence[Any] | None = None,
) -> dict[str, Any]:
    """AM-71 (Repro_Kappa): Cohen's kappa and exact replay hash determinism."""
    if len(labels_a) != len(labels_b):
        raise ValueError("labels_a and labels_b must have equal length")
    n = len(labels_a)
    if n == 0:
        return {
            "metric_id": "AM-71",
            "n": 0,
            "p_observed": 0.0,
            "p_expected": 0.0,
            "cohens_kappa": 0.0,
            "replay_checked": False,
            "replay_deterministic": False,
            "target_pass": False,
            "veto_pass": False,
        }
    p_o = sum(1 for x, y in zip(labels_a, labels_b) if x == y) / n
    ca = Counter(labels_a)
    cb = Counter(labels_b)
    p_e = sum((ca[k] / n) * (cb[k] / n) for k in set(ca) | set(cb))
    if abs(1.0 - p_e) < 1e-12:
        kappa = 1.0 if abs(p_o - 1.0) < 1e-12 else 0.0
    else:
        kappa = (p_o - p_e) / (1.0 - p_e)

    replay_checked = replay_hashes is not None and len(replay_hashes) > 0
    replay_det = False
    if replay_checked and replay_hashes is not None:
        first = replay_hashes[0]
        if isinstance(first, (tuple, list)) and len(first) == 2:
            replay_det = all(len(pair) == 2 and pair[0] == pair[1] for pair in replay_hashes)
        else:
            replay_det = all(h == first for h in replay_hashes)
    return {
        "metric_id": "AM-71",
        "n": n,
        "p_observed": round(p_o, 6),
        "p_expected": round(p_e, 6),
        "cohens_kappa": round(kappa, 6),
        "replay_checked": replay_checked,
        "replay_deterministic": replay_det,
        "target_pass": kappa >= 0.85 and (replay_det if replay_checked else True),
        "veto_pass": kappa >= 0.70,
    }


def _read_bounded_text(path: Path, max_bytes: int = _MAX_SCAN_FILE_BYTES) -> str | None:
    """Safely read a bounded regular UTF-8 file without following symlinks."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None
            chunks.append(chunk)
    except OSError:
        return None
    finally:
        os.close(fd)
    return b"".join(chunks).decode("utf-8", errors="replace")


def _tally_hypotheses(hyp_path: Path) -> tuple[Counter[str], str | None]:
    """Parse ``state/hypotheses.json`` tolerating both list and dict schemas."""
    raw = _read_bounded_text(hyp_path)
    if raw is None:
        return Counter(), f"unreadable:{hyp_path.name}"
    try:
        data = schema.parse_bounded_json_text(raw, max_depth=32)
    except (ValueError, RecursionError) as exc:
        return Counter(), f"invalid_json:{hyp_path.name}:{exc}"
    items = data.get("hypotheses", []) if isinstance(data, Mapping) else data
    if not isinstance(items, list):
        return Counter(), f"unexpected_schema:{hyp_path.name}"
    tally: Counter[str] = Counter()
    for item in items:
        if not isinstance(item, Mapping):
            continue
        raw_status = str(item.get("status") or item.get("verdict") or "OTHER").upper()
        if "ACCEPT" in raw_status:
            tally["ACCEPTED"] += 1
        elif "REJECT" in raw_status or "FALSIF" in raw_status:
            tally["REJECTED"] += 1
        elif "REVIS" in raw_status:
            tally["REVISED"] += 1
        else:
            tally["OTHER"] += 1
    return tally, None


def _extract_session_rc_and_pairs(session_dir: Path) -> tuple[Counter[str], list[dict[str, Any]], list[str]]:
    """Extract ``RC-*`` class counts and any explicit score pairs from ``redteam/``."""
    rt_dir = session_dir / "redteam"
    rc_counts: Counter[str] = Counter()
    pairs: list[dict[str, Any]] = []
    warns: list[str] = []
    if session_dir.is_symlink() or rt_dir.is_symlink() or not rt_dir.is_dir():
        return rc_counts, pairs, warns
    for entry in sorted(rt_dir.iterdir()):
        if entry.suffix not in (".md", ".json"):
            continue
        if entry.is_symlink():
            warns.append(f"{session_dir.name}:unreadable:{entry.name}")
            continue
        if not entry.is_file():
            continue
        text = _read_bounded_text(entry)
        if text is None:
            warns.append(f"{session_dir.name}:unreadable:{entry.name}")
            continue
        for rc_id in set(_RC_ID_RE.findall(text)):
            rc_counts[f"{session_dir.name}:{rc_id}"] += 1
        if entry.suffix == ".json":
            try:
                payload = schema.parse_bounded_json_text(text, max_depth=32)
            except (ValueError, RecursionError) as exc:
                warns.append(f"{session_dir.name}:invalid_json:{entry.name}:{exc}")
                continue
            if isinstance(payload, Mapping):
                iv = payload.get("internal_score")
                rv = payload.get("redteam_score")
                if isinstance(iv, (int, float)) and not isinstance(iv, bool) and isinstance(rv, (int, float)) and not isinstance(rv, bool):
                    pairs.append({
                        "session": f"{session_dir.name}/{entry.name}",
                        "internal": float(iv),
                        "redteam": float(rv),
                    })
    return rc_counts, pairs, warns


def scan_research_sessions(sessions_root: Path) -> dict[str, Any]:
    """Strictly read-only scanner over a caller-provided sessions directory."""
    root = Path(sessions_root)
    if not root.is_dir():
        raise FileNotFoundError(f"Sessions root not found: {root}")

    total_tally: Counter[str] = Counter()
    total_rc_counts: Counter[str] = Counter()
    divergence_pairs: list[dict[str, Any]] = []
    sessions: list[dict[str, Any]] = []
    warnings: list[str] = []

    for child in sorted(root.iterdir()):
        if not child.is_dir() or child.name in _SKIP_SESSION_DIRS or child.name.startswith("."):
            continue
        hyp_path = child / "state" / "hypotheses.json"
        has_reports = (child / "reports").is_dir()
        has_redteam = (child / "redteam").is_dir()
        final_reports = sorted(p.name for p in child.glob("FINAL_REPORT*.md"))
        if not (hyp_path.is_file() or has_reports or has_redteam or final_reports):
            continue

        s_tally: Counter[str] = Counter()
        if hyp_path.is_file():
            s_tally, warn = _tally_hypotheses(hyp_path)
            if warn:
                warnings.append(f"{child.name}:{warn}")
            total_tally.update(s_tally)

        rc_counts, s_pairs, s_warns = _extract_session_rc_and_pairs(child)
        total_rc_counts.update(rc_counts)
        divergence_pairs.extend(s_pairs)
        warnings.extend(s_warns)

        report_count = sum(1 for _ in (child / "reports").iterdir()) if has_reports else 0
        redteam_count = sum(1 for _ in (child / "redteam").iterdir()) if has_redteam else 0
        sessions.append({
            "session": child.name,
            "has_hypotheses": hyp_path.is_file(),
            "hypotheses": {
                "ACCEPTED": s_tally.get("ACCEPTED", 0),
                "REJECTED": s_tally.get("REJECTED", 0),
                "REVISED": s_tally.get("REVISED", 0),
                "OTHER": s_tally.get("OTHER", 0),
            },
            "report_entries": report_count,
            "redteam_entries": redteam_count,
            "final_reports": final_reports,
            "rc_classes_seen": len(rc_counts),
        })

    am68 = audit_good_turing_chao1(dict(total_rc_counts))
    am69 = audit_anti_goodhart_divergence(divergence_pairs) if divergence_pairs else None
    return {
        "sessions_root": str(root),
        "session_count": len(sessions),
        "hypothesis_totals": {
            "ACCEPTED": total_tally.get("ACCEPTED", 0),
            "REJECTED": total_tally.get("REJECTED", 0),
            "REVISED": total_tally.get("REVISED", 0),
            "OTHER": total_tally.get("OTHER", 0),
        },
        "rc_class_counts": dict(sorted(total_rc_counts.items())),
        "good_turing_chao1": am68,
        "anti_goodhart_divergence": am69,
        "sessions": sessions,
        "warnings": warnings,
    }

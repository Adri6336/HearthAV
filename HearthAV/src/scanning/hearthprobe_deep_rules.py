# SPDX-License-Identifier: GPL-2.0-only
"""HearthProbe Deep v1 — Pure Information-Theory, ML-Audit & Safety Rules.

Layer-1 leaf module (stdlib + optional `hearthprobe_explain.sanitize_display_text`).
Zero GTK, zero disk I/O, zero subprocesses, zero reverse imports into `hearthprobe`,
`scanner`, or `hearth_mesh*`. All untrusted payload inspection is strictly static and
bounded (anti-DoS caps on loops, stacks, memos, and byte windows).

Provides:
  - `FORBIDDEN_REASSURANCE_PHRASES`: phrases banned from user-facing reports.
  - `sanitize_display_text()`: O(n) NFKC + combining-mark-capped anti-injection sanitizer.
  - `analyze_block_info_theory()`: Renyi spectrum, Miller-Madow lag-1 MI, NCD,
    Mantovani byte-stuffing/nibble-packing, b64-cipher, and Aghakhani-safe opacity logic.
  - `detect_repeating_xor()`: dual-gated Friedman IoC + strict plaintext verification.
  - `classify_file_nature()`: 3-window LangSec grammar + JS-divergence Chameleon classifier.
  - `audit_pickle_bytes()`, `audit_pytorch_zip()`, `audit_safetensors_bytes()`,
    `audit_gguf_bytes()`: zero-execution AI/ML artifact auditors.
  - `compute_subjective_opinion()`: Subjective Logic (b, d, u, a), dissonance, strictly
    monotone risk score, and Anytime-Valid e-value bridge (Plane::Static compatible).
  - `render_plain_english_report()`: deterministic 6-question plain-English realizer.
"""

from __future__ import annotations

import hashlib
import io
import json
import math
import pickletools
import re
import statistics
import struct
import unicodedata
import zipfile
import zlib
from collections import Counter
from typing import Any

try:
    from hearthprobe_explain import sanitize_display_text as _hp_sanitize_display_text
except Exception:
    _hp_sanitize_display_text = None  # type: ignore[assignment]

# ---------------------------------------------------------------------------
# Constants & Safety Caps
# ---------------------------------------------------------------------------
PER_PLANE_LOG_CAP: float = 2.15
SAFETENSORS_MAX_HEADER_BYTES: int = 100 * 1024 * 1024
PICKLE_MAX_OPS: int = 50_000
PICKLE_MAX_STACK: int = 4_096
PICKLE_MAX_MEMO: int = 4_096
PICKLE_MAX_MARK_DEPTH: int = 4_096
PYTORCH_MAX_MEMBERS: int = 4_096
PYTORCH_MAX_PKL_BYTES: int = 8 * 1024 * 1024
GGUF_MAX_KV: int = 4_096
GGUF_MAX_STR_BYTES: int = 1024 * 1024
GGUF_MAX_ARRAY_LEN: int = 524_288
MAX_COMBINING_MARKS_PER_BASE: int = 2

FORBIDDEN_REASSURANCE_PHRASES: tuple[str, ...] = (
    # HearthProbe Deep anti-reassurance phrases
    "guaranteed safe",
    "100% safe",
    "no risk",
    "completely clean",
    "zero risk",
    "totally safe",
    "proven benign",
    "cannot be malicious",
    "nothing to worry",
    "definitely safe",
    "is clean",
    "no threats possible",
    # Parity with HearthShell FORBIDDEN_REASSURANCE_PHRASES
    "appears safe",
    "safe to run",
    "safe to paste",
    "harmless",
    "completely safe",
    "benign command",
    "all security checks passed",
    "verified safe",
    "official hearthav verified updater",
)

NATURE_FAMILIES: tuple[str, ...] = (
    "elf_bin",
    "shared_lib",
    "script",
    "config_text",
    "archive_comp",
    "media_font",
    "ml_artifact",
)

_REF_RANDOM_16K: bytes = hashlib.shake_256(b"hearthprobe-deep-ncd-ref-v1").digest(16384)
_REF_RANDOM_16K_CLEN: int = len(zlib.compress(_REF_RANDOM_16K, level=6))

# Linear-time regexes for fallback sanitization & combining-mark capping
_COMBINING_RUN_RE = re.compile(r"[\u0300-\u036f\u1ab0-\u1aff\u1dc0-\u1dff\u20d0-\u20ff\ufe20-\ufe2f]{3,}")
_ANSI_FALLBACK_RE = re.compile(
    r"(?:\x1b[\]PX^_]|[\x90\x98\x9d\x9e\x9f])[^\x07\x1b\x9c]{0,4096}(?:\x07|\x1b\\|\x9c)"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?"
    r"|(?:\x1b[\]PX^_]|[\x90\x98\x9d\x9e\x9f])[\x20-\x7e]*"
    r"|\x1b[ -/]*[@-Z\\-_~]"
)
_BIDI_INVIS_RE = re.compile(
    r"[\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)
_LINEBREAK_RE = re.compile(r"[\r\n\t\u2028\u2029]+")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_MULTI_SPACE_RE = re.compile(r" {2,}")
_AMP_UNESCAPED_RE = re.compile(r"&(?!(?:amp|lt|gt);)")

_SAFE_PICKLE_EXACT: frozenset[str] = frozenset({
    "torch._utils._rebuild_tensor", "torch._utils._rebuild_tensor_v2",
    "torch._utils._rebuild_tensor_v3", "torch._utils._rebuild_device_tensor_from_numpy",
    "torch._utils._rebuild_parameter", "torch._utils._rebuild_parameter_with_state",
    "torch._utils._rebuild_qtensor", "torch._utils._rebuild_sparse_tensor",
    "torch._utils._rebuild_sparse_csr_tensor", "torch._utils._rebuild_nested_tensor",
    "torch._utils._rebuild_from_type_v2",
    "torch.FloatStorage", "torch.LongStorage", "torch.ByteStorage",
    "torch.HalfStorage", "torch.BFloat16Storage", "torch.IntStorage",
    "collections.OrderedDict",
    "builtins.set", "builtins.frozenset", "builtins.slice", "builtins.complex",
    "builtins.bytes", "builtins.bytearray", "builtins.range",
    "numpy.core.multiarray._reconstruct", "numpy._core.multiarray._reconstruct",
    "numpy.ndarray", "numpy.dtype",
    "_codecs.encode",
})


def _is_safe_pickle_qualname(qual: str) -> bool:
    """Exact strict safe-global allowlist for Pickle/PyTorch ML serialization."""
    return qual.replace(" ", ".") in _SAFE_PICKLE_EXACT


_DANGEROUS_PICKLE_MODULES: frozenset[str] = frozenset({
    "os", "posix", "nt", "subprocess", "builtins", "__builtin__", "importlib",
    "socket", "pty", "shutil", "ctypes", "urllib", "requests", "commands",
    "popen2", "sys", "signal", "code", "runpy", "webbrowser", "http",
    "timeit", "pydoc", "pdb", "asyncio", "logging",
})
_DANGEROUS_PICKLE_ATTRS: frozenset[str] = frozenset({
    "system", "popen", "exec", "eval", "compile", "__import__", "execv", "execl",
    "execve", "execvp", "Popen", "call", "run", "check_output", "check_call",
    "setattr", "getattr", "delattr", "import_module", "urlopen", "urlretrieve",
    "register_forward_hook", "register_backward_hook", "register_full_backward_hook",
    "register_forward_pre_hook", "register_module_forward_hook",
    "timeit", "pipepager", "locate", "runeval", "dictConfig", "load",
    "create_subprocess_shell",
})
_SLEEPY_PICKLE_TOKENS: frozenset[str] = frozenset({
    "setattr", "getattr", "delattr", "attrgetter", "methodcaller", "import_module",
    "__globals__", "__builtins__", "__subclasses__", "__setstate__",
    "__reduce__", "__reduce_ex__", "__getattr__", "__getattribute__",
    "__setitem__", "__setattr__", "__dict__", "__del__", "__delattr__", "__init_subclass__",
    "register_forward_hook", "register_backward_hook", "register_full_backward_hook",
    "register_forward_pre_hook",
})
_SAFE_SAFETENSORS_DTYPES: frozenset[str] = frozenset({
    "BOOL", "U8", "I8", "I16", "U16", "F16", "BF16", "I32", "U32", "F32", "F64",
    "I64", "U64", "F8_E4M3", "F8_E5M2", "F8_E8M0", "C64",
})
_JINJA_SSTI_RE = re.compile(
    r"(?:__class__|__mro__|__subclasses__|__globals__|__builtins__|__init__|__import__|"
    r"(?:cycler|lipsum|namespace|joiner)(?:\.__init__|\.__globals__|\s*\|\s*attr)|"
    r"os\.popen|os\.system|subprocess|dict\s*\|\s*list|"
    r"\beval\s*\(|\bexec\s*\(|\bimport\b|\battr\s*\(|\|\s*(?:attr|map|select)\b|"
    r"request\.application|config\.items)",
    re.IGNORECASE,
)
_JINJA_GADGET_IN_TMPL_RE = re.compile(r"\b(?:cycler|lipsum|namespace|joiner)\b", re.IGNORECASE)
_JINJA_CONCAT_SPLIT_RE = re.compile(r"(['\"])\s*[~+]\s*\1")
_JINJA_PIPE_WS_RE = re.compile(r"[ \t]*\|[ \t]*")
_JINJA_SPLIT_FRAGMENTS: tuple[str, ...] = (
    "__cl", "ass__", "__sub", "__glob", "__imp", "__built",
    "ssalc", "lave", "cexe", "tropmi",
    "class", "mro", "globals", "builtins", "subclasses",
)
_JINJA_OBF_OPS: tuple[str, ...] = ("~", "+", "|format", "|join", "|replace", "[::-1]", "dict|list")
_HEX_ESC_RE = re.compile(r"\\x([0-9a-fA-F]{2})")
_UNI_ESC_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
_UNI8_ESC_RE = re.compile(r"\\U([0-9a-fA-F]{8})")
_OCT_ESC_RE = re.compile(r"\\([0-7]{1,3})")
_PKL_IDENT_RE = re.compile(rb"^[A-Za-z_][A-Za-z0-9_.]{0,127}$")
_VALID_PKL_OPS: frozenset[int] = frozenset(
    b"().012BCFGILMNPRSTUVXabcdefghijlopqrstu]}"
    + bytes(range(0x80, 0x99))
)
_POST_GLOBAL_OPS: frozenset[int] = frozenset(
    b"().02BCFGILNPSTUVXchjpqrs]}"
    + bytes((0x82, 0x83, 0x84, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E, 0x8F, 0x94, 0x95))
)
_POST_MARK_OPS: frozenset[int] = frozenset(
    b"()BCFGILNPSTUVXcdghjlt]}"
    + bytes((0x82, 0x83, 0x84, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E, 0x8F, 0x91))
)
_POST_CONT_OPS: frozenset[int] = frozenset(b"qrp(suae.\x94")
_POST_STR_OPS: frozenset[int] = frozenset(b"SVUXTpqrQ.\x8c\x8d\x93\x94")
_POST_PERSID_OPS: frozenset[int] = frozenset(b"().02NRabdelqrstu]}\x94")
_POST_EXT_OPS: frozenset[int] = frozenset(b".()Rqpr" + bytes((0x81, 0x85, 0x86, 0x87, 0x92, 0x94)))
_PERSID_BODY_RE = re.compile(rb"^[A-Za-z0-9_.:/=-]{1,64}$")
_PKL_CONFIRMED_PREFIXES = (
    "ml.pickle.unsafe_callable_exec", "pickle.build_setstate_tamper", "pickle.persid",
)
_CAMO_SINK_RE = re.compile(rb"(?:ctypes|memfd_create|mprotect|dlopen|Function\(|(?<![A-Za-z0-9_])(?:exec|eval)(?![A-Za-z0-9_]))")
_JSON_KEY_RE = re.compile(r'^\s*"[^"]+"\s*:', re.MULTILINE)
_CFG_LINE_RE = re.compile(r'^\s*(?:\[[^\]]+\]|"[^"]+"\s*:|[a-z0-9_.-]+\s*[:=]\s*[^=]|#{1,6}\s+\S|[-*+]\s+\S)')
GGUF_MAX_STR_ARRAY_ELEMS: int = 4_096
GGUF_MAX_STR_ARRAY_BYTES: int = 4 * 1024 * 1024

# Extension -> canonical nature family (only used to detect Chameleon disagreement)
_EXT_TO_NATURE: dict[str, str] = {
    ".elf": "elf_bin", ".bin": "elf_bin", ".out": "elf_bin",
    ".so": "shared_lib",
    ".py": "script", ".sh": "script", ".bash": "script", ".pl": "script",
    ".rb": "script", ".ps1": "script", ".js": "script",
    ".conf": "config_text", ".cfg": "config_text", ".ini": "config_text",
    ".yaml": "config_text", ".yml": "config_text", ".toml": "config_text",
    ".json": "config_text", ".xml": "config_text", ".txt": "config_text",
    ".csv": "config_text", ".tsv": "config_text", ".md": "config_text",
    ".gz": "archive_comp", ".xz": "archive_comp", ".bz2": "archive_comp",
    ".zip": "archive_comp", ".zst": "archive_comp", ".tar": "archive_comp",
    ".whl": "archive_comp", ".rar": "archive_comp", ".7z": "archive_comp",
    ".png": "media_font", ".jpg": "media_font", ".jpeg": "media_font",
    ".gif": "media_font", ".pdf": "media_font", ".ttf": "media_font",
    ".otf": "media_font", ".woff": "media_font", ".woff2": "media_font",
    ".pkl": "ml_artifact", ".pickle": "ml_artifact", ".pt": "ml_artifact",
    ".pth": "ml_artifact", ".safetensors": "ml_artifact", ".gguf": "ml_artifact",
}


# ---------------------------------------------------------------------------
# 1. Anti-Spoofing Display Sanitizer (O(n) ReDoS-safe)
# ---------------------------------------------------------------------------
def _collapse_combining_marks(text: str) -> str:
    """Cap consecutive Unicode combining marks in linear O(n) time."""
    if not text:
        return ""
    # Fast C-level strip of long Latin combining runs (handles 256 KiB bombs in ~1 ms)
    if len(text) > 1024 and _COMBINING_RUN_RE.search(text):
        text = _COMBINING_RUN_RE.sub(lambda m: m.group(0)[:MAX_COMBINING_MARKS_PER_BASE], text)
    if len(text) > 16384:
        text = text[:16384]
    if text.isascii():
        return text
    out: list[str] = []
    comb_run = 0
    for ch in text:
        if unicodedata.category(ch).startswith("M"):
            comb_run += 1
            if comb_run <= MAX_COMBINING_MARKS_PER_BASE:
                out.append(ch)
        else:
            comb_run = 0
            out.append(ch)
    return "".join(out)


def _fallback_sanitize(text: str, max_len: int) -> str:
    text = _ANSI_FALLBACK_RE.sub("", text)
    text = text.replace("\x1b", "")
    text = _BIDI_INVIS_RE.sub(lambda m: f"[U+{ord(m.group(0)):04X}]", text)
    text = _LINEBREAK_RE.sub(" ", text)
    text = _CTRL_RE.sub("", text)
    if "&" in text:
        text = _AMP_UNESCAPED_RE.sub("&amp;", text)
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    text = _MULTI_SPACE_RE.sub(" ", text).strip()
    if max_len > 0 and len(text) > max_len:
        return (text[: max_len - 3].rstrip() + "...") if max_len > 3 else text[:max_len]
    return text


def sanitize_display_text(value: Any, *, max_len: int = 4096) -> str:
    """Linear-time anti-injection sanitizer wrapping `hearthprobe_explain`."""
    if value is None:
        return ""
    raw = str(value)
    # Remove NUL and long combining-mark runs before NFKC to prevent ReDoS/DoS
    if "\x00" in raw:
        raw = raw.replace("\x00", "")
    capped = _collapse_combining_marks(raw)
    if not capped.isascii():
        # Strip ANSI/BiDi/Tag before NFKC so invisible tags cannot normalize oddly
        norm = unicodedata.normalize("NFKC", capped)
    else:
        norm = capped
    limit = max(1, int(max_len)) if max_len is not None else 4096
    if _hp_sanitize_display_text is not None:
        out = _hp_sanitize_display_text(norm, max_len=limit)
    else:
        out = _fallback_sanitize(norm, limit)
    # Guarantee strict length bound even after entity escaping
    if len(out) > limit:
        out = (out[: limit - 3].rstrip() + "...") if limit > 3 else out[:limit]
    return out


# ---------------------------------------------------------------------------
# 2. Higher-Order Information Theory & Dual-Gated Blind XOR Recovery
# ---------------------------------------------------------------------------
def _shannon_stats(buf: bytes) -> tuple[float, float, float, float, float, int, int]:
    """Return (H0, H1, H2, H_inf, chi2, dominant_byte, dominant_count) in one pass."""
    n = len(buf)
    if n == 0:
        return 0.0, 0.0, 0.0, 0.0, 999999.0, 0, 0
    counts = Counter(buf)
    log2 = math.log2
    h0 = log2(len(counts))
    s_plogp = 0.0
    s_p2 = 0.0
    dom_b = 0
    dom_c = 0
    exp = n / 256.0
    chi2 = (256 - len(counts)) * exp
    for b, c in counts.items():
        p = c / n
        s_plogp += p * log2(p)
        s_p2 += p * p
        if c > dom_c:
            dom_c = c
            dom_b = b
        d = c - exp
        chi2 += (d * d) / exp
    h1 = -s_plogp
    h2 = -log2(max(1e-18, s_p2))
    h_inf = -log2(max(1e-18, dom_c / n))
    return h0, h1, h2, h_inf, chi2, dom_b, dom_c


def _miller_madow_lag1_mi(buf: bytes) -> float:
    """Miller-Madow bias-corrected lag-1 bigram mutual information in bits."""
    n = len(buf)
    if n < 4:
        return 0.0
    sample = buf if n <= 16384 else buf[:16384]
    sn = len(sample)
    m = sn - 1
    log2 = math.log2
    uni_x = Counter(sample[:-1])
    uni_y = Counter(sample[1:])
    bi = Counter((sample[i] << 8) | sample[i + 1] for i in range(m))

    hx = -sum((c / m) * log2(c / m) for c in uni_x.values())
    hy = -sum((c / m) * log2(c / m) for c in uni_y.values())
    hxy = -sum((c / m) * log2(c / m) for c in bi.values())

    # Miller-Madow finite-sample correction for H(X) + H(Y) - H(X,Y)
    corr = ((len(uni_x) - 1) + (len(uni_y) - 1) - (len(bi) - 1)) / (2.0 * m * math.log(2.0))
    return max(0.0, (hx + hy - hxy) + corr)


def _friedman_ioc_profile(buf: bytes, max_lag: int = 64) -> tuple[int, float, float, list[tuple[int, float]]]:
    """Compute lag-k coincidence rates for k in [2..max_lag] without cribs."""
    n = min(len(buf), 8192)
    if n < 16:
        return 1, 0.0, 0.0, []
    s = buf[:n]
    upper = min(max_lag, max(2, n // 4))
    ics: list[tuple[int, float]] = []
    for k in range(2, upper + 1):
        m = n - k
        eq = sum(1 for a, b in zip(s[:m], s[k:]) if a == b)
        ics.append((k, eq / m))
    if not ics:
        return 1, 0.0, 0.0, []
    # Use the 25th-percentile lag coincidence (floored at random 1/256) so key_len=2
    # (where ~50% of all lags 2..64 are even harmonics) cannot inflate the noise floor.
    vals = sorted(v for _, v in ics)
    q25 = vals[len(vals) // 4]
    noise_floor = max(1.0 / 256.0, q25)
    best_k, best_v = max(ics, key=lambda x: x[1])
    return best_k, best_v, noise_floor, ics


# Precomputed English + source-code single-byte frequency weights for blind XOR recovery
_XOR_BYTE_WEIGHTS: tuple[float, ...] = tuple(
    (
        13.0 if b == 32 else                    # space
        6.5 if b == 10 else                     # newline
        3.5 if b == 9 else                      # tab
        2.0 if b == 13 else                     # CR
        9.0 if b in b"etaoin" else
        6.5 if b in b"shrdlcumw" else
        4.5 if b in b"fgypbvkjxqz" else
        3.2 if 65 <= b <= 90 else               # uppercase ASCII
        2.2 if 48 <= b <= 57 else               # digits
        3.6 if b in b"_./-=:()'\",;{}" else     # common code punctuation
        1.2 if 33 <= b <= 126 else              # other printable ASCII
        -12.0 if b < 32 or b == 127 else        # control chars (strongly penalized)
        -18.0                                   # non-ASCII high bytes
    )
    for b in range(256)
)


def _score_xor_column(col_bytes: bytes) -> int:
    """Pick the single XOR key byte maximizing English/code plaintext likelihood."""
    n = len(col_bytes)
    if n == 0:
        return 0
    weights = _XOR_BYTE_WEIGHTS
    counts = Counter(col_bytes)
    best_k = 0
    best_s = -1e18
    for cand in range(256):
        sc = 0.0
        for b, c in counts.items():
            sc += c * weights[b ^ cand]
        if sc > best_s:
            best_s = sc
            best_k = cand
    return best_k


_VALID_ELF_MACHINES: frozenset[int] = frozenset({3, 8, 20, 21, 40, 62, 183, 243})


def _is_valid_binary_magic(dec: bytes) -> bool:
    """Validate structural header fields for binary magic recovered via XOR."""
    n = len(dec)
    if n >= 24 and dec[:4] == b"\x7fELF":
        ei_class, ei_data, ei_ver = dec[4], dec[5], dec[6]
        if ei_class not in (1, 2) or ei_data not in (1, 2) or ei_ver != 1:
            return False
        endian = "<" if ei_data == 1 else ">"
        e_type, e_machine = struct.unpack_from(f"{endian}HH", dec, 16)
        return e_type in (1, 2, 3, 4) and e_machine in _VALID_ELF_MACHINES
    if n >= 30 and dec[:4] == b"PK\x03\x04":
        ver_needed = struct.unpack_from("<H", dec, 4)[0]
        comp_method = struct.unpack_from("<H", dec, 8)[0]
        return 10 <= ver_needed <= 63 and comp_method in (0, 8, 12, 14, 93)
    if n >= 8 and dec[:4] == b"\x00asm":
        return dec[4:8] == b"\x01\x00\x00\x00"
    return False


def _is_structured_readable_text(sample: bytes) -> tuple[bool, float, float]:
    """Return True for clearly unencrypted text (JSON, CSV, logs, prose, source code).

    Must NOT skip XOR-obfuscated ASCII text that leaves NUL bytes (case-flip keys)
    or turns normal prose/code punctuation into gibberish (`raw_coh < 4.8`).
    """
    n = len(sample)
    if n == 0:
        return True, 0.0, 0.0
    nul_count = sample.count(0)
    printable = 0
    ctrl_bad = 0
    alnum_sp = 0
    for b in sample:
        if 32 <= b <= 126 or b in (9, 10, 13):
            printable += 1
        elif b < 32 or b == 127:
            ctrl_bad += 1
        if b == 32 or (97 <= b <= 122) or (65 <= b <= 90) or (48 <= b <= 57):
            alnum_sp += 1
    pr = printable / n
    as_r = alnum_sp / n
    if nul_count / n >= 0.005 or ctrl_bad / n >= 0.01 or pr < 0.92:
        return False, pr, as_r

    # Valid JSON or structured JSON-like key/value text (already readable, high punctuation)
    text = sample.decode("ascii", errors="ignore")
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")) and (b'":' in sample or b'": ' in sample):
        return True, pr, as_r
    # Structured CSV/TSV rows (consistent delimiter count across sampled lines)
    lines = [ln for ln in text.splitlines() if ln.strip()][:12]
    if len(lines) >= 3:
        for delim in (",", "\t", ";"):
            counts = [ln.count(delim) for ln in lines]
            if counts[0] >= 2 and all(c == counts[0] for c in counts[1:min(len(counts), 8)]):
                # Require normal CSV cell chars (reject XOR gibberish with control/backtick/tilde noise)
                if sum(1 for ch in text if ch in "`~^\\") <= max(1, n // 200):
                    return True, pr, as_r
    # High-coherence readable English/code text (e.g. logs/prose with zero NULs/controls)
    if pr >= 0.96 and _text_coherence_score(sample) >= 4.8:
        return True, pr, as_r
    return False, pr, as_r


def _text_coherence_score(buf: bytes) -> float:
    """Average English/code byte weight used to verify strict XOR improvement."""
    if not buf:
        return -1e9
    weights = _XOR_BYTE_WEIGHTS
    return sum(weights[b] for b in buf) / len(buf)


def _recover_binary_xor_key(sample: bytes, verify_slice: bytes, candidates: list[int], max_key_len: int) -> tuple[int, bytes, bytes] | None:
    """Recover repeating-key XOR key for binary ELF/ZIP/WASM payloads via dominant pad bytes and cribs."""
    for kl in candidates[:24]:
        if kl < 2 or kl > max_key_len or len(sample) < kl * 3:
            continue
        modes = [Counter(sample[col::kl]).most_common(1)[0][0] for col in range(kl)]
        # Cover zero-padded (0x00), x86 NOP-sled (0x90), and INT3-padded (0xcc) binary sections.
        cands: list[bytes] = [bytes(m ^ pad for m in modes) for pad in (0x00, 0x90, 0xCC)]
        if kl <= 32 and len(sample) >= 24:
            for pad in (0x00, 0x90):
                elf_crib = bytearray(m ^ pad for m in modes)
                for idx, target in enumerate(b"\x7fELF"):
                    elf_crib[idx % kl] = sample[idx] ^ target
                cands.append(bytes(elf_crib))
        seen: set[bytes] = set()
        for key in cands:
            if not any(key) or key in seen:
                continue
            seen.add(key)
            dec = bytes(b ^ key[i % kl] for i, b in enumerate(verify_slice))
            if _is_valid_binary_magic(dec):
                return kl, key, dec
    return None


def _verify_xor_plaintext(dec: bytes) -> tuple[bool, float, float, bool]:
    """Strict Gate-2 verification against x86-64 .text and structured-text false positives."""
    if len(dec) < 8:
        return False, 0.0, 0.0, False
    magic_ok = _is_valid_binary_magic(dec) or dec.startswith(b"#!")
    n = len(dec)
    nul_count = dec.count(0)
    printable = 0
    ctrl_bad = 0
    alnum_sp = 0
    letters = 0
    vowels = 0
    seps = 0
    for b in dec:
        if 32 <= b <= 126 or b in (9, 10, 13):
            printable += 1
        elif b < 32 or b == 127:
            ctrl_bad += 1
        if b == 32 or (97 <= b <= 122) or (65 <= b <= 90) or (48 <= b <= 57):
            alnum_sp += 1
        if (97 <= b <= 122) or (65 <= b <= 90):
            letters += 1
            if b in (65, 69, 73, 79, 85, 97, 101, 105, 111, 117):
                vowels += 1
        if b in (32, 9, 10, 13, 40, 41, 46, 47, 58, 59, 61, 95, 44):
            seps += 1
    pr = printable / n
    as_ratio = alnum_sp / n
    letter_ratio = letters / n
    vowel_share = vowels / max(1, letters)
    sep_ratio = seps / n
    distinct = len(set(dec))
    _, h1, _, _, _, _, _ = _shannon_stats(dec)

    if magic_ok:
        return True, pr, as_ratio, dec[:4] != b"#!"
    text_ok = (
        pr >= 0.92
        and nul_count / n < 0.005
        and ctrl_bad / n < 0.01
        and as_ratio >= 0.68
        and letter_ratio >= 0.35
        and 0.14 <= vowel_share <= 0.65
        and sep_ratio >= 0.08
        and distinct >= 10
        and h1 >= 3.0
    )
    return text_ok, pr, as_ratio, False


def detect_repeating_xor(data: bytes, *, max_key_len: int = 64) -> dict[str, Any]:
    """Dual-gated Friedman IoC blind repeating-key XOR key recovery.

    Gate 1: peak coincidence ratio >= 3.0 (over 25th-percentile lag baseline).
    Gate 2: per-column recovered plaintext must pass strict ASCII/code coherence
            checks (strictly better than raw input) OR match a validated binary
            magic header (`\\x7fELF`, `PK\\x03\\x04`, `\\x00asm`, `#!`).
    """
    n = len(data)
    if n < 128:
        return {"detected": False, "key_len": 0, "key": b"", "ioc_ratio": 0.0, "printable_ratio": 0.0}
    sample = data[: min(n, 8192)]
    raw_head = sample[: min(len(sample), 2048)]
    # Readable JSON/CSV/logs/source code (low NUL & control ratio) are never XOR ciphertext.
    raw_readable, raw_pr, raw_as = _is_structured_readable_text(raw_head)
    raw_ok, _, _, _ = _verify_xor_plaintext(raw_head)
    if raw_readable or raw_ok:
        return {
            "detected": False, "key_len": 0, "key": b"",
            "ioc_ratio": 0.0, "printable_ratio": round(raw_pr, 4),
            "alnum_space_ratio": round(raw_as, 4),
        }
    best_k, best_ic, med_ic, ics = _friedman_ioc_profile(sample, max_lag=max_key_len)
    ioc_ratio = best_ic / max(1e-6, med_ic)
    if ioc_ratio < 3.0:
        return {
            "detected": False, "key_len": 0, "key": b"",
            "ioc_ratio": round(ioc_ratio, 4), "printable_ratio": 0.0,
        }

    # Build harmonic-folded candidate key lengths (smallest plausible period first)
    thresh = med_ic + 0.55 * (best_ic - med_ic)
    candidates: list[int] = [k for k, v in ics if v >= thresh and (v / max(1e-6, med_ic)) >= 2.2]
    for d in range(2, best_k):
        if best_k % d == 0 and d not in candidates:
            candidates.append(d)
    if best_k not in candidates:
        candidates.append(best_k)
    candidates = sorted(set(candidates))

    verify_slice = raw_head
    raw_coh = _text_coherence_score(verify_slice)
    raw_nuls = verify_slice.count(0)
    for kl in candidates[:24]:
        if kl < 2 or kl > max_key_len or len(sample) < kl * 3:
            continue
        key = bytes(_score_xor_column(sample[col::kl]) for col in range(kl))
        if not any(key):
            continue
        dec = bytes(b ^ key[i % kl] for i, b in enumerate(verify_slice))
        ok, pr, as_r, magic_ok = _verify_xor_plaintext(dec)
        if not ok:
            continue
        if not magic_ok:
            # Require strict coherence & printability/NUL improvement over raw input
            if _text_coherence_score(dec) <= raw_coh + 0.75:
                continue
            if raw_pr >= 0.92 and dec.count(0) >= raw_nuls and as_r < raw_as + 0.08:
                continue
        return {
            "detected": True,
            "key_len": kl,
            "key": key,
            "key_hex": key.hex(),
            "ioc_ratio": round(ioc_ratio, 4),
            "printable_ratio": round(pr, 4),
            "alnum_space_ratio": round(as_r, 4),
            "magic_match": magic_ok,
            "preview": dec[:120].decode("ascii", errors="replace"),
        }

    # Strong periodic signal failed ASCII scoring — try binary ELF/ZIP/WASM key recovery
    if ioc_ratio >= 10.0:
        bin_hit = _recover_binary_xor_key(sample, verify_slice, candidates, max_key_len)
        if bin_hit is not None:
            kl, key, dec = bin_hit
            return {
                "detected": True,
                "key_len": kl,
                "key": key,
                "key_hex": key.hex(),
                "ioc_ratio": round(ioc_ratio, 4),
                "printable_ratio": 0.0,
                "alnum_space_ratio": 0.0,
                "magic_match": True,
                "preview": dec[:32].hex(),
            }

    return {
        "detected": False, "key_len": 0, "key": b"",
        "ioc_ratio": round(ioc_ratio, 4), "printable_ratio": 0.0,
    }


def analyze_block_info_theory(data: bytes) -> dict[str, Any]:
    """Multi-metric info-theoretic analysis with Aghakhani-safe opacity reporting."""
    n = len(data)
    if n == 0:
        return {
            "h0": 0.0, "h1": 0.0, "h2": 0.0, "h_inf": 0.0, "renyi_spread": 0.0,
            "chi2": 999999.0, "mi_lag1_mm": 0.0, "comp_ratio": 0.0, "ncd": 1.0,
            "h_even": 0.0, "h_odd": 0.0, "h_nz": 0.0, "ioc_ratio": 0.0,
            "low_entropy_packed": False, "b64_cipher": False, "xor_detected": False,
            "is_opaque": False, "packed_or_opaque": False, "suspicious": False,
            "detected": False, "label": "empty region", "findings": [],
        }

    h0, h1, h2, h_inf, chi2, dom_b, dom_c = _shannon_stats(data)
    mi_mm = _miller_madow_lag1_mi(data)
    sample_c = data if n <= 16384 else data[:16384]
    c_len = len(zlib.compress(sample_c, level=6))
    comp_ratio = c_len / max(1, len(sample_c))
    cab_len = len(zlib.compress(sample_c + _REF_RANDOM_16K[: len(sample_c)], level=6))
    c_ref = _REF_RANDOM_16K_CLEN if len(sample_c) == 16384 else len(zlib.compress(_REF_RANDOM_16K[: len(sample_c)], level=6))
    ncd = (cab_len - min(c_len, c_ref)) / max(1, max(c_len, c_ref))

    h_even = _shannon_stats(data[0::2])[1] if n >= 16 else 0.0
    h_odd = _shannon_stats(data[1::2])[1] if n >= 16 else 0.0
    nz = bytes(b for b in data if b != 0)
    h_nz = _shannon_stats(nz)[1] if len(nz) >= 256 else 0.0
    zero_ratio = 1.0 - (len(nz) / n)

    # Generalized filler-byte stuffing check (covers 0x00, 0x20, or any single filler byte)
    dom_ratio = dom_c / n
    h_non_dom = 0.0
    if dom_ratio > 0.35 and (n - dom_c) >= 256:
        non_dom = bytes(b for b in data if b != dom_b)
        h_non_dom = _shannon_stats(non_dom)[1]

    b64_head = data[: min(n, 2048)]
    b64_ratio = sum(
        1 for b in b64_head
        if (65 <= b <= 90) or (97 <= b <= 122) or (48 <= b <= 57) or b in (43, 47, 61, 10, 13)
    ) / max(1, len(b64_head))

    xor_res = detect_repeating_xor(data)
    xor_detected = bool(xor_res["detected"])
    ioc_ratio = float(xor_res["ioc_ratio"])

    substream_stuffed = (
        (h_even > 7.2 and h_odd < 1.5)
        or (h_odd > 7.2 and h_even < 1.5)
        or (zero_ratio > 0.35 and h_nz > 7.2)
        or (dom_ratio > 0.35 and h_non_dom > 7.2)
    )
    nibble_packed = (
        3.6 <= h0 <= 4.35
        and h1 > 3.75
        and comp_ratio > 0.50
        and abs(mi_mm) < 0.18
    )
    b64_cipher = (
        b64_ratio >= 0.98
        and 5.75 <= h1 <= 6.25
        and comp_ratio >= 0.72
        and mi_mm < 0.35
    )
    low_entropy_packed = bool(substream_stuffed or nibble_packed)

    findings: list[str] = []
    if substream_stuffed:
        findings.append("info.mantovani_byte_stuffed")
    if nibble_packed:
        findings.append("info.nibble_packed")
    if b64_cipher:
        findings.append("info.base64_ciphertext")
    if xor_detected:
        findings.append(f"crypto.repeating_xor_keylen:{xor_res['key_len']}")

    detected = bool(low_entropy_packed or b64_cipher or xor_detected)
    # Aghakhani-safe rule: uniform compressed/encrypted data is OPAQUE, never claimed malware
    is_opaque = bool(h1 >= 7.6 and comp_ratio >= 0.94 and not detected)
    if is_opaque:
        label = "opaque compressed or encrypted region"
    elif xor_detected:
        label = "repeating-key masked content"
    elif substream_stuffed:
        label = "byte-stuffed low-entropy packed region"
    elif nibble_packed:
        label = "nibble-encoded packed region"
    elif b64_cipher:
        label = "base64-encoded opaque ciphertext"
    else:
        label = "normal structured or text region"

    return {
        "h0": round(h0, 4),
        "h1": round(h1, 4),
        "h2": round(h2, 4),
        "h_inf": round(h_inf, 4),
        "renyi_spread": round(h1 - h_inf, 4),
        "chi2": round(chi2, 2),
        "mi_lag1_mm": round(mi_mm, 4),
        "comp_ratio": round(comp_ratio, 4),
        "ncd": round(ncd, 4),
        "h_even": round(h_even, 4),
        "h_odd": round(h_odd, 4),
        "h_nz": round(h_nz, 4),
        "ioc_ratio": round(ioc_ratio, 4),
        "low_entropy_packed": low_entropy_packed,
        "b64_cipher": b64_cipher,
        "xor_detected": xor_detected,
        "is_opaque": is_opaque,
        "packed_or_opaque": bool(detected or is_opaque),
        "suspicious": detected,
        "detected": detected,
        "label": label,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# 3. 3-Window LangSec + JS-Divergence Chameleon File-Nature Classifier
# ---------------------------------------------------------------------------
def _byte_profile(buf: bytes) -> list[float]:
    sample = buf[:8192]
    n = len(sample)
    if n == 0:
        return [1.0 / 256.0] * 256
    cnt = Counter(sample)
    alpha = 0.25
    denom = n + 256.0 * alpha
    return [(cnt.get(i, 0) + alpha) / denom for i in range(256)]


def _js_divergence(p: list[float], q: list[float]) -> float:
    log = math.log
    acc = 0.0
    for pi, qi in zip(p, q):
        mi = 0.5 * (pi + qi)
        acc += 0.5 * pi * log(pi / mi) + 0.5 * qi * log(qi / mi)
    return acc / log(2.0)


def _build_nature_centroids() -> dict[str, list[float]]:
    """Precomputed lightweight smoothed 256-bin byte prototypes per nature family."""
    def make_dist(weights: dict[int, float], default: float = 0.05) -> list[float]:
        arr = [default] * 256
        for b, w in weights.items():
            arr[b] = w
        s = sum(arr)
        return [x / s for x in arr]

    # x86-64 ELF code prototype (REX.W 0x48, MOV 0x89/0x8b, NOP/0f/1f, CALL e8, RET c3, NUL)
    x86_w: dict[int, float] = {
        0x00: 14.0, 0x48: 9.0, 0x89: 5.5, 0x8b: 4.5, 0x83: 3.0, 0x85: 2.0,
        0x0f: 3.0, 0x1f: 2.8, 0x20: 2.5, 0x55: 2.0, 0x5d: 1.5, 0xc3: 2.5,
        0xe8: 2.5, 0x90: 2.5, 0x41: 3.0, 0x74: 1.5, 0x75: 1.5, 0xe5: 2.0,
        0xec: 2.0, 0xc4: 2.0, 0xc0: 2.0, 0x7d: 1.5, 0xf8: 1.5, 0x45: 1.5,
        0x8d: 1.5, 0x3d: 1.5, 0x05: 1.5, 0x44: 1.2, 0x80: 1.5, 0x66: 1.0,
        0x2e: 1.0, 0x84: 1.0, 0x53: 1.2, 0x54: 1.2, 0x56: 1.2, 0x57: 1.2,
    }
    so_w = dict(x86_w)
    for ch in b".dynsym_initlibso":
        so_w[ch] = so_w.get(ch, 0.2) + 0.6

    # Printable script & config distributions
    scr_w: dict[int, float] = {b: 1.0 for b in range(32, 127)}
    for ch in b" \n\tdefimporntucsal():[]{}'\"_,=.":
        scr_w[ch] = scr_w.get(ch, 1.0) + 3.5
    cfg_w: dict[int, float] = {b: 0.9 for b in range(32, 127)}
    for ch in b" \n=:[].\"0123456789-_abcdefghijklmnopqrstuvwxyz":
        cfg_w[ch] = cfg_w.get(ch, 0.9) + 2.8

    uniform = [1.0 / 256.0] * 256
    ml_w: dict[int, float] = {b: 1.0 for b in range(256)}
    for ch in (0x00, 0x3f, 0x47, 0x8c, 0x94, 0x99, 0x7b, 0x7d, 0x22, 0x3a):
        ml_w[ch] = 2.8

    return {
        "elf_bin": make_dist(x86_w, 0.12),
        "shared_lib": make_dist(so_w, 0.12),
        "script": make_dist(scr_w, 0.005),
        "config_text": make_dist(cfg_w, 0.005),
        "archive_comp": uniform,
        # Media/font relies primarily on structural framing (IEND/FFD9/%%EOF/tables)
        "media_font": make_dist({0x00: 1.4, 0xFF: 1.3}, 1.0),
        "ml_artifact": make_dist(ml_w, 0.95),
    }


_NATURE_CENTROIDS: dict[str, list[float]] = _build_nature_centroids()


def _magic_nature(head: bytes, combined: bytes, low_name: str, file_size: int = 0) -> str | None:
    if head.startswith(b"\x7fELF") and len(head) >= 18:
        e_type = struct.unpack_from("<H", head, 16)[0]
        if e_type == 3 and (".so" in low_name or b".dynsym" in combined or b".so." in combined):
            return "shared_lib"
        return "elf_bin"
    if _is_gguf_header(head, known_gguf=False):
        return "ml_artifact"
    if len(head) >= 12 and head[8:9] == b"{":
        hdr_len = struct.unpack_from("<Q", head, 0)[0]
        if 2 <= hdr_len <= SAFETENSORS_MAX_HEADER_BYTES and (b"data_offsets" in head or b"__metadata__" in head):
            return "ml_artifact"
    if head[:2] in (b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05") and len(head) >= 4:
        return "ml_artifact"
    if head.startswith(b"PK\x03\x04") and b"data.pkl" in combined:
        return "ml_artifact"
    if head.startswith(b"#!"):
        return "script"
    if head.startswith((b"\x1f\x8b", b"BZh", b"\xfd7zXZ", b"PK\x03\x04", b"\x28\xb5\x2f\xfd", b"Rar!", b"7z\xbc\xaf")):
        return "archive_comp"
    if len(head) >= 263 and head[257:262] == b"ustar":
        return "archive_comp"
    if len(head) >= 28 and head[:4] in (b"\xde\x12\x04\x95", b"\x95\x04\x12\xde"):
        _end = "little" if head[:4] == b"\xde\x12\x04\x95" else "big"
        if int.from_bytes(head[4:8], _end) <= 1:
            _n = int.from_bytes(head[8:12], _end)
            _oo = int.from_bytes(head[12:16], _end)
            _to = int.from_bytes(head[16:20], _end)
            _eff_sz = file_size if file_size > 0 else len(combined)
            if (
                _oo >= 28
                and _to >= 28
                and _n <= 1_000_000
                and _oo + _n * 8 <= _eff_sz
                and _to + _n * 8 <= _eff_sz
            ):
                return "config_text"
    if head.startswith((b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"%PDF", b"OTTO", b"wOFF", b"wOF2", b"\x00\x01\x00\x00")):
        return "media_font"
    return None


def _file_ext_nature(filename: str) -> str | None:
    low = filename.lower()
    if ".so." in low or low.endswith(".so"):
        return "shared_lib"
    dot = low.rfind(".")
    if dot == -1:
        return None
    return _EXT_TO_NATURE.get(low[dot:])


def _combine_windows(head: bytes, mid: bytes, tail: bytes) -> bytes:
    parts = [p for p in (head[:4096], mid[:4096], tail[-4096:]) if p]
    if not parts:
        return b""
    # Avoid duplicating identical slices on small files
    seen: list[bytes] = []
    for p in parts:
        if not seen or p != seen[-1]:
            seen.append(p)
    return b"".join(seen)


_CODE_SYNTAX_TOKENS = (
    "def ", "function ", "import ", "#include", "=>", ";", "elif ", "except ",
    "lambda ", "subprocess", "socket.", "$(", "const ", "print(", "echo ", "curl ", "wget ",
)


def _score_text_nature(txt_low: str, scores: dict[str, float]) -> None:
    is_json_doc = txt_low.lstrip().startswith(("{", "[")) and bool(_JSON_KEY_RE.search(txt_low[:4096]))
    code_kw = sum(1 for tok in _CODE_SYNTAX_TOKENS if tok in txt_low) + (0 if is_json_doc else int("{" in txt_low))
    lines = [ln for ln in txt_low.splitlines()[:64] if ln.strip()]
    cfg_lines = sum(1 for ln in lines if _CFG_LINE_RE.match(ln))
    if len(lines) >= 3 and any(
        (c0 := lines[0].count(d)) >= 2 and all(ln.count(d) == c0 for ln in lines[1:min(len(lines), 8)])
        for d in (",", "\t")
    ):
        cfg_lines += 6
    scores["script"] += 0.35 + 0.08 * min(code_kw, 8)
    scores["config_text"] += 0.35 + 0.06 * min(cfg_lines, 10)
    if code_kw >= 3 and code_kw * 1.4 >= cfg_lines:
        scores["script"] += 0.25
    elif cfg_lines >= 3 and code_kw <= 1:
        scores["config_text"] += 0.30


def _trim_utf8_bounds(w: bytes, is_first: bool, is_last: bool) -> bytes:
    s, e = 0, len(w)
    while not is_first and s < min(3, e) and (w[s] & 0xC0) == 0x80: s += 1
    for back in range(1, 4 if (not is_last and e - s > 3) else 1):
        b = w[e - back]
        if b < 0x80: break
        if (b & 0xC0) != 0x80:
            return w[s : e - back] if back < (2 if b < 0xE0 else (3 if b < 0xF0 else 4)) else w[s:e]
    return w[s:e]


def _decode_utf_window(w: bytes, is_first: bool, is_last: bool, bom16: bytes | None) -> str | None:
    enc = ("utf-16" if is_first else ("utf-16-le" if bom16 == b"\xff\xfe" else "utf-16-be")) if bom16 else "utf-8"
    chunk = w[: len(w) - (len(w) % 2)] if bom16 else _trim_utf8_bounds(w, is_first, is_last)
    try:
        txt = chunk.decode(enc, errors="strict")
    except UnicodeDecodeError:
        return None
    bad_ctrl = sum(1 for c in txt if ord(c) < 32 and c not in "\t\n\r\x0b\x0c")
    return None if ("\x00" in txt or bad_ctrl > max(1, len(txt) // 50)) else txt.lower()


def _decode_multilingual_text(head: bytes, mid: bytes, tail: bytes) -> str | None:
    """Strictly decode all non-empty windows as UTF-8 or UTF-16 BOM text."""
    wins = [w for w in (head[:4096], mid[:4096], tail[-4096:]) if w]
    bom16 = wins[0][:2] if wins and wins[0][:2] in (b"\xff\xfe", b"\xfe\xff") else None
    out = [_decode_utf_window(w, i == 0, i == len(wins) - 1, bom16) for i, w in enumerate(wins)]
    return "\n".join(p for p in out if p is not None) if out and all(p is not None for p in out) else None


def _score_stripped_nature(combined: bytes, head: bytes, tail: bytes, mid: bytes = b"") -> dict[str, float]:
    """Combine structural grammar markers + 256-bin JS-divergence across 3 windows."""
    prof = _byte_profile(combined)
    scores: dict[str, float] = {fam: 1.0 - _js_divergence(prof, _NATURE_CENTROIDS[fam]) for fam in NATURE_FAMILIES}
    n = max(1, len(combined))
    ascii_ratio = sum(1 for b in combined if 32 <= b <= 126 or b in (9, 10, 13)) / n
    zero_ratio, h1 = combined.count(0) / n, _shannon_stats(combined)[1]
    txt_low = combined.decode("latin-1", errors="ignore").lower()
    x86_hits = sum(combined.count(m) for m in (b"\x48\x89", b"\x48\x8b", b"\x48\x83", b"\x0f\x1f", b"\x48\x85\xc0", b"\x55\x48\x89\xe5", b"\x5d\xc3"))
    if x86_hits >= 3 and ascii_ratio < 0.75:
        scores["elf_bin"] += 0.55
        scores["shared_lib"] += 0.50
        scores["shared_lib" if (b".dynsym" in combined or b".so." in combined or b"_init" in combined) else "elf_bin"] += 0.25
    ml_markers = sum(1 for tok in (b"tokenizer.chat_template", b"general.name", b"general.architecture", b"data_offsets", b"__metadata__", b'"dtype"', b'"shape"', b"add_generation_prompt", b"data.pkl") if tok in combined)
    pkl_tail_ok = tail.endswith(b".") and (b"\x94" in combined or b"\x8c" in combined or b"G" in combined)
    pkl_double_hits = combined.count(b"G\x3f") + combined.count(b"G\x40") + combined.count(b"G\x00")
    if ml_markers >= 1: scores["ml_artifact"] += 0.75 + 0.15 * ml_markers
    elif pkl_tail_ok and (pkl_double_hits >= 3 or (combined.count(b"\x94") >= 5 and ascii_ratio < 0.55)): scores["ml_artifact"] += 0.80
    elif zero_ratio < 0.15 and 0.45 <= ascii_ratio <= 0.75 and b"weights" in combined: scores["ml_artifact"] += 0.65
    if b"IEND\xaeB`\x82" in tail[-16:] or (b"IEND" in tail and (b"IDAT" in combined or len(tail) <= 32)) or b"IDAT" in head or b"IHDR" in head: scores["media_font"] += 0.95
    elif b"\xff\xd9" in tail[-16:] and (b"\xff\xc0" in combined or b"\xff\xda" in combined): scores["media_font"] += 0.90
    elif b"%%EOF" in tail[-128:] or b"endobj" in combined or b"endstream" in combined: scores["media_font"] += 0.90
    elif b"glyf" in combined and b"cmap" in combined and b"head" in combined: scores["media_font"] += 0.90
    utf_txt = _decode_multilingual_text(head, mid, tail) if (ascii_ratio < 0.85 and ml_markers == 0 and x86_hits < 3) else None
    if ascii_ratio >= 0.85 and ml_markers == 0:
        _score_text_nature(txt_low, scores)
    elif utf_txt is not None and scores["media_font"] < 1.2:
        scores["config_text"] += 0.65
        scores["script"] += 0.55
        _score_text_nature(utf_txt, scores)
    elif h1 >= 7.35 and ascii_ratio < 0.45 and scores["media_font"] < 1.2 and scores["ml_artifact"] < 1.1:
        scores["archive_comp"] += 0.55
    return scores


def classify_file_nature(
    head: bytes,
    mid: bytes,
    tail: bytes,
    filename: str = "",
    size: int = 0,
) -> dict[str, Any]:
    """3-window LangSec grammar + JS-divergence Chameleon file-nature classifier."""
    combined = _combine_windows(head, mid, tail)
    low_name = filename.lower()
    ext_nat = _file_ext_nature(filename)

    if not combined:
        nat = ext_nat or "config_text"
        return {"nature": nat, "chameleon": False, "confidence": 0.1, "method": "empty_fallback", "scores": {}}

    magic_nat = _magic_nature(head, combined, low_name, int(size or 0))
    if magic_nat is not None:
        chameleon = bool(ext_nat is not None and ext_nat != magic_nat and {ext_nat, magic_nat} != {"elf_bin", "shared_lib"})
        return {
            "nature": magic_nat,
            "chameleon": chameleon,
            "confidence": 0.99,
            "method": "langsec_magic",
            "scores": {magic_nat: 1.0},
        }

    scores = _score_stripped_nature(combined, head, tail, mid)
    ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)
    best_fam, best_sc = ranked[0]
    second_sc = ranked[1][1] if len(ranked) > 1 else 0.0
    margin = max(0.0, best_sc - second_sc)
    conf = round(min(0.98, 0.50 + margin), 3)

    # Disagreement between statistical body nature and spoofed extension = Chameleon
    # Never flag passive text vs script purely from statistics (magic_nat above catches #!/binary).
    chameleon = bool(
        ext_nat is not None
        and ext_nat != best_fam
        and {ext_nat, best_fam} not in ({"elf_bin", "shared_lib"}, {"config_text", "script"})
    )
    return {
        "nature": best_fam,
        "chameleon": chameleon,
        "confidence": conf,
        "method": "js_div_structural",
        "scores": {k: round(v, 4) for k, v in scores.items()},
    }


# ---------------------------------------------------------------------------
# 4. Zero-Execution AI/ML Artifact Auditors
# ---------------------------------------------------------------------------
def _check_pickle_qualname(qual: str, findings: set[str]) -> bool:
    """Enforce strict safe-global allowlist & Sleepy-Pickle hook detection. Returns sleepy flag."""
    norm = qual.replace(" ", ".")
    if "." in norm:
        _mod, attr = norm.rsplit(".", 1)
    else:
        attr = norm
    sleepy = False
    if attr in _SLEEPY_PICKLE_TOKENS or any(tok in norm for tok in ("__globals__", "__builtins__", "__subclasses__", "register_forward_hook", "register_backward_hook")):
        sleepy = True
        findings.add(f"pickle.sleepy_gadget:{norm[:80]}")
    if not _is_safe_pickle_qualname(norm):
        findings.add(f"pickle.dangerous_global:{norm[:80]}")
    return sleepy


def _stack_push(stack: list[Any], val: Any, findings: set[str] | None = None) -> None:
    if len(stack) < PICKLE_MAX_STACK:
        stack.append(val)
    elif findings is not None:
        # Fail closed on adversarial stack flooding that could blind STACK_GLOBAL resolution.
        findings.add("pickle.stack_limit_exceeded")


def _stack_pop(stack: list[Any]) -> Any:
    return stack.pop() if stack else None


def _check_pickle_call_sink(name: str, callee: Any, findings: set[str]) -> None:
    """Flag non-allowlisted callable invocation for REDUCE/NEWOBJ/NEWOBJ_EX/OBJ."""
    if isinstance(callee, str) and callee.startswith("<global:"):
        unsafe_call = not _is_safe_pickle_qualname(callee[8:-1])
    else:
        unsafe_call = any(
            f.startswith(("pickle.dangerous_global:", "pickle.sleepy_gadget:", "pickle.ext_ref:"))
            for f in findings
        )
    if unsafe_call:
        findings.add("ml.pickle.unsafe_callable_exec")
        findings.add(f"pickle.call_sink:{name}")


def _check_sleepy_token(arg: str, findings: set[str]) -> bool:
    arg_check = _HEX_ESC_RE.sub(lambda m: _safe_chr(int(m.group(1), 16), m.group(0)), arg) if "\\x" in arg else arg
    if arg in _SLEEPY_PICKLE_TOKENS or arg_check in _SLEEPY_PICKLE_TOKENS:
        findings.add(f"pickle.sleepy_token:{arg_check}")
        return True
    return False


def _handle_pickle_extra_op(name: str, stack: list[Any], findings: set[str], resolve_mark) -> bool:
    if name in ("EMPTY_DICT", "EMPTY_LIST", "EMPTY_TUPLE", "EMPTY_SET", "NEXT_BUFFER"):
        _stack_push(stack, {}, findings)
    elif name == "FROZENSET":
        resolve_mark()
        _stack_push(stack, (), findings)
    elif name == "READONLY_BUFFER":
        pass
    elif name == "ADDITEMS":
        resolve_mark()
    elif name in ("BINPERSID", "PERSID"):
        if name == "BINPERSID":
            _stack_pop(stack)
        findings.add("ml.pickle.unsafe_callable_exec")
        findings.add("pickle.persid")
        _stack_push(stack, "<persid>", findings)
    else:
        return False
    return True


def _decompress_zip_member_bounded(raw: bytes, method: int, cap: int) -> bytes | None:
    if method == 0:
        return raw[:cap]
    if method == 8:
        try:
            return zlib.decompressobj(-zlib.MAX_WBITS).decompress(raw, cap)
        except zlib.error:
            return None
    if method == 12:
        try:
            import bz2
            return bz2.BZ2Decompressor().decompress(raw, max_length=cap)
        except OSError:
            return None
    if method == 14:
        try:
            import lzma
            if len(raw) <= 9 or struct.unpack_from("<H", raw, 2)[0] != 5:
                return None
            max_lzma_mem = 96 * 1024 * 1024
            dict_size = struct.unpack_from("<I", raw, 5)[0]
            if dict_size > max_lzma_mem:
                return None
            lzma_stream = raw[4:9] + b"\xff" * 8 + raw[9:]
            return lzma.LZMADecompressor(
                format=lzma.FORMAT_ALONE, memlimit=max_lzma_mem
            ).decompress(lzma_stream, max_length=cap)
        except (lzma.LZMAError, struct.error, EOFError, ValueError):
            return None
    return None


def _pkl_check_depth(name: str, stack_len: int, mark_depth: int) -> bool:
    if name in ("OBJ", "INST"):
        return mark_depth >= 1
    if name in ("REDUCE", "NEWOBJ", "BUILD", "STACK_GLOBAL"):
        return stack_len >= 2
    if name == "NEWOBJ_EX":
        return stack_len >= 3
    return True


def _finalize_pickle_result(
    findings: set[str], globals_seen: list[str], ops_count: int,
    sleepy: bool, valid: bool, error: str, known_pickle: bool,
) -> dict[str, Any]:
    if not known_pickle:
        findings = {f for f in findings if f != "pickle.unknown_opcode"}
    if not valid and not known_pickle and not any(f.startswith(_PKL_CONFIRMED_PREFIXES) for f in findings):
        return {
            "valid_pickle": False, "threat": False, "risk_score": 0.0,
            "findings": [], "ops_count": ops_count, "globals_seen": [], "sleepy_pickle": False,
        }
    sorted_findings = sorted(findings)
    threat = bool(sorted_findings)
    risk = min(10.0, 2.5 + 2.0 * len(sorted_findings)) if threat else 0.0
    out: dict[str, Any] = {
        "valid_pickle": valid, "threat": threat, "risk_score": round(risk, 2),
        "findings": sorted_findings, "ops_count": ops_count,
        "globals_seen": globals_seen[:32], "sleepy_pickle": sleepy,
    }
    if error:
        out["error"] = error
    return out


def audit_pickle_bytes(data: bytes, *, known_pickle: bool = True) -> dict[str, Any]:
    """Bounded zero-execution abstract stack & memo interpreter over pickletools.genops."""
    findings: set[str] = set()
    globals_seen: list[str] = []
    stack: list[Any] = []
    memo: dict[int, Any] = {}
    sleepy, ops_count, mark_depth, valid, error = False, 0, 0, True, ""

    def _memo_set(idx: int, val: Any) -> None:
        if len(memo) < PICKLE_MAX_MEMO or idx in memo:
            memo[idx] = val
        else:
            findings.add("pickle.memo_limit_exceeded")

    def _resolve_arg_to_mark() -> list[Any]:
        nonlocal mark_depth
        items: list[Any] = []
        while stack:
            v = stack.pop()
            if v is _MARK_SENTINEL:
                mark_depth = max(0, mark_depth - 1)
                break
            items.append(v)
        items.reverse()
        return items

    try:
        for op, arg, _pos in pickletools.genops(io.BytesIO(data)):
            ops_count += 1
            if ops_count > PICKLE_MAX_OPS:
                findings.add("pickle.op_limit_exceeded")
                break
            name = op.name
            if not _pkl_check_depth(name, len(stack), mark_depth):
                valid, error = False, f"stack_underflow:{name}"
                findings.add("pickle.unknown_opcode")
                break
            if name == "MARK":
                if mark_depth >= PICKLE_MAX_MARK_DEPTH:
                    findings.add("pickle.stack_limit_exceeded"); break
                _stack_push(stack, _MARK_SENTINEL, findings); mark_depth += 1
            elif name in ("SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE", "STRING", "BINSTRING", "SHORT_BINSTRING"):
                sleepy = _pkl_push_str(arg, stack, findings, sleepy)
            elif name in ("BINBYTES", "SHORT_BINBYTES", "BINBYTES8", "BYTEARRAY8"):
                _stack_push(stack, arg if isinstance(arg, bytes) else None, findings)
            elif name in ("INT", "BININT", "BININT1", "BININT2", "LONG", "LONG1", "LONG4", "FLOAT", "BINFLOAT", "NEWTRUE", "NEWFALSE", "NONE"):
                _stack_push(stack, arg, findings)
            elif _handle_pickle_extra_op(name, stack, findings, _resolve_arg_to_mark):
                pass
            elif name in ("TUPLE1", "TUPLE2", "TUPLE3"):
                for _ in range(int(name[-1])):
                    _stack_pop(stack)
                _stack_push(stack, (), findings)
            elif name in ("TUPLE", "LIST", "DICT"):
                _resolve_arg_to_mark()
                _stack_push(stack, (), findings)
            elif name == "POP":
                _stack_pop(stack)
            elif name == "POP_MARK":
                _resolve_arg_to_mark()
            elif name == "DUP":
                if stack:
                    _stack_push(stack, stack[-1], findings)
            elif name in ("PUT", "BINPUT", "LONG_BINPUT"):
                if stack and isinstance(arg, int):
                    _memo_set(arg, stack[-1])
            elif name == "MEMOIZE":
                if stack:
                    _memo_set(len(memo), stack[-1])
            elif name in ("GET", "BINGET", "LONG_BINGET"):
                _stack_push(stack, memo.get(arg) if isinstance(arg, int) else None, findings)
            elif name == "GLOBAL" and isinstance(arg, str):
                qual = arg.replace(" ", ".")
                globals_seen.append(qual)
                sleepy = _check_pickle_qualname(qual, findings) or sleepy
                _stack_push(stack, f"<global:{qual}>", findings)
            elif name == "STACK_GLOBAL":
                attr, mod = _stack_pop(stack), _stack_pop(stack)
                qual = f"{mod}.{attr}"
                globals_seen.append(qual)
                sleepy = _check_pickle_qualname(qual, findings) or sleepy
                _stack_push(stack, f"<global:{qual}>", findings)
            elif name == "INST" and isinstance(arg, str):
                _resolve_arg_to_mark()
                qual = arg.replace(" ", ".")
                globals_seen.append(qual)
                sleepy = _check_pickle_qualname(qual, findings) or sleepy
                if not _is_safe_pickle_qualname(qual):
                    findings.add("ml.pickle.unsafe_callable_exec")
                findings.add(f"pickle.inst_call:{qual[:80]}")
                _stack_push(stack, f"<inst:{qual}>", findings)
            elif name in ("EXT1", "EXT2", "EXT4"):
                findings.add(f"pickle.ext_ref:{name}:{arg}")
                _stack_push(stack, f"<ext:{arg}>", findings)
            elif name == "OBJ":
                items = _resolve_arg_to_mark()
                _check_pickle_call_sink("OBJ", items[0] if items else None, findings)
                _stack_push(stack, "<obj>", findings)
            elif name in ("REDUCE", "NEWOBJ", "NEWOBJ_EX"):
                if name == "NEWOBJ_EX":
                    _stack_pop(stack)
                _stack_pop(stack)
                _check_pickle_call_sink(name, _stack_pop(stack), findings)
                _stack_push(stack, f"<res:{name}>", findings)
            elif name == "BUILD":
                _stack_pop(stack)
                if sleepy or any(f.startswith("pickle.dangerous_global:") for f in findings):
                    findings.add("pickle.build_setstate_tamper")
            elif name == "APPEND":
                _stack_pop(stack)
            elif name in ("APPENDS", "SETITEMS"):
                _resolve_arg_to_mark()
            elif name == "SETITEM":
                _stack_pop(stack); _stack_pop(stack)
    except Exception as exc:
        valid, error = False, str(exc)[:120]
        findings.add("pickle.unknown_opcode")
    return _finalize_pickle_result(findings, globals_seen, ops_count, sleepy, valid, error, known_pickle)


_MARK_SENTINEL = object()


def _pkl_push_str(arg: Any, stack: list[Any], findings: set[str], sleepy: bool) -> bool:
    if isinstance(arg, str):
        _stack_push(stack, arg, findings)
        return _check_sleepy_token(arg, findings) or sleepy
    _stack_push(stack, None, findings)
    return sleepy


def _valid_proto0_global_at(buf: bytes, pos: int) -> bool:
    if pos >= len(buf) or buf[pos] != ord("c"):
        return False
    nl1 = buf.find(b"\n", pos + 1, min(len(buf), pos + 130))
    if nl1 == -1:
        return False
    nl2 = buf.find(b"\n", nl1 + 1, min(len(buf), nl1 + 130))
    if nl2 == -1 or nl2 + 1 >= len(buf):
        return False
    return bool(_PKL_IDENT_RE.match(buf[pos + 1 : nl1]) and _PKL_IDENT_RE.match(buf[nl1 + 1 : nl2]) and buf[nl2 + 1] in _POST_GLOBAL_OPS)


def _valid_framed_str_head(buf: bytes) -> bool:
    b0 = buf[0]
    if b0 == ord("S") and len(buf) >= 4 and buf[1] in (39, 34):
        nl = buf.find(b"\n", 2, min(len(buf), 260))
        return nl > 2 and buf[nl - 1] == buf[1] and nl + 1 < len(buf) and buf[nl + 1] in _POST_STR_OPS
    if b0 in (ord("U"), 0x8C) and len(buf) >= 3:
        end = 2 + buf[1]
        return end < len(buf) and buf[end] in _POST_STR_OPS
    return False


def _looks_like_pickle_stream(head: bytes) -> bool:
    """Strict offset-0, zero-whitespace-skip, 2-opcode-continuity Pickle proto 0-5 gate."""
    if len(head) < 2:
        return False
    b0 = head[0]
    if b0 == 0x80:
        return len(head) >= 3 and head[1] <= 5 and head[2] in _VALID_PKL_OPS
    if b0 == ord("c"):
        return _valid_proto0_global_at(head, 0)
    if b0 == ord("("):
        nxt = head[1]
        if nxt == ord("c"):
            return _valid_proto0_global_at(head, 1)
        if nxt == ord("S"):
            return len(head) >= 3 and head[2] in (39, 34)
        return nxt in _POST_MARK_OPS
    if b0 in (ord("}"), ord("]"), ord(")")):
        return head[1] in _POST_CONT_OPS
    if b0 in (ord("S"), ord("U"), 0x8C):
        return _valid_framed_str_head(head)
    if b0 == ord("P"):
        nl = head.find(b"\n", 1, min(len(head), 66))
        return nl > 1 and nl + 1 < len(head) and bool(_PERSID_BODY_RE.match(head[1:nl])) and head[nl + 1] in _POST_PERSID_OPS
    if b0 in (0x82, 0x83, 0x84):
        arg_len = {0x82: 1, 0x83: 2, 0x84: 4}[b0]
        return len(head) >= 2 + arg_len and head[1 + arg_len] in _POST_EXT_OPS and b"." in head[1 + arg_len : 256]
    return False


def _find_valid_zip_eocd(data: bytes) -> tuple[int, int, int, int, int] | None:
    """Walk backward over `PK\\x05\\x06` EOCD records validating `cd_off + cd_sz <= eocd_pos`."""
    n = len(data)
    if n < 22:
        return None
    eocd_lo = max(0, n - 65_557)
    end = n
    while end > eocd_lo:
        idx = data.rfind(b"PK\x05\x06", eocd_lo, end)
        if idx == -1 or idx + 22 > n:
            break
        total = min(struct.unpack_from("<H", data, idx + 10)[0], PYTORCH_MAX_MEMBERS)
        cd_sz, cd_off, cmt_len = struct.unpack_from("<IIH", data, idx + 12)
        if cd_sz > 0 and cd_off + cd_sz <= idx:
            return idx, total, cd_sz, cd_off, cmt_len
        end = idx
    return None


def _manual_scan_pytorch_cd(
    data: bytes, pk0: int, eocd_info: tuple[int, int, int, int, int], *, is_ml_container: bool = True,
) -> tuple[list[str], list[str]]:
    """Bounded manual Central Directory reader mirroring Rust `scan_pytorch_zip_pickle`."""
    eocd, total, cd_sz, cd_off, _cmt = eocd_info
    delta = min(max(0, eocd - (cd_off + cd_sz)), pk0)
    pos = cd_off if data[cd_off : cd_off + 4] == b"PK\x01\x02" else cd_off + delta
    cd_end = min(eocd, cd_off + cd_sz + delta)
    findings: list[str] = []
    pkl_members: list[str] = []
    count = 0
    while pos + 46 <= cd_end and count < total and data[pos : pos + 4] == b"PK\x01\x02":
        count += 1
        flags = struct.unpack_from("<H", data, pos + 8)[0]
        method = struct.unpack_from("<H", data, pos + 10)[0]
        comp_sz = struct.unpack_from("<I", data, pos + 20)[0]
        name_len, extra_len, cmt_len = struct.unpack_from("<HHH", data, pos + 28)
        lfh_raw = struct.unpack_from("<I", data, pos + 42)[0]
        name = data[pos + 46 : min(cd_end, pos + 46 + name_len)].decode("utf-8", errors="ignore")
        next_cd = pos + 46 + name_len + extra_len + cmt_len
        if next_cd <= pos:
            break
        pos = next_cd
        lfh_off = lfh_raw if data[lfh_raw : lfh_raw + 4] == b"PK\x03\x04" else lfh_raw + pk0
        if data[lfh_off : lfh_off + 4] != b"PK\x03\x04" or lfh_off + 30 > len(data):
            continue
        low = name.lower()
        is_pkl_ext = low.endswith(".pkl") or low.endswith(".pickle") or low == "data.pkl" or low.endswith("/data.pkl")
        if flags & 0x1:
            if is_ml_container or is_pkl_ext:
                findings.append(f"pytorch.encrypted_member:{name[:64]}")
            continue
        l_nlen, l_xlen = struct.unpack_from("<HH", data, lfh_off + 26)
        b_start = lfh_off + 30 + l_nlen + l_xlen
        raw = data[b_start : min(len(data), b_start + comp_sz)]
        blob = _decompress_zip_member_bounded(raw, method, PYTORCH_MAX_PKL_BYTES + 1)
        if blob is None:
            if is_pkl_ext:
                findings.append(f"pytorch.unreadable_member:{name[:64]}")
            continue
        if not is_pkl_ext and not _looks_like_pickle_stream(blob[:256]):
            continue
        if len(blob) > PYTORCH_MAX_PKL_BYTES:
            if is_pkl_ext:
                findings.append(f"pytorch.pkl_bomb:{name[:64]}")
            continue
        res = audit_pickle_bytes(blob, known_pickle=is_pkl_ext)
        if is_pkl_ext or res["valid_pickle"] or res["threat"]:
            pkl_members.append(name)
        if res["threat"]:
            findings.extend(f"pytorch.{name}:{f}" for f in res["findings"])
    return findings, pkl_members


def _prepare_pytorch_zip_slice(data: bytes) -> tuple[int, tuple[int, int, int, int, int] | None, bytes, list[str]]:
    """Locate prefixed ZIP start and validated EOCD, returning slice + overlay findings."""
    findings: list[str] = []
    pk0 = data.find(b"PK\x03\x04", 0, min(len(data), 65_536))
    eocd_info = _find_valid_zip_eocd(data)
    if eocd_info is None:
        return pk0, None, (data[pk0:] if pk0 >= 0 else data), findings
    eocd, _tot, _cd_sz, _cd_off, cmt_len = eocd_info
    zip_end = eocd + 22 + cmt_len
    zip_slice = data[pk0 : min(len(data), zip_end)] if 0 <= pk0 < eocd else data
    if len(data) > zip_end + 16:
        findings.append(f"pytorch.trailing_eocd_overlay:{len(data) - zip_end}")
    return pk0, eocd_info, zip_slice, findings


def _fallback_manual_pytorch_zip(
    data: bytes, pk0: int, eocd_info: tuple[int, int, int, int, int] | None,
    findings: list[str], exc: Exception, *, is_ml_container: bool = True,
) -> dict[str, Any]:
    if pk0 >= 0 and eocd_info is not None:
        m_findings, m_pkls = _manual_scan_pytorch_cd(data, pk0, eocd_info, is_ml_container=is_ml_container)
        findings.extend(m_findings)
        if m_pkls or m_findings:
            uniq = sorted(set(findings))
            return {"valid_zip": True, "threat": bool(uniq), "findings": uniq, "pkl_members": m_pkls}
    return {"valid_zip": False, "threat": False, "findings": [f"pytorch.invalid_zip:{str(exc)[:64]}"], "pkl_members": []}


def _inspect_pytorch_zip_member(
    zf: zipfile.ZipFile, info: zipfile.ZipInfo, is_ml_container: bool,
    findings: list[str], pkl_members: list[str],
) -> None:
    if info.is_dir():
        return
    name, low = info.filename, info.filename.lower()
    is_pkl_ext = low.endswith((".pkl", ".pickle")) or low == "data.pkl" or low.endswith("/data.pkl")
    if is_pkl_ext:
        pkl_members.append(name)
    if info.file_size > PYTORCH_MAX_PKL_BYTES:
        if is_pkl_ext:
            findings.append(f"pytorch.pkl_oversized:{name[:64]}")
        return
    if info.compress_size > 0 and info.file_size > 65536 and (info.file_size / info.compress_size) > 200:
        if is_pkl_ext:
            findings.append(f"pytorch.pkl_bomb:{name[:64]}")
        return
    if info.flag_bits & 0x1:
        if is_ml_container or is_pkl_ext:
            findings.append(f"pytorch.encrypted_member:{name[:64]}")
        return
    try:
        with zf.open(info, "r") as fh:
            if is_pkl_ext:
                blob = fh.read(PYTORCH_MAX_PKL_BYTES + 1)
            else:
                peek = fh.read(256)
                if not _looks_like_pickle_stream(peek):
                    return
                blob = peek + fh.read(max(0, PYTORCH_MAX_PKL_BYTES + 1 - len(peek)))
    except (RuntimeError, ValueError, OSError, zipfile.BadZipFile, zlib.error, EOFError):
        if is_ml_container or is_pkl_ext:
            findings.append(f"pytorch.unreadable_member:{name[:64]}")
        return
    if len(blob) > PYTORCH_MAX_PKL_BYTES:
        if is_pkl_ext:
            findings.append(f"pytorch.pkl_bomb:{name[:64]}")
        return
    res = audit_pickle_bytes(blob, known_pickle=is_pkl_ext)
    if not is_pkl_ext and (res["valid_pickle"] or res["threat"]):
        pkl_members.append(name)
    findings.extend(f"pytorch.{name}:{f}" for f in res["findings"])


def audit_pytorch_zip(data: bytes, *, is_ml_container: bool = True) -> dict[str, Any]:
    """Prefixed/CD-validated zipfile inspection of pickle & disguised members."""
    pkl_members: list[str] = []
    pk0, eocd_info, zip_slice, findings = _prepare_pytorch_zip_slice(data)
    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_slice), "r")
    except Exception as exc:
        return _fallback_manual_pytorch_zip(data, pk0, eocd_info, findings, exc, is_ml_container=is_ml_container)
    with zf:
        infos = zf.infolist()
        if len(infos) > PYTORCH_MAX_MEMBERS:
            findings.append("pytorch.member_count_limit")
            infos = infos[:PYTORCH_MAX_MEMBERS]
        for info in infos:
            _inspect_pytorch_zip_member(zf, info, is_ml_container, findings, pkl_members)
        if len(pkl_members) > 1:
            findings.append(f"pytorch.multiple_pkl_members:{len(pkl_members)}")
    uniq = sorted(set(findings))
    return {"valid_zip": True, "threat": bool(uniq), "findings": uniq, "pkl_members": pkl_members}


def audit_safetensors_bytes(data: bytes, *, total_file_size: int | None = None) -> dict[str, Any]:
    """Strict header, dtype, shape, bounds & overlap audit for .safetensors files."""
    if len(data) < 8:
        return {"valid": False, "threat": False, "findings": ["safetensors.truncated"], "tensor_count": 0}
    hdr_len = struct.unpack_from("<Q", data, 0)[0]
    effective_len = max(len(data), int(total_file_size)) if total_file_size is not None else len(data)
    if hdr_len == 0:
        return {"valid": False, "threat": False, "findings": [], "tensor_count": 0}
    if hdr_len > SAFETENSORS_MAX_HEADER_BYTES or 8 + hdr_len > effective_len:
        return {"valid": False, "threat": True, "findings": ["safetensors.header_oob"], "tensor_count": 0}
    if 8 + hdr_len > len(data):
        return {"valid": False, "incomplete": True, "threat": False, "findings": [], "tensor_count": 0}
    try:
        meta = json.loads(data[8: 8 + hdr_len].decode("utf-8"))
    except Exception:
        return {"valid": False, "threat": True, "findings": ["safetensors.invalid_json_header"], "tensor_count": 0}
    if not isinstance(meta, dict):
        return {"valid": False, "threat": True, "findings": ["safetensors.non_object_header"], "tensor_count": 0}

    body_len = effective_len - (8 + hdr_len)
    in_slice_body_len = len(data) - (8 + hdr_len)
    findings: list[str] = []
    spans: list[tuple[int, int, str]] = []
    tensor_count = 0

    for k, v in meta.items():
        if k == "__metadata__":
            continue
        tensor_count += 1
        if not isinstance(v, dict) or "data_offsets" not in v:
            findings.append(f"safetensors.bad_tensor_entry:{str(k)[:32]}")
            continue
        dtype = v.get("dtype")
        if not isinstance(dtype, str) or dtype not in _SAFE_SAFETENSORS_DTYPES:
            findings.append(f"safetensors.bad_dtype:{str(k)[:32]}")
        shape = v.get("shape")
        if not isinstance(shape, list) or not all(isinstance(x, int) and not isinstance(x, bool) and x >= 0 for x in shape):
            findings.append(f"safetensors.bad_shape:{str(k)[:32]}")
        offs = v["data_offsets"]
        if (
            not isinstance(offs, list)
            or len(offs) != 2
            or not all(isinstance(x, int) and not isinstance(x, bool) for x in offs)
        ):
            findings.append(f"safetensors.bad_offsets:{str(k)[:32]}")
            continue
        s, e = offs
        if s < 0 or e < s or e > body_len or e >= (1 << 62):
            findings.append(f"safetensors.offset_oob:{str(k)[:32]}")
        else:
            spans.append((s, e, str(k)[:32]))

    spans.sort(key=lambda t: (t[0], t[1]))
    prev_end = -1
    prev_name = ""
    for s, e, name in spans:
        if s < prev_end:
            findings.append(f"safetensors.overlapping_spans:{prev_name}:{name}")
        prev_end = max(prev_end, e)
        prev_name = name

    max_end = max(0, prev_end)
    if in_slice_body_len > max_end:
        trailing = data[8 + hdr_len + max_end:]
        if _looks_like_embedded_trailing_payload(trailing):
            findings.append(f"safetensors.trailing_payload:{len(trailing)}")
        elif any(trailing):
            findings.append(f"safetensors.trailing_unreferenced_data:{len(trailing)}")

    uniq = sorted(set(findings))
    return {"valid": not uniq, "threat": bool(uniq), "findings": uniq, "tensor_count": tensor_count}


def _looks_like_embedded_trailing_payload(buf: bytes) -> bool:
    """Return True when unreferenced trailing safetensors bytes start with an embedded artifact."""
    s = buf.lstrip(b"\x00")
    return bool(s) and (
        s[:4] in (b"PK\x03\x04", b"\x7fELF", b"\x28\xb5\x2f\xfd") or s[:3] in (b"\x1f\x8b\x08", b"#!/")
        or (len(s) >= 4 and s[:3] == b"BZh" and 49 <= s[3] <= 57)
        or s.startswith((b"\xfd7zXZ\x00", b"\x00asm\x01\x00\x00\x00")) or _looks_like_pickle_stream(s[:256])
    )


def _is_gguf_header(data: bytes, *, known_gguf: bool = False) -> bool:
    """Validate GGUF binary framing (require u32 version in 1..=3 when tentatively sniffing)."""
    if len(data) < 24 or data[:4] != b"GGUF":
        return False
    return known_gguf or (data[5:8] == b"\x00\x00\x00" and data[4] in (1, 2, 3))


_GGUF_SCALAR_SIZES: dict[int, int] = {
    0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8,
}


def _gguf_read_str(data: bytes, pos: int) -> tuple[str | None, int, bool]:
    if pos + 8 > len(data):
        return None, pos, False
    slen = struct.unpack_from("<Q", data, pos)[0]
    if slen > GGUF_MAX_STR_BYTES:
        return None, pos, True
    end = pos + 8 + slen
    if end > len(data):
        return None, pos, False
    return data[pos + 8 : end].decode("utf-8", errors="ignore"), end, False


def _extract_jinja_expressions(text: str, *, max_expr_len: int = 16384, max_exprs: int = 128) -> list[str]:
    """Linear-time O(n) scanner extracting Jinja2 `{{ ... }}` and `{% ... %}` blocks."""
    exprs: list[str] = []
    pos = 0
    n = len(text)
    while pos < n and len(exprs) < max_exprs:
        i_val = text.find("{{", pos)
        i_stmt = text.find("{%", pos)
        if i_val == -1 and i_stmt == -1:
            break
        if i_stmt == -1 or (i_val != -1 and i_val < i_stmt):
            start, closer = i_val, "}}"
        else:
            start, closer = i_stmt, "%}"
        limit = min(n, start + max_expr_len)
        end = text.find(closer, start + 2, limit)
        if end == -1:
            pos = start + 2
            continue
        exprs.append(text[start: end + 2])
        pos = end + 2
    return exprs


def _safe_chr(codepoint: int, fallback: str) -> str:
    return chr(codepoint) if 0 <= codepoint <= 0x10FFFF else fallback


def _unescape_jinja_expr(expr: str) -> str:
    """Decode \\xHH, \\uHHHH, \\UHHHHHHHH, and octal \\NNN (up to 2 passes) + NFKC."""
    out = expr
    for _ in range(2):
        if "\\" not in out:
            break
        nxt = _HEX_ESC_RE.sub(lambda m: _safe_chr(int(m.group(1), 16), m.group(0)), out)
        nxt = _UNI_ESC_RE.sub(lambda m: _safe_chr(int(m.group(1), 16), m.group(0)), nxt)
        nxt = _UNI8_ESC_RE.sub(lambda m: _safe_chr(int(m.group(1), 16), m.group(0)), nxt)
        nxt = _OCT_ESC_RE.sub(lambda m: _safe_chr(int(m.group(1), 8), m.group(0)), nxt)
        if nxt == out:
            break
        out = nxt
    return _JINJA_PIPE_WS_RE.sub("|", unicodedata.normalize("NFKC", out))


def _gguf_skip_str_array(data: bytes, pos: int, alen: int) -> tuple[list[str], int, bool, bool, bool]:
    """Stream-skip a GGUF string array while collecting bounded leading elements and scanning skipped slices."""
    strs, bytes_acc, idx, hit, trunc, budget = [], 0, 0, False, False, 2 * 1024 * 1024
    while idx < alen and pos < len(data):
        orig = pos
        if pos + 8 > len(data):
            return strs, orig, hit, trunc, True
        slen = struct.unpack_from("<Q", data, pos)[0]; pos += 8
        if pos + slen > len(data):
            return strs, orig, hit, trunc, True
        if idx < GGUF_MAX_STR_ARRAY_ELEMS and bytes_acc <= GGUF_MAX_STR_ARRAY_BYTES and slen <= GGUF_MAX_STR_BYTES:
            s = data[pos : pos + slen].decode("utf-8", errors="ignore")
            bytes_acc += len(s)
            if bytes_acc <= GGUF_MAX_STR_ARRAY_BYTES:
                strs.append(s)
            else:
                trunc = True
                if not hit and budget > 0:
                    budget = max(0, budget - slen); hit = _scan_malformed_gguf_tail(data, pos, pos + slen)
        else:
            trunc = True
            if not hit and (slen > GGUF_MAX_STR_BYTES or budget > 0):
                if slen <= GGUF_MAX_STR_BYTES: budget = max(0, budget - slen)
                hit = _scan_malformed_gguf_tail(data, pos, pos + slen)
        pos += slen; idx += 1
    return strs, pos, hit, trunc, False


def _gguf_skip_value(data: bytes, pos: int, vtype: int, depth: int = 0) -> tuple[list[str], int, bool, bool, bool]:
    """Read string values safely while skipping scalars/arrays with strict bounds."""
    if depth > 4 or pos >= len(data):
        return [], pos, False, False, True
    if vtype == 8:
        s, nx, trunc = _gguf_read_str(data, pos)
        return ([s] if s is not None else []), nx, False, trunc, s is None
    if vtype in _GGUF_SCALAR_SIZES:
        return [], min(len(data), pos + _GGUF_SCALAR_SIZES[vtype]), False, False, False
    if vtype != 9 or pos + 12 > len(data):
        return [], pos, False, False, True
    elem_t, alen = struct.unpack_from("<IQ", data, pos)
    cur = pos + 12
    if elem_t in _GGUF_SCALAR_SIZES:
        end = cur + alen * _GGUF_SCALAR_SIZES[elem_t]
        return ([], end, False, False, False) if end <= len(data) else ([], pos, False, False, True)
    if elem_t == 8:
        return _gguf_skip_str_array(data, cur, alen)
    if alen > GGUF_MAX_ARRAY_LEN:
        return [], pos, False, True, True
    strs, bytes_acc, hit, trunc = [], 0, False, False
    for idx in range(alen):
        if cur >= len(data): break
        sub, nx, sub_hit, sub_trunc, sub_fail = _gguf_skip_value(data, cur, elem_t, depth + 1)
        hit |= sub_hit; trunc |= sub_trunc
        if sub_fail: return strs, pos, hit, trunc, True
        cur = nx
        if idx < GGUF_MAX_STR_ARRAY_ELEMS and bytes_acc <= GGUF_MAX_STR_ARRAY_BYTES:
            for item in sub:
                bytes_acc += len(item)
                if bytes_acc <= GGUF_MAX_STR_ARRAY_BYTES: strs.append(item)
    return strs, cur, hit, trunc, False


def _expr_is_ssti(e: str) -> bool:
    ue = _unescape_jinja_expr(e)
    el = ue.lower()
    return bool(
        _JINJA_SSTI_RE.search(e) or _JINJA_GADGET_IN_TMPL_RE.search(e)
        or _JINJA_SSTI_RE.search(ue) or _JINJA_GADGET_IN_TMPL_RE.search(ue)
        or _JINJA_SSTI_RE.search(_JINJA_CONCAT_SPLIT_RE.sub("", ue))
        or (any(op in el for op in _JINJA_OBF_OPS) and any(frag in el for frag in _JINJA_SPLIT_FRAGMENTS))
    )


def _scan_malformed_gguf_tail(data: bytes, start: int = 24, end_limit: int | None = None) -> bool:
    hi = len(data) if end_limit is None else min(len(data), end_limit)
    if start >= hi:
        return False
    end = min(hi, start + 2 * 1024 * 1024)
    chunks = [data[start:end]] + ([data[max(start, hi - 262144):hi]] if hi > end else [])
    for raw in chunks:
        tail = unicodedata.normalize("NFKC", raw.decode("utf-8", errors="ignore"))
        if any(m in tail for m in ("__class__", "__subclasses__", "__globals__", "__builtins__", "__import__")):
            return True
        if ("{{" in tail or "{%" in tail) and any(_expr_is_ssti(e) for e in _extract_jinja_expressions(tail)):
            return True
    return False


def audit_gguf_bytes(data: bytes, *, known_gguf: bool = True) -> dict[str, Any]:
    """Bounded zero-execution GGUF v2/v3 parser checking chat_template Jinja2 SSTI."""
    if not _is_gguf_header(data, known_gguf=known_gguf):
        return {"valid": False, "threat": False, "findings": [], "version": 0}
    ver, n_tensors, n_kv = struct.unpack_from("<IQQ", data, 4)
    findings: list[str] = []
    if ver not in (2, 3):
        if known_gguf or data[6:8] == b"\x00\x00":
            findings.append(f"gguf.unexpected_version:{ver}")
            return {"valid": False, "version": ver, "n_tensors": n_tensors, "n_kv": n_kv, "threat": True, "findings": findings}
        return {"valid": False, "version": ver, "n_tensors": n_tensors, "n_kv": n_kv, "threat": False, "findings": []}
    if n_tensors > 1_000_000 or n_kv > 1_000_000:
        findings.append("gguf.header_count_anomaly")
    kv_truncated = n_kv > GGUF_MAX_KV
    pos, parsed_kvs = 24, 0
    for _ in range(min(n_kv, GGUF_MAX_KV)):
        key, pos, k_trunc = _gguf_read_str(data, pos)
        kv_truncated |= k_trunc
        if key is None or pos + 4 > len(data): break
        vtype = struct.unpack_from("<I", data, pos)[0]; pos += 4
        strs, pos, v_hit, v_trunc, v_fail = _gguf_skip_value(data, pos, vtype)
        kv_truncated |= v_trunc
        is_tmpl = key == "tokenizer.chat_template" or "template" in key.lower()
        if v_hit:
            findings.append("gguf.jinja2_ssti_chat_template" if is_tmpl else f"gguf.jinja2_ssti_kv:{key[:48]}")
        if v_fail: break
        if key and vtype <= 12: parsed_kvs += 1
        for sval in strs:
            sval_nfkc = unicodedata.normalize("NFKC", sval)
            if ("{{" in sval_nfkc or "{%" in sval_nfkc) and any(_expr_is_ssti(e) for e in _extract_jinja_expressions(sval_nfkc)):
                findings.append("gguf.jinja2_ssti_chat_template" if is_tmpl else f"gguf.jinja2_ssti_kv:{key[:48]}")
        if pos >= len(data): break
    if not any(f.startswith("gguf.jinja2_ssti") for f in findings) and pos < len(data):
        if _scan_malformed_gguf_tail(data, pos):
            findings.append("gguf.jinja2_ssti_chat_template")
    uniq = sorted(set(findings))
    out: dict[str, Any] = {"valid": True, "version": ver, "n_tensors": n_tensors, "n_kv": n_kv, "threat": bool(uniq), "findings": uniq}
    if kv_truncated:
        out["incomplete"], out["limits"] = True, ["ml.gguf.kv_limit_exceeded"]
    return out


# ---------------------------------------------------------------------------
# 5. Subjective Logic (b, d, u, a), Monotone Risk & E-Value Bridge
# ---------------------------------------------------------------------------
def compute_subjective_opinion(
    mal_evidence: float,
    benign_evidence: float,
    parsed_coverage_ratio: float,
    semantic_clarity: float,
    *,
    is_opaque_unpacked: bool = False,
    base_rate: float = 0.5,
) -> dict[str, Any]:
    """Compute Subjective Logic opinion omega=(b,d,u,a), dissonance, monotone risk & e_deep."""
    cov = max(0.0, min(1.0, float(parsed_coverage_ratio)))
    clarity = max(0.0, min(1.0, float(semantic_clarity)))
    a = max(0.0, min(1.0, float(base_rate)))
    w_mal = max(0.0, float(mal_evidence))
    w_ben = max(0.0, float(benign_evidence))

    u_cov = 1.0 - cov * clarity
    if is_opaque_unpacked and w_mal <= 0.0:
        u_cov = max(u_cov, 0.85)

    denom = w_mal + w_ben + 2.0
    available = 1.0 - u_cov
    b_raw = available * (w_mal / denom)
    d_raw = available * (w_ben / denom)
    b = round(b_raw, 6)
    d = round(d_raw, 6)
    u = round(max(0.0, 1.0 - b - d), 6)

    dissonance = round((2.0 * min(b, d)) / (b + d + 1e-12), 6)
    projected = round(b + a * u, 6)
    # Strictly monotone non-decreasing in w_mal, invariant to benign padding/w_ben
    risk_score_100 = round(100.0 * w_mal / (w_mal + 2.0), 2)
    e_deep = round(math.exp(min(PER_PLANE_LOG_CAP, 0.55 * w_mal)), 4)

    if u <= 0.15 and cov >= 0.90:
        epistemic_tier = "E4"
    elif u <= 0.35 and cov >= 0.65:
        epistemic_tier = "E3"
    elif u <= 0.60:
        epistemic_tier = "E2"
    elif u <= 0.85:
        epistemic_tier = "E1"
    else:
        epistemic_tier = "E0"

    return {
        "b": b,
        "d": d,
        "u": u,
        "a": a,
        "dissonance": dissonance,
        "projected": projected,
        "risk_score_100": risk_score_100,
        "e_deep": e_deep,
        "epistemic_tier": epistemic_tier,
    }


# ---------------------------------------------------------------------------
# 6. Deterministic Plain-English 6-Question Realizer (FKGL <= 5.0)
# ---------------------------------------------------------------------------
def _clean_plain_field(val: Any, default: str, max_len: int = 96) -> str:
    txt = sanitize_display_text(val, max_len=max_len) if val else default
    return txt or default


def render_plain_english_report(result: dict[str, Any]) -> str:
    """Render Zoom-0/1/2 plain-English report answering all 6 user questions.

    Targets FKGL <= 5.0, zero unexplained acronyms, zero forbidden reassurance
    phrases, and full sanitization of every untrusted field.
    """
    name = _clean_plain_field(result.get("name") or result.get("filename"), "This file", 64)
    nature = _clean_plain_field(result.get("file_nature") or result.get("nature"), "file on disk", 48)
    origin = _clean_plain_field(result.get("origin"), "no known pack owns it", 64)
    running = _clean_plain_field(result.get("running"), "no task is using it now", 64)

    risk_100 = int(round(max(0.0, min(100.0, float(result.get("risk_score_100", 0.0))))))
    cov_pct = int(round(max(0.0, min(100.0, float(result.get("coverage_pct", 100.0))))))
    u_val = float(result.get("u", 0.0))
    d_val = float(result.get("d", 0.0))
    diss = float(result.get("dissonance", 0.0))
    if diss <= 0.0 and risk_100 > 0 and d_val > 0:
        b_val = float(result.get("b", 0.0))
        diss = (2.0 * min(b_val, d_val)) / (b_val + d_val + 1e-12)
    doubt_pct = int(round(max(0.0, min(100.0, u_val * 100.0))))

    if risk_100 >= 70:
        risk_line = "We saw strong warning signs inside it. Normal files do not act like this."
        default_next = "do not run it, and move it to safe hold"
    elif diss >= 0.65:
        risk_line = "Our checks saw mixed signs. Its code looks odd, yet its pack stamp matches."
        default_next = "keep watch on it, and check why it runs"
    elif risk_100 >= 30:
        risk_line = "We saw some odd signs inside it. Take a close look before use."
        default_next = "keep it closed until you check its source"
    elif cov_pct < 100 or doubt_pct >= 35:
        risk_line = "Parts we read showed no bad signs yet. Unread parts stay unchecked."
        default_next = "run a full scan if you do not know this file"
    else:
        risk_line = "Parts we read showed no bad signs. Stay alert if you did not expect it."
        default_next = "keep it only if you trust where it came from"

    next_step = _clean_plain_field(result.get("next_step"), default_next, 72)

    if cov_pct < 100 or doubt_pct >= 20:
        sure_line = f"We read {cov_pct}% of it. Some parts stay unread. Doubt is {doubt_pct}%."
    else:
        sure_line = f"We read all {cov_pct}% of it. Doubt is {doubt_pct}%."

    text = (
        f"{name} is a {nature}. "
        f"Origin: {origin}. "
        f"Risk score is {risk_100} out of 100. "
        f"{risk_line} "
        f"How sure we are: {sure_line} "
        f"Running now: {running}. "
        f"What to do: {next_step}."
    )
    # Final safety assertion: never emit any forbidden reassurance phrase
    low = text.lower()
    for phrase in FORBIDDEN_REASSURANCE_PHRASES:
        if phrase in low:
            text = re.sub(re.escape(phrase), "needs review", text, flags=re.IGNORECASE)
            low = text.lower()
    return text


def _bigram_mi_mm_64bin(data: bytes) -> float:
    """Miller-Madow lag-1 bigram MI using 64-bin `(b >> 2)` alphabet matching Rust."""
    view = data[:65_536]
    if len(view) < 4:
        return 0.0
    m = len(view) - 1
    mx, my, joint = Counter(b >> 2 for b in view[:-1]), Counter(b >> 2 for b in view[1:]), Counter()
    for i in range(m):
        joint[((view[i] >> 2) << 6) | (view[i + 1] >> 2)] += 1
    log2 = math.log2
    mi = sum((c / m) * log2((c * m) / (mx[k >> 6] * my[k & 63])) for k, c in joint.items())
    bias = (len(joint) - len(mx) - len(my) + 1) / (2.0 * m * math.log(2.0))
    return max(0.0, mi - bias)


def detect_entropy_camouflaged_loader(data: bytes) -> bool:
    """Dual-gated adversarial entropy-camouflaged loader detector (>= 4096 B + sink)."""
    if len(data) < 4096 or not _CAMO_SINK_RE.search(data[:262_144]):
        return False
    view = data[:262_144]
    n = len(view)
    _, h1, h2, _, _, _, _ = _shannon_stats(view)
    printable = sum(1 for b in view if 32 <= b <= 126 or b in (9, 10, 13)) / n
    if printable >= 0.92 and 4.2 <= h1 <= 5.6 and h1 > 0.0 and (h2 / h1) >= 0.94 and _bigram_mi_mm_64bin(view) < 0.035:
        return True
    nz = bytes(b for b in view if b != 0)
    zero_ratio = 1.0 - (len(nz) / n)
    return zero_ratio >= 0.30 and h1 <= 5.8 and len(nz) >= 256 and _shannon_stats(nz)[1] >= 7.45

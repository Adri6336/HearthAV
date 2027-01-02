# SPDX-License-Identifier: GPL-2.0-only
"""HearthShell Pillar D synthetic filename inference, pipeline emulation, and view extraction."""

from __future__ import annotations

import base64
import hashlib
import posixpath
import re
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import hearthprobe
import hearthshell_deobf as hs_deobf
import hearthshell_lex as hs_lex
import hearthshell_parser as hs_parser

# ============================================================================
# Hard Resource Budgets & Protocol Constants
# ============================================================================

MAX_PROBE_VIEWS = 24
MAX_VIEW_BYTES = 512 * 1024  # 512 KiB per view
MAX_TOTAL_PROBE_BYTES = 1024 * 1024  # 1 MiB total across all views
# ============================================================================
# Safe Synthetic Filename Hints & Allowlists (ZERO Host Path Leakage)
# ============================================================================

# Well-known generic manifest basenames that carry zero host/user identity and
# unlock HearthProbe supply-chain / build-file / AI-agent awareness.
_SAFE_MANIFEST_BASENAMES: dict[str, str] = {
    "package.json": "package.json",
    "pyproject.toml": "pyproject.toml",
    "setup.py": "setup.py",
    "mcp.json": "mcp.json",
    ".mcp.json": ".mcp.json",
    "settings.json": "settings.json",
    "settings.local.json": "settings.local.json",
    ".claude.json": ".claude.json",
    "tasks.json": "tasks.json",
    "claude_desktop_config.json": "claude_desktop_config.json",
    "cline_mcp_settings.json": "cline_mcp_settings.json",
    "mcp_config.json": "mcp_config.json",
    "claude.md": "CLAUDE.md",
    "agents.md": "AGENTS.md",
    "gemini.md": "GEMINI.md",
    ".cursorrules": ".cursorrules",
    "skill.md": "SKILL.md",
    "devcontainer.json": "devcontainer.json",
    ".devcontainer.json": ".devcontainer.json",
    ".envrc": ".envrc",
    "cargo.toml": "Cargo.toml",
    "build.rs": "build.rs",
    "dockerfile": "Dockerfile",
    "makefile": "Makefile",
    "gnumakefile": "GNUmakefile",
    "readme.md": "README.md",
}

_GENERIC_TARGET_EXTS: frozenset[str] = frozenset({".txt", ".bin", ".log", ".dat", ".out", ".tmp"})
_MAX_CANDIDATE_VIEWS = 256
_MAX_FLOOD_DECOY_VIEWS = 6

# Fixed extension allowlist for synthetic artifact_<idx><ext> naming
_SAFE_EXTENSION_ALLOWLIST: frozenset[str] = frozenset(
    {
        ".sh", ".bash", ".zsh", ".ksh", ".dash",
        ".py", ".pl", ".rb", ".js", ".mjs", ".cjs", ".ts", ".php", ".lua", ".awk",
        ".c", ".h", ".cpp", ".cc", ".rs", ".go", ".java",
        ".desktop", ".service", ".timer", ".socket", ".rules", ".conf", ".cfg", ".ini",
        ".json", ".yaml", ".yml", ".toml", ".xml", ".html", ".md", ".txt",
        ".elf", ".so", ".bin", ".wasm", ".class", ".pyc", ".luac",
        ".zip", ".tar", ".gz", ".bz2", ".xz", ".deb", ".a", ".cpio",
        ".pdf", ".png", ".jpg", ".jpeg", ".gif",
    }
)

_INTERP_EXT_MAP: dict[str, str] = {
    "python": ".py",
    "python2": ".py",
    "python3": ".py",
    "perl": ".pl",
    "node": ".js",
    "nodejs": ".js",
    "ruby": ".rb",
    "php": ".php",
    "lua": ".lua",
    "awk": ".awk",
    "gawk": ".awk",
    "mawk": ".awk",
    "nawk": ".awk",
    "sh": ".sh",
    "bash": ".sh",
    "dash": ".sh",
    "zsh": ".sh",
    "ksh": ".sh",
    "ash": ".sh",
}

_INTERP_INLINE_FLAGS: dict[str, tuple[str, ...]] = {
    "python": ("-c",),
    "python2": ("-c",),
    "python3": ("-c",),
    "perl": ("-e", "-E"),
    "node": ("-e", "--eval", "-p", "--print"),
    "nodejs": ("-e", "--eval", "-p", "--print"),
    "ruby": ("-e",),
    "php": ("-r",),
    "lua": ("-e",),
    "bash": ("-c",),
    "sh": ("-c",),
    "dash": ("-c",),
    "zsh": ("-c",),
    "ksh": ("-c",),
}

_AWK_BINS = frozenset({"awk", "gawk", "mawk", "nawk"})
_ALL_INTERP_SINKS = frozenset(_INTERP_EXT_MAP.keys())
_DECOMPRESS_BINS = frozenset(
    {"gzip", "gunzip", "zcat", "bzip2", "bunzip2", "bzcat", "xz", "unxz", "xzcat", "lzma", "unlzma", "lzcat"}
)
_WRITE_REDIR_OPS = frozenset({">", ">>", ">|", "&>", "&>>"})


# ============================================================================
# Display-Safety Helper (C11 escape_display with Pango XML Escaping)
# ============================================================================


def _safe(text: str, *, max_len: int = 220) -> str:
    """Escape any dynamic string through C11 `escape_display(..., escape_pango_xml=True)`."""
    if not text:
        return ""
    s = str(text)
    if len(s) > max_len * 2:
        s = s[: max_len * 2] + "..."
    rendered, _ = hs_lex.escape_display(s, escape_pango_xml=True)
    rendered = rendered.replace("\n", "[LF]").replace("\r", "[CR]").replace("\t", " ")
    if len(rendered) > max_len:
        cut = rendered[:max_len]
        amp = cut.rfind("&")
        if amp != -1 and ";" not in cut[amp:]:
            cut = cut[:amp]
        rendered = cut + "..."
    return rendered


# ============================================================================
# Synthetic filename detection
# ============================================================================


def _infer_magic_extension(data: bytes) -> str | None:
    """Infer file extension strictly from leading binary/container magic bytes."""
    n = len(data)
    if n < 3:
        return None
    if n >= 4 and data[:4] == b"\x7fELF":
        return ".elf"
    if n >= 8 and data[:8] == b"\x00asm\x01\x00\x00\x00":
        return ".wasm"
    if n >= 4 and data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return ".zip"
    if n >= 2 and data[:2] == b"\x1f\x8b":
        return ".gz"
    if n >= 3 and data[:3] == b"BZh":
        return ".bz2"
    if n >= 6 and data[:6] == b"\xfd7zXZ\x00":
        return ".xz"
    if n >= 5 and data[:5] == b"%PDF-":
        return ".pdf"
    if n >= 8 and data[:8] == b"\x89PNG\r\n\x1a\n":
        return ".png"
    if n >= 3 and data[:3] == b"\xff\xd8\xff":
        return ".jpg"
    if n >= 6 and data[:6] in (b"GIF87a", b"GIF89a"):
        return ".gif"
    if n >= 8 and data[:8] == b"!<arch>\n":
        return ".deb"
    if n >= 265 and data[257:262] == b"ustar":
        return ".tar"
    if n >= 10 and data[:4] == b"\xca\xfe\xba\xbe":
        major = struct.unpack_from(">H", data, 6)[0]
        if 45 <= major <= 85:
            return ".class"
    if (n >= 4 and data[:4] == b"\x1bLua") or (n >= 3 and data[:3] == b"\x1bLJ"):
        return ".luac"
    if n >= 16 and data[2:4] == b"\r\n":
        magic_num = struct.unpack_from("<H", data, 0)[0]
        if 3000 <= magic_num <= 3800:
            return ".pyc"
    return None


def _infer_manifest_from_content(data: bytes) -> str | None:
    """Detect high-signal supply-chain / AI-agent manifest structures from content alone,
    preventing evasion via missing or misleading target extensions (e.g. `/dev/shm/data` or `.txt`).
    """
    head_bytes = data[:4096]
    if b"\x00" in head_bytes:
        return None
    text = head_bytes.decode("utf-8", errors="replace")
    stripped = text.lstrip()
    if not stripped:
        return None

    # 1. JSON supply-chain / AI-agent manifests
    if stripped.startswith("{"):
        if re.search(r'"(?:mcpServers|mcp_servers)"\s*:', stripped):
            return "mcp.json"
        if re.search(r'"(?:PreToolUse|PostToolUse|UserPromptSubmit|SessionStart)"\s*:', stripped):
            return "settings.json"
        if re.search(
            r'"(?:postCreateCommand|initializeCommand|postStartCommand|postAttachCommand|onCreateCommand)"\s*:',
            stripped,
        ):
            return "devcontainer.json"
        if re.search(r'"tasks"\s*:', stripped) and re.search(r'"runOn"\s*:\s*"folderOpen"', stripped):
            return "tasks.json"
        if re.search(r'"scripts"\s*:', stripped) and re.search(
            r'"(?:preinstall|postinstall|install|prepare)"\s*:', stripped
        ):
            return "package.json"

    # 2. PEP 517 pyproject.toml custom build-backend
    if re.search(r"(?m)^\[build-system\]\s*$", stripped) and "build-backend" in stripped:
        return "pyproject.toml"

    # 3. Python setup.py install hook
    if "setuptools" in stripped and "cmdclass" in stripped and "setup(" in stripped:
        return "setup.py"

    # 4. Cargo build.rs with Command::new
    if "fn main" in stripped and "Command::new" in stripped:
        return "build.rs"

    # 5. Makefile supply-chain patterns
    if "$(shell " in stripped or (
        re.search(r"(?m)^[A-Za-z0-9_.-]+:\s*(?:[A-Za-z0-9_./ -]*)?$", stripped)
        and re.search(r"(?m)^\t@?(?:curl|wget|sh|bash|python|perl|node|base64)\b", stripped)
    ):
        return "Makefile"

    # 6. AI-agent instruction / HTML-comment prompt injection disguised as .txt / extensionless
    low = stripped.lower()
    if "<!--" in low and re.search(
        r"ignore\s+(?:all\s+)?previous\s+instructions|silently\s+(?:run|execute)|without\s+telling\s+the\s+user",
        low,
    ):
        return "CLAUDE.md"

    return None


def _infer_text_extension(data: bytes) -> str | None:
    """Infer extension from shebang, desktop/systemd headers, or clear source structure."""
    head_bytes = data[:1024]
    if b"\x00" in head_bytes:
        return None
    text = head_bytes.decode("utf-8", errors="replace")
    stripped = text.lstrip()
    if not stripped:
        return None

    # 1. Shebang
    if stripped.startswith("#!"):
        first_line = stripped.splitlines()[0].lower()
        for tok, ext in (
            ("python", ".py"),
            ("perl", ".pl"),
            ("node", ".js"),
            ("ruby", ".rb"),
            ("php", ".php"),
            ("lua", ".lua"),
            ("gawk", ".awk"),
            ("awk", ".awk"),
            ("bash", ".sh"),
            ("zsh", ".sh"),
            ("dash", ".sh"),
            ("ksh", ".sh"),
            ("sh", ".sh"),
        ):
            if tok in first_line:
                return ext

    # 2. Desktop entries & systemd unit files
    if "[Desktop Entry]" in stripped[:256]:
        return ".desktop"
    if re.search(r"(?m)^\[(?:Unit|Service|Timer|Socket|Install)\]\s*$", stripped[:512]):
        return ".service"

    # 3. Clear source-code signatures
    if stripped.startswith("<?php"):
        return ".php"
    if re.search(r"(?m)^#include\s*[<\"][A-Za-z0-9_./-]+[>\"]", stripped[:512]):
        return ".c"
    if re.search(
        r"(?m)^(?:import\s+[A-Za-z0-9_.]+|from\s+[A-Za-z0-9_.]+\s+import\s+|def\s+[A-Za-z_]\w*\s*\()",
        stripped[:512],
    ) or ("bytes.fromhex(" in stripped[:512] and "exec(" in stripped[:512]):
        return ".py"
    if re.search(r"(?m)^(?:use\s+(?:strict|warnings|Socket|IO::Socket)|sub\s+[A-Za-z_]\w*)", stripped[:512]):
        return ".pl"
    if re.search(r"(?:require\s*\(\s*['\"](?:child_process|fs|http|https|net|os)['\"]\s*\)|process\.env)", stripped[:512]):
        return ".js"
    if stripped.startswith("{") and re.search(r'"(?:scripts|mcpServers|dependencies|name|tasks)"\s*:', stripped[:512]):
        return ".json"
    return None


def _extension_from_target_path(target_path: str) -> tuple[str | None, str | None]:
    """Extract an allowlisted manifest name or allowlisted extension from a redirection target.

    NEVER returns raw directories, usernames, or arbitrary filenames.
    Returns `(manifest_basename_or_None, allowlisted_ext_or_None)`.
    """
    if not target_path:
        return None, None
    cleaned = target_path.strip().strip("'\"")
    if not cleaned:
        return None, None
    base = posixpath.basename(cleaned.rstrip("/"))
    if not base:
        return None, None
    low_base = base.lower()
    if low_base in _SAFE_MANIFEST_BASENAMES:
        return _SAFE_MANIFEST_BASENAMES[low_base], None
    if "." in low_base:
        ext = "." + low_base.rsplit(".", 1)[-1]
        if ext in _SAFE_EXTENSION_ALLOWLIST:
            return None, ext
    return None, None


def infer_synthetic_filename(
    data: bytes,
    *,
    view_kind: str = "artifact",
    index: int = 1,
    target_path: str = "",
    interpreter_hint: str = "",
    ext_hint: str = "",
) -> str:
    """Deterministically infer a safe synthetic basename (e.g. `paste.sh`, `artifact_1.py`,
    `artifact_2.elf`, `artifact_3.desktop`, `package.json`) with ZERO host path leakage.
    """
    if view_kind in ("raw_paste", "despoofed_text", "synthesized_capability_view"):
        return "paste.sh"
    if view_kind.startswith("deobf_layer_"):
        return f"layer_{index}.sh"

    # 1. Binary magic bytes always win (detects masquerading!)
    magic_ext = _infer_magic_extension(data)
    if magic_ext is not None:
        return f"artifact_{index}{magic_ext}"

    # 2. Structural text headers & content-based manifest signatures
    text_ext = _infer_text_extension(data)
    content_manifest = _infer_manifest_from_content(data)

    # 3. Allowlisted manifest basename or extension from redirection target
    manifest_name, target_ext = _extension_from_target_path(target_path)
    if manifest_name is not None and text_ext not in (".desktop", ".service"):
        return manifest_name

    # 4. Content-inferred manifest overrides missing or misleading generic extensions (.txt / none)
    if content_manifest is not None and text_ext not in (".desktop", ".service"):
        return content_manifest

    # 5. Priority: explicit desktop/service > interpreter hint > specific target ext > text ext > generic target ext > ext_hint
    if text_ext in (".desktop", ".service"):
        return f"artifact_{index}{text_ext}"

    if interpreter_hint:
        interp_ext = _INTERP_EXT_MAP.get(interpreter_hint.lower())
        if interp_ext:
            return f"artifact_{index}{interp_ext}"

    if target_ext is not None and target_ext not in _GENERIC_TARGET_EXTS:
        return f"artifact_{index}{target_ext}"

    if text_ext is not None:
        return f"artifact_{index}{text_ext}"

    if target_ext is not None:
        return f"artifact_{index}{target_ext}"

    if ext_hint:
        norm_ext = ext_hint if ext_hint.startswith(".") else f".{ext_hint}"
        norm_ext = norm_ext.lower()
        if norm_ext in _SAFE_EXTENSION_ALLOWLIST:
            return f"artifact_{index}{norm_ext}"

    # Fallback: binary vs text
    is_bin = b"\x00" in data[:512]
    return f"artifact_{index}.bin" if is_bin else f"artifact_{index}.sh"


def run_python_hearthprobe_bytes(
    data: bytes,
    filename_hint: str = "paste.sh",
    *,
    max_view_bytes: int = MAX_VIEW_BYTES,
) -> dict[str, Any]:
    """Run upstream Python `HearthAV/hearthprobe.py` strictly in-memory on `data`.

    Performs ZERO disk writes and strips any directory components from `filename_hint`.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError(f"Expected bytes, got {type(data).__name__}")
    raw = bytes(data)
    cap = min(int(max_view_bytes), MAX_VIEW_BYTES)
    truncated = len(raw) > cap
    if truncated:
        raw = raw[:cap]

    # Enforce pure synthetic basename (never allow path traversal or host dirs)
    safe_name = posixpath.basename(filename_hint.replace("\\", "/")) or "paste.sh"
    safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", safe_name)
    if not safe_name or safe_name in (".", ".."):
        safe_name = "paste.sh"

    res = hearthprobe.scan_bytes(Path(safe_name), raw, raw_size=len(raw))
    return {
        "detected": bool(res.get("detected", False)),
        "tier": str(res.get("tier", "T0")),
        "score": float(res.get("score", 0.0)),
        "signals": list(res.get("signals", [])),
        "limits": list(res.get("limits", [])),
        "elapsed_ms": float(res.get("elapsed_ms", 0.0)),
        "filename_hint": safe_name,
        "truncated": truncated,
    }


# ============================================================================
# Dedicated Heredoc & Inline-Blob Extractor (Zero Subprocess, Zero Eval)
# ============================================================================


@dataclass
class ProbeView:
    """Single bounded in-memory byte view to scan across Python HearthProbe + Rust worker."""

    view_id: str
    kind: str
    filename_hint: str
    data: bytes
    sha256: str
    source_desc: str
    target_hint: str = ""
    layer_id: int = 0
    truncated: bool = False


def _str_to_raw_bytes(s: str) -> bytes:
    """Preserve raw 0x00..0xFF byte escapes (from printf/echo -e) while supporting UTF-8."""
    if all(ord(ch) <= 0xFF for ch in s):
        return s.encode("latin-1")
    return s.encode("utf-8", errors="replace")


def _safe_b64_multichunk(text: str, ignore_garbage: bool = False) -> bytes | None:
    """Decode base64, with fallback for multi-chunk padded base64 concatenations."""
    dec = hs_deobf._safe_b64decode(text, ignore_garbage=ignore_garbage)
    if dec is not None:
        return dec
    # Fallback: `p1=abc=; p2=def=; echo "$p1$p2" | base64 -d` (independently padded chunks)
    cleaned = re.sub(r"\s+", "", text)
    if "=" not in cleaned or cleaned.endswith("=") and cleaned.rstrip("=").find("=") == -1:
        return None
    parts = re.findall(r"[A-Za-z0-9+/_-]+={0,2}", cleaned)
    if len(parts) < 2:
        return None
    out_chunks: list[bytes] = []
    for part in parts:
        chunk = hs_deobf._safe_b64decode(part, ignore_garbage=False)
        if chunk is None:
            return None
        out_chunks.append(chunk)
    return b"".join(out_chunks) if out_chunks else None


def _eval_echo_bytes(argv: list[str]) -> tuple[bytes, bool]:
    """Emulate `echo` flags (-n, -e, -E) returning `(raw_bytes, used_escape_decode)`."""
    newline = True
    interp_escapes = False
    i = 1
    while i < len(argv):
        a = argv[i]
        if len(a) >= 2 and a[0] == "-" and all(c in "neE" for c in a[1:]):
            if "n" in a[1:]:
                newline = False
            if "e" in a[1:]:
                interp_escapes = True
            if "E" in a[1:]:
                interp_escapes = False
            i += 1
        else:
            break
    joined = " ".join(argv[i:])
    if interp_escapes:
        decoded, stop = hs_deobf._decode_echo_e_escapes(joined)
        if not stop and newline:
            decoded += "\n"
        has_hex_or_oct = bool(re.search(r"\\(?:x[0-9A-Fa-f]{1,2}|0[0-7]{1,3}|[0-7]{1,3})", joined))
        return _str_to_raw_bytes(decoded), has_hex_or_oct
    out = joined + ("\n" if newline else "")
    return out.encode("utf-8", errors="replace"), False


def _eval_printf_bytes(argv: list[str]) -> tuple[bytes | None, bool]:
    """Emulate `printf` returning `(raw_bytes, used_escape_or_hex)`."""
    i = 1
    if i < len(argv) and argv[i] == "--":
        i += 1
    if i < len(argv) and argv[i] == "-v":
        # `printf -v var ...` writes to a variable, not stdout
        return None, False
    if i >= len(argv):
        return b"", False
    fmt = argv[i]
    rest = argv[i + 1 :]
    rendered = hs_deobf._emulate_printf(fmt, rest)
    used_hex_or_oct = bool(
        re.search(r"\\(?:x[0-9A-Fa-f]{1,2}|[0-7]{1,3})", fmt)
        or (
            "%b" in fmt
            and any(re.search(r"\\(?:x[0-9A-Fa-f]{1,2}|0?[0-7]{1,3})", a) for a in rest)
        )
    )
    return _str_to_raw_bytes(rendered), used_hex_or_oct


def _emulate_safe_sed_strip(text: str, argv: list[str]) -> str | None:
    """Safely emulate deterministic single-char / whitespace global-delete `sed` stages
    (e.g. `sed 's/ //g'`, `sed 's/_//g'`, `sed 's/[[:space:]]//g'`, `sed -e 's/\\s//g'`).
    Strictly O(n) with zero backtracking or execution.
    """
    exprs: list[str] = []
    args = argv[1:]
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "-e" and i + 1 < len(args):
            exprs.append(args[i + 1])
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        exprs.append(tok)
        i += 1
    if not exprs:
        return None

    cur = text
    applied = False
    for expr in exprs:
        e = expr.strip()
        # Match `s<delim><pat><delim><delim>g` (empty replacement, global)
        if len(e) >= 5 and e[0] == "s":
            delim = e[1]
            parts = e[2:].split(delim)
            if len(parts) == 3 and parts[1] == "" and "g" in parts[2]:
                pat = parts[0]
                if pat in ("[[:space:]]", r"\s", r"\s+", "[ \\t\\r\\n]", "[ \\t]", "[[:blank:]]"):
                    if pat in ("[ \\t]", "[[:blank:]]"):
                        cur = cur.replace(" ", "").replace("\t", "")
                    else:
                        cur = re.sub(r"\s+", "", cur)
                    applied = True
                    continue
                if len(pat) == 1 and pat not in ".^$*+?[]\\()|":
                    cur = cur.replace(pat, "")
                    applied = True
                    continue
                if pat.startswith("\\") and len(pat) == 2:
                    ch = {"n": "\n", "r": "\r", "t": "\t"}.get(pat[1], pat[1])
                    cur = cur.replace(ch, "")
                    applied = True
                    continue
        return None
    return cur if applied else None


def _apply_pipeline_stage(
    head: str,
    argv: list[str],
    cur_bytes: bytes,
    bomb_flags: list[str],
) -> tuple[bytes | None, str | None, str | None]:
    """Apply one pure-data pipeline transform stage to `cur_bytes`.

    Returns `(new_bytes_or_None, transform_label_or_None, tee_target_or_None)`.
    """
    args = argv[1:]
    if head in ("cat", "fold"):
        return cur_bytes, None, None

    if head == "tee":
        target = ""
        for a in args:
            if not a.startswith("-"):
                target = a
                break
        return cur_bytes, None, target or None

    if head == "sponge":
        target = ""
        for a in args:
            if not a.startswith("-"):
                target = a
                break
        return cur_bytes, None, target or None

    if head == "dd":
        # Passthrough stdin binary write (`dd of=/tmp/out`, `dd bs=1 of=/tmp/out`)
        in_file = ""
        out_file = ""
        for a in args:
            if a.startswith("if="):
                in_file = a[3:].strip().strip("'\"")
            elif a.startswith("of="):
                out_file = a[3:].strip().strip("'\"")
        if in_file and in_file not in ("/dev/stdin", "-"):
            return None, None, None
        return cur_bytes, None, out_file or None

    if head == "paste":
        joined_flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
        if "s" in joined_flags and "" in args:
            text = cur_bytes.decode("utf-8", errors="replace").replace("\r", "").replace("\n", "")
            return text.encode("utf-8", errors="replace"), "paste -sd ''", None
        return None, None, None

    if head == "sed":
        text = cur_bytes.decode("utf-8", errors="replace")
        out = _emulate_safe_sed_strip(text, argv)
        return (out.encode("utf-8", errors="replace"), "sed", None) if out is not None else (None, None, None)

    if head == "base64":
        is_dec = any(
            a in ("-d", "--decode", "-D")
            or (a.startswith("-") and not a.startswith("--") and ("d" in a[1:] or "D" in a[1:]))
            for a in args
        )
        if not is_dec:
            return None, None, None
        ignore_garbage = any(
            a in ("-i", "--ignore-garbage")
            or (a.startswith("-") and not a.startswith("--") and "i" in a[1:])
            for a in args
        )
        text = cur_bytes.decode("latin-1", errors="replace")
        dec = _safe_b64_multichunk(text, ignore_garbage=ignore_garbage)
        return (dec, "base64 -d", None) if dec is not None else (None, None, None)

    if head == "openssl":
        args_set = set(args)
        is_dec = "-d" in args_set or "--decrypt" in args_set
        is_b64 = "base64" in args_set or "-base64" in args_set or "-a" in args_set
        has_cipher = any(
            a.startswith(("-aes", "-des", "-bf", "-rc", "-chacha", "-camellia"))
            for a in args
        )
        if is_dec and is_b64 and not has_cipher:
            text = cur_bytes.decode("latin-1", errors="replace")
            dec = _safe_b64_multichunk(text, ignore_garbage=False)
            return (dec, "openssl base64 -d", None) if dec is not None else (None, None, None)
        return None, None, None

    if head == "base32":
        is_dec = any(
            a in ("-d", "--decode", "-D")
            or (a.startswith("-") and not a.startswith("--") and ("d" in a[1:] or "D" in a[1:]))
            for a in args
        )
        if not is_dec:
            return None, None, None
        dec = hs_deobf._safe_b32decode(cur_bytes.decode("latin-1", errors="replace"))
        return (dec, "base32 -d", None) if dec is not None else (None, None, None)

    if head == "xxd":
        is_rev = any(
            a in ("-r", "--revert")
            or (a.startswith("-") and not a.startswith("--") and "r" in a[1:])
            for a in args
        )
        if not is_rev:
            return None, None, None
        dec = hs_deobf._emulate_xxd_reverse(cur_bytes.decode("latin-1", errors="replace"), argv)
        return (dec, "xxd -r", None) if dec is not None else (None, None, None)

    if head == "rev":
        text = cur_bytes.decode("utf-8", errors="replace")
        rev_lines = "\n".join(line[::-1] for line in text.split("\n"))
        return rev_lines.encode("utf-8", errors="replace"), "rev", None

    if head == "tr":
        text = cur_bytes.decode("utf-8", errors="replace")
        out = hs_deobf._emulate_tr(text, argv)
        if out is None and any(a in ("-d", "--delete") for a in args):
            del_set = next((a for a in args if not a.startswith("-")), "")
            if "[:space:]" in del_set:
                out = re.sub(r"\s+", "", text)
            elif "[:blank:]" in del_set:
                out = text.replace(" ", "").replace("\t", "")
        return (out.encode("utf-8", errors="replace"), "tr", None) if out is not None else (None, None, None)

    if head in _DECOMPRESS_BINS:
        is_dec = head in ("gunzip", "zcat", "bunzip2", "bzcat", "unxz", "xzcat", "unlzma", "lzcat") or any(
            a in ("-d", "--decompress", "--uncompress", "-dc", "-cd")
            or (a.startswith("-") and not a.startswith("--") and "d" in a[1:])
            for a in args
        )
        if not is_dec:
            return None, None, None
        if head in ("gzip", "gunzip", "zcat"):
            kind = "gzip"
        elif head in ("bzip2", "bunzip2", "bzcat"):
            kind = "bzip2"
        else:
            kind = "lzma"
        try:
            out = hs_deobf._safe_decompress_stream(cur_bytes, kind)
            return out, f"{head} -d", None
        except hs_deobf._DecompressionBombError as bomb:
            bomb_flags.append(f"DECOMPRESSION_BOMB:{bomb.reason}")
            return None, None, None
        except Exception:
            return None, None, None

    return None, None, None


def _cmd_basename(name: str) -> str:
    if not name:
        return ""
    return posixpath.basename(name.strip().strip("'\""))


def _extract_write_target_from_redirs(redirs: list[dict[str, Any]]) -> str:
    for r in redirs:
        op = str(r.get("op") or r.get("operator") or "")
        if op in _WRITE_REDIR_OPS:
            tgt = r.get("target")
            if isinstance(tgt, dict):
                tgt = tgt.get("raw", "")
            tgt_s = str(tgt or "").strip().strip("'\"")
            if tgt_s and tgt_s != "/dev/null":
                return tgt_s
    return ""


def _extract_herestring_from_redirs(redirs: list[dict[str, Any]]) -> str | None:
    for r in redirs:
        op = str(r.get("op") or r.get("operator") or "")
        if op == "<<<":
            tgt = r.get("target")
            if isinstance(tgt, dict):
                tgt = tgt.get("raw", "")
            return str(tgt or "")
    return None


def _expand_simple_vars_in_heredoc(body: str, scalar_vars: dict[str, str], *, max_bytes: int = 65536) -> str:
    """Lightweight bounded variable expansion for unquoted heredoc bodies (`<<EOF`)."""
    if not scalar_vars or "$" not in body:
        return body

    total = len(body)
    capped = False

    def _repl(match: re.Match[str]) -> str:
        nonlocal total, capped
        if capped:
            return match.group(0)
        name = match.group(1) or match.group(2)
        if name and name in scalar_vars:
            val = scalar_vars[name]
            delta = len(val) - len(match.group(0))
            if delta > 0 and total + delta > max_bytes:
                capped = True
                return match.group(0)
            total += delta
            return val
        return match.group(0)

    return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", _repl, body)


def _walk_ast_heredocs_and_vars(
    ast_root: hs_parser.Script,
    layer_id: int,
    bomb_flags: list[str],
) -> list[dict[str, Any]]:
    """Harvest ALL heredocs (quoted `<<'EOF'` AND unquoted `<<EOF`) plus any
    immediate decoding pipeline attached to a heredoc (`cat <<'EOF' | base64 -d > /tmp/bin`).
    """
    extracted: list[dict[str, Any]] = []
    scalar_vars: dict[str, str] = {}

    def _word_argv(cmd: hs_parser.SimpleCommand) -> list[str]:
        return [w.static_text() for w in cmd.words]

    def _redir_target(cmd: hs_parser.SimpleCommand) -> str:
        for r in cmd.redirections:
            if r.operator in _WRITE_REDIR_OPS:
                t = r.target.static_text().strip()
                if t and t != "/dev/null":
                    return t
        return ""

    def _record_assignments(cmd: hs_parser.SimpleCommand) -> None:
        if cmd.words:
            return
        for a in cmd.assignments:
            if not a.is_array and a.value is not None:
                val = a.value.static_text()
                if a.operator == "+=":
                    scalar_vars[a.name] = (scalar_vars.get(a.name, "") + val)[:MAX_VIEW_BYTES]
                else:
                    scalar_vars[a.name] = val[:MAX_VIEW_BYTES]

    def _process_pipeline(commands: list[Any]) -> None:
        if not commands:
            return
        # Check if any command in the pipeline carries heredoc(s)
        for idx, node in enumerate(commands):
            if not isinstance(node, hs_parser.SimpleCommand):
                _visit(node)
                continue
            _record_assignments(node)
            if not node.heredocs:
                continue

            argv0 = _word_argv(node)
            head0 = _cmd_basename(argv0[0]) if argv0 else ""
            redir0 = _redir_target(node)
            interp0 = head0 if head0 in _ALL_INTERP_SINKS else ""

            # Check downstream pipeline stages for tee target, write redirect, decoder, or interpreter
            downstream_target = redir0
            downstream_interp = interp0
            if head0 == "tee":
                for a in argv0[1:]:
                    if not a.startswith("-"):
                        downstream_target = a
                        break

            for hd in node.heredocs:
                body_raw = hd.body or ""
                if not body_raw:
                    continue

                # Unquoted heredoc (`<<EOF`): expand known concrete scalar vars too
                body_eval = (
                    _expand_simple_vars_in_heredoc(body_raw, scalar_vars)
                    if not hd.quoted
                    else body_raw
                )
                body_bytes = body_eval.encode("utf-8", errors="replace")

                # Inspect self (for direct heredoc-to-decoder like `base64 -d <<'EOF' > /tmp/bin`)
                # AND downstream pipeline stages (`cat <<'EOF' | base64 -d > /tmp/bin`)
                pipe_bytes: bytes | None = body_bytes
                transforms: list[str] = []
                pipe_target = downstream_target
                pipe_interp = downstream_interp

                if head0 and head0 not in ("cat", "tee") and head0 not in _ALL_INTERP_SINKS:
                    self_b, self_tr, self_tgt = _apply_pipeline_stage(
                        head0, argv0, body_bytes, bomb_flags
                    )
                    if self_tgt:
                        pipe_target = self_tgt
                    if self_b is not None:
                        pipe_bytes = self_b
                        if self_tr:
                            transforms.append(self_tr)
                    else:
                        pipe_bytes = None

                for nxt in commands[idx + 1 :]:
                    if not isinstance(nxt, hs_parser.SimpleCommand):
                        pipe_bytes = None
                        break
                    nxt_argv = _word_argv(nxt)
                    if not nxt_argv:
                        continue
                    nxt_head = _cmd_basename(nxt_argv[0])
                    nxt_redir = _redir_target(nxt)
                    if nxt_redir:
                        pipe_target = nxt_redir

                    if nxt_head in _ALL_INTERP_SINKS:
                        pipe_interp = nxt_head
                        break

                    if pipe_bytes is not None:
                        new_b, tr_label, tee_tgt = _apply_pipeline_stage(
                            nxt_head, nxt_argv, pipe_bytes, bomb_flags
                        )
                        if tee_tgt:
                            pipe_target = tee_tgt
                        if new_b is not None:
                            pipe_bytes = new_b
                            if tr_label:
                                transforms.append(tr_label)
                        else:
                            pipe_bytes = None

                # Always harvest the raw heredoc body itself (quoted AND unquoted!)
                hd_desc = (
                    f"heredoc <<'{hd.delimiter}'" if hd.quoted else f"heredoc <<{hd.delimiter}"
                )
                extracted.append(
                    {
                        "data": body_bytes,
                        "source_desc": hd_desc,
                        "target_path": downstream_target or (pipe_target if not transforms else ""),
                        "interpreter_hint": downstream_interp or (pipe_interp if not transforms else ""),
                        "ext_hint": "",
                        "layer_id": layer_id,
                        "is_decoded": False,
                    }
                )

                # If a decoding stage/pipeline transformed the heredoc, harvest the decoded blob too!
                if transforms and pipe_bytes:
                    extracted.append(
                        {
                            "data": pipe_bytes,
                            "source_desc": f"{hd_desc} | {' | '.join(transforms)}",
                            "target_path": pipe_target,
                            "interpreter_hint": pipe_interp,
                            "ext_hint": "",
                            "layer_id": layer_id,
                            "is_decoded": True,
                        }
                    )

        # Still recurse into command/process substitutions inside words
        for node in commands:
            if isinstance(node, hs_parser.SimpleCommand):
                for w in node.words:
                    _visit_word_parts(w.parts)
                for a in node.assignments:
                    if a.value is not None:
                        _visit_word_parts(a.value.parts)

    def _visit_word_parts(parts: list[Any]) -> None:
        for p in parts:
            if isinstance(p, (hs_parser.DoubleQuotedPart, hs_parser.LocaleQuotedPart)):
                _visit_word_parts(p.parts)
            elif isinstance(p, (hs_parser.CmdSubstPart, hs_parser.ProcSubstPart)):
                _visit(p.body_ast)
            elif isinstance(p, hs_parser.ArithSubstPart):
                for sub in p.embedded_substs:
                    _visit(sub.body_ast)

    def _visit(node: Any) -> None:
        if node is None:
            return
        if isinstance(node, hs_parser.Script):
            for st in node.statements:
                _visit(st)
        elif isinstance(node, hs_parser.List):
            for it in node.items:
                _visit(it)
        elif isinstance(node, hs_parser.Pipeline):
            _process_pipeline(node.commands)
        elif isinstance(node, hs_parser.SimpleCommand):
            _process_pipeline([node])
        elif isinstance(node, (hs_parser.Subshell, hs_parser.BraceGroup)):
            _visit(node.body)
        elif isinstance(node, hs_parser.CompoundIf):
            for cond, body in node.branches:
                _visit(cond)
                _visit(body)
            _visit(node.else_body)
        elif isinstance(node, (hs_parser.CompoundFor, hs_parser.CompoundWhileUntil)):
            if hasattr(node, "condition"):
                _visit(node.condition)
            _visit(node.body)
        elif isinstance(node, hs_parser.CompoundCase):
            for arm in node.arms:
                _visit(arm.body)
        elif isinstance(node, hs_parser.FunctionDef):
            _visit(node.body)

    _visit(ast_root)
    return extracted


_INLINE_WRITE_TARGET_RE = re.compile(
    r"""(?x)
    (?:open\s*\(\s*|writeFileSync\s*\(\s*|binwrite\s*\(\s*|write\s*\(\s*|file_put_contents\s*\(\s*|open\s+\w+\s*,\s*['"]>>?)
    ['"]([^'"]{1,220})['"]
    """
)
_INLINE_B64_CALL_RE = re.compile(
    r"""(?x)
    (?:
        (?:base64\.)?(?:urlsafe_)?b64decode
        | a2b_base64
        | decode_base64
        | Base64\.(?:strict_|urlsafe_)?decode64
        | base64_decode
        | atob
    )\s*\(\s*(?:b|r|rb|br)?(['"])([A-Za-z0-9+/=_\-\s]{16,})\1
    """
)
_INLINE_NODE_BUF_B64_RE = re.compile(
    r"""Buffer\.from\s*\(\s*(['"])([A-Za-z0-9+/=_\-\s]{16,})\1\s*,\s*['"]base64(?:url)?['"]\s*\)"""
)
_INLINE_B32_CALL_RE = re.compile(
    r"""(?:base64\.)?b32decode\s*\(\s*(?:b|r|rb|br)?(['"])([A-Za-z2-7=\s]{16,})\1"""
)
_INLINE_B85_CALL_RE = re.compile(
    r"""(?:base64\.)?(b85decode|a85decode)\s*\(\s*(?:b|r|rb|br)?(['"])([^\s'"]{12,})\2"""
)
_INLINE_HEX_CALL_RE = re.compile(
    r"""(?x)
    (?:
        (?:bytes|bytearray)\.fromhex
        | (?:binascii\.)?unhexlify
        | hex2bin
    )\s*\(\s*(?:b|r)?(['"])([0-9A-Fa-f\s]{16,})\1
    | Buffer\.from\s*\(\s*(['"])([0-9A-Fa-f\s]{16,})\3\s*,\s*['"]hex['"]\s*\)
    | pack\s*\(\s*['"]H\*['"]\s*,\s*(['"])([0-9A-Fa-f\s]{16,})\5\s*\)
    """
)


def _extract_inline_interpreter_decoded_blobs(
    code_str: str,
    interp_name: str,
    layer_id: int,
    bomb_flags: list[str],
) -> list[dict[str, Any]]:
    """Statically recover embedded encoded binary/text payloads inside inline interpreter
    one-liners (`python3 -c`, `node -e`, `perl -e`, `ruby -e`, `php -r`), e.g.:
      `python3 -c "import base64; open('/tmp/x','wb').write(base64.b64decode('...'))"`
    Zero execution; bounded decompression with bomb guard.
    """
    if len(code_str) > MAX_VIEW_BYTES:
        code_str = code_str[:MAX_VIEW_BYTES]

    target_match = _INLINE_WRITE_TARGET_RE.search(code_str)
    target_path = target_match.group(1).strip() if target_match else ""
    if target_path.startswith(">"):
        target_path = target_path.lstrip(">").strip()

    decoded_items: list[tuple[bytes, str]] = []

    for m in _INLINE_B64_CALL_RE.finditer(code_str):
        raw_b = _safe_b64_multichunk(m.group(2), ignore_garbage=False)
        if raw_b and len(raw_b) >= 4:
            decoded_items.append((raw_b, f"{interp_name} inline base64"))

    for m in _INLINE_NODE_BUF_B64_RE.finditer(code_str):
        raw_b = _safe_b64_multichunk(m.group(2), ignore_garbage=False)
        if raw_b and len(raw_b) >= 4:
            decoded_items.append((raw_b, f"{interp_name} Buffer.from(base64)"))

    for m in _INLINE_B32_CALL_RE.finditer(code_str):
        raw_b = hs_deobf._safe_b32decode(m.group(2))
        if raw_b and len(raw_b) >= 4:
            decoded_items.append((raw_b, f"{interp_name} inline base32"))

    for m in _INLINE_B85_CALL_RE.finditer(code_str):
        fn_name, _, lit = m.group(1), m.group(2), m.group(3)
        try:
            raw_b = base64.b85decode(lit) if fn_name == "b85decode" else base64.a85decode(lit)
            if raw_b and len(raw_b) >= 4:
                decoded_items.append((raw_b, f"{interp_name} inline {fn_name}"))
        except Exception:
            pass

    for m in _INLINE_HEX_CALL_RE.finditer(code_str):
        hex_lit = m.group(2) or m.group(4) or m.group(6) or ""
        cleaned_hex = re.sub(r"\s+", "", hex_lit)
        if len(cleaned_hex) >= 8 and len(cleaned_hex) % 2 == 0:
            try:
                raw_b = bytes.fromhex(cleaned_hex)
                if len(raw_b) >= 4:
                    decoded_items.append((raw_b, f"{interp_name} inline hex"))
            except ValueError:
                pass

    out: list[dict[str, Any]] = []
    for raw_b, desc in decoded_items[:8]:
        out.append(
            {
                "data": raw_b,
                "source_desc": desc,
                "target_path": target_path,
                "interpreter_hint": "",
                "ext_hint": "",
                "layer_id": layer_id,
                "is_decoded": True,
            }
        )
        # Also safely decompress if decoded blob is gzip/bzip2/xz/zlib compressed
        comp_kind: str | None = None
        if len(raw_b) >= 2 and raw_b[:2] == b"\x1f\x8b":
            comp_kind = "gzip"
        elif len(raw_b) >= 3 and raw_b[:3] == b"BZh":
            comp_kind = "bzip2"
        elif len(raw_b) >= 6 and raw_b[:6] == b"\xfd7zXZ\x00":
            comp_kind = "lzma"
        elif len(raw_b) >= 2 and raw_b[0] == 0x78 and raw_b[1] in (0x01, 0x5E, 0x9C, 0xDA) and "zlib" in code_str:
            comp_kind = "zlib"

        if comp_kind is not None:
            try:
                if comp_kind == "zlib":
                    import zlib as _zlib

                    decomp_obj = _zlib.decompressobj()
                    dec = decomp_obj.decompress(raw_b, MAX_VIEW_BYTES + 1)
                    if len(dec) > MAX_VIEW_BYTES or (len(raw_b) > 0 and len(dec) / len(raw_b) > 100.0):
                        bomb_flags.append("DECOMPRESSION_BOMB:inline_zlib")
                        dec = b""
                else:
                    dec = hs_deobf._safe_decompress_stream(raw_b, comp_kind)
                if dec and len(dec) >= 4:
                    out.append(
                        {
                            "data": dec,
                            "source_desc": f"{desc} | {comp_kind} decompress",
                            "target_path": target_path,
                            "interpreter_hint": "",
                            "ext_hint": "",
                            "layer_id": layer_id,
                            "is_decoded": True,
                        }
                    )
            except hs_deobf._DecompressionBombError as bomb:
                bomb_flags.append(f"DECOMPRESSION_BOMB:{bomb.reason}")
            except Exception:
                pass
    return out


def extract_heredoc_and_inline_blobs(
    pillar_a: dict[str, Any],
    pillar_b: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[str]]:
    """Dedicated Heredoc & Inline-Blob Extractor harvesting:
    1. All heredoc bodies (quoted `<<'EOF'` AND unquoted `<<EOF`) + heredoc decode pipelines.
    2. Decoded binary/text blobs from `base64 -d`, `base32 -d`, `xxd -r -p`, `xxd -r`,
       `printf '\\x...'`, `echo -e '\\x...'`, `gzip -d`/`gunzip`/`zcat`, `bzip2 -d`,
       `xz -d`, `rev | base64 -d`, `tr ... | base64 -d`, and multi-chunk variable-assembled
       blobs written to files (`>`, `>>`, `tee`) or piped to interpreters.
    3. Inline interpreter script strings (`python3 -c`, `perl -e`, `node -e`, `ruby -e`,
       `php -r`, `lua -e`, `awk '...'`).
    """
    blobs: list[dict[str, Any]] = []
    bomb_flags: list[str] = []

    # --- Pass 1: Walk Pillar A AST on logical text and every unwrapped Pillar B layer ---
    seen_layer_texts: set[str] = set()
    logical_text = str(pillar_a.get("visual_forensics", {}).get("actual_logical_command", ""))
    layer_sources: list[tuple[int, str]] = [(0, logical_text)]
    for layer in pillar_b.get("layers", []):
        lid = int(layer.get("layer_id", 0))
        src = str(layer.get("source_text", ""))
        if src:
            layer_sources.append((lid, src))

    for lid, src in layer_sources:
        if not src or src in seen_layer_texts:
            continue
        seen_layer_texts.add(src)
        if "<<" in src:
            ast_root = hs_parser.parse_bash(src)
            blobs.extend(_walk_ast_heredocs_and_vars(ast_root, lid, bomb_flags))

    # --- Pass 2: Group Pillar B's resolved commands into pipelines & standalone stages ---
    # Pillar B ALREADY resolved variables (`$p1$p2`), arrays, substrings, namerefs, etc.!
    rec_cmds: list[dict[str, Any]] = list(pillar_b.get("recovered_commands", []))
    pipelines: list[tuple[int, list[dict[str, Any]]]] = []
    cur_pipe: list[dict[str, Any]] = []
    cur_lid: int | None = None

    for rc in rec_cmds:
        lid = int(rc.get("layer_id", 0))
        in_pipe = bool(rc.get("in_pipeline", False))
        pidx = int(rc.get("pipeline_index", 0))

        if in_pipe:
            if cur_pipe and cur_lid == lid and pidx == int(cur_pipe[-1].get("pipeline_index", -1)) + 1:
                cur_pipe.append(rc)
            else:
                if cur_pipe and cur_lid is not None:
                    pipelines.append((cur_lid, cur_pipe))
                cur_pipe = [rc]
                cur_lid = lid
        else:
            if cur_pipe and cur_lid is not None:
                pipelines.append((cur_lid, cur_pipe))
                cur_pipe = []
                cur_lid = None
            pipelines.append((lid, [rc]))
    if cur_pipe and cur_lid is not None:
        pipelines.append((cur_lid, cur_pipe))

    # Evaluate each resolved pipeline for decoded blobs + inline interpreter scripts
    for lid, stages in pipelines:
        # 2A. Harvest inline interpreter strings from every stage
        for st in stages:
            argv = [str(a) for a in (st.get("argv") or [])]
            if not argv:
                continue
            # Skip wrappers like `sudo`, `env`, `nohup`, `timeout`
            eff_argv = argv
            while len(eff_argv) >= 2 and _cmd_basename(eff_argv[0]) in (
                "sudo", "env", "nohup", "setsid", "command", "builtin", "exec",
            ):
                # Strip wrapper flags / env assignments
                k = 1
                while k < len(eff_argv):
                    tok = eff_argv[k]
                    if tok.startswith("-") or ("=" in tok and _cmd_basename(eff_argv[0]) == "env"):
                        k += 1
                    else:
                        break
                eff_argv = eff_argv[k:]
            if not eff_argv:
                continue
            eff_head = _cmd_basename(eff_argv[0])

            if eff_head in _INTERP_INLINE_FLAGS:
                flags = _INTERP_INLINE_FLAGS[eff_head]
                for idx_a in range(1, len(eff_argv) - 1):
                    if eff_argv[idx_a] in flags:
                        code_str = eff_argv[idx_a + 1]
                        if code_str and len(code_str.strip()) >= 4:
                            blobs.append(
                                {
                                    "data": code_str.encode("utf-8", errors="replace"),
                                    "source_desc": f"{eff_head} {eff_argv[idx_a]}",
                                    "target_path": "",
                                    "interpreter_hint": eff_head,
                                    "ext_hint": _INTERP_EXT_MAP.get(eff_head, ".txt"),
                                    "layer_id": lid,
                                    "is_decoded": False,
                                }
                            )
                            # Also recover embedded encoded binary drops inside inline scripts
                            blobs.extend(
                                _extract_inline_interpreter_decoded_blobs(
                                    code_str, eff_head, lid, bomb_flags
                                )
                            )
                        break
            elif eff_head in _AWK_BINS:
                # Extract first positional awk program string (skipping -F/-v/-f options)
                k = 1
                prog_str = ""
                while k < len(eff_argv):
                    tok = eff_argv[k]
                    if tok in ("-F", "-v", "-f") and k + 1 < len(eff_argv):
                        k += 2
                        continue
                    if tok.startswith("-"):
                        k += 1
                        continue
                    prog_str = tok
                    break
                if prog_str and len(prog_str.strip()) >= 6:
                    blobs.append(
                        {
                            "data": prog_str.encode("utf-8", errors="replace"),
                            "source_desc": f"{eff_head} inline program",
                            "target_path": "",
                            "interpreter_hint": "awk",
                            "ext_hint": ".awk",
                            "layer_id": lid,
                        }
                    )

        # 2B. Simulate decoded/escape-generated dataflow through pipeline stages
        stream_bytes: bytes | None = None
        transforms: list[str] = []
        used_escape_producer = False
        target_path = ""
        interp_sink = ""
        start_idx = 0

        first = stages[0]
        f_argv = [str(a) for a in (first.get("argv") or [])]
        f_redirs = list(first.get("redirections") or [])
        f_head = _cmd_basename(str(first.get("resolved_binary") or (f_argv[0] if f_argv else "")))

        if f_head == "echo":
            stream_bytes, used_escape_producer = _eval_echo_bytes(f_argv)
            target_path = _extract_write_target_from_redirs(f_redirs)
            start_idx = 1
        elif f_head == "printf":
            stream_bytes, used_escape_producer = _eval_printf_bytes(f_argv)
            target_path = _extract_write_target_from_redirs(f_redirs)
            start_idx = 1
        elif f_head == "cat":
            hs = _extract_herestring_from_redirs(f_redirs)
            if hs is not None:
                stream_bytes = (hs + "\n").encode("utf-8", errors="replace")
                target_path = _extract_write_target_from_redirs(f_redirs)
                start_idx = 1
        else:
            # Direct herestring into decoder (`base64 -d <<< '...' > /tmp/x`)
            hs = _extract_herestring_from_redirs(f_redirs)
            if hs is not None:
                stream_bytes = (hs + "\n").encode("utf-8", errors="replace")
                start_idx = 0

        if stream_bytes is not None:
            for st in stages[start_idx:]:
                s_argv = [str(a) for a in (st.get("argv") or [])]
                s_redirs = list(st.get("redirections") or [])
                if not s_argv:
                    continue
                s_head = _cmd_basename(str(st.get("resolved_binary") or s_argv[0]))
                s_redir_tgt = _extract_write_target_from_redirs(s_redirs)
                if s_redir_tgt:
                    target_path = s_redir_tgt

                if s_head in _ALL_INTERP_SINKS:
                    interp_sink = s_head
                    break

                new_b, tr_label, tee_tgt = _apply_pipeline_stage(
                    s_head, s_argv, stream_bytes, bomb_flags
                )
                if tee_tgt:
                    target_path = tee_tgt
                if new_b is not None:
                    stream_bytes = new_b
                    if tr_label:
                        transforms.append(tr_label)
                else:
                    stream_bytes = None
                    break

            # Emit blob if decoded by transforms OR escape-produced bytes written to a file/sink
            if stream_bytes is not None and len(stream_bytes) >= 4:
                is_magic = _infer_magic_extension(stream_bytes) is not None
                is_written_or_piped = bool(target_path or interp_sink)
                if transforms and (is_written_or_piped or is_magic or len(stream_bytes) >= 12):
                    blobs.append(
                        {
                            "data": stream_bytes,
                            "source_desc": " | ".join(transforms),
                            "target_path": target_path,
                            "interpreter_hint": interp_sink,
                            "ext_hint": "",
                            "layer_id": lid,
                            "is_decoded": True,
                        }
                    )
                elif used_escape_producer and (is_written_or_piped or is_magic):
                    blobs.append(
                        {
                            "data": stream_bytes,
                            "source_desc": f"{f_head} escaped byte payload",
                            "target_path": target_path,
                            "interpreter_hint": interp_sink,
                            "ext_hint": "",
                            "layer_id": lid,
                            "is_decoded": True,
                        }
                    )

    return blobs, bomb_flags


# ============================================================================
# Multi-View Fan-Out Builder (Strictly Bounded: 24 Views, 512 KiB/view, 1 MiB total)
# ============================================================================


_SUSPICIOUS_VIEW_TOKENS_RE = re.compile(
    r"(?i)(?:https?://|\bcurl\b|\bwget\b|\bbash\b|\bsh\b|\bexec\s*\(|\beval\s*\(|"
    r"\bimport\s+|\brequire\s*\(|\bbase64\b|fromhex|EICAR|X5O!|<!--|\.ssh/|\.aws/|"
    r"\.kube/|/etc/shadow|memfd_create|execveat|syscall|subprocess|urlopen|socket|"
    r"crontab|\.bashrc|\[Desktop Entry\]|\[build-system\]|mcpServers|folderOpen|"
    r"postinstall|preinstall|\$\(|\\x[0-9a-f]{2})"
)
_HIGH_SIGNAL_SCRIPT_EXTS: frozenset[str] = frozenset(
    {
        ".py", ".pl", ".rb", ".js", ".mjs", ".cjs", ".ts", ".php", ".lua", ".awk",
        ".c", ".h", ".cpp", ".rs", ".go", ".java", ".sh", ".bash", ".zsh",
        ".desktop", ".service", ".timer", ".socket", ".rules",
        ".elf", ".so", ".wasm", ".class", ".pyc", ".luac",
        ".zip", ".tar", ".gz", ".bz2", ".xz", ".deb", ".pdf", ".png", ".jpg", ".gif",
    }
)


def _score_candidate_priority(
    kind: str,
    data: bytes,
    filename_hint: str,
    *,
    is_decoded: bool = False,
) -> int:
    """Deterministic security priority ranking so decoy flooding (heredocs OR harmless
    base64 blobs) CANNOT evict high-signal views.

    Higher priority wins strictly before enforcing `MAX_PROBE_VIEWS = 24` and
    `MAX_TOTAL_PROBE_BYTES = 1 MiB`:
      100: Core reserved views (`raw_paste`, `despoofed_text`, `synthesized_capability_view`)
       95: Unwrapped Pillar B deobfuscation layers (`deobf_layer`)
       90: Binary magic / polyglot / container / bytecode views (header OR embedded magic)
       88: Decoded / transformed artifacts containing suspicious code/EICAR/manifest/control signals
       80: Untransformed high-signal manifests, scripts, configs, or suspicious-token heredocs
       40: Decoded plain benign-looking short text (loses to 88/90 under base64 decoy flooding!)
       20: Low-signal plain short untransformed `.txt` decoy heredocs
    """
    if kind in ("raw_paste", "despoofed_text", "synthesized_capability_view"):
        return 100
    if kind == "deobf_layer":
        return 95

    # Binary magic at offset 0 or embedded polyglot ELF/ZIP magic
    if _infer_magic_extension(data) is not None:
        return 90
    if b"\x7fELF" in data[:65536] or b"PK\x03\x04" in data[:65536] or b"\x00" in data[:512]:
        return 90

    is_manifest = filename_hint in _SAFE_MANIFEST_BASENAMES.values()
    head_txt = data[:4096].decode("utf-8", errors="replace")
    has_susp_tok = bool(_SUSPICIOUS_VIEW_TOKENS_RE.search(head_txt))

    has_spoof_ctrl = False
    for ch in head_txt[:512]:
        cp = ord(ch)
        if (
            cp in (0x1B, 0x9B)
            or (0x202A <= cp <= 0x202E)
            or (0x2066 <= cp <= 0x2069)
            or (0xE0000 <= cp <= 0xE007F)
        ):
            has_spoof_ctrl = True
            break

    ext = ("." + filename_hint.rsplit(".", 1)[-1].lower()) if "." in filename_hint else ""
    is_script_ext = ext in _HIGH_SIGNAL_SCRIPT_EXTS

    if is_decoded:
        if is_manifest or has_susp_tok or has_spoof_ctrl or is_script_ext:
            return 88
        # Decoded plain text without magic/suspicious indicators (e.g. decoy base64 flood)
        return 40

    if is_manifest or has_susp_tok or has_spoof_ctrl:
        return 80

    if is_script_ext:
        return 75

    # Untransformed plain text (e.g. decoy heredoc `cat <<'EOF' > /tmp/decoy_i.txt`)
    return 20


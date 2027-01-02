# SPDX-License-Identifier: GPL-2.0-only
"""Pure Layer-1 rules for browser/Electron launch flags, app.asar tampering, and AI/IDE configs."""
import posixpath
import stat

BROWSER_DEBUG_FLAG = "Browser or Electron started with remote debugging enabled"
BROWSER_LOAD_EXT_FLAG = "Browser or Electron started with a sideloaded extension flag"
BROWSER_DISABLE_WEBSEC_FLAG = "Browser or Electron started with web security disabled"
BROWSER_TEMP_PROFILE_FLAG = "Browser or Electron started with a profile in a temporary or Downloads directory"
ELECTRON_ASAR_TAMPER = "System Electron app.asar has unexpected ownership or permissions"

BROWSER_RUNTIME_EXES = frozenset({
    "chrome", "chromium", "chromium-browser", "google-chrome", "google-chrome-stable",
    "brave", "brave-browser", "msedge", "microsoft-edge", "vivaldi", "vivaldi-bin",
    "opera", "firefox", "firefox-bin", "firefox-esr", "librewolf", "waterfox",
    "floorp", "zen", "zen-bin", "electron", "code", "cursor", "codium", "slack",
    "discord", "obsidian", "signal-desktop", "teams", "zed", "zed-editor",
})

SYSTEM_ELECTRON_PREFIXES = (
    "/usr/lib/",
    "/usr/lib64/",
    "/usr/share/",
    "/usr/local/lib/",
    "/usr/local/share/",
    "/opt/",
)

AI_IDE_CONFIG_PATHS = (
    ".config/Claude/claude_desktop_config.json",
    ".config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
    ".config/Code/User/mcp.json",
    ".gemini/antigravity/mcp_config.json",
    ".vscode/mcp.json",
    ".vscode/tasks.json",
    ".vscode/settings.json",
    ".cursor/mcp.json",
    ".claude/settings.json",
    ".mcp.json",
    ".codex/config.toml",
    ".gemini/settings.json",
    ".zed/settings.json",
    "AGENTS.md",
    "GEMINI.md",
    ".github/copilot-instructions.md",
)

_AI_DOT_DIRS = frozenset({
    ".claude", ".codex", ".cursor", ".gemini", ".github", ".vscode", ".zed", ".config",
})
_RISKY_PROFILE_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")
_RISKY_PROFILE_ROOTS = ("/tmp", "/var/tmp", "/dev/shm")
_MAX_ARGV_SCAN = 128
_MAX_TOKEN_LEN = 4096


def _to_text(value):
    if isinstance(value, (bytes, bytearray)):
        return bytes(value[:_MAX_TOKEN_LEN]).decode("utf-8", errors="ignore")
    if isinstance(value, str):
        return value[:_MAX_TOKEN_LEN]
    return ""


def is_browser_runtime_exe(exe_base):
    """Return True if exe_base (path or basename) names a tracked browser or Electron runtime."""
    text = _to_text(exe_base).removesuffix(" (deleted)")
    base = posixpath.basename(text).lower()
    if not base:
        return False
    return base in BROWSER_RUNTIME_EXES or (base.startswith("electron") and base[8:].isdigit())


def _is_risky_profile_dir(raw_path):
    """Return True if a browser --user-data-dir value targets /tmp, /var/tmp, /dev/shm, or Downloads."""
    if not raw_path or not raw_path.startswith("/") or "\x00" in raw_path:
        return False
    norm = posixpath.normpath(raw_path)
    if norm in _RISKY_PROFILE_ROOTS or norm.startswith(_RISKY_PROFILE_PREFIXES):
        return True
    return "/Downloads/" in (norm + "/")


def inspect_browser_launch_flags(exe_base, argv):
    """Inspect argv tokens of a browser or Electron launch for risky hijack/debug flags."""
    if not is_browser_runtime_exe(exe_base) or not argv:
        return ()
    tokens = [_to_text(tok) for tok in list(argv)[:_MAX_ARGV_SCAN]]
    start = 1 if (tokens and tokens[0] and not tokens[0].startswith("-")) else 0
    found = []

    def add(reason):
        if reason not in found:
            found.append(reason)

    idx = start
    while idx < len(tokens):
        tok = tokens[idx]
        idx += 1
        if tok == "--":
            break
        if tok in ("--remote-debugging-pipe", "--remote-debugging-port") or (
            tok.startswith("--remote-debugging-port=") and len(tok) > 24
        ):
            add(BROWSER_DEBUG_FLAG)
        elif tok == "--load-extension" or (
            tok.startswith("--load-extension=") and len(tok) > 17
        ):
            add(BROWSER_LOAD_EXT_FLAG)
        elif tok == "--disable-web-security":
            add(BROWSER_DISABLE_WEBSEC_FLAG)
        elif tok.startswith("--user-data-dir="):
            if _is_risky_profile_dir(tok.split("=", 1)[1]):
                add(BROWSER_TEMP_PROFILE_FLAG)
        elif tok == "--user-data-dir" and idx < len(tokens):
            if _is_risky_profile_dir(tokens[idx]):
                add(BROWSER_TEMP_PROFILE_FLAG)
            idx += 1
    return tuple(found)


def is_system_electron_asar(path_str):
    """Return True if path_str refers to an app.asar archive under a system Electron directory."""
    if not isinstance(path_str, str) or not path_str.startswith("/") or "\x00" in path_str:
        return False
    clean = path_str.removesuffix(" (deleted)")
    norm = posixpath.normpath(clean)
    if posixpath.basename(norm).lower() != "app.asar":
        return False
    return norm.startswith(SYSTEM_ELECTRON_PREFIXES)


def is_suspicious_asar_path_and_mode(path_str, st_uid, st_mode):
    """Flag non-root, symlinked, setuid/setgid, or group/world-writable system Electron app.asar."""
    if not is_system_electron_asar(path_str):
        return False
    if isinstance(st_uid, bool) or not isinstance(st_uid, int):
        return True
    if isinstance(st_mode, bool) or not isinstance(st_mode, int):
        return True
    fmt = stat.S_IFMT(st_mode)
    if fmt != 0 and not stat.S_ISREG(st_mode):
        return True
    if st_uid != 0:
        return True
    return bool(st_mode & 0o6022)


def is_ai_ide_config_target(path_str):
    """Return True if an absolute path targets a tracked AI/IDE config or home/dot-dir instructions."""
    if not isinstance(path_str, str) or not path_str.startswith("/") or "\x00" in path_str:
        return False
    norm = posixpath.normpath(path_str)
    for rel in AI_IDE_CONFIG_PATHS:
        if not norm.endswith("/" + rel):
            continue
        if rel.startswith("."):
            return True
        parts = norm.split("/")
        if any(part in _AI_DOT_DIRS for part in parts[:-1]):
            return True
        if (norm.startswith("/root/") and len(parts) >= 3) or (
            norm.startswith("/home/") and len(parts) >= 4
        ):
            return True
    return False

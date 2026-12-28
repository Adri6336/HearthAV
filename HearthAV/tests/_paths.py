# SPDX-License-Identifier: GPL-2.0-only
"""Shared path bootstrap for HearthAV test suites across repo checkout and staged trees."""
import os
from pathlib import Path
import sys

TESTS_ROOT = Path(__file__).resolve().parent
HEARTH_ROOT = TESTS_ROOT.parent
REPO_ROOT = HEARTH_ROOT.parent

INSTALLER_LIBS: tuple[str, ...] = (
    "lib_lifecycle.sh",
    "lib_priv.sh",
    "lib_platform.sh",
    "lib_tui.sh",
    "lib_cache.sh",
    "lib_seal_lease.sh",
    "lib_plan.sh",
    "lib_boot.sh",
    "lib_uninstall.sh",
    "lib_actions.sh",
    "lib_flows.sh",
)


def installer_script_paths(repo_root: Path = REPO_ROOT) -> list[Path]:
    """Return install-hearthav.sh followed by all sourced installer libraries in load order."""
    lib_dir = repo_root / "HearthAV" / "packaging" / "installer"
    return [repo_root / "install-hearthav.sh", *(lib_dir / name for name in INSTALLER_LIBS)]


def read_installer_lib(name: str, repo_root: Path = REPO_ROOT) -> str:
    """Read one modular installer library file by filename."""
    return (repo_root / "HearthAV" / "packaging" / "installer" / name).read_text(encoding="utf-8")


def read_installer_source(repo_root: Path = REPO_ROOT) -> str:
    """Return concatenated install-hearthav.sh + sourced libraries in exact load order."""
    return "\n".join(p.read_text(encoding="utf-8") for p in installer_script_paths(repo_root))


def ensure_paths() -> Path:
    """Register HearthAV runtime, packaging, source-domain, and test folders on sys.path."""
    candidates = [HEARTH_ROOT, HEARTH_ROOT / "packaging", TESTS_ROOT]
    src_dir = HEARTH_ROOT / "src"
    if os.path.isdir(src_dir):
        candidates.extend(sorted(p for p in src_dir.iterdir() if os.path.isdir(p)))
    for sub in sorted(p for p in TESTS_ROOT.iterdir() if os.path.isdir(p) and not p.name.startswith((".", "_"))):
        candidates.append(sub)
    for path in reversed(candidates):
        text = str(path)
        if text not in sys.path:
            sys.path.insert(0, text)
    return HEARTH_ROOT


def source_path(name: str) -> Path:
    """Locate a runtime/packaging/native/boot_rescue file in flat or organized checkout layout."""
    direct = HEARTH_ROOT / name
    if os.path.isfile(direct):
        return direct
    for subdir in (
        "packaging",
        "boot_rescue",
        "prebuilt",
        "docs/guides",
        "native/scanner",
        "native/shield",
        "native/offline",
        "native/immune",
        "native/hearthshell",
    ):
        cand = HEARTH_ROOT / subdir / name
        if os.path.isfile(cand):
            return cand
    src_dir = HEARTH_ROOT / "src"
    if os.path.isdir(src_dir):
        for sub in sorted(src_dir.iterdir()):
            cand = sub / name
            if os.path.isdir(sub) and os.path.isfile(cand):
                return cand
    return direct


ensure_paths()

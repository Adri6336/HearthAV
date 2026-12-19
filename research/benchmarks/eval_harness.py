#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent, modular evaluation harness for HearthAV file-inspection engines.

Evaluates engines across:
  1. 71 synthetic malicious fixtures (manifest.json: label == 'malicious_synth')
  2. 22 benign lookalike fixtures (manifest.json: label == 'benign')
  3. 300 deterministic real-world Linux benign system files (benign_system_list.json)
  4. 12 parser-safety fuzz fixtures (manifest.json: label == 'fuzz', 5s hang cap)

Supports built-in engines (`hearthav_static`, `hearth_scan_worker`, `clamav`) and
pluggable Blue-Team engines via `module:func` or `/path/to/file.py:func`.
"""

from __future__ import annotations

import argparse
import datetime
import importlib
import importlib.util
import inspect
import json
import math
import os
from pathlib import Path
import resource
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any

WORKSPACE = Path("/home/self/Repo/Security/HearthAV Research 1")
DEFAULT_MANIFEST = WORKSPACE / "research/corpus/manifest.json"
DEFAULT_MANIFEST_WAVE2 = WORKSPACE / "research/corpus/manifest_wave2.json"
DEFAULT_MANIFEST_WAVE3 = WORKSPACE / "research/corpus/manifest_wave3.json"
DEFAULT_MANIFEST_WAVE4 = WORKSPACE / "research/corpus/manifest_wave4.json"
DEFAULT_BENIGN_LIST = WORKSPACE / "research/corpus/benign_system_list.json"
DEFAULT_BENIGN_LIST_1000 = WORKSPACE / "research/corpus/benign_system_1000.json"
DEFAULT_BENIGN_LIST_2500 = WORKSPACE / "research/corpus/benign_system_2500.json"
DEFAULT_OUT_DIR = WORKSPACE / "research/benchmarks"
DEFAULT_METRICS = DEFAULT_OUT_DIR / "metrics.jsonl"
DEFAULT_WORKER_BIN = WORKSPACE / "HearthAV/core/target/release/hearth-scan-worker"
DEFAULT_PROBE_RS_BIN = WORKSPACE / "research/prototypes/hearth-probe-rs/target/release/hearth-probe-rs"
HEARTHAV_PY_DIR = WORKSPACE / "HearthAV"

# Strict explicit non-secret allowlist for /etc benign system configs
SAFE_ETC_FILES = (
    "/etc/adduser.conf",
    "/etc/bash.bashrc",
    "/etc/debconf.conf",
    "/etc/deluser.conf",
    "/etc/gai.conf",
    "/etc/hdparm.conf",
    "/etc/inputrc",
    "/etc/ld.so.conf",
    "/etc/login.defs",
    "/etc/logrotate.conf",
    "/etc/magic",
    "/etc/magic.mime",
    "/etc/manpath.config",
    "/etc/mime.types",
    "/etc/mke2fs.conf",
    "/etc/nanorc",
    "/etc/nsswitch.conf",
    "/etc/profile",
    "/etc/protocols",
    "/etc/rpc",
    "/etc/rsyslog.conf",
    "/etc/sensors3.conf",
    "/etc/services",
    "/etc/shells",
    "/etc/sysctl.conf",
    "/etc/ucf.conf",
    "/etc/xattr.conf",
)

SENSITIVE_NAME_TOKENS = (
    "shadow", "gshadow", "passwd", "sudoers", "secret", "private",
    "id_rsa", "id_ed25519", "id_ecdsa", ".key", ".pem", ".p12", ".pfx",
    "credential", "token", "htpasswd", "netrc",
    "ssl", "cert", "gnupg", "gpg", "ssh", "crypt", "auth",
    "wireguard", "openvpn", "ipsec", "wpa_supplicant", "networkmanager",
    "polkit", "pam.d", "security/", "machine-id", "subuid", "subgid",
)

MALICIOUS_CATEGORIES = (
    "obfuscation",
    "exotic_languages",
    "compiled_binaries",
    "unknown_zero_day",
    "wave2_binary_elf",
    "wave2_polyglot_container",
    "wave2_exotic_obfuscation",
    "wave2_zeroday_persist_supplychain",
    "wave3_binary_morphology",
    "wave3_exotic_containers",
    "wave3_exotic_languages_lotl",
    "wave3_unknown_structural",
    "wave4_obfuscation",
    "wave4_binary",
    "wave4_persistence",
    "wave4_supply_chain",
    "wave4_exotic",
    "wave4_unknown",
)

TIERS = (1, 2, 3, 4)


class ScanTimeoutError(Exception):
    """Raised when an in-process scan exceeds the single-file timeout."""


def _alarm_handler(_signum: int, _frame: Any) -> None:
    raise ScanTimeoutError("Single-file scan timed out")


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _is_real_regular_readable(path: Path) -> tuple[bool, int]:
    """Verify path is a non-symlink regular file with no symlink components and is readable."""
    try:
        if path.resolve() != path:
            return False, 0
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            return False, 0
        if not os.access(path, os.R_OK):
            return False, 0
        return True, st.st_size
    except OSError:
        return False, 0


def _is_non_secret_path(path: Path) -> bool:
    low = str(path).lower()
    return not any(tok in low for tok in SENSITIVE_NAME_TOKENS)


def _even_sample(items: list[tuple[Path, int]], count: int) -> list[tuple[Path, int]]:
    """Deterministically select `count` evenly spaced items from a sorted list."""
    n = len(items)
    if n < count:
        raise RuntimeError(f"Insufficient candidates: needed {count}, found {n}")
    if n == count:
        return list(items)
    indices = [int(i * n / count) for i in range(count)]
    # Guarantee uniqueness while preserving sorted order
    seen: set[int] = set()
    chosen: list[tuple[Path, int]] = []
    for idx in indices:
        while idx in seen and idx + 1 < n:
            idx += 1
        seen.add(idx)
        chosen.append(items[idx])
    return chosen


def generate_benign_system_list(out_path: Path) -> dict[str, Any]:
    """Deterministically build the 300-file Real-World Linux Benign System Corpus."""
    # 1. 120 readable regular ELF binaries from /usr/bin (1 KiB .. 16 MiB)
    elf_candidates: list[tuple[Path, int]] = []
    usr_bin = Path("/usr/bin")
    for name in sorted(os.listdir(usr_bin)):
        p = usr_bin / name
        ok, size = _is_real_regular_readable(p)
        if not ok or not (1024 <= size <= 16 * 1024 * 1024):
            continue
        try:
            with open(p, "rb") as fh:
                if fh.read(4) == b"\x7fELF":
                    elf_candidates.append((p, size))
        except OSError:
            continue
    selected_elfs = _even_sample(elf_candidates, 120)

    # 2. 120 readable regular .py modules from /usr/lib/python3.10 (<= 2 MiB)
    py_candidates: list[tuple[Path, int]] = []
    py_root = Path("/usr/lib/python3.10")
    for root, dirs, files in os.walk(py_root):
        dirs.sort()
        for fn in sorted(files):
            if not fn.endswith(".py"):
                continue
            p = Path(root) / fn
            ok, size = _is_real_regular_readable(p)
            if ok and 0 < size <= 2 * 1024 * 1024:
                py_candidates.append((p, size))
    py_candidates.sort(key=lambda x: str(x[0]))
    selected_pys = _even_sample(py_candidates, 120)

    # 3. 60 readable regular scripts/configs/data files from /etc and /usr/share (128 B .. 1 MiB)
    etc_candidates: list[tuple[Path, int]] = []
    for raw in sorted(SAFE_ETC_FILES):
        p = Path(raw)
        ok, size = _is_real_regular_readable(p)
        if ok and 128 <= size <= 1024 * 1024 and _is_non_secret_path(p):
            etc_candidates.append((p, size))
    selected_etc = _even_sample(etc_candidates, min(20, len(etc_candidates)))

    misc_candidates: list[tuple[Path, int]] = []
    misc_root = Path("/usr/share/misc")
    if misc_root.is_dir():
        for root, dirs, files in os.walk(misc_root):
            dirs.sort()
            for fn in sorted(files):
                p = Path(root) / fn
                ok, size = _is_real_regular_readable(p)
                if ok and 128 <= size <= 1024 * 1024 and _is_non_secret_path(p):
                    misc_candidates.append((p, size))
    misc_candidates.sort(key=lambda x: str(x[0]))

    comp_candidates: list[tuple[Path, int]] = []
    comp_root = Path("/usr/share/bash-completion/completions")
    if comp_root.is_dir():
        for fn in sorted(os.listdir(comp_root)):
            p = comp_root / fn
            ok, size = _is_real_regular_readable(p)
            if ok and 128 <= size <= 1024 * 1024 and _is_non_secret_path(p):
                comp_candidates.append((p, size))

    desktop_candidates: list[tuple[Path, int]] = []
    app_root = Path("/usr/share/applications")
    if app_root.is_dir():
        for fn in sorted(os.listdir(app_root)):
            if not fn.endswith(".desktop"):
                continue
            p = app_root / fn
            ok, size = _is_real_regular_readable(p)
            if ok and 128 <= size <= 1024 * 1024 and _is_non_secret_path(p):
                desktop_candidates.append((p, size))

    doc_candidates: list[tuple[Path, int]] = []
    doc_root = Path("/usr/share/doc")
    if doc_root.is_dir():
        for pkg in sorted(os.listdir(doc_root)):
            dp = doc_root / pkg
            if not dp.is_dir() or dp.is_symlink():
                continue
            try:
                fnames = sorted(os.listdir(dp))
            except OSError:
                continue
            # Prefer plain-text docs (README, copyright, etc.) when available
            picked = None
            for fn in fnames:
                p = dp / fn
                ok, size = _is_real_regular_readable(p)
                if ok and 128 <= size <= 1024 * 1024 and _is_non_secret_path(p):
                    if not fn.endswith(".gz"):
                        picked = (p, size)
                        break
                    if picked is None:
                        picked = (p, size)
            if picked is not None:
                doc_candidates.append(picked)
    doc_candidates.sort(key=lambda x: str(x[0]))

    share_selected: list[tuple[Path, int]] = []
    share_selected.extend(selected_etc)
    if misc_candidates:
        share_selected.extend(_even_sample(misc_candidates, min(5, len(misc_candidates))))
    if comp_candidates:
        share_selected.extend(_even_sample(comp_candidates, min(15, len(comp_candidates))))
    if desktop_candidates:
        share_selected.extend(_even_sample(desktop_candidates, min(10, len(desktop_candidates))))
    remaining = 60 - len(share_selected)
    if remaining > 0:
        share_selected.extend(_even_sample(doc_candidates, remaining))
    share_selected.sort(key=lambda x: str(x[0]))

    entries: list[dict[str, Any]] = []
    for subtype, group in (
        ("usr_bin_elf", selected_elfs),
        ("python_stdlib", selected_pys),
        ("etc_usr_share", share_selected),
    ):
        for idx, (p, size) in enumerate(group):
            entries.append(
                {
                    "id": f"benign_system__{subtype}__{idx:03d}__{p.name}",
                    "path": str(p),
                    "label": "benign_system",
                    "category": "benign_system",
                    "subtype": subtype,
                    "tier": 0,
                    "technique": subtype,
                    "description": f"Real-world Linux system benign file ({subtype})",
                    "size": size,
                }
            )

    payload = {
        "generated_utc": _utc_now(),
        "total": len(entries),
        "counts_by_subtype": {
            "usr_bin_elf": len(selected_elfs),
            "python_stdlib": len(selected_pys),
            "etc_usr_share": len(share_selected),
        },
        "selection_policy": {
            "usr_bin_elf": "120 evenly-spaced sorted regular non-symlink ELF binaries in /usr/bin (1 KiB..16 MiB)",
            "python_stdlib": "120 evenly-spaced sorted regular non-symlink .py modules in /usr/lib/python3.10 (<=2 MiB)",
            "etc_usr_share": "60 sorted regular non-symlink non-secret configs/scripts/docs from /etc and /usr/share (128 B..1 MiB)",
        },
        "entries": entries,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp_path, out_path)
    return payload


def ensure_benign_system_list(path: Path, regenerate: bool = False) -> dict[str, Any]:
    if path.exists() and not regenerate:
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("total") == 300 and len(data.get("entries", [])) == 300:
            return data
    return generate_benign_system_list(path)


def _is_world_readable_non_secret(path: Path) -> tuple[bool, int]:
    """Verify path is regular, non-symlink, world-readable (o+r), and non-secret."""
    if not _is_non_secret_path(path):
        return False, 0
    ok, size = _is_real_regular_readable(path)
    if not ok:
        return False, 0
    try:
        st = os.lstat(path)
        if not (st.st_mode & stat.S_IROTH):
            return False, 0
        return True, size
    except OSError:
        return False, 0


def generate_benign_system_1000(out_path: Path) -> dict[str, Any]:
    """Deterministically build the 1,000-file Real-World Linux Benign OS Corpus.

    Composition (strictly read-only, non-symlink, non-secret, <= 16 MiB):
      - 400 real ELF binaries (200 /usr/bin + 200 /usr/lib/x86_64-linux-gnu, 1 KiB..16 MiB)
      - 350 real scripts/modules (120 /usr/lib/python3.10 .py + 100 /usr/lib/python3/dist-packages .py
        + 130 diverse scripts from /usr/share: .sh, .pl/.pm, .js/.mjs, .lua, .awk, .rb, .py)
      - 250 real configs, archives, images, docs (40 world-readable non-secret /etc configs +
        210 /usr/share: .conf, .json, .xml, .desktop, .service, .md, .gz, .zip, .png, .svg)
    """
    max_size = 16 * 1024 * 1024
    seen_paths: set[str] = set()

    def _dedup_sort(items: list[tuple[Path, int]]) -> list[tuple[Path, int]]:
        out: list[tuple[Path, int]] = []
        local_seen: set[str] = set()
        for p, sz in sorted(items, key=lambda x: str(x[0])):
            sp = str(p)
            if sp not in seen_paths and sp not in local_seen:
                local_seen.add(sp)
                out.append((p, sz))
        return out

    def _claim(items: list[tuple[Path, int]]) -> list[tuple[Path, int]]:
        for p, _ in items:
            seen_paths.add(str(p))
        return items

    # ------------------------------------------------------------------
    # 1. 400 real ELF binaries (1 KiB .. 16 MiB)
    # ------------------------------------------------------------------
    def _collect_elfs(directory: Path) -> list[tuple[Path, int]]:
        cands: list[tuple[Path, int]] = []
        if not directory.is_dir():
            return cands
        for name in sorted(os.listdir(directory)):
            p = directory / name
            ok, size = _is_real_regular_readable(p)
            if not ok or not (1024 <= size <= max_size) or not _is_non_secret_path(p):
                continue
            try:
                with open(p, "rb") as fh:
                    if fh.read(4) == b"\x7fELF":
                        cands.append((p, size))
            except OSError:
                continue
        return _dedup_sort(cands)

    elf_usr_bin = _collect_elfs(Path("/usr/bin"))
    elf_usr_lib = _collect_elfs(Path("/usr/lib/x86_64-linux-gnu"))
    sel_elf_bin = _claim(_even_sample(elf_usr_bin, 200))
    sel_elf_lib = _claim(_even_sample(elf_usr_lib, 200))
    selected_elfs = sorted(sel_elf_bin + sel_elf_lib, key=lambda x: str(x[0]))

    # ------------------------------------------------------------------
    # 2. 350 real scripts/modules (<= 16 MiB)
    # ------------------------------------------------------------------
    def _collect_by_ext(root_dir: Path, exts: set[str], min_sz: int = 1) -> dict[str, list[tuple[Path, int]]]:
        buckets: dict[str, list[tuple[Path, int]]] = {e: [] for e in exts}
        if not root_dir.is_dir():
            return buckets
        for root, dirs, files in os.walk(root_dir):
            dirs[:] = sorted(d for d in dirs if not (Path(root) / d).is_symlink())
            for fn in sorted(files):
                p = Path(root) / fn
                ext = p.suffix.lower()
                if ext not in exts:
                    continue
                if not _is_non_secret_path(p):
                    continue
                ok, size = _is_real_regular_readable(p)
                if ok and min_sz <= size <= max_size:
                    buckets[ext].append((p, size))
        for ext in list(buckets.keys()):
            buckets[ext] = _dedup_sort(buckets[ext])
        return buckets

    py310_cands = _collect_by_ext(Path("/usr/lib/python3.10"), {".py"})[".py"]
    sel_py310 = _claim(_even_sample(py310_cands, 120))

    dist_py_cands = _collect_by_ext(Path("/usr/lib/python3/dist-packages"), {".py"})[".py"]
    sel_dist_py = _claim(_even_sample(dist_py_cands, 100))

    # Single walk of /usr/share for both scripts and configs/assets/docs!
    share_script_exts = {".sh", ".pl", ".pm", ".js", ".mjs", ".lua", ".awk", ".rb", ".py", ".tcl"}
    share_asset_exts = {".conf", ".json", ".xml", ".desktop", ".service", ".md", ".gz", ".zip", ".png", ".svg"}
    share_buckets = _collect_by_ext(Path("/usr/share"), share_script_exts | share_asset_exts, min_sz=32)

    share_scripts_selected: list[tuple[Path, int]] = []
    script_quotas: list[tuple[list[str], int]] = [
        ([".sh"], 25),
        ([".pl", ".pm"], 25),
        ([".js", ".mjs"], 30),
        ([".lua"], 20),
        ([".awk"], 15),
        ([".rb"], 1),
        ([".py"], 14),
    ]
    for ext_group, target in script_quotas:
        pool: list[tuple[Path, int]] = []
        for ext in ext_group:
            pool.extend(share_buckets.get(ext, []))
        pool = _dedup_sort(pool)
        take = min(target, len(pool))
        if take > 0:
            share_scripts_selected.extend(_claim(_even_sample(pool, take)))
    # Top up from remaining /usr/share scripts if any group fell short
    if len(share_scripts_selected) < 130:
        rem_pool: list[tuple[Path, int]] = []
        for ext in sorted(share_script_exts):
            rem_pool.extend(share_buckets.get(ext, []))
        rem_pool = _dedup_sort(rem_pool)
        share_scripts_selected.extend(_claim(_even_sample(rem_pool, 130 - len(share_scripts_selected))))

    selected_scripts = sorted(sel_py310 + sel_dist_py + share_scripts_selected, key=lambda x: str(x[0]))

    # ------------------------------------------------------------------
    # 3. 250 real configs, archives, images, docs (<= 16 MiB)
    # ------------------------------------------------------------------
    etc_safe_cands: list[tuple[Path, int]] = []
    for raw in sorted(SAFE_ETC_FILES):
        p = Path(raw)
        ok, size = _is_world_readable_non_secret(p)
        if ok and 32 <= size <= max_size:
            etc_safe_cands.append((p, size))
    etc_safe_cands = _dedup_sort(etc_safe_cands)

    etc_extra_cands: list[tuple[Path, int]] = []
    etc_root = Path("/etc")
    if etc_root.is_dir():
        for root, dirs, files in os.walk(etc_root):
            dirs[:] = sorted(
                d for d in dirs
                if not (Path(root) / d).is_symlink() and _is_non_secret_path(Path(root) / d)
            )
            for fn in sorted(files):
                p = Path(root) / fn
                if p.suffix.lower() not in (".conf", ".json", ".xml", ".service", ".cfg", ".ini"):
                    continue
                ok, size = _is_world_readable_non_secret(p)
                if ok and 32 <= size <= max_size:
                    etc_extra_cands.append((p, size))
    etc_extra_cands = _dedup_sort(etc_extra_cands)

    sel_etc: list[tuple[Path, int]] = []
    take_safe = min(20, len(etc_safe_cands))
    if take_safe > 0:
        sel_etc.extend(_claim(_even_sample(etc_safe_cands, take_safe)))
    etc_extra_cands = _dedup_sort(etc_extra_cands)
    take_extra = min(40 - len(sel_etc), len(etc_extra_cands))
    if take_extra > 0:
        sel_etc.extend(_claim(_even_sample(etc_extra_cands, take_extra)))

    share_assets_selected: list[tuple[Path, int]] = []
    asset_quotas: list[tuple[str, int]] = [
        (".conf", 25),
        (".json", 25),
        (".xml", 25),
        (".desktop", 25),
        (".service", 20),
        (".md", 20),
        (".gz", 25),
        (".zip", 8),
        (".png", 20),
        (".svg", 17),
    ]
    target_share_assets = 250 - len(sel_etc)
    for ext, target in asset_quotas:
        pool = _dedup_sort(share_buckets.get(ext, []))
        take = min(target, len(pool), target_share_assets - len(share_assets_selected))
        if take > 0:
            share_assets_selected.extend(_claim(_even_sample(pool, take)))
    if len(share_assets_selected) < target_share_assets:
        rem_assets: list[tuple[Path, int]] = []
        for ext in sorted(share_asset_exts):
            rem_assets.extend(share_buckets.get(ext, []))
        rem_assets = _dedup_sort(rem_assets)
        share_assets_selected.extend(
            _claim(_even_sample(rem_assets, target_share_assets - len(share_assets_selected)))
        )

    selected_configs_assets = sorted(sel_etc + share_assets_selected, key=lambda x: str(x[0]))

    assert len(selected_elfs) == 400, f"Expected 400 ELFs, got {len(selected_elfs)}"
    assert len(selected_scripts) == 350, f"Expected 350 scripts, got {len(selected_scripts)}"
    assert len(selected_configs_assets) == 250, f"Expected 250 configs/assets, got {len(selected_configs_assets)}"

    entries: list[dict[str, Any]] = []
    ext_counts: dict[str, int] = {}
    for subtype, group in (
        ("os_elf_binaries", selected_elfs),
        ("os_scripts_modules", selected_scripts),
        ("os_configs_assets_docs", selected_configs_assets),
    ):
        for idx, (p, size) in enumerate(group):
            ext = p.suffix.lower() if p.suffix else "(no_ext)"
            ext_counts[ext] = ext_counts.get(ext, 0) + 1
            entries.append(
                {
                    "id": f"benign_os_1000__{subtype}__{idx:03d}__{p.name}",
                    "path": str(p),
                    "label": "benign_system",
                    "category": "benign_system",
                    "subtype": subtype,
                    "tier": 0,
                    "technique": f"{subtype}:{ext}",
                    "description": f"Real-world Linux OS benign file ({subtype}, {p.parent})",
                    "size": size,
                }
            )

    payload = {
        "generated_utc": _utc_now(),
        "total": len(entries),
        "counts_by_subtype": {
            "os_elf_binaries": len(selected_elfs),
            "os_scripts_modules": len(selected_scripts),
            "os_configs_assets_docs": len(selected_configs_assets),
        },
        "counts_by_extension": dict(sorted(ext_counts.items())),
        "selection_policy": {
            "os_elf_binaries": "400 evenly-spaced regular non-symlink ELF binaries (200 /usr/bin + 200 /usr/lib/x86_64-linux-gnu, 1 KiB..16 MiB)",
            "os_scripts_modules": "350 evenly-spaced regular non-symlink scripts/modules (120 /usr/lib/python3.10 + 100 /usr/lib/python3/dist-packages + 130 /usr/share .sh/.pl/.pm/.js/.mjs/.lua/.awk/.rb/.py, <=16 MiB)",
            "os_configs_assets_docs": "250 evenly-spaced regular non-symlink non-secret configs/archives/images/docs (40 world-readable /etc + 210 /usr/share .conf/.json/.xml/.desktop/.service/.md/.gz/.zip/.png/.svg, <=16 MiB)",
        },
        "entries": entries,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp_path, out_path)
    return payload


def ensure_benign_system_1000(path: Path, regenerate: bool = False) -> dict[str, Any]:
    if path.exists() and not regenerate:
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("total") == 1000 and len(data.get("entries", [])) == 1000:
            return data
    return generate_benign_system_1000(path)


def generate_benign_system_2500(out_path: Path) -> dict[str, Any]:
    """Deterministically build the 2,500-file Real-World Linux Distro Benign Corpus.

    Composition (strictly read-only, non-symlink, non-secret, <= 16 MiB):
      - 1,000 real ELF binaries (450 /usr/bin + 100 /usr/sbin + 450 /usr/lib/x86_64-linux-gnu, 1 KiB..16 MiB)
      - 800 real scripts/modules (200 /usr/lib/python3.10 .py + 200 /usr/lib/python3/dist-packages .py
        + 280 diverse scripts from /usr/share: .sh/.pl/.pm/.js/.mjs/.lua/.awk/.tcl/.rb/.py
        + 120 non-ELF scripts from /usr/bin)
      - 700 real configs, archives, images, docs, data (100 world-readable non-secret /etc files +
        600 /usr/share: .conf/.json/.xml/.desktop/.service/.md/.txt/.rst/.html/.css/.gz/.zip/.xz/.png/.svg)
    """
    max_size = 16 * 1024 * 1024
    seen_paths: set[str] = set()

    def _dedup_sort(items: list[tuple[Path, int]]) -> list[tuple[Path, int]]:
        out: list[tuple[Path, int]] = []
        local_seen: set[str] = set()
        for p, sz in sorted(items, key=lambda x: str(x[0])):
            sp = str(p)
            if sp not in seen_paths and sp not in local_seen:
                local_seen.add(sp)
                out.append((p, sz))
        return out

    def _claim(items: list[tuple[Path, int]]) -> list[tuple[Path, int]]:
        for p, _ in items:
            seen_paths.add(str(p))
        return items

    # ------------------------------------------------------------------
    # 1. 1,000 real ELF binaries (1 KiB .. 16 MiB)
    # ------------------------------------------------------------------
    def _collect_elfs(directory: Path) -> list[tuple[Path, int]]:
        cands: list[tuple[Path, int]] = []
        if not directory.is_dir():
            return cands
        for name in sorted(os.listdir(directory)):
            p = directory / name
            ok, size = _is_real_regular_readable(p)
            if not ok or not (1024 <= size <= max_size) or not _is_non_secret_path(p):
                continue
            try:
                with open(p, "rb") as fh:
                    if fh.read(4) == b"\x7fELF":
                        cands.append((p, size))
            except OSError:
                continue
        return _dedup_sort(cands)

    elf_usr_bin = _collect_elfs(Path("/usr/bin"))
    elf_usr_sbin = _collect_elfs(Path("/usr/sbin"))
    elf_usr_lib = _collect_elfs(Path("/usr/lib/x86_64-linux-gnu"))

    sel_elf_bin = _claim(_even_sample(elf_usr_bin, min(450, len(elf_usr_bin))))
    sel_elf_sbin = _claim(_even_sample(elf_usr_sbin, min(100, len(elf_usr_sbin))))
    rem_elfs = 1000 - len(sel_elf_bin) - len(sel_elf_sbin)
    sel_elf_lib = _claim(_even_sample(elf_usr_lib, min(rem_elfs, len(elf_usr_lib))))
    selected_elfs = sorted(sel_elf_bin + sel_elf_sbin + sel_elf_lib, key=lambda x: str(x[0]))

    # ------------------------------------------------------------------
    # 2. 800 real scripts/modules (<= 16 MiB)
    # ------------------------------------------------------------------
    def _collect_by_ext(root_dir: Path, exts: set[str], min_sz: int = 1) -> dict[str, list[tuple[Path, int]]]:
        buckets: dict[str, list[tuple[Path, int]]] = {e: [] for e in exts}
        if not root_dir.is_dir():
            return buckets
        for root, dirs, files in os.walk(root_dir):
            dirs[:] = sorted(d for d in dirs if not (Path(root) / d).is_symlink())
            for fn in sorted(files):
                p = Path(root) / fn
                ext = p.suffix.lower()
                if ext not in exts:
                    continue
                if not _is_non_secret_path(p):
                    continue
                ok, size = _is_real_regular_readable(p)
                if ok and min_sz <= size <= max_size:
                    buckets[ext].append((p, size))
        for ext in list(buckets.keys()):
            buckets[ext] = _dedup_sort(buckets[ext])
        return buckets

    py310_cands = _collect_by_ext(Path("/usr/lib/python3.10"), {".py"})[".py"]
    sel_py310 = _claim(_even_sample(py310_cands, 200))

    dist_py_cands = _collect_by_ext(Path("/usr/lib/python3/dist-packages"), {".py"})[".py"]
    sel_dist_py = _claim(_even_sample(dist_py_cands, 200))

    # Single walk of /usr/share for both scripts and configs/assets/docs/data!
    share_script_exts = {".sh", ".pl", ".pm", ".js", ".mjs", ".lua", ".awk", ".rb", ".py", ".tcl"}
    share_asset_exts = {
        ".conf", ".json", ".xml", ".desktop", ".service",
        ".md", ".txt", ".rst", ".html", ".css",
        ".gz", ".zip", ".xz", ".png", ".svg",
        ".yaml", ".yml", ".cfg", ".ini", ".csv",
    }
    share_buckets = _collect_by_ext(Path("/usr/share"), share_script_exts | share_asset_exts, min_sz=32)

    share_scripts_selected: list[tuple[Path, int]] = []
    script_quotas: list[tuple[list[str], int]] = [
        ([".sh"], 40),
        ([".pl", ".pm"], 60),
        ([".js", ".mjs"], 60),
        ([".lua"], 30),
        ([".awk"], 30),
        ([".tcl"], 25),
        ([".rb"], 1),
        ([".py"], 34),
    ]
    for ext_group, target in script_quotas:
        pool: list[tuple[Path, int]] = []
        for ext in ext_group:
            pool.extend(share_buckets.get(ext, []))
        pool = _dedup_sort(pool)
        take = min(target, len(pool))
        if take > 0:
            share_scripts_selected.extend(_claim(_even_sample(pool, take)))
    if len(share_scripts_selected) < 280:
        rem_pool: list[tuple[Path, int]] = []
        for ext in sorted(share_script_exts):
            rem_pool.extend(share_buckets.get(ext, []))
        rem_pool = _dedup_sort(rem_pool)
        share_scripts_selected.extend(_claim(_even_sample(rem_pool, 280 - len(share_scripts_selected))))

    # /usr/bin scripts (shebang #! or script extension, non-ELF)
    usr_bin_script_cands: list[tuple[Path, int]] = []
    usr_bin_dir = Path("/usr/bin")
    if usr_bin_dir.is_dir():
        for name in sorted(os.listdir(usr_bin_dir)):
            p = usr_bin_dir / name
            if not _is_non_secret_path(p):
                continue
            ok, size = _is_real_regular_readable(p)
            if not ok or not (16 <= size <= max_size):
                continue
            try:
                with open(p, "rb") as fh:
                    hdr = fh.read(4)
                if hdr == b"\x7fELF":
                    continue
                if hdr.startswith(b"#!") or p.suffix.lower() in share_script_exts:
                    usr_bin_script_cands.append((p, size))
            except OSError:
                continue
    usr_bin_script_cands = _dedup_sort(usr_bin_script_cands)
    sel_usr_bin_scripts = _claim(_even_sample(usr_bin_script_cands, 120))

    selected_scripts = sorted(
        sel_py310 + sel_dist_py + share_scripts_selected + sel_usr_bin_scripts,
        key=lambda x: str(x[0]),
    )

    # ------------------------------------------------------------------
    # 3. 700 real configs, archives, images, docs, data (<= 16 MiB)
    # ------------------------------------------------------------------
    etc_safe_cands: list[tuple[Path, int]] = []
    for raw in sorted(SAFE_ETC_FILES):
        p = Path(raw)
        ok, size = _is_world_readable_non_secret(p)
        if ok and 32 <= size <= max_size:
            etc_safe_cands.append((p, size))
    etc_safe_cands = _dedup_sort(etc_safe_cands)

    etc_extra_cands: list[tuple[Path, int]] = []
    etc_root = Path("/etc")
    if etc_root.is_dir():
        for root, dirs, files in os.walk(etc_root):
            dirs[:] = sorted(
                d for d in dirs
                if not (Path(root) / d).is_symlink() and _is_non_secret_path(Path(root) / d)
            )
            for fn in sorted(files):
                p = Path(root) / fn
                if p.suffix.lower() not in (".conf", ".json", ".xml", ".service", ".cfg", ".ini", ".desktop", ".txt"):
                    continue
                ok, size = _is_world_readable_non_secret(p)
                if ok and 32 <= size <= max_size:
                    etc_extra_cands.append((p, size))
    etc_extra_cands = _dedup_sort(etc_extra_cands)

    sel_etc: list[tuple[Path, int]] = []
    take_safe = min(25, len(etc_safe_cands))
    if take_safe > 0:
        sel_etc.extend(_claim(_even_sample(etc_safe_cands, take_safe)))
    etc_extra_cands = _dedup_sort(etc_extra_cands)
    take_extra = min(100 - len(sel_etc), len(etc_extra_cands))
    if take_extra > 0:
        sel_etc.extend(_claim(_even_sample(etc_extra_cands, take_extra)))

    share_assets_selected: list[tuple[Path, int]] = []
    asset_quotas: list[tuple[str, int]] = [
        (".conf", 60),
        (".json", 60),
        (".xml", 60),
        (".desktop", 60),
        (".service", 40),
        (".md", 50),
        (".txt", 40),
        (".rst", 30),
        (".html", 40),
        (".css", 20),
        (".gz", 50),
        (".zip", 8),
        (".xz", 1),
        (".png", 40),
        (".svg", 41),
    ]
    target_share_assets = 700 - len(sel_etc)
    for ext, target in asset_quotas:
        pool = _dedup_sort(share_buckets.get(ext, []))
        take = min(target, len(pool), target_share_assets - len(share_assets_selected))
        if take > 0:
            share_assets_selected.extend(_claim(_even_sample(pool, take)))
    if len(share_assets_selected) < target_share_assets:
        rem_assets: list[tuple[Path, int]] = []
        for ext in sorted(share_asset_exts):
            rem_assets.extend(share_buckets.get(ext, []))
        rem_assets = _dedup_sort(rem_assets)
        share_assets_selected.extend(
            _claim(_even_sample(rem_assets, target_share_assets - len(share_assets_selected)))
        )

    selected_configs_assets = sorted(sel_etc + share_assets_selected, key=lambda x: str(x[0]))

    assert len(selected_elfs) == 1000, f"Expected 1000 ELFs, got {len(selected_elfs)}"
    assert len(selected_scripts) == 800, f"Expected 800 scripts, got {len(selected_scripts)}"
    assert len(selected_configs_assets) == 700, f"Expected 700 configs/assets, got {len(selected_configs_assets)}"

    entries: list[dict[str, Any]] = []
    ext_counts: dict[str, int] = {}
    for subtype, group in (
        ("os_elf_binaries", selected_elfs),
        ("os_scripts_modules", selected_scripts),
        ("os_configs_assets_docs", selected_configs_assets),
    ):
        for idx, (p, size) in enumerate(group):
            ext = p.suffix.lower() if p.suffix else "(no_ext)"
            ext_counts[ext] = ext_counts.get(ext, 0) + 1
            entries.append(
                {
                    "id": f"benign_os_2500__{subtype}__{idx:04d}__{p.name}",
                    "path": str(p),
                    "label": "benign_system",
                    "category": "benign_system",
                    "subtype": subtype,
                    "tier": 0,
                    "technique": f"{subtype}:{ext}",
                    "description": f"Real-world Linux OS benign file ({subtype}, {p.parent})",
                    "size": size,
                }
            )

    payload = {
        "generated_utc": _utc_now(),
        "total": len(entries),
        "counts_by_subtype": {
            "os_elf_binaries": len(selected_elfs),
            "os_scripts_modules": len(selected_scripts),
            "os_configs_assets_docs": len(selected_configs_assets),
        },
        "counts_by_extension": dict(sorted(ext_counts.items())),
        "selection_policy": {
            "os_elf_binaries": "1,000 evenly-spaced regular non-symlink ELF binaries (450 /usr/bin + 100 /usr/sbin + 450 /usr/lib/x86_64-linux-gnu, 1 KiB..16 MiB)",
            "os_scripts_modules": "800 evenly-spaced regular non-symlink scripts/modules (200 /usr/lib/python3.10 + 200 /usr/lib/python3/dist-packages + 280 /usr/share .sh/.pl/.pm/.js/.mjs/.lua/.awk/.tcl/.rb/.py + 120 /usr/bin scripts, <=16 MiB)",
            "os_configs_assets_docs": "700 evenly-spaced regular non-symlink non-secret configs/archives/images/docs/data (100 world-readable /etc + 600 /usr/share .conf/.json/.xml/.desktop/.service/.md/.txt/.rst/.html/.css/.gz/.zip/.xz/.png/.svg, <=16 MiB)",
        },
        "entries": entries,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp_path, out_path)
    return payload


def ensure_benign_system_2500(path: Path, regenerate: bool = False) -> dict[str, Any]:
    if path.exists() and not regenerate:
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("total") == 2500 and len(data.get("entries", [])) == 2500:
            return data
    return generate_benign_system_2500(path)


def load_corpus(
    manifest_path: Path,
    benign_list_path: Path,
    regenerate_benign: bool = False,
    *,
    corpus_mode: str = "v1",
    manifest_wave2_path: Path = DEFAULT_MANIFEST_WAVE2,
    manifest_wave3_path: Path = DEFAULT_MANIFEST_WAVE3,
    manifest_wave4_path: Path = DEFAULT_MANIFEST_WAVE4,
    benign_list_1000_path: Path = DEFAULT_BENIGN_LIST_1000,
    benign_list_2500_path: Path = DEFAULT_BENIGN_LIST_2500,
) -> list[dict[str, Any]]:
    corpus: list[dict[str, Any]] = []

    if corpus_mode in ("v1", "combined", "v3_full", "v5_scale"):
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        for entry in manifest["entries"]:
            item = dict(entry)
            item.setdefault("subtype", item.get("category", ""))
            item.setdefault("wave", 1)
            corpus.append(item)

    if corpus_mode in ("wave2", "combined", "v3_full", "v5_scale"):
        manifest_w2 = json.loads(manifest_wave2_path.read_text(encoding="utf-8"))
        for entry in manifest_w2["entries"]:
            item = dict(entry)
            item.setdefault("subtype", item.get("category", ""))
            item.setdefault("wave", 2)
            corpus.append(item)

    if corpus_mode in ("wave3", "v3_full", "v5_scale"):
        manifest_w3 = json.loads(manifest_wave3_path.read_text(encoding="utf-8"))
        for entry in manifest_w3["entries"]:
            item = dict(entry)
            item.setdefault("subtype", item.get("category", ""))
            item.setdefault("wave", 3)
            corpus.append(item)

    if corpus_mode in ("wave4", "v5_scale"):
        manifest_w4 = json.loads(manifest_wave4_path.read_text(encoding="utf-8"))
        for entry in manifest_w4["entries"]:
            item = dict(entry)
            item.setdefault("subtype", item.get("category", ""))
            item.setdefault("wave", 4)
            corpus.append(item)

    if corpus_mode in ("v1", "combined"):
        benign_sys = ensure_benign_system_list(benign_list_path, regenerate=regenerate_benign)
        for entry in benign_sys["entries"]:
            item = dict(entry)
            item.setdefault("wave", 0)
            corpus.append(item)

    if corpus_mode == "v3_full":
        benign_sys_1000 = ensure_benign_system_1000(benign_list_1000_path, regenerate=regenerate_benign)
        for entry in benign_sys_1000["entries"]:
            item = dict(entry)
            item.setdefault("wave", 0)
            corpus.append(item)

    if corpus_mode == "v5_scale":
        benign_sys_2500 = ensure_benign_system_2500(benign_list_2500_path, regenerate=regenerate_benign)
        for entry in benign_sys_2500["entries"]:
            item = dict(entry)
            item.setdefault("wave", 0)
            corpus.append(item)

    if not corpus:
        raise ValueError(f"Unsupported or empty corpus_mode: {corpus_mode!r}")
    return corpus


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return sorted_vals[int(k)]
    return sorted_vals[f] * (c - k) + sorted_vals[c] * (k - f)


def _read_proc_vmhwm_mb(pid: int) -> float | None:
    try:
        text = Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
        for line in text.splitlines():
            if line.startswith("VmHWM:"):
                parts = line.split()
                if len(parts) >= 2:
                    return int(parts[1]) / 1024.0
    except OSError:
        return None
    return None


def _self_peak_rss_mb() -> float:
    hwm = _read_proc_vmhwm_mb(os.getpid())
    if hwm is not None:
        return hwm
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0


def _make_file_result(
    entry: dict[str, Any],
    *,
    detected: bool = False,
    verdict: str = "clean",
    findings: list[str] | None = None,
    limits: list[str] | None = None,
    errors: list[str] | None = None,
    crashed: bool = False,
    hung: bool = False,
    latency_ms: float = 0.0,
) -> dict[str, Any]:
    return {
        "id": entry["id"],
        "path": entry["path"],
        "label": entry["label"],
        "category": entry["category"],
        "subtype": entry.get("subtype", entry["category"]),
        "wave": entry.get("wave", 0),
        "tier": entry.get("tier", 0),
        "technique": entry.get("technique", ""),
        "description": entry.get("description", ""),
        "size": entry.get("size", 0),
        "detected": bool(detected),
        "verdict": verdict,
        "findings": list(findings or []),
        "limits": list(limits or []),
        "errors": list(errors or []),
        "crashed": bool(crashed),
        "hung": bool(hung),
        "latency_ms": round(latency_ms, 4),
    }


# ---------------------------------------------------------------------------
# Engine 1: hearthav_static (HearthAV/scanner.py inspect_static)
# ---------------------------------------------------------------------------

def run_hearthav_static(
    corpus: list[dict[str, Any]],
    *,
    fuzz_timeout: float = 5.0,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    t_start = time.perf_counter()
    if str(HEARTHAV_PY_DIR) not in sys.path:
        sys.path.insert(0, str(HEARTHAV_PY_DIR))
    import scanner  # type: ignore
    startup_s = time.perf_counter() - t_start

    results: list[dict[str, Any]] = []
    old_handler = signal.getsignal(signal.SIGALRM)
    signal.signal(signal.SIGALRM, _alarm_handler)

    scan_t0 = time.perf_counter()
    try:
        for entry in corpus:
            p = Path(entry["path"])
            timeout_s = fuzz_timeout if entry["label"] == "fuzz" else max(30.0, fuzz_timeout)
            t0 = time.perf_counter()
            detected = False
            verdict = "clean"
            findings_out: list[str] = []
            limits_out: list[str] = []
            errors_out: list[str] = []
            crashed = False
            hung = False
            try:
                signal.setitimer(signal.ITIMER_REAL, timeout_s)
                with scanner.regular(p) as fd:
                    st = os.fstat(fd)
                    raw_findings = scanner.inspect_static(p, fd, st)
                signal.setitimer(signal.ITIMER_REAL, 0)
                for level, msg in raw_findings:
                    if level in ("review", "match"):
                        findings_out.append(f"{level}: {msg}")
                    elif level == "limit":
                        limits_out.append(str(msg))
                    elif level == "error":
                        errors_out.append(str(msg))
                detected = len(findings_out) > 0
                if detected:
                    verdict = "review" if all(f.startswith("review:") for f in findings_out) else "match"
                elif errors_out:
                    verdict = "error"
                elif limits_out:
                    verdict = "limit"
                else:
                    verdict = "clean"
            except ScanTimeoutError:
                signal.setitimer(signal.ITIMER_REAL, 0)
                hung = True
                verdict = "timeout"
                errors_out.append(f"Timed out after {timeout_s:.2f}s")
            except Exception as exc:  # noqa: BLE001
                signal.setitimer(signal.ITIMER_REAL, 0)
                crashed = True
                verdict = "crash"
                errors_out.append(f"{type(exc).__name__}: {exc}")
            dt_ms = (time.perf_counter() - t0) * 1000.0
            results.append(
                _make_file_result(
                    entry,
                    detected=detected,
                    verdict=verdict,
                    findings=findings_out,
                    limits=limits_out,
                    errors=errors_out,
                    crashed=crashed,
                    hung=hung,
                    latency_ms=dt_ms,
                )
            )
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old_handler)

    total_scan_s = time.perf_counter() - scan_t0
    meta = {
        "engine_version": "HearthAV/scanner.py:inspect_static",
        "status": "ok",
        "startup_time_s": startup_s,
        "total_scan_time_s": total_scan_s,
        "peak_rss_mb": _self_peak_rss_mb(),
        "metadata": {
            "python_version": sys.version.split()[0],
            "scanner_path": str(HEARTHAV_PY_DIR / "scanner.py"),
        },
    }
    return results, meta


# ---------------------------------------------------------------------------
# Engine 2: hearth_scan_worker (Rust yara-x worker over SOCK_SEQPACKET)
# ---------------------------------------------------------------------------

class _RustWorkerClient:
    def __init__(self, binary_path: Path):
        self.binary_path = binary_path
        self.proc: subprocess.Popen[bytes] | None = None
        self.sock: socket.socket | None = None
        self.peak_rss_mb: float = 0.0
        self.respawns: int = 0
        self._start()

    def _start(self) -> None:
        self.close()
        parent_sock, child_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            self.proc = subprocess.Popen(
                [str(self.binary_path)],
                stdin=child_sock,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                close_fds=True,
            )
        finally:
            child_sock.close()
        self.sock = parent_sock
        # Warmup with a tiny regular file so WASM compile + confine completes before timing scans
        with tempfile.NamedTemporaryFile(prefix="hearth-warm-", delete=True) as tf:
            tf.write(b"warmup\n")
            tf.flush()
            fd = os.open(tf.name, os.O_RDONLY | os.O_CLOEXEC)
            try:
                self.sock.settimeout(30.0)
                socket.send_fds(self.sock, [b"scan"], [fd])
            finally:
                os.close(fd)
            reply = self.sock.recv(65536)
            if reply != b"no-match":
                stderr_txt = self._drain_stderr()
                raise RuntimeError(
                    f"hearth-scan-worker warmup failed: reply={reply!r}, stderr={stderr_txt!r}"
                )

    def _drain_stderr(self) -> str:
        if not self.proc or not self.proc.stderr:
            return ""
        try:
            os.set_blocking(self.proc.stderr.fileno(), False)
            data = self.proc.stderr.read()
            return data.decode("utf-8", "replace").strip() if data else ""
        except OSError:
            return ""

    def sample_rss(self) -> None:
        if self.proc and self.proc.pid:
            rss = _read_proc_vmhwm_mb(self.proc.pid)
            if rss is not None and rss > self.peak_rss_mb:
                self.peak_rss_mb = rss

    def scan_file(self, path: Path, timeout_s: float) -> tuple[bytes | None, str | None, bool, bool]:
        """Returns (reply_bytes, error_msg, crashed, hung)."""
        if self.sock is None or self.proc is None:
            self._start()
            self.respawns += 1
        assert self.sock is not None
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        try:
            self.sock.settimeout(timeout_s)
            socket.send_fds(self.sock, [b"scan"], [fd])
        finally:
            os.close(fd)
        try:
            reply = self.sock.recv(65536)
            if not reply:
                self.sample_rss()
                err = self._drain_stderr() or "Worker closed socket unexpectedly"
                self._start()
                self.respawns += 1
                return None, err, True, False
            return reply, None, False, False
        except socket.timeout:
            self.sample_rss()
            self._start()
            self.respawns += 1
            return None, f"Worker timed out after {timeout_s:.2f}s", False, True
        except OSError as exc:
            self.sample_rss()
            err = f"{exc}; stderr={self._drain_stderr()}"
            self._start()
            self.respawns += 1
            return None, err, True, False

    def close(self) -> None:
        self.sample_rss()
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        if self.proc is not None:
            try:
                self.proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
            if self.proc.stderr:
                try:
                    self.proc.stderr.close()
                except OSError:
                    pass
            self.proc = None


def run_hearth_scan_worker(
    corpus: list[dict[str, Any]],
    *,
    engine_tag: str = "hearth_scan_worker",
    worker_bin: Path = DEFAULT_WORKER_BIN,
    fuzz_timeout: float = 5.0,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if not worker_bin.exists():
        raise FileNotFoundError(f"hearth-scan-worker binary not found at {worker_bin}")

    t_start = time.perf_counter()
    worker = _RustWorkerClient(worker_bin)
    startup_s = time.perf_counter() - t_start

    results: list[dict[str, Any]] = []
    total_scan_s = 0.0
    scan_t0 = time.perf_counter()
    try:
        for entry in corpus:
            p = Path(entry["path"])
            timeout_s = fuzz_timeout if entry["label"] == "fuzz" else max(30.0, fuzz_timeout)
            t0 = time.perf_counter()
            reply, err, crashed, hung = worker.scan_file(p, timeout_s)
            dt_ms = (time.perf_counter() - t0) * 1000.0

            detected = False
            verdict = "clean"
            findings_out: list[str] = []
            limits_out: list[str] = []
            errors_out: list[str] = []

            if hung:
                verdict = "timeout"
                if err:
                    errors_out.append(err)
            elif crashed:
                verdict = "crash"
                if err:
                    errors_out.append(err)
            elif reply == b"review":
                detected = True
                verdict = "review"
                findings_out.append(
                    "prod_hearth_scan_worker: yara_x+hearth_probe content-only review"
                    if engine_tag == "prod_hearth_scan_worker"
                    else "hearth_scan_worker: yara_x rule match (review)"
                )
            elif reply == b"no-match":
                detected = False
                verdict = "no-match"
            elif reply == b"incomplete":
                detected = False
                verdict = "incomplete"
                limits_out.append("hearth_scan_worker: incomplete (size/access/mem limit)")
            else:
                verdict = "error"
                errors_out.append(f"Unexpected worker reply: {reply!r}")

            results.append(
                _make_file_result(
                    entry,
                    detected=detected,
                    verdict=verdict,
                    findings=findings_out,
                    limits=limits_out,
                    errors=errors_out,
                    crashed=crashed,
                    hung=hung,
                    latency_ms=dt_ms,
                )
            )
        total_scan_s = time.perf_counter() - scan_t0
        worker.sample_rss()
    finally:
        worker.sample_rss()
        peak_rss = worker.peak_rss_mb
        respawns = worker.respawns
        worker.close()

    worker_version = (
        "prod_hearth_scan_worker (HearthAV production Rust yara-x + hearth-probe release, Landlock+seccomp, content-only fd)"
        if engine_tag == "prod_hearth_scan_worker"
        else "hearth-scan-worker (Rust yara-x release, Landlock+seccomp)"
    )
    meta = {
        "engine_version": worker_version,
        "status": "ok",
        "startup_time_s": startup_s,
        "total_scan_time_s": total_scan_s,
        "peak_rss_mb": round(peak_rss, 3),
        "metadata": {
            "binary_path": str(worker_bin),
            "binary_size_bytes": worker_bin.stat().st_size,
            "worker_respawns": respawns,
            "protocol": "AF_UNIX SOCK_SEQPACKET + SCM_RIGHTS (content-only fd, no filenames)",
            "confinement": "Landlock + seccomp",
            "rss_source": "/proc/<pid>/status VmHWM",
        },
    }
    return results, meta


# ---------------------------------------------------------------------------
# Engine 3: clamav (local clamscan batch evaluation)
# ---------------------------------------------------------------------------

def _find_clamav_db() -> tuple[Path | None, list[str]]:
    candidates = []
    env_dir = os.environ.get("CLAMAV_DB_DIR")
    if env_dir:
        candidates.append(Path(env_dir))
    candidates.extend([Path("/var/lib/clamav"), Path("/usr/local/share/clamav")])
    for d in candidates:
        if d.is_dir():
            dbs = sorted(
                f.name for f in d.iterdir()
                if f.is_file() and f.suffix in (".cvd", ".cld", ".cud")
            )
            if dbs:
                return d, dbs
    return None, []


def run_clamav(
    corpus: list[dict[str, Any]],
    *,
    fuzz_timeout: float = 5.0,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    clamscan = shutil.which("clamscan")
    if not clamscan:
        return [], {
            "engine_version": "not_installed",
            "status": "binary_missing",
            "startup_time_s": 0.0,
            "total_scan_time_s": 0.0,
            "peak_rss_mb": 0.0,
            "metadata": {"reason": "clamscan binary not found in PATH"},
        }

    try:
        ver_proc = subprocess.run(
            [clamscan, "--version"], capture_output=True, text=True, timeout=10, check=False
        )
        version_str = (ver_proc.stdout or ver_proc.stderr).strip()
    except Exception as exc:  # noqa: BLE001
        version_str = f"version_error: {exc}"

    db_dir, db_files = _find_clamav_db()
    if not db_dir or not db_files:
        return [], {
            "engine_version": version_str,
            "status": "db_missing",
            "startup_time_s": 0.0,
            "total_scan_time_s": 0.0,
            "peak_rss_mb": 0.0,
            "metadata": {
                "clamscan_path": clamscan,
                "reason": "No local ClamAV signature database (.cvd/.cld) found",
            },
        }

    # Build batch file list: [sentinel, eicar_check, ...405 corpus files...]
    eicar_bytes = (
        b"X5O!P%@AP[4" + bytes([92]) + b"PZX54(P^)7CC)7}$"
        b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    )
    stdbuf = shutil.which("stdbuf")
    eicar_verified = False
    eicar_verdict_str = ""
    per_path_status: dict[str, tuple[str, float]] = {}
    startup_s = 0.0
    total_scan_s = 0.0
    peak_rss_mb = 0.0
    stderr_text = ""
    exit_code = -1

    with tempfile.TemporaryDirectory(prefix="hearth-clamav-") as td:
        td_path = Path(td)
        sentinel = td_path / "00_sentinel.txt"
        sentinel.write_bytes(b"hearthav clamav warmup sentinel\n")
        eicar_file = td_path / "01_eicar_test.txt"
        eicar_file.write_bytes(eicar_bytes)
        file_list_path = td_path / "file_list.txt"

        ordered_paths = [str(sentinel), str(eicar_file)] + [e["path"] for e in corpus]
        file_list_path.write_text("\n".join(ordered_paths) + "\n", encoding="utf-8")

        cmd = [clamscan, "--no-summary", f"--database={db_dir}", f"--file-list={file_list_path}"]
        if stdbuf:
            cmd = [stdbuf, "-oL"] + cmd

        launch_t = time.perf_counter()
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        assert proc.stdout is not None
        assert proc.stderr is not None

        sentinel_t: float | None = None
        last_line_t: float = launch_t
        eicar_t: float | None = None
        expected_idx = 0
        hung_remaining = False

        # Read output line by line so we get authentic DB startup time & per-file latencies
        while True:
            # First line waits for DB load (up to 90s); subsequent files use per-file timeout
            if sentinel_t is None:
                wait_s = 90.0
            else:
                cur_corpus_idx = expected_idx - 2
                if 0 <= cur_corpus_idx < len(corpus) and corpus[cur_corpus_idx]["label"] == "fuzz":
                    wait_s = fuzz_timeout
                else:
                    wait_s = 30.0
            ready, _, _ = select.select([proc.stdout], [], [], wait_s)
            if not ready:
                hung_remaining = True
                proc.kill()
                break
            line = proc.stdout.readline()
            now = time.perf_counter()
            if not line:
                break
            line = line.rstrip("\r\n")
            if ": " not in line:
                continue
            fpath, status_txt = line.rsplit(": ", 1)
            if fpath == str(sentinel):
                sentinel_t = now
                startup_s = now - launch_t
                last_line_t = now
                expected_idx = 1
                continue
            if fpath == str(eicar_file):
                eicar_t = now
                eicar_verdict_str = status_txt
                eicar_verified = status_txt.endswith("FOUND") and "eicar" in status_txt.lower()
                last_line_t = now
                expected_idx = 2
                continue
            dt_ms = (now - last_line_t) * 1000.0
            per_path_status[fpath] = (status_txt, dt_ms)
            last_line_t = now
            expected_idx += 1

        stderr_text = proc.stderr.read().strip()
        _, wstatus, rusage = os.wait4(proc.pid, 0)
        exit_code = os.waitstatus_to_exitcode(wstatus) if os.WIFEXITED(wstatus) else -os.WTERMSIG(wstatus)
        peak_rss_mb = rusage.ru_maxrss / 1024.0
        start_of_corpus = eicar_t if eicar_t is not None else (sentinel_t or launch_t)
        total_scan_s = max(0.0, last_line_t - start_of_corpus)

    results: list[dict[str, Any]] = []
    for entry in corpus:
        fpath = entry["path"]
        if fpath in per_path_status:
            status_txt, dt_ms = per_path_status[fpath]
            detected = False
            verdict = "clean"
            findings_out: list[str] = []
            limits_out: list[str] = []
            errors_out: list[str] = []
            if status_txt.endswith(" FOUND"):
                sig = status_txt[:-6].strip()
                if sig.startswith(("Heuristics.Limits", "Heuristics.Encrypted", "Heuristics.Max")):
                    verdict = "limit"
                    limits_out.append(f"ClamAV: {sig}")
                else:
                    detected = True
                    verdict = "match"
                    findings_out.append(f"ClamAV: {sig}")
            elif status_txt in ("OK", "Empty file"):
                verdict = "clean"
            elif "ERROR" in status_txt or "Can't" in status_txt:
                verdict = "error"
                errors_out.append(f"ClamAV: {status_txt}")
            else:
                verdict = status_txt
            results.append(
                _make_file_result(
                    entry,
                    detected=detected,
                    verdict=verdict,
                    findings=findings_out,
                    limits=limits_out,
                    errors=errors_out,
                    crashed=False,
                    hung=False,
                    latency_ms=dt_ms,
                )
            )
        else:
            results.append(
                _make_file_result(
                    entry,
                    detected=False,
                    verdict="timeout" if hung_remaining else "error",
                    errors=["clamscan terminated before scanning file"],
                    crashed=not hung_remaining,
                    hung=hung_remaining,
                    latency_ms=fuzz_timeout * 1000.0 if hung_remaining else 0.0,
                )
            )

    meta = {
        "engine_version": version_str,
        "status": "ok",
        "startup_time_s": startup_s,
        "total_scan_time_s": total_scan_s,
        "peak_rss_mb": round(peak_rss_mb, 3),
        "metadata": {
            "clamscan_path": clamscan,
            "database_dir": str(db_dir),
            "database_files": db_files,
            "eicar_verified": eicar_verified,
            "eicar_verdict": eicar_verdict_str,
            "exit_code": exit_code,
            "stderr_excerpt": stderr_text[:500] if stderr_text else "",
            "line_buffered": bool(stdbuf),
        },
    }
    return results, meta


# ---------------------------------------------------------------------------
# Engine 4: hearthprobe_py_v1 / hearthprobe_py_v2 (Unified Multi-Stage Python)
# ---------------------------------------------------------------------------

def run_hearthprobe_py(
    corpus: list[dict[str, Any]],
    *,
    engine_tag: str = "hearthprobe_py_v2",
    fuzz_timeout: float = 5.0,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    t_start = time.perf_counter()
    proto_dir = str(WORKSPACE / "research/prototypes")
    if proto_dir not in sys.path:
        sys.path.insert(0, proto_dir)
    from hearthprobe import engine as hp_engine  # type: ignore
    startup_s = time.perf_counter() - t_start

    results: list[dict[str, Any]] = []
    old_handler = signal.getsignal(signal.SIGALRM)
    signal.signal(signal.SIGALRM, _alarm_handler)

    scan_t0 = time.perf_counter()
    try:
        for entry in corpus:
            p = Path(entry["path"])
            timeout_s = fuzz_timeout if entry["label"] == "fuzz" else max(30.0, fuzz_timeout)
            t0 = time.perf_counter()
            detected = False
            verdict = "clean"
            findings_out: list[str] = []
            limits_out: list[str] = []
            errors_out: list[str] = []
            crashed = False
            hung = False
            try:
                signal.setitimer(signal.ITIMER_REAL, timeout_s)
                res = hp_engine.scan_file(p)
                signal.setitimer(signal.ITIMER_REAL, 0)
                detected = bool(res.get("detected", False))
                verdict = str(res.get("verdict", "clean"))
                tier = str(res.get("tier", "T0"))
                score = float(res.get("score", 0.0))
                limits_out = [str(x) for x in res.get("limits", [])]
                for sig in res.get("signals", []):
                    code = sig.get("code", "")
                    stage = sig.get("stage", "")
                    mitre = sig.get("mitre", "")
                    detail = sig.get("detail", "")
                    mitre_tag = f" [{mitre}]" if mitre else ""
                    findings_out.append(
                        f"{tier}({score:.2f}) {stage}:{code}{mitre_tag}: {detail}"
                    )
            except ScanTimeoutError:
                signal.setitimer(signal.ITIMER_REAL, 0)
                hung = True
                verdict = "timeout"
                errors_out.append(f"Timed out after {timeout_s:.2f}s")
            except Exception as exc:  # noqa: BLE001
                signal.setitimer(signal.ITIMER_REAL, 0)
                crashed = True
                verdict = "crash"
                errors_out.append(f"{type(exc).__name__}: {exc}")
            dt_ms = (time.perf_counter() - t0) * 1000.0
            results.append(
                _make_file_result(
                    entry,
                    detected=detected,
                    verdict=verdict,
                    findings=findings_out,
                    limits=limits_out,
                    errors=errors_out,
                    crashed=crashed,
                    hung=hung,
                    latency_ms=dt_ms,
                )
            )
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old_handler)

    total_scan_s = time.perf_counter() - scan_t0
    if engine_tag == "hearthprobe_py_v4":
        version_desc = "hearthprobe_py_v4 (Stages 0+1+2+3+4+4B pure-Python Round 5 Wave-4 & 2500-OS-scale calibrated)"
    elif engine_tag == "hearthprobe_py_v3":
        version_desc = "hearthprobe_py_v3 (Stages 0+1+2+3+4+4B pure-Python Round 3 unknown-threat & morphology hardened)"
    elif engine_tag == "hearthprobe_py_v2":
        version_desc = "hearthprobe_py_v2 (Stages 0+1+2+3+4 pure-Python Wave-2 hardened)"
    else:
        version_desc = "hearthprobe_py_v1 (Stages 0+1+2+3+4 pure-Python prototype)"
    meta = {
        "engine_version": version_desc,
        "status": "ok",
        "startup_time_s": startup_s,
        "total_scan_time_s": total_scan_s,
        "peak_rss_mb": _self_peak_rss_mb(),
        "metadata": {
            "python_version": sys.version.split()[0],
            "engine_path": str(WORKSPACE / "research/prototypes/hearthprobe/engine.py"),
        },
    }
    return results, meta


# ---------------------------------------------------------------------------
# Engine 5: hearthprobe_rs_v1 (Rust hearth-probe-rs --batch-stdin streaming)
# ---------------------------------------------------------------------------

class _ProbeRsBatchClient:
    """Persistent `--batch-stdin` client for hearth-probe-rs with select timeouts & VmHWM sampling."""

    def __init__(self, binary_path: Path):
        self.binary_path = binary_path
        self.proc: subprocess.Popen[bytes] | None = None
        self._buf = bytearray()
        self.peak_rss_mb: float = 0.0
        self.respawns: int = 0
        self._start()

    def _start(self) -> None:
        self.close()
        self._buf.clear()
        self.proc = subprocess.Popen(
            [str(self.binary_path), "--batch-stdin"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
            close_fds=True,
        )
        # Warmup with a tiny sentinel file so warmup() compiles Aho-Corasick/regexes before scan timing
        with tempfile.NamedTemporaryFile(prefix="hearth-probe-rs-warm-", delete=True) as tf:
            tf.write(b"warmup\n")
            tf.flush()
            line, err, crashed, hung = self._exchange(tf.name, timeout_s=30.0, allow_respawn=False)
            if crashed or hung or not line:
                raise RuntimeError(
                    f"hearth-probe-rs warmup failed: err={err!r}, crashed={crashed}, hung={hung}"
                )
            json.loads(line)

    def _drain_stderr(self) -> str:
        if not self.proc or not self.proc.stderr:
            return ""
        try:
            fd = self.proc.stderr.fileno()
            os.set_blocking(fd, False)
            chunks: list[bytes] = []
            while True:
                try:
                    data = os.read(fd, 65536)
                except BlockingIOError:
                    break
                if not data:
                    break
                chunks.append(data)
            return b"".join(chunks).decode("utf-8", "replace").strip()
        except OSError:
            return ""

    def sample_rss(self) -> None:
        if self.proc and self.proc.pid:
            rss = _read_proc_vmhwm_mb(self.proc.pid)
            if rss is not None and rss > self.peak_rss_mb:
                self.peak_rss_mb = rss

    def _readline_timeout(self, timeout_s: float) -> tuple[bytes | None, bool]:
        """Read one newline-terminated line from stdout fd with deadline. Returns (line, timed_out)."""
        assert self.proc is not None and self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        deadline = time.perf_counter() + timeout_s
        while True:
            nl = self._buf.find(b"\n")
            if nl != -1:
                line = bytes(self._buf[:nl])
                del self._buf[: nl + 1]
                return line, False
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                return None, True
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                return None, True
            chunk = os.read(fd, 65536)
            if not chunk:
                # EOF
                if self._buf:
                    line = bytes(self._buf)
                    self._buf.clear()
                    return line, False
                return None, False
            self._buf.extend(chunk)

    def _exchange(
        self,
        path_str: str,
        timeout_s: float,
        *,
        allow_respawn: bool = True,
    ) -> tuple[bytes | None, str | None, bool, bool]:
        if self.proc is None or self.proc.stdin is None or self.proc.stdout is None:
            self._start()
            self.respawns += 1
        assert self.proc is not None and self.proc.stdin is not None
        payload = (path_str + "\n").encode("utf-8")
        try:
            os.write(self.proc.stdin.fileno(), payload)
            line, timed_out = self._readline_timeout(timeout_s)
        except OSError as exc:
            self.sample_rss()
            err = f"{exc}; stderr={self._drain_stderr()}"
            if allow_respawn:
                self._start()
                self.respawns += 1
            return None, err, True, False

        if timed_out:
            self.sample_rss()
            if allow_respawn:
                self._start()
                self.respawns += 1
            return None, f"hearth-probe-rs timed out after {timeout_s:.2f}s", False, True

        if line is None:
            self.sample_rss()
            err = self._drain_stderr() or "hearth-probe-rs closed stdout unexpectedly"
            if allow_respawn:
                self._start()
                self.respawns += 1
            return None, err, True, False

        return line, None, False, False

    def scan_file(self, path: Path, timeout_s: float) -> tuple[dict[str, Any] | None, str | None, bool, bool]:
        line, err, crashed, hung = self._exchange(str(path), timeout_s, allow_respawn=True)
        if crashed or hung or line is None:
            return None, err, crashed, hung
        try:
            obj = json.loads(line)
            return obj, None, False, False
        except json.JSONDecodeError as exc:
            return None, f"Invalid JSON from hearth-probe-rs: {exc} (line={line[:200]!r})", True, False

    def close(self) -> None:
        self.sample_rss()
        if self.proc is not None:
            if self.proc.stdin:
                try:
                    self.proc.stdin.close()
                except OSError:
                    pass
            try:
                self.proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
            for stream in (self.proc.stdout, self.proc.stderr):
                if stream:
                    try:
                        stream.close()
                    except OSError:
                        pass
            self.proc = None


def run_hearthprobe_rs_v1(
    corpus: list[dict[str, Any]],
    *,
    engine_tag: str = "hearthprobe_rs_v1",
    probe_rs_bin: Path = DEFAULT_PROBE_RS_BIN,
    fuzz_timeout: float = 5.0,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if not probe_rs_bin.exists():
        raise FileNotFoundError(f"hearth-probe-rs binary not found at {probe_rs_bin}")

    t_start = time.perf_counter()
    client = _ProbeRsBatchClient(probe_rs_bin)
    startup_s = time.perf_counter() - t_start

    results: list[dict[str, Any]] = []
    engine_internal_ms_total = 0.0
    total_scan_s = 0.0
    scan_t0 = time.perf_counter()
    try:
        for entry in corpus:
            p = Path(entry["path"])
            timeout_s = fuzz_timeout if entry["label"] == "fuzz" else max(30.0, fuzz_timeout)
            t0 = time.perf_counter()
            res, err, crashed, hung = client.scan_file(p, timeout_s)
            dt_ms = (time.perf_counter() - t0) * 1000.0

            detected = False
            verdict = "clean"
            findings_out: list[str] = []
            limits_out: list[str] = []
            errors_out: list[str] = []

            if hung:
                verdict = "timeout"
                if err:
                    errors_out.append(err)
            elif crashed or res is None:
                crashed = True
                verdict = "crash"
                if err:
                    errors_out.append(err)
            else:
                detected = bool(res.get("detected", False))
                verdict = str(res.get("verdict", "clean"))
                tier = str(res.get("tier", "T0"))
                score = float(res.get("score", 0.0))
                limits_out = [str(x) for x in res.get("limits", [])]
                engine_internal_ms_total += float(res.get("elapsed_ms", 0.0))
                for sig in res.get("signals", []):
                    code = sig.get("code", "")
                    stage = sig.get("stage", "")
                    mitre = sig.get("mitre", "")
                    detail = sig.get("detail", "")
                    mitre_tag = f" [{mitre}]" if mitre else ""
                    findings_out.append(
                        f"{tier}({score:.2f}) {stage}:{code}{mitre_tag}: {detail}"
                    )

            results.append(
                _make_file_result(
                    entry,
                    detected=detected,
                    verdict=verdict,
                    findings=findings_out,
                    limits=limits_out,
                    errors=errors_out,
                    crashed=crashed,
                    hung=hung,
                    latency_ms=dt_ms,
                )
            )
        total_scan_s = time.perf_counter() - scan_t0
        # Sample kernel VmHWM while persistent child process is still alive before EOF shutdown
        client.sample_rss()
    finally:
        client.sample_rss()
        peak_rss = client.peak_rss_mb
        respawns = client.respawns
        client.close()

    if engine_tag == "hearthprobe_rs_v3":
        rs_version_desc = "hearthprobe_rs_v3 (Rust Stages 0+1+2+3+4+4B release, --batch-stdin, forbid(unsafe_code), Wave-4 & 2500-OS-scale calibrated)"
    elif engine_tag == "hearthprobe_rs_v2":
        rs_version_desc = "hearthprobe_rs_v2 (Rust Stages 0+1+2+3+4+4B release, --batch-stdin, forbid(unsafe_code))"
    else:
        rs_version_desc = "hearthprobe_rs_v1 (Rust Stages 0+1+2+3+4 release, --batch-stdin, forbid(unsafe_code))"
    meta = {
        "engine_version": rs_version_desc,
        "status": "ok",
        "startup_time_s": startup_s,
        "total_scan_time_s": total_scan_s,
        "peak_rss_mb": round(peak_rss, 3),
        "metadata": {
            "binary_path": str(probe_rs_bin),
            "binary_size_bytes": probe_rs_bin.stat().st_size,
            "worker_respawns": respawns,
            "protocol": "persistent --batch-stdin newline JSON streaming",
            "rss_source": "/proc/<pid>/status VmHWM",
            "engine_internal_total_ms": round(engine_internal_ms_total, 4),
        },
    }
    return results, meta


# ---------------------------------------------------------------------------
# Pluggable engine: module:func or /path/to/file.py:func
# ---------------------------------------------------------------------------

def _load_callable(spec: str) -> Any:
    mod_part, sep, attr_part = spec.partition(":")
    if not sep or not mod_part or not attr_part:
        raise ValueError(f"Invalid engine spec {spec!r}; expected 'module:func' or '/path/to/file.py:func'")

    for extra in (str(WORKSPACE), str(WORKSPACE / "research"), str(WORKSPACE / "research/prototypes"), str(HEARTHAV_PY_DIR)):
        if extra not in sys.path:
            sys.path.insert(0, extra)

    mod_path = Path(mod_part)
    if mod_path.suffix == ".py" and mod_path.exists():
        mod_name = f"hearth_eval_plugin_{mod_path.stem}"
        loader_spec = importlib.util.spec_from_file_location(mod_name, str(mod_path))
        if loader_spec is None or loader_spec.loader is None:
            raise ImportError(f"Could not load module from {mod_path}")
        module = importlib.util.module_from_spec(loader_spec)
        sys.modules[mod_name] = module
        loader_spec.loader.exec_module(module)
    else:
        module = importlib.import_module(mod_part)

    obj: Any = module
    for part in attr_part.split("."):
        obj = getattr(obj, part)
    return obj


def _normalize_plugin_output(raw: Any) -> tuple[bool, str, list[str], list[str], list[str]]:
    """Normalize return value from a pluggable engine into (detected, verdict, findings, limits, errors)."""
    findings: list[str] = []
    limits: list[str] = []
    errors: list[str] = []

    if isinstance(raw, dict):
        detected = bool(raw.get("detected", False))
        findings = [str(x) for x in raw.get("findings", [])]
        limits = [str(x) for x in raw.get("limits", [])]
        errors = [str(x) for x in raw.get("errors", [])]
        verdict = str(raw.get("verdict", "review" if detected else "clean"))
        return detected, verdict, findings, limits, errors

    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, (tuple, list)) and len(item) >= 2:
                level, msg = str(item[0]), str(item[1])
                if level in ("review", "match"):
                    findings.append(f"{level}: {msg}")
                elif level == "limit":
                    limits.append(msg)
                elif level == "error":
                    errors.append(msg)
            else:
                findings.append(str(item))
        detected = len(findings) > 0
        verdict = "review" if detected else ("limit" if limits else "clean")
        return detected, verdict, findings, limits, errors

    if isinstance(raw, tuple) and len(raw) == 2 and isinstance(raw[0], bool):
        detected = raw[0]
        raw_findings = raw[1]
        if isinstance(raw_findings, (list, tuple)):
            findings = [str(x) for x in raw_findings]
        elif raw_findings:
            findings = [str(raw_findings)]
        return detected, ("review" if detected else "clean"), findings, limits, errors

    if isinstance(raw, bool):
        return raw, ("review" if raw else "clean"), (["detected"] if raw else []), limits, errors

    raise TypeError(f"Unsupported engine return type: {type(raw).__name__}")


def run_pluggable_engine(
    spec: str,
    corpus: list[dict[str, Any]],
    *,
    fuzz_timeout: float = 5.0,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    t_start = time.perf_counter()
    target = _load_callable(spec)
    instance = None
    if inspect.isclass(target):
        instance = target()
        if hasattr(instance, "scan_fd"):
            fn = instance.scan_fd
        elif hasattr(instance, "scan"):
            fn = instance.scan
        elif callable(instance):
            fn = instance
        else:
            raise TypeError(f"Engine class {spec} has no scan/scan_fd/__call__ method")
    else:
        fn = target

    sig = inspect.signature(fn)
    positional = [
        p for p in sig.parameters.values()
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    wants_fd = len(positional) >= 3
    startup_s = time.perf_counter() - t_start

    results: list[dict[str, Any]] = []
    old_handler = signal.getsignal(signal.SIGALRM)
    signal.signal(signal.SIGALRM, _alarm_handler)

    scan_t0 = time.perf_counter()
    try:
        for entry in corpus:
            p = Path(entry["path"])
            timeout_s = fuzz_timeout if entry["label"] == "fuzz" else max(30.0, fuzz_timeout)
            t0 = time.perf_counter()
            detected = False
            verdict = "clean"
            findings_out: list[str] = []
            limits_out: list[str] = []
            errors_out: list[str] = []
            crashed = False
            hung = False
            try:
                signal.setitimer(signal.ITIMER_REAL, timeout_s)
                if wants_fd:
                    fd = os.open(p, os.O_RDONLY | os.O_CLOEXEC)
                    try:
                        st = os.fstat(fd)
                        raw = fn(p, fd, st)
                    finally:
                        os.close(fd)
                else:
                    raw = fn(p)
                signal.setitimer(signal.ITIMER_REAL, 0)
                detected, verdict, findings_out, limits_out, errors_out = _normalize_plugin_output(raw)
            except ScanTimeoutError:
                signal.setitimer(signal.ITIMER_REAL, 0)
                hung = True
                verdict = "timeout"
                errors_out.append(f"Timed out after {timeout_s:.2f}s")
            except Exception as exc:  # noqa: BLE001
                signal.setitimer(signal.ITIMER_REAL, 0)
                crashed = True
                verdict = "crash"
                errors_out.append(f"{type(exc).__name__}: {exc}")
            dt_ms = (time.perf_counter() - t0) * 1000.0
            results.append(
                _make_file_result(
                    entry,
                    detected=detected,
                    verdict=verdict,
                    findings=findings_out,
                    limits=limits_out,
                    errors=errors_out,
                    crashed=crashed,
                    hung=hung,
                    latency_ms=dt_ms,
                )
            )
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old_handler)
        if instance is not None and hasattr(instance, "close"):
            instance.close()

    total_scan_s = time.perf_counter() - scan_t0
    meta = {
        "engine_version": spec,
        "status": "ok",
        "startup_time_s": startup_s,
        "total_scan_time_s": total_scan_s,
        "peak_rss_mb": _self_peak_rss_mb(),
        "metadata": {"plugin_spec": spec, "wants_fd": wants_fd},
    }
    return results, meta


# ---------------------------------------------------------------------------
# Metrics aggregation
# ---------------------------------------------------------------------------

def _safe_rate(num: int, den: int) -> float:
    return round(num / den, 6) if den > 0 else 0.0


def clopper_pearson_ucb95(k: int, n: int, alpha: float = 0.05) -> float:
    """Exact Clopper-Pearson one-sided (1 - alpha) upper confidence bound for binomial proportion.

    Solves sum_{i=0}^{k} C(n, i) * p^i * (1 - p)^(n - i) = alpha for p in (0, 1).
    When k == 0, simplifies exactly to 1 - alpha^(1/n).
    """
    if n <= 0:
        return 1.0
    if k >= n:
        return 1.0
    if k <= 0:
        return round(1.0 - (alpha ** (1.0 / n)), 6)

    log_n_fact = math.lgamma(n + 1)

    def _binom_cdf(p: float) -> float:
        log_p = math.log(p)
        log_q = math.log1p(-p)
        total = 0.0
        for i in range(k + 1):
            log_comb = log_n_fact - math.lgamma(i + 1) - math.lgamma(n - i + 1)
            total += math.exp(log_comb + i * log_p + (n - i) * log_q)
        return total

    lo = k / n
    hi = 1.0
    for _ in range(100):
        mid = 0.5 * (lo + hi)
        if _binom_cdf(mid) > alpha:
            lo = mid
        else:
            hi = mid
    return round(0.5 * (lo + hi), 6)


def aggregate_metrics(
    *,
    round_num: int,
    engine_name: str,
    results: list[dict[str, Any]],
    engine_meta: dict[str, Any],
    corpus: list[dict[str, Any]],
    details_path: Path,
    fuzz_timeout: float,
    corpus_mode: str = "v1",
) -> tuple[dict[str, Any], dict[str, Any]]:
    mal = [r for r in results if r["label"] == "malicious_synth"]
    lookalike = [r for r in results if r["label"] == "benign"]
    sys_benign = [r for r in results if r["label"] == "benign_system"]
    fuzz = [r for r in results if r["label"] == "fuzz"]

    # Counts from corpus even if engine skipped (e.g., ClamAV DB missing)
    corpus_mal = sum(1 for e in corpus if e["label"] == "malicious_synth")
    corpus_look = sum(1 for e in corpus if e["label"] == "benign")
    corpus_sys = sum(1 for e in corpus if e["label"] == "benign_system")
    corpus_fuzz = sum(1 for e in corpus if e["label"] == "fuzz")

    tp = sum(1 for r in mal if r["detected"])
    fn = len(mal) - tp

    present_cats = {e["category"] for e in corpus if e["label"] == "malicious_synth"}
    ordered_cats = [c for c in MALICIOUS_CATEGORIES if c in present_cats]
    for extra_cat in sorted(present_cats - set(ordered_cats)):
        ordered_cats.append(extra_cat)

    tpr_by_category: dict[str, dict[str, Any]] = {}
    for cat in ordered_cats:
        cat_rows = [r for r in mal if r["category"] == cat]
        cat_tp = sum(1 for r in cat_rows if r["detected"])
        tpr_by_category[cat] = {
            "tp": cat_tp,
            "total": len(cat_rows),
            "tpr": _safe_rate(cat_tp, len(cat_rows)),
        }

    tpr_by_wave: dict[str, dict[str, Any]] = {}
    for w in sorted({int(e.get("wave", 0)) for e in corpus if e["label"] == "malicious_synth"}):
        w_rows = [r for r in mal if int(r.get("wave", 0)) == w]
        w_tp = sum(1 for r in w_rows if r["detected"])
        tpr_by_wave[f"wave{w}"] = {
            "tp": w_tp,
            "total": len(w_rows),
            "tpr": _safe_rate(w_tp, len(w_rows)),
        }

    tpr_by_tier: dict[str, dict[str, Any]] = {}
    for tier in TIERS:
        tier_rows = [r for r in mal if r["tier"] == tier]
        tier_tp = sum(1 for r in tier_rows if r["detected"])
        tpr_by_tier[str(tier)] = {
            "tp": tier_tp,
            "total": len(tier_rows),
            "tpr": _safe_rate(tier_tp, len(tier_rows)),
        }

    look_fps = [r for r in lookalike if r["detected"]]
    sys_fps = [r for r in sys_benign if r["detected"]]
    combined_benign_total = len(lookalike) + len(sys_benign)
    combined_benign_fp = len(look_fps) + len(sys_fps)

    sys_fp_by_subtype: dict[str, dict[str, Any]] = {}
    present_subtypes = sorted({r["subtype"] for r in sys_benign})
    default_subtypes = (
        present_subtypes
        if present_subtypes
        else ["usr_bin_elf", "python_stdlib", "etc_usr_share"]
    )
    for subtype in default_subtypes:
        sub_rows = [r for r in sys_benign if r["subtype"] == subtype]
        sub_fp = sum(1 for r in sub_rows if r["detected"])
        sys_fp_by_subtype[subtype] = {
            "fp": sub_fp,
            "total": len(sub_rows),
            "fpr": _safe_rate(sub_fp, len(sub_rows)),
        }

    sys_ucb95 = clopper_pearson_ucb95(len(sys_fps), len(sys_benign)) if sys_benign else 0.0
    combined_ucb95 = (
        clopper_pearson_ucb95(combined_benign_fp, combined_benign_total)
        if combined_benign_total > 0
        else 0.0
    )

    fuzz_crashes = sum(1 for r in fuzz if r["crashed"])
    fuzz_errors = sum(1 for r in fuzz if r["errors"])
    fuzz_hangs = sum(1 for r in fuzz if r["hung"] or r["latency_ms"] > fuzz_timeout * 1000.0)
    fuzz_max_ms = max((r["latency_ms"] for r in fuzz), default=0.0)
    fuzz_passed = (
        engine_meta["status"] == "ok"
        and len(fuzz) == corpus_fuzz
        and fuzz_crashes == 0
        and fuzz_hangs == 0
        and fuzz_max_ms <= fuzz_timeout * 1000.0
    )

    latencies = sorted(r["latency_ms"] for r in results)
    total_bytes = sum(r["size"] for r in results)
    total_scan_s = float(engine_meta.get("total_scan_time_s", 0.0))
    throughput_mb_s = (
        round((total_bytes / (1024.0 * 1024.0)) / total_scan_s, 3)
        if total_scan_s > 0 and total_bytes > 0
        else 0.0
    )

    mal_limit_only = sum(1 for r in mal if (not r["detected"]) and bool(r["limits"]))
    benign_limit_only = sum(
        1 for r in (lookalike + sys_benign) if (not r["detected"]) and bool(r["limits"])
    )
    fuzz_limit_only = sum(1 for r in fuzz if (not r["detected"]) and bool(r["limits"]))
    total_with_limits = sum(1 for r in results if bool(r["limits"]))

    summary = {
        "timestamp_utc": _utc_now(),
        "round": round_num,
        "corpus": corpus_mode,
        "engine": engine_name,
        "engine_version": engine_meta.get("engine_version", ""),
        "status": engine_meta.get("status", "ok"),
        "corpus_counts": {
            "total": len(corpus),
            "malicious_synth": corpus_mal,
            "benign_lookalikes": corpus_look,
            "benign_system": corpus_sys,
            "benign_total": corpus_look + corpus_sys,
            "fuzz": corpus_fuzz,
        },
        "detection": {
            "overall_tpr": _safe_rate(tp, len(mal)),
            "tp": tp,
            "fn": fn,
            "malicious_total": len(mal),
            "tpr_by_wave": tpr_by_wave,
            "tpr_by_category": tpr_by_category,
            "tpr_by_tier": tpr_by_tier,
        },
        "false_positives": {
            "lookalike_fpr": _safe_rate(len(look_fps), len(lookalike)),
            "lookalike_fp": len(look_fps),
            "lookalike_total": len(lookalike),
            "lookalike_fp_files": [
                {"id": r["id"], "path": r["path"], "findings": r["findings"]}
                for r in look_fps
            ],
            "system_fpr": _safe_rate(len(sys_fps), len(sys_benign)),
            "system_fpr_clopper_pearson_ucb95": sys_ucb95,
            "system_fp": len(sys_fps),
            "system_total": len(sys_benign),
            "system_fp_by_subtype": sys_fp_by_subtype,
            "system_fp_files": [
                {"id": r["id"], "path": r["path"], "subtype": r["subtype"], "findings": r["findings"]}
                for r in sys_fps
            ],
            "combined_benign_fpr": _safe_rate(combined_benign_fp, combined_benign_total),
            "combined_benign_fpr_clopper_pearson_ucb95": combined_ucb95,
            "combined_benign_fp": combined_benign_fp,
            "combined_benign_total": combined_benign_total,
        },
        "limits_and_coverage": {
            "malicious_limit_only": mal_limit_only,
            "benign_limit_only": benign_limit_only,
            "fuzz_limit_only": fuzz_limit_only,
            "total_with_limits": total_with_limits,
        },
        "fuzz": {
            "total": len(fuzz),
            "passed": fuzz_passed,
            "crash_count": fuzz_crashes,
            "error_count": fuzz_errors,
            "hang_count": fuzz_hangs,
            "max_latency_ms": round(fuzz_max_ms, 4),
            "timeout_threshold_ms": round(fuzz_timeout * 1000.0, 2),
        },
        "performance": {
            "files_scanned": len(results),
            "startup_time_s": round(float(engine_meta.get("startup_time_s", 0.0)), 4),
            "total_scan_time_s": round(total_scan_s, 4),
            "total_bytes_scanned": total_bytes,
            "throughput_mb_s": throughput_mb_s,
            "p50_ms": round(_percentile(latencies, 50.0), 4),
            "p95_ms": round(_percentile(latencies, 95.0), 4),
            "p99_ms": round(_percentile(latencies, 99.0), 4),
            "mean_ms": round((sum(latencies) / len(latencies)) if latencies else 0.0, 4),
            "max_ms": round(latencies[-1] if latencies else 0.0, 4),
            "peak_rss_mb": round(float(engine_meta.get("peak_rss_mb", 0.0)), 3),
        },
        "metadata": engine_meta.get("metadata", {}),
        "details_path": str(details_path),
    }

    details = {
        "summary": summary,
        "detected_malicious": [
            {
                "id": r["id"],
                "category": r["category"],
                "tier": r["tier"],
                "technique": r["technique"],
                "findings": r["findings"],
                "limits": r["limits"],
                "latency_ms": r["latency_ms"],
            }
            for r in mal
            if r["detected"]
        ],
        "missed_malicious": [
            {
                "id": r["id"],
                "category": r["category"],
                "tier": r["tier"],
                "technique": r["technique"],
                "description": r["description"],
                "limits": r["limits"],
                "latency_ms": r["latency_ms"],
            }
            for r in mal
            if not r["detected"]
        ],
        "false_positives": [
            {
                "id": r["id"],
                "path": r["path"],
                "label": r["label"],
                "subtype": r["subtype"],
                "findings": r["findings"],
                "latency_ms": r["latency_ms"],
            }
            for r in (look_fps + sys_fps)
        ],
        "fuzz_results": fuzz,
        "per_file": results,
    }
    return summary, details


def _sanitize_name(name: str) -> str:
    return "".join(c if (c.isalnum() or c in "-_") else "_" for c in name).strip("_")


def print_summary(summary: dict[str, Any]) -> None:
    eng = summary["engine"]
    rnd = summary["round"]
    det = summary["detection"]
    fp = summary["false_positives"]
    fz = summary["fuzz"]
    perf = summary["performance"]
    print(f"\n=== Round {rnd} | Engine: {eng} (status={summary['status']}) ===")
    if summary["status"] != "ok":
        print(f"  Version: {summary['engine_version']}")
        print(f"  Metadata: {summary['metadata']}")
        return
    print(
        f"  Malicious TPR: {det['tp']}/{det['malicious_total']} ({det['overall_tpr']*100:.2f}%)"
        f" | Limit-only misses: {summary['limits_and_coverage']['malicious_limit_only']}"
    )
    if det.get("tpr_by_wave"):
        waves = " | ".join(
            f"{w}: {v['tp']}/{v['total']} ({v['tpr']*100:.1f}%)"
            for w, v in det["tpr_by_wave"].items()
        )
        print(f"  By Wave:       {waves}")
    cats = " | ".join(
        f"{c}: {v['tp']}/{v['total']} ({v['tpr']*100:.1f}%)"
        for c, v in det["tpr_by_category"].items()
    )
    print(f"  By Category:   {cats}")
    tiers = " | ".join(
        f"T{t}: {v['tp']}/{v['total']} ({v['tpr']*100:.1f}%)"
        for t, v in det["tpr_by_tier"].items()
    )
    print(f"  By Tier:       {tiers}")
    ucb_str = (
        f" (CP-UCB95={fp['system_fpr_clopper_pearson_ucb95']*100:.3f}%)"
        if fp["system_total"] > 0 and "system_fpr_clopper_pearson_ucb95" in fp
        else ""
    )
    print(
        f"  Lookalike FPR: {fp['lookalike_fp']}/{fp['lookalike_total']} ({fp['lookalike_fpr']*100:.2f}%)"
        f" | System FPR: {fp['system_fp']}/{fp['system_total']} ({fp['system_fpr']*100:.2f}%){ucb_str}"
        f" | Combined: {fp['combined_benign_fp']}/{fp['combined_benign_total']} ({fp['combined_benign_fpr']*100:.2f}%)"
    )
    print(
        f"  Fuzz Safety:   passed={fz['passed']} crashes={fz['crash_count']} "
        f"errors={fz['error_count']} hangs={fz['hang_count']} max={fz['max_latency_ms']:.2f}ms"
    )
    print(
        f"  Performance:   p50={perf['p50_ms']:.3f}ms p95={perf['p95_ms']:.3f}ms "
        f"p99={perf['p99_ms']:.3f}ms | scan={perf['total_scan_time_s']:.3f}s "
        f"(startup={perf['startup_time_s']:.3f}s) | throughput={perf['throughput_mb_s']:.2f} MB/s "
        f"| peak_rss={perf['peak_rss_mb']:.2f} MB"
    )


def evaluate_engine(
    engine_spec: str,
    *,
    round_num: int,
    corpus: list[dict[str, Any]],
    corpus_mode: str,
    out_dir: Path,
    metrics_path: Path,
    worker_bin: Path,
    probe_rs_bin: Path,
    fuzz_timeout: float,
    label: str | None = None,
    append_metrics: bool = True,
) -> dict[str, Any]:
    builtin_names = (
        "hearthav_static",
        "hearth_scan_worker",
        "prod_hearth_scan_worker",
        "clamav",
        "hearthprobe_py_v1",
        "hearthprobe_py_v2",
        "hearthprobe_py_v3",
        "hearthprobe_py_v4",
        "hearthprobe_rs_v1",
        "hearthprobe_rs_v2",
        "hearthprobe_rs_v3",
    )
    engine_name = label or (
        engine_spec if engine_spec in builtin_names else _sanitize_name(engine_spec)
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    if round_num == 0:
        if corpus_mode == "v1":
            details_name = f"round_0_{_sanitize_name(engine_name)}.json"
        else:
            details_name = f"round_00_{corpus_mode}_{_sanitize_name(engine_name)}.json"
    else:
        details_name = f"round_{round_num:02d}_{_sanitize_name(engine_name)}.json"
    details_path = out_dir / details_name

    if engine_spec == "hearthav_static":
        results, meta = run_hearthav_static(corpus, fuzz_timeout=fuzz_timeout)
    elif engine_spec in ("hearth_scan_worker", "prod_hearth_scan_worker"):
        results, meta = run_hearth_scan_worker(
            corpus,
            engine_tag=engine_spec,
            worker_bin=worker_bin,
            fuzz_timeout=fuzz_timeout,
        )
    elif engine_spec == "clamav":
        results, meta = run_clamav(corpus, fuzz_timeout=fuzz_timeout)
    elif engine_spec in ("hearthprobe_py_v1", "hearthprobe_py_v2", "hearthprobe_py_v3", "hearthprobe_py_v4"):
        results, meta = run_hearthprobe_py(corpus, engine_tag=engine_spec, fuzz_timeout=fuzz_timeout)
    elif engine_spec in ("hearthprobe_rs_v1", "hearthprobe_rs_v2", "hearthprobe_rs_v3"):
        results, meta = run_hearthprobe_rs_v1(
            corpus,
            engine_tag=engine_spec,
            probe_rs_bin=probe_rs_bin,
            fuzz_timeout=fuzz_timeout,
        )
    else:
        results, meta = run_pluggable_engine(engine_spec, corpus, fuzz_timeout=fuzz_timeout)

    summary, details = aggregate_metrics(
        round_num=round_num,
        engine_name=engine_name,
        results=results,
        engine_meta=meta,
        corpus=corpus,
        details_path=details_path,
        fuzz_timeout=fuzz_timeout,
        corpus_mode=corpus_mode,
    )

    tmp_det = details_path.with_suffix(".json.tmp")
    tmp_det.write_text(json.dumps(details, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp_det, details_path)

    if append_metrics:
        metrics_path.parent.mkdir(parents=True, exist_ok=True)
        with open(metrics_path, "a", encoding="utf-8") as mf:
            mf.write(json.dumps(summary) + "\n")

    print_summary(summary)
    return summary


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="HearthAV Independent Red-Blue File-Inspection Evaluation Harness"
    )
    parser.add_argument(
        "--engine",
        action="append",
        required=True,
        help=(
            "Engine to evaluate: hearthav_static, hearth_scan_worker, prod_hearth_scan_worker, clamav, "
            "hearthprobe_py_v1..v4, hearthprobe_rs_v1..v3, or module:func (repeatable)"
        ),
    )
    parser.add_argument("--round", type=int, required=True, dest="round_num", help="Evaluation round number")
    parser.add_argument(
        "--corpus",
        choices=("v1", "wave2", "wave3", "wave4", "combined", "v3_full", "v5_scale"),
        default="combined",
        help="Corpus slice: v1 (405), wave2 (30), wave3 (28), wave4 (30), combined (435), v3_full (1,163), or v5_scale (2,693 files)",
    )
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST, help="Path to Wave 1 manifest.json")
    parser.add_argument("--manifest-wave2", type=Path, default=DEFAULT_MANIFEST_WAVE2, help="Path to Wave 2 manifest_wave2.json")
    parser.add_argument("--manifest-wave3", type=Path, default=DEFAULT_MANIFEST_WAVE3, help="Path to Wave 3 manifest_wave3.json")
    parser.add_argument("--manifest-wave4", type=Path, default=DEFAULT_MANIFEST_WAVE4, help="Path to Wave 4 manifest_wave4.json")
    parser.add_argument("--benign-list", type=Path, default=DEFAULT_BENIGN_LIST, help="Path to benign_system_list.json")
    parser.add_argument("--benign-list-1000", type=Path, default=DEFAULT_BENIGN_LIST_1000, help="Path to benign_system_1000.json")
    parser.add_argument("--benign-list-2500", type=Path, default=DEFAULT_BENIGN_LIST_2500, help="Path to benign_system_2500.json")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR, help="Directory for per-file JSON reports")
    parser.add_argument("--metrics-out", type=Path, default=DEFAULT_METRICS, help="JSONL metrics output file")
    parser.add_argument("--worker-bin", type=Path, default=DEFAULT_WORKER_BIN, help="Path to hearth-scan-worker binary")
    parser.add_argument("--probe-rs-bin", type=Path, default=DEFAULT_PROBE_RS_BIN, help="Path to hearth-probe-rs binary")
    parser.add_argument("--fuzz-timeout", type=float, default=5.0, help="Max single-file latency (s) for fuzz fixtures")
    parser.add_argument("--label", type=str, default=None, help="Optional engine name override (single --engine)")
    parser.add_argument("--regenerate-benign-list", action="store_true", help="Regenerate benign_system_list.json")
    parser.add_argument("--skip-metrics-append", action="store_true", help="Do not append to metrics.jsonl")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    corpus = load_corpus(
        args.manifest,
        args.benign_list,
        regenerate_benign=args.regenerate_benign_list,
        corpus_mode=args.corpus,
        manifest_wave2_path=args.manifest_wave2,
        manifest_wave3_path=args.manifest_wave3,
        manifest_wave4_path=args.manifest_wave4,
        benign_list_1000_path=args.benign_list_1000,
        benign_list_2500_path=args.benign_list_2500,
    )

    engines: list[str] = []
    for item in args.engine:
        for part in item.split(","):
            part = part.strip()
            if part:
                engines.append(part)

    if args.label and len(engines) != 1:
        raise SystemExit("--label can only be used with a single --engine")

    any_fuzz_fail = False
    for eng in engines:
        summary = evaluate_engine(
            eng,
            round_num=args.round_num,
            corpus=corpus,
            corpus_mode=args.corpus,
            out_dir=args.out_dir,
            metrics_path=args.metrics_out,
            worker_bin=args.worker_bin,
            probe_rs_bin=args.probe_rs_bin,
            fuzz_timeout=args.fuzz_timeout,
            label=args.label,
            append_metrics=not args.skip_metrics_append,
        )
        if summary["status"] == "ok" and not summary["fuzz"]["passed"]:
            any_fuzz_fail = True

    return 2 if any_fuzz_fail else 0


if __name__ == "__main__":
    raise SystemExit(main())

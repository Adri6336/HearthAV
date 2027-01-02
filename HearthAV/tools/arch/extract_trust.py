# SPDX-License-Identifier: GPL-2.0-only
"""Systemd, Polkit, AppArmor, CLI, Preferences, and TCB-LOC extractor.

Preserves exact parity with the historical ``gen_docs.py`` extractors while
adding :func:`compute_tcb_loc` to quantify code volume by privilege tier.
"""
from __future__ import annotations

import ast
import collections
from pathlib import Path
import re
from typing import Any

from .cache_store import CacheStore, read_and_hash, source_directories


def _rel_repo(path: Path, repo_root: Path) -> str:
    return path.resolve().relative_to(repo_root).as_posix()


def _rel_hearth(path: Path, hearth_root: Path) -> str:
    return path.resolve().relative_to(hearth_root).as_posix()


def _first_line(text: str | None) -> str:
    if not text:
        return "(no docstring)"
    for line in text.splitlines():
        s = line.strip()
        if s:
            return s.replace("|", "\\|")
    return "(no docstring)"


def _resolve_py(hearth_root: Path, name: str) -> Path:
    direct = hearth_root / name
    if direct.is_file():
        return direct
    pkg = hearth_root / "packaging" / name
    if pkg.is_file():
        return pkg
    src_dir = hearth_root / "src"
    if src_dir.is_dir():
        for sub in sorted(src_dir.iterdir()):
            cand = sub / name
            if sub.is_dir() and cand.is_file():
                return cand
    return direct


def packaged_user_units(hearth_root: Path, cache: CacheStore | None = None) -> set[str]:
    """Use install destinations even when a user service has no [Install] section."""
    guard_path = _resolve_py(hearth_root, "guard.py")
    if cache and cache.enabled:
        cached, size, digest = cache.lookup_file("trust:user_units", guard_path)
        if cached is not None:
            return set(cached)
        raw, size, digest = cache.read_and_hash(guard_path)
        src = raw.decode("utf-8")
    else:
        src = guard_path.read_text(encoding="utf-8")
        size, digest = 0, ""
    tree = ast.parse(src)
    result = sorted({
        source.value
        for node in tree.body if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)
        if ast.unparse(node.value.func) == "SOURCES.update"
        for arg in node.value.args if isinstance(arg, ast.Dict)
        for dest, source in zip(arg.keys, arg.values)
        if isinstance(dest, ast.Constant) and str(dest.value).startswith("usr/lib/systemd/user/")
        and isinstance(source, ast.Constant)
    })
    if cache and cache.enabled:
        cache.put("trust:user_units", size, digest, result)
    return set(result)


def parse_systemd_unit(path: Path, user_units: set[str], hearth_root: Path) -> dict[str, Any]:
    """Parse a systemd unit file preserving duplicate keys such as ReadOnlyPaths=."""
    section = ""
    fields: dict[str, list[str]] = collections.defaultdict(list)
    source = path.read_text(encoding="utf-8", errors="replace")
    for raw in re.sub(r"\\\n[ \t]*", " ", source).splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            fields[f"{section}.{k.strip()}"].append(v.strip())

    def get(key: str) -> str:
        return " ; ".join(v for v in fields.get(key, []) if v != "")

    rel = _rel_hearth(path, hearth_root)
    default_user = "(root/default)"
    if rel in user_units:
        default_user = "(user session)"
    elif get("Service.DynamicUser").lower() in {"yes", "true", "1", "on"}:
        default_user = "(dynamic user)"
    user = get("Service.User") or (default_user if path.suffix == ".service" else "—")
    group = get("Service.Group")
    identity = f"{user}:{group}" if group else user
    exec_start = (
        get("Service.ExecStart")
        or get("Socket.ListenStream")
        or get("Timer.OnCalendar")
        or get("Timer.OnUnitActiveSec")
        or "—"
    )
    amb = get("Service.AmbientCapabilities")
    bound_raw = fields.get("Service.CapabilityBoundingSet", [])
    bound = " ".join(v for v in bound_raw if v)
    bound_str = "(empty — dropped all)" if bound_raw and not bound else (bound or "(unset)")
    nnp = get("Service.NoNewPrivileges") or "unset"
    psys = get("Service.ProtectSystem") or "unset"
    af = get("Service.RestrictAddressFamilies") or "unset"

    flags: list[str] = []
    if amb or (bound and bound_str != "(empty — dropped all)") or (
        path.suffix == ".service" and user == "(root/default)" and bound_str == "(unset)"
    ):
        flags.append("PRIVILEGED_CAPS")
    elif bound_str == "(empty — dropped all)":
        flags.append("ZERO_CAPS")
    if path.suffix == ".service" and user == "(root/default)":
        flags.append("DEFAULT_UID_CHECK")
    if af == "AF_UNIX":
        flags.append("AF_UNIX_ONLY")
    if psys == "strict":
        flags.append("PROTECT_SYSTEM_STRICT")
    if nnp == "yes":
        flags.append("NO_NEW_PRIVS")

    exec_hooks = [
        {"directive": name, "command": cmd}
        for name in ("ExecCondition", "ExecStartPre", "ExecStartPost", "ExecReload", "ExecStop", "ExecStopPost")
        for cmd in fields.get(f"Service.{name}", [])
    ]
    return {
        "unit": rel,
        "kind": path.suffix.lstrip("."),
        "description": (get("Unit.Description") or "—").replace("|", "\\|"),
        "identity": identity,
        "exec": exec_start.replace("|", "\\|"),
        "exec_pre": fields.get("Service.ExecStartPre", []),
        "exec_hooks": exec_hooks,
        "ambient_caps": amb or "—",
        "bounding_caps": bound_str,
        "no_new_privs": nnp,
        "protect_system": psys,
        "restrict_af": af,
        "slice": get("Service.Slice") or "",
        "flags": flags,
    }


def extract_trust_boundaries(hearth_root: Path, repo_root: Path, cache: CacheStore | None = None) -> dict[str, Any]:
    """Extract systemd units, Polkit XML policies, and AppArmor confinement profiles."""
    unit_suffixes = (".service", ".socket", ".timer", ".slice", ".target")
    unit_files: list[Path] = []
    policy_files: list[Path] = []
    for root, files in source_directories(hearth_root, cache):
        for f in files:
            if f.endswith(unit_suffixes):
                unit_files.append(root / f)
            elif f.endswith(".policy"):
                policy_files.append(root / f)
    unit_files.sort()
    user_units = packaged_user_units(hearth_root, cache=cache)
    units: list[dict[str, Any]] = []
    active_keys: set[str] = set()
    for p in unit_files:
        if cache and cache.enabled:
            rel = _rel_hearth(p, hearth_root)
            is_user = "1" if rel in user_units else "0"
            key = f"unit:{rel}"
            active_keys.add(key)
            row, size, digest = cache.lookup_file(key, p, is_user)
            if row is None:
                row = parse_systemd_unit(p, user_units, hearth_root)
                cache.put(key, size, digest, row, is_user)
            units.append(row)
        else:
            units.append(parse_systemd_unit(p, user_units, hearth_root))
    if cache:
        cache.prune_prefix("unit:", active_keys)

    polkit_actions = _collect_polkit_actions(policy_files, repo_root, cache)
    apparmor_profiles = _collect_apparmor_profiles(hearth_root, repo_root, cache)
    return {"units": units, "polkit": polkit_actions, "apparmor": apparmor_profiles}


def _parse_polkit_actions(pf: Path, rel_file: str) -> list[dict[str, Any]]:
    import xml.etree.ElementTree as ET

    tree = ET.parse(pf)
    out: list[dict[str, Any]] = []
    for act in tree.findall(".//action"):
        defaults = act.find("defaults")
        annots = {a.attrib.get("key", ""): (a.text or "").strip() for a in act.findall("annotate")}
        out.append({
            "file": rel_file,
            "id": act.attrib.get("id", ""),
            "description": (act.findtext("description") or "").strip(),
            "allow_any": (defaults.findtext("allow_any") if defaults is not None else "") or "",
            "allow_inactive": (defaults.findtext("allow_inactive") if defaults is not None else "") or "",
            "allow_active": (defaults.findtext("allow_active") if defaults is not None else "") or "",
            "exec_path": annots.get("org.freedesktop.policykit.exec.path", "—"),
            "allow_gui": annots.get("org.freedesktop.policykit.exec.allow_gui", "—"),
        })
    return out


def _parse_apparmor_profile(p: Path, rel_file: str, raw: bytes) -> dict[str, Any] | None:
    txt = raw.decode("utf-8", errors="replace")
    if txt.startswith("#!/usr/bin/python3"):
        return {
            "file": rel_file,
            "profile": p.name + " (Python launcher)",
            "header": _first_line(ast.get_docstring(ast.parse(txt))),
            "deny_rules": [],
        }
    m = re.search(r"^\s*profile\s+(\S+)\s*(.*)$", txt, re.M)
    if not m:
        return None
    denies = re.findall(r"^\s*deny\s+(.+)$", txt, re.M)
    return {
        "file": rel_file,
        "profile": m.group(1),
        "header": m.group(2).rstrip("{").strip(),
        "deny_rules": [d.strip() for d in denies],
    }


def _collect_polkit_actions(
    policy_files: list[Path], repo_root: Path, cache: CacheStore | None,
) -> list[dict[str, Any]]:
    polkit_actions: list[dict[str, Any]] = []
    active_polkit_keys: set[str] = set()
    for pf in sorted(policy_files):
        rel = _rel_repo(pf, repo_root)
        if cache and cache.enabled:
            pkey = f"polkit:{rel}"
            active_polkit_keys.add(pkey)
            rows, size, digest = cache.lookup_file(pkey, pf)
            if rows is None:
                rows = _parse_polkit_actions(pf, rel)
                cache.put(pkey, size, digest, rows)
            polkit_actions.extend(rows)
        else:
            polkit_actions.extend(_parse_polkit_actions(pf, rel))
    if cache:
        cache.prune_prefix("polkit:", active_polkit_keys)
    return polkit_actions


def _collect_apparmor_profiles(
    hearth_root: Path, repo_root: Path, cache: CacheStore | None,
) -> list[dict[str, Any]]:
    apparmor_profiles: list[dict[str, Any]] = []
    aa_dir = hearth_root / "confinement" / "apparmor"
    if not aa_dir.is_dir():
        aa_dir = hearth_root / "apparmor"
    active_aa_keys: set[str] = set()
    if aa_dir.is_dir():
        for p in sorted(aa_dir.iterdir()):
            if not p.is_file() or p.suffix in {".md", ".py"}:
                continue
            rel = _rel_repo(p, repo_root)
            if cache and cache.enabled:
                akey = f"apparmor:{rel}"
                active_aa_keys.add(akey)
                cached, size, digest = cache.lookup_file(akey, p)
                if cached is None:
                    raw, size, digest = cache.read_and_hash(p)
                    cached = {"profile": _parse_apparmor_profile(p, rel, raw)}
                    cache.put(akey, size, digest, cached)
                row = cached.get("profile") if isinstance(cached, dict) else None
            else:
                raw, _, _ = read_and_hash(p)
                row = _parse_apparmor_profile(p, rel, raw)
            if row is not None:
                apparmor_profiles.append(row)
    if cache:
        cache.prune_prefix("apparmor:", active_aa_keys)
    return apparmor_profiles


def extract_cli_and_prefs(hearth_root: Path) -> dict[str, Any]:
    """Extract ``hearthav`` CLI subcommands, ``hearth-ctl`` match arms, and preferences schema."""
    cli_path = hearth_root / "hearthav"
    tree = ast.parse(cli_path.read_text(encoding="utf-8", errors="replace"), filename=str(cli_path))
    hearthav_cmds: list[dict[str, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.For) and isinstance(node.iter, ast.Tuple):
            has_add_parser = any(
                isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "add_parser"
                for n in ast.walk(node)
            )
            if has_add_parser and all(isinstance(el, ast.Tuple) and len(el.elts) == 2 for el in node.iter.elts):
                for el in node.iter.elts:
                    if isinstance(el.elts[0], ast.Constant) and isinstance(el.elts[1], ast.Constant):
                        if isinstance(el.elts[0].value, str) and isinstance(el.elts[1].value, str):
                            hearthav_cmds.append({"command": el.elts[0].value, "help": el.elts[1].value})
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add_parser":
            if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                help_txt = ""
                for kw in node.keywords:
                    if kw.arg == "help" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        help_txt = kw.value.value
                hearthav_cmds.append({"command": node.args[0].value, "help": help_txt})
    seen_cmds = {item["command"]: item["help"] for item in hearthav_cmds}
    hearthav_list = [{"command": k, "help": seen_cmds[k]} for k in sorted(seen_cmds)]

    ctl_path = hearth_root / "core" / "bins" / "hearth-ctl" / "src" / "main.rs"
    ctl_cmds: list[dict[str, str]] = []
    if ctl_path.is_file():
        ctxt = ctl_path.read_text(encoding="utf-8", errors="replace")
        arms = re.compile(r'^[ \t]*(\[[^\]\n]+\](?:[ \t]+if[^\n]*?)?)\s*=>', re.M)
        main_blk = ctxt.split("match args.as_slice()", 1)[1].split("\n}", 1)[0]
        matches = list(arms.finditer(main_blk))
        for i, m in enumerate(matches):
            pat = re.sub(r"\s+", " ", m.group(1)).strip()
            body = main_blk[m.end():matches[i + 1].start() if i + 1 < len(matches) else None]
            access = "see handler"
            if "admin(" in body or "unlock(" in body:
                access = "root (`admin` IPC)"
            elif "firewall_handle(" in body:
                access = "root (local)"
            elif "job::bind(" in body:
                access = "root (unit preflight)"
            elif "job::run(" in body:
                access = "dedicated job user"
            ctl_cmds.append({"pattern": pat.replace("|", "\\|"), "privilege": access})

    pref_path = _resolve_py(hearth_root, "preferences_store.py")
    ptree = ast.parse(pref_path.read_text(encoding="utf-8", errors="replace"), filename=str(pref_path))
    prefs_data: dict[str, dict[str, Any]] = {}
    for node in ptree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in {"DEFAULTS", "ENHANCED", "CHOICES"} and isinstance(node.value, ast.Call):
                prefs_data[name] = {kw.arg: ast.literal_eval(kw.value) for kw in node.value.keywords if kw.arg}

    return {
        "hearthav_cli": hearthav_list,
        "hearth_ctl": ctl_cmds,
        "preferences": prefs_data,
        "preferences_rel": _rel_hearth(pref_path, hearth_root),
    }


def compute_tcb_loc(
    manifest: dict[str, Any],
    py_mods: dict[str, dict[str, Any]],
    rust_items: dict[str, dict[str, Any]],
    c_metrics: dict[str, Any],
) -> dict[str, Any]:
    """Compute Trusted Computing Base (TCB) LOC broken down by subsystem privilege tier."""
    c_loc_by_file = {r["file"]: int(r["loc"]) for r in c_metrics.get("c_files", [])}
    tiers: dict[str, dict[str, int]] = collections.defaultdict(lambda: {"py_loc": 0, "rust_loc": 0, "c_loc": 0, "total_loc": 0})
    for sub in manifest.get("subsystems", []):
        tier = str(sub.get("privilege", "unknown"))
        bucket = tiers[tier]
        for m in sub.get("py_modules", []):
            if m in py_mods:
                bucket["py_loc"] += int(py_mods[m]["loc"])
        for rc in sub.get("rust_crates", []) + sub.get("rust_bins", []):
            if rc in rust_items:
                bucket["rust_loc"] += int(rust_items[rc]["loc"])
        for cf in sub.get("c_files", []):
            bucket["c_loc"] += c_loc_by_file.get(cf, 0)
    # Include BPF kernel C files under privileged-kernel if not listed in sub.c_files.
    listed_c = {cf for sub in manifest.get("subsystems", []) for cf in sub.get("c_files", [])}
    for row in c_metrics.get("c_files", []):
        if row["is_bpf"] and row["file"] not in listed_c:
            tiers["privileged-kernel"]["c_loc"] += int(row["loc"])

    for bucket in tiers.values():
        bucket["total_loc"] = bucket["py_loc"] + bucket["rust_loc"] + bucket["c_loc"]

    priv = tiers.get("privileged-kernel", {"py_loc": 0, "rust_loc": 0, "c_loc": 0, "total_loc": 0})
    return {
        "privileged_kernel_py_loc": priv["py_loc"],
        "privileged_kernel_rust_loc": priv["rust_loc"],
        "privileged_kernel_c_loc": priv["c_loc"],
        "privileged_kernel_total_loc": priv["total_loc"],
        "by_privilege_tier": dict(sorted(tiers.items())),
    }

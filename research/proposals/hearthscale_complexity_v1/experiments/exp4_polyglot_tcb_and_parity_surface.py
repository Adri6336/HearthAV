#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Experiment 4: Privilege-Tier TCB Surface, Dual-Engine Parity, ABI Seams & State-Space.

Read-only audit of:
  - LOC by privilege tier (privileged-kernel, service-sandboxed, unprivileged-user, build-release)
  - Systemd units, capability-holding units, Polkit actions, AppArmor profiles, eBPF hooks/maps
  - Dual-language Python <-> Rust/C/BPF mirrors & legacy BPF divergence (SequenceMatcher)
  - Cross-language ABI contract verification coverage (C _Static_assert vs Rust/Python checks)
  - Manual module-inventory registration fan-out across shipping/manifest/bundle files
  - Configuration & deployment state-space combinatorics
"""
from __future__ import annotations

import collections
import difflib
import json
import math
import os
import re
from pathlib import Path

NL = b"\n"
REPO_ROOT = Path(__file__).resolve().parents[4]
HEARTH_ROOT = REPO_ROOT / "HearthAV"
GRAPH_PATH = HEARTH_ROOT / "docs" / "generated" / "codebase_graph.json"
MANIFEST_PATH = HEARTH_ROOT / "docs" / "subsystems.json"
OUT_PATH = Path(__file__).resolve().parents[1] / "reports" / "exp4_results.json"


def sum_loc(paths: list[Path]) -> int:
    return sum(p.read_bytes().count(NL) for p in paths if p.is_file())


def main() -> None:
    graph = json.loads(GRAPH_PATH.read_text(encoding="utf-8"))
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    py_mods = graph["python_modules"]
    rust_ws = graph["rust_workspace"]
    tb = graph["trust_boundaries"]
    abi = graph["abi_bpf_ipc"]

    # 1. Privilege-tier TCB LOC breakdown
    tier_py: collections.Counter[str] = collections.Counter()
    tier_rs: collections.Counter[str] = collections.Counter()
    tier_c: collections.Counter[str] = collections.Counter()
    for s in manifest["subsystems"]:
        priv = s["privilege"]
        for m in s["py_modules"]:
            if m in py_mods:
                tier_py[priv] += py_mods[m]["loc"]
        for c in s["rust_crates"] + s["rust_bins"]:
            if c in rust_ws:
                tier_rs[priv] += rust_ws[c].get("loc", 0)
    for dp, dns, fns in os.walk(HEARTH_ROOT):
        dns[:] = [d for d in dns if d not in {"target", "__pycache__", "docs", "tests"}]
        for fn in fns:
            if fn.endswith((".c", ".h")):
                fp = Path(dp) / fn
                rel = fp.relative_to(HEARTH_ROOT).as_posix()
                loc = fp.read_bytes().count(NL)
                if rel.startswith(("core/bpf/", "confinement/", "native/shield/")):
                    tier_c["privileged-kernel"] += loc
                elif rel.startswith(("native/hearthshell/", "native/scanner/")):
                    tier_c["service-sandboxed"] += loc
                elif rel.startswith("native/immune/"):
                    tier_c["unprivileged-user"] += loc
                else:
                    tier_c["other"] += loc

    tiers = {}
    grand_tot = 0
    for t in ("privileged-kernel", "service-sandboxed", "unprivileged-user", "build-release"):
        tot = tier_py[t] + tier_rs[t] + tier_c[t]
        grand_tot += tot
        tiers[t] = {"python_loc": tier_py[t], "rust_loc": tier_rs[t], "c_bpf_loc": tier_c[t], "total_loc": tot}
    for t in tiers:
        tiers[t]["share_pct"] = round(tiers[t]["total_loc"] / max(1, grand_tot) * 100, 2)

    # Units breakdown
    units = tb["units"]
    priv_units = [u for u in units if "PRIVILEGED_CAPS" in u.get("flags", [])]
    legacy_units = [u for u in units if "hearthav-lsm@" in u["unit"] or "hearthav-sensor@" in u["unit"] or "hearthav-protect@" in u["unit"] or "hearthav-shield@" in u["unit"] or "hearthav-input@" in u["unit"] or "hearthav-exec-gate" in u["unit"]]

    # 2. Dual-engine parity & legacy duplication
    mirror_specs = [
        ("HearthProbe (Static Scanner)",
         list((HEARTH_ROOT / "src/scanning").glob("hearthprobe*.py")),
         list((HEARTH_ROOT / "core/crates/hearth-probe/src").rglob("*.rs"))),
        ("HearthMesh (Causal Fusion/VoI)",
         list((HEARTH_ROOT / "src/monitoring").glob("hearth_mesh*.py")),
         list((HEARTH_ROOT / "core/crates/hearth-fusion/src/mesh").rglob("*.rs"))),
        ("HearthWall / Firewall",
         list((HEARTH_ROOT / "src/monitoring").glob("firewall*.py")) + [HEARTH_ROOT / "src/desktop_ui/desktop_network.py"],
         list((HEARTH_ROOT / "core/crates/hearth-wall/src").rglob("*.rs")) + [HEARTH_ROOT / "core/bins/hearthd/src/wall.rs"] + list((HEARTH_ROOT / "core/bpf").glob("wall*.bpf.c"))),
        ("Offline Forensics / Provenance / CrossView",
         list((HEARTH_ROOT / "src/offline_rescue").glob("*.py")),
         list((HEARTH_ROOT / "core/crates/hearth-crossview/src").rglob("*.rs"))
         + list((HEARTH_ROOT / "core/crates/hearth-provenance/src").rglob("*.rs"))
         + list((HEARTH_ROOT / "core/crates/hearth-kernel-forensics/src").rglob("*.rs"))
         + list((HEARTH_ROOT / "core/crates/hearth-rawfs/src").rglob("*.rs"))
         + list((HEARTH_ROOT / "core/crates/hearth-tpm-attest/src").rglob("*.rs"))),
        ("HearthShell (Python + C11)",
         list((HEARTH_ROOT / "src/hearthshell").glob("*.py")),
         list((HEARTH_ROOT / "native/hearthshell").glob("*.[ch]"))),
        ("HearthImmune (Python + C11)",
         list((HEARTH_ROOT / "src/immune").glob("*.py")),
         list((HEARTH_ROOT / "native/immune").glob("*.[ch]"))),
    ]
    mirrors = []
    for name, py_list, nat_list in mirror_specs:
        mirrors.append({
            "component": name,
            "python_files": len([p for p in py_list if p.is_file()]),
            "python_loc": sum_loc(py_list),
            "native_rust_bpf_files": len([p for p in nat_list if p.is_file()]),
            "native_rust_bpf_loc": sum_loc(nat_list),
        })

    legacy_bpf_pairs = []
    for f1, f2 in (
        ("confinement/lsm/gate.bpf.c", "core/bpf/gate.bpf.c"),
        ("confinement/sensor/sensor.bpf.c", "core/bpf/sensor.bpf.c"),
    ):
        t1 = (HEARTH_ROOT / f1).read_text(encoding="utf-8", errors="replace").splitlines()
        t2 = (HEARTH_ROOT / f2).read_text(encoding="utf-8", errors="replace").splitlines()
        ratio = difflib.SequenceMatcher(None, t1, t2).ratio()
        legacy_bpf_pairs.append({
            "legacy_file": f1,
            "legacy_loc": len(t1),
            "unified_file": f2,
            "unified_loc": len(t2),
            "sequence_similarity": round(ratio, 3),
        })

    # 3. Cross-language ABI / wire contract verification audit
    static_asserts = abi.get("static_asserts", [])
    ipc_info = abi.get("ipc", {})
    ipc_sockets = ipc_info.get("listeners", [])
    ffi_bridges = [m for m in py_mods.values() if m.get("uses_ctypes")]
    # Count raw Rust size assertions (size_of / const_assert) and Python ctypes.sizeof checks
    rust_corpus = ""
    for p in (HEARTH_ROOT / "core").rglob("*.rs"):
        if "target" not in p.parts:
            rust_corpus += p.read_text(encoding="utf-8", errors="replace") + "\n"
    py_corpus = ""
    for p in (HEARTH_ROOT / "src").rglob("*.py"):
        py_corpus += p.read_text(encoding="utf-8", errors="replace") + "\n"

    rust_size_checks = len(re.findall(r"size_of::<[^>]+>\(\)\s*==\s*\d+|offset_of!", rust_corpus))
    py_sizeof_checks = len(re.findall(r"ctypes\.sizeof\(", py_corpus))

    c_struct_checks = []
    verified_cross_lang = 0
    for sa in static_asserts:
        expr = sa.get("expr", sa.get("assertion", ""))
        src = sa.get("file", sa.get("source", ""))
        structs = sorted(set(re.findall(r"sizeof\((?:struct\s+)?([A-Za-z0-9_]+)\)", expr)))
        sizes = sorted(set(re.findall(r"==\s*(\d+)U?", expr)))
        has_rust_match = False
        has_py_match = False
        for st in structs:
            # Check CamelCase conversion or raw name in Rust size_of
            camel = "".join(w.capitalize() for w in st.rstrip("_t").split("_"))
            if re.search(rf"size_of::<[^>]*(?:{re.escape(st)}|{re.escape(camel)})[^>]*>\(\)\s*==", rust_corpus):
                has_rust_match = True
            if re.search(rf"ctypes\.sizeof\([^)]*(?:{re.escape(st)}|{re.escape(camel)})", py_corpus):
                has_py_match = True
        if has_rust_match or has_py_match:
            verified_cross_lang += 1
        c_struct_checks.append({
            "label": sa.get("label", ""),
            "source": src,
            "structs": structs,
            "sizes": sizes,
            "has_rust_size_assert": has_rust_match,
            "has_py_sizeof_assert": has_py_match,
        })

    # 4. Manual module-inventory registration fan-out
    inv_paths = [
        "HearthAV/docs/subsystems.json",
        "HearthAV/src/audit_policy/guard.py",
        "HearthAV/src/hearthshell/hearthshell_sandbox_worker.py",
        "HearthAV/src/offline_rescue/recovery.py",
        "HearthAV/packaging/build-setup.py",
        "HearthAV/packaging/portable.py",
        "HearthAV/packaging/build-offline.py",
        "HearthAV/packaging/build-rescue.py",
        "HearthAV/packaging/release-sign.py",
        "HearthAV/tests/setup/test_source_bundle.py",
        "install-hearthav.sh",
    ]
    inventory_sites = []
    # Also check guard.py SOURCES/SHELL_MODULES/IMMUNE_MODULES literal counts + worker pre-imports
    for rel in inv_paths:
        p = REPO_ROOT / rel
        if not p.exists():
            continue
        txt = p.read_text(encoding="utf-8", errors="replace")
        py_refs = len(set(re.findall(r"['\"]([a-z0-9_]+\.py)['\"]", txt)))
        loc = p.read_bytes().count(NL)
        extra = ""
        if rel.endswith("subsystems.json"):
            extra = f"{sum(len(s['py_modules']) for s in manifest['subsystems'])} declared py_modules"
        elif rel.endswith("hearthshell_sandbox_worker.py"):
            m = re.findall(r"^\s+import\s+(hearthshell_[a-z0-9_]+|hearthprobe[a-z0-9_]*)", txt, re.M)
            extra = f"{len(set(m))} preloaded shell/probe imports"
        inventory_sites.append({"file": rel, "loc": loc, "py_string_refs": py_refs, "note": extra})

    # 5. Configuration & deployment state-space combinatorics
    prefs_dict = graph["cli_and_prefs"].get("preferences", {})
    defaults_map = prefs_dict.get("DEFAULTS", {})
    choices_map = prefs_dict.get("CHOICES", {})
    pref_combos = 1
    pref_breakdown = []
    for k in sorted(defaults_map.keys()):
        ch = choices_map.get(k)
        if isinstance(ch, list) and len(ch) > 0:
            n_ch = len(ch)
        else:
            n_ch = 2  # bool
        pref_combos *= n_ch
        pref_breakdown.append({"key": k, "cardinality": n_ch})
    env_factors = {
        "firewall_profiles": 6,        # balanced, public, server, lockdown, strict, shadow
        "wall_rollout_modes": 3,       # off, shadow, autonomous
        "editions": 5,                 # desktop, portable, setup, offline, rescue
        "kernel_net_modes": 2,         # bpf_lsm, cgroup_fallback
        "tpm2_profiles": 3,            # ProfileA, ProfileB, ProfileC
        "display_backends": 3,         # X11, Wayland, TTY
    }
    env_combos = math.prod(env_factors.values())
    total_combos = pref_combos * env_combos

    # 6. Research vs production ratio
    research_py_loc = 0
    research_json_loc = 0
    research_other_loc = 0
    for dp, dns, fns in os.walk(REPO_ROOT / "research"):
        dns[:] = [d for d in dns if d not in {"__pycache__", "target"}]
        for fn in fns:
            fp = Path(dp) / fn
            if not fp.is_file() or fp.is_symlink():
                continue
            ext = fp.suffix.lower()
            if ext == ".py":
                research_py_loc += fp.read_bytes().count(NL)
            elif ext == ".json":
                research_json_loc += fp.read_bytes().count(NL)
            elif ext in {".md", ".c", ".h", ".rs", ".sh"}:
                research_other_loc += fp.read_bytes().count(NL)

    results = {
        "privilege_tier_tcb": {
            "total_runtime_loc": grand_tot,
            "tiers": tiers,
            "systemd_units_total": len(units),
            "systemd_units_privileged_caps": len(priv_units),
            "systemd_units_legacy_confinement": len(legacy_units),
            "polkit_actions": len(tb.get("polkit", [])),
            "apparmor_profiles": len(tb.get("apparmor", [])),
            "ebpf_hooks": len(abi.get("bpf_hooks", abi.get("hooks", []))),
            "ebpf_maps": len(abi.get("bpf_maps", abi.get("maps", []))),
        },
        "dual_engine_mirrors": mirrors,
        "legacy_bpf_duplication": legacy_bpf_pairs,
        "abi_ipc_ffi_audit": {
            "c_static_asserts": len(static_asserts),
            "c_asserts_with_cross_lang_match": verified_cross_lang,
            "c_asserts_unverified_cross_lang": len(static_asserts) - verified_cross_lang,
            "unverified_pct": round((len(static_asserts) - verified_cross_lang) / max(1, len(static_asserts)) * 100, 2),
            "rust_size_of_or_offset_asserts": rust_size_checks,
            "python_ctypes_sizeof_checks": py_sizeof_checks,
            "rust_ipc_sockets": len(ipc_sockets),
            "python_ctypes_modules": len(ffi_bridges),
            "details": c_struct_checks,
        },
        "manual_inventory_fanout": {
            "site_count": len(inventory_sites),
            "sites": inventory_sites,
        },
        "state_space_combinatorics": {
            "preference_keys": len(defaults_map),
            "preference_cartesian_product": pref_combos,
            "environment_factors": env_factors,
            "environment_cartesian_product": env_combos,
            "total_config_x_env_states": total_combos,
            "log10_total_states": round(math.log10(total_combos), 2) if total_combos > 0 else 0.0,
            "preference_breakdown": pref_breakdown,
        },
        "research_vs_production": {
            "production_loc_py_rs_cbpf": grand_tot,
            "research_py_loc": research_py_loc,
            "research_json_loc": research_json_loc,
            "research_other_loc": research_other_loc,
            "research_total_loc": research_py_loc + research_json_loc + research_other_loc,
            "research_to_prod_ratio": round((research_py_loc + research_json_loc + research_other_loc) / max(1, grand_tot), 2),
        },
    }

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {OUT_PATH}")
    print(f"  TCB privileged-kernel: {tiers['privileged-kernel']['total_loc']:,} / {grand_tot:,} LOC ({tiers['privileged-kernel']['share_pct']}%)")
    print(f"  Legacy BPF sim: {[(x['legacy_file'], x['sequence_similarity']) for x in legacy_bpf_pairs]}")
    print(f"  ABI cross-lang: {verified_cross_lang}/{len(static_asserts)} C asserts matched ({results['abi_ipc_ffi_audit']['unverified_pct']}% unmatched)")
    print(f"  State space: prefs={pref_combos:,} x env={env_combos:,} = {total_combos:,} (10^{results['state_space_combinatorics']['log10_total_states']})")
    print(f"  Manual inventory sites: {len(inventory_sites)}")


if __name__ == "__main__":
    main()

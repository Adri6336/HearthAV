#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Closed-loop HearthScale v1 architecture governance CLI (stdlib-only).

Subcommands: ``route``, ``sentinel`` (always exits 0), ``context``,
``thermostat``, ``rc-compile``, ``hygiene`` (read-only), ``audit``, and
``backtest``. Zero external dependencies, zero ``shell=True``, zero destructive
git operations.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys
from typing import Any

if __package__:
    from .arch import cirs_router, context_slicer, debt_thermostat, rc_compiler
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from arch import cirs_router, context_slicer, debt_thermostat, rc_compiler

HEARTH_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = HEARTH_ROOT.parent
GRAPH_PATH = HEARTH_ROOT / "docs" / "generated" / "codebase_graph.json"


def _load_graph() -> dict[str, Any]:
    """Load the generated machine-readable architecture graph."""
    return json.loads(GRAPH_PATH.read_text(encoding="utf-8"))


def _resolve_diff_files(diff_rev: str | None, explicit_files: list[str] | None) -> list[str]:
    """Resolve input files from ``--files`` or ``git diff --name-only <rev>`` safely."""
    if explicit_files:
        return list(explicit_files)
    if diff_rev:
        if diff_rev.startswith("-") or "\x00" in diff_rev:
            raise ValueError(f"Unsafe git diff revision: {diff_rev!r}")
        try:
            chk = subprocess.run(
                ["git", "-C", str(REPO_ROOT), "rev-parse", "--verify", "--end-of-options", f"{diff_rev}^{{commit}}"],
                capture_output=True, text=True, errors="replace", timeout=10, check=False,
            )
            if chk.returncode != 0:
                raise ValueError(f"Invalid git diff revision: {diff_rev!r}")
            proc = subprocess.run(
                ["git", "-C", str(REPO_ROOT), "diff", "--name-only", diff_rev, "--"],
                capture_output=True, text=True, errors="replace", timeout=15, check=False,
            )
            if proc.returncode != 0:
                raise ValueError(f"git diff failed for {diff_rev!r}")
            return [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        except (OSError, subprocess.SubprocessError) as exc:
            raise ValueError(f"git diff execution failed: {exc}") from exc
    return []


def _emit_json(payload: dict[str, Any]) -> None:
    """Print deterministic formatted JSON to stdout."""
    print(json.dumps(payload, indent=2, sort_keys=False))


def _cmd_route(args: argparse.Namespace) -> int:
    """Handle ``hearthscale route``."""
    graph = _load_graph()
    manifest = cirs_router.load_manifest_safe(REPO_ROOT, graph)
    files = _resolve_diff_files(args.diff, args.files)
    res = cirs_router.route_files(files, graph, manifest=manifest, repo_root=REPO_ROOT)
    if args.json:
        _emit_json(res)
        return 0
    print(f"CIRS Decision: {res['tier_label']}")
    print(f"  Files ({len(res['files'])}): {', '.join(res['files']) or '(none)'}")
    print(f"  Subsystems: {', '.join(res['subsystems']) or '(none)'}")
    print(f"  Languages: {', '.join(res['languages']) or '(none)'}")
    print(f"  ADR required: {res['adr_required']} | Red-Team required: {res['redteam_required']}")
    for r in res["reasons"]:
        print(f"  Reason: {r}")
    print("  Recommended checks:")
    for c in res["recommended_checks"]:
        print(f"    - {c}")
    return 0


def _cmd_sentinel(args: argparse.Namespace) -> int:
    """Handle ``hearthscale sentinel`` (strictly advisory — ALWAYS exits 0)."""
    try:
        graph = _load_graph()
        manifest = cirs_router.load_manifest_safe(REPO_ROOT, graph)
        files = _resolve_diff_files(args.diff, args.files)
        res = cirs_router.sentinel_advise(
            files, REPO_ROOT, window_days=args.window_days, graph=graph, manifest=manifest,
        )
    except Exception as exc:  # pragma: no cover - strict exit-0 contract
        res = {"advisory_only": True, "exit_code": 0, "parity_warnings": [], "coupling_warnings": [], "error": str(exc)}
    if args.json:
        _emit_json(res)
        return 0
    print(f"HearthScale Sentinel (ADVISORY ONLY, exit 0; {res.get('commits_analyzed', 0)} commits in {args.window_days}d)")
    for pw in res.get("parity_warnings", []):
        print(f"  [PARITY] {pw['note']}")
    for cw in res.get("coupling_warnings", []):
        sugs = ", ".join(f"{s['partner']} ({s['prob']:.0%}, n={s['co_changes']})" for s in cw["suggestions"])
        print(f"  [COUPLING] {cw['source']} -> {sugs}")
    if not res.get("parity_warnings") and not res.get("coupling_warnings"):
        print("  (no advisory warnings)")
    return 0


def _cmd_context(args: argparse.Namespace) -> int:
    """Handle ``hearthscale context``."""
    graph = _load_graph()
    manifest = cirs_router.load_manifest_safe(REPO_ROOT, graph)
    pack = context_slicer.build_context_pack(args.targets, REPO_ROOT, graph, manifest=manifest)
    rendered = (
        json.dumps(pack, indent=2) + "\n"
        if args.format == "json"
        else context_slicer.render_context_markdown(pack)
    )
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        print(f"Wrote context pack ({pack['pack_loc']} LOC, {pack['compression_factor_vs_prod']}x compression) to {out_path}")
    else:
        print(rendered, end="")
    return 0


def _cmd_thermostat(args: argparse.Namespace) -> int:
    """Handle ``hearthscale thermostat``."""
    graph = _load_graph()
    manifest = cirs_router.load_manifest_safe(REPO_ROOT, graph)
    res = debt_thermostat.compute_thermostat(
        REPO_ROOT, graph, top=args.top, window_days=args.window_days, manifest=manifest,
    )
    if args.json:
        _emit_json(res)
        return 0
    print(f"Debt Thermostat ({res['ranking_mode']}, {res['window_days']}d window)")
    print(f"  Grandfathered cap entries: {res['grandfathered_total']}")
    print(f"  Triage queues: {res['untested_count']} static-untested, {res['orphan_count']} orphan modules")
    rt = res["refactor_telemetry"]
    print(f"  Refactor ratio: {rt['refactor_ratio_pct']}% ({rt['refactor_tagged_commits']}/{rt['total_commits']} commits) — target {rt['target_cadence']}")
    print(f"  Top {len(res['top_hotspots'])} hotspots ({res['formula']}):")
    for row in res["top_hotspots"]:
        print(f"    - {row['module']:34s} [{row['subsystem']}] churn={row['churn']} cogC={row['total_cog_c']} blast={row['blast_share_pct']}% score={row['score']}")
    return 0


def _cmd_rc_compile(args: argparse.Namespace) -> int:
    """Handle ``hearthscale rc-compile``."""
    graph = _load_graph()
    manifest = cirs_router.load_manifest_safe(REPO_ROOT, graph)
    res = rc_compiler.compile_rc_report(REPO_ROOT, graph, manifest=manifest)
    if args.json:
        _emit_json(res)
        return 0 if res["all_required_enforced"] else 1
    print(f"RC-* Invariant Compiler: {res['counts']['enforced']} enforced, {res['counts']['open-documented']} open-documented, {res['counts']['failed']} failed ({res['coverage_pct']}% tracked)")
    for row in res["rules"]:
        print(f"  [{row['status'].upper():15s}] {row['id']} ({row['pillar']}): {row['class']} — {row['evidence']}")
    return 0 if res["all_required_enforced"] else 1


def _audit_hygiene() -> dict[str, Any]:
    """Strictly read-only audit of merged subagent-*/research/* local branch pointers."""
    if not (REPO_ROOT / ".git").exists():
        return {"git_available": False, "read_only": True, "current_branch": "", "merged_branches": [], "active_branches": []}
    try:
        head_proc = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, errors="replace", timeout=10, check=False,
        )
        cur = head_proc.stdout.strip() if head_proc.returncode == 0 else ""
        ref_proc = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "for-each-ref", "--format=%(refname:short)|%(objectname:short)", "refs/heads/"],
            capture_output=True, text=True, errors="replace", timeout=10, check=False,
        )
        if ref_proc.returncode != 0:
            return {"git_available": False, "read_only": True, "current_branch": cur, "merged_branches": [], "active_branches": []}
    except (OSError, subprocess.SubprocessError):
        return {"git_available": False, "read_only": True, "current_branch": "", "merged_branches": [], "active_branches": []}

    merged: list[dict[str, str]] = []
    active: list[dict[str, str]] = []
    for line in ref_proc.stdout.splitlines():
        if "|" not in line:
            continue
        name, sha = line.split("|", 1)
        if name == cur or not (name.startswith("subagent-") or name.startswith("research/")):
            continue
        chk = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "merge-base", "--is-ancestor", name, "HEAD"],
            capture_output=True, timeout=10, check=False,
        )
        row = {"branch": name, "sha": sha}
        if chk.returncode == 0:
            merged.append(row)
        else:
            active.append(row)
    return {
        "git_available": True,
        "read_only": True,
        "current_branch": cur,
        "merged_count": len(merged),
        "active_count": len(active),
        "merged_branches": merged,
        "active_branches": active,
    }


def _cmd_hygiene(args: argparse.Namespace) -> int:
    """Handle ``hearthscale hygiene`` (read-only branch pointer audit)."""
    res = _audit_hygiene()
    if args.json:
        _emit_json(res)
    else:
        print(f"Branch Hygiene Audit (READ-ONLY; HEAD={res.get('current_branch', '')})")
        print(f"  Merged candidate pointers: {len(res.get('merged_branches', []))}")
        for row in res.get("merged_branches", [])[:20]:
            print(f"    [MERGED] {row['branch']} ({row['sha']})")
        print(f"  Unmerged/active pointers: {len(res.get('active_branches', []))}")
    if args.check and res.get("merged_branches"):
        return 1
    return 0


def _build_audit_report(graph: dict[str, Any], manifest: dict[str, Any]) -> dict[str, Any]:
    """Assemble full Architectural Health Report with non-compensatory veto status."""
    ah = graph.get("architecture_health", {})
    dsm = ah.get("dsm", {})
    sub = dsm.get("subsystem_python", {})
    py_root = dsm.get("python_root", {})
    tcb = ah.get("tcb", {})
    counts = ah.get("counts", {})
    ab = manifest.get("architecture_budgets", {})
    sb = manifest.get("size_budgets", {})

    abi_info = _abi_summary()
    priv_loc = int(tcb.get("privileged_kernel_total_loc", 0))
    priv_cap = int(ab.get("max_privileged_kernel_loc", priv_loc))
    pc_sub = float(sub.get("propagation_cost_pct", 0.0))
    pc_cap = float(ab.get("max_subsystem_pc_pct", 37.5))
    max_scc = int(sub.get("max_scc_size", 0))
    upward = int(sub.get("upward_stratum_violations_count", 0))
    dl_drh = float(py_root.get("decoupling_level_drh", 0.0))
    dl_undir = float(py_root.get("decoupling_level_undir", 0.0))

    vetoes = {
        "graph_populated": bool(sub) and bool(tcb) and ("propagation_cost_pct" in sub) and ("privileged_kernel_total_loc" in tcb),
        "pc_sub_le_cap": pc_sub <= pc_cap,
        "max_scc_eq_1": max_scc <= int(ab.get("max_subsystem_scc", 1)),
        "zero_upward_edges": upward == 0,
        "tcb_within_freeze": priv_loc <= priv_cap,
        "ratchets_configured": all(k in sb for k in ("max_py_cog_c", "max_py_nesting", "max_rust_fn_loc", "max_c_file_loc", "max_sh_file_loc")),
    }
    return {
        "ahi_drh": dsm.get("ahi_drh"),
        "ahi_undir": dsm.get("ahi_undir"),
        "pc_sub_pct": pc_sub,
        "pc_sub_cap_pct": pc_cap,
        "max_scc": max_scc,
        "upward_stratum_edges": upward,
        "dl_drh_py_root": dl_drh,
        "dl_undir_py_root": dl_undir,
        "dl_drh_subsystem": sub.get("decoupling_level_drh"),
        "dl_undir_subsystem": sub.get("decoupling_level_undir"),
        "newman_q": sub.get("declared_newman_q"),
        "tcb": {"privileged_kernel_total_loc": priv_loc, "cap": priv_cap, "within_freeze": priv_loc <= priv_cap},
        "abi": abi_info,
        "ratchets": {
            "py_cog50_fns": counts.get("py_high_cog_fns_gt_50"),
            "py_deep_nest_fns": counts.get("py_deep_nest_fns_ge_6"),
            "py_untested_modules": counts.get("py_untested_modules"),
            "py_orphan_modules": counts.get("py_orphan_modules"),
            "rust_long_fns_ge_300": counts.get("rust_long_fns_ge_300"),
            "rust_unsafe_tokens": counts.get("rust_unsafe_tokens"),
            "rust_unwrap_tokens": counts.get("rust_nontest_unwrap_tokens"),
        },
        "vetoes": vetoes,
        "veto_pass": all(vetoes.values()),
    }


def _abi_summary() -> dict[str, Any]:
    """Summarize contract coverage from ``HearthAV/contracts/*.json``."""
    cdir = HEARTH_ROOT / "contracts"
    try:
        bpf = json.loads((cdir / "bpf_abi.json").read_text(encoding="utf-8"))
        ffi = json.loads((cdir / "native_ffi.json").read_text(encoding="utf-8"))
        ipc = json.loads((cdir / "ipc_protocols.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"available": False}
    active_bpf = len(bpf.get("static_assert_sources", []))
    legacy_bpf = len(bpf.get("legacy_excluded_static_asserts", []))
    active_ffi = len(ffi.get("static_assert_sources", []))
    covered = active_bpf + active_ffi
    total = covered + legacy_bpf
    return {
        "available": True,
        "active_core_covered": covered,
        "legacy_excluded": legacy_bpf,
        "total_static_asserts": total,
        "overall_coverage_pct": round(covered / max(1, total) * 100.0, 2),
        "overall_coverage_ci95": cirs_router.clopper_pearson_ci(covered, total),
        "known_divergences": len(ipc.get("known_divergences", [])),
    }


def _cmd_audit(args: argparse.Namespace) -> int:
    """Handle ``hearthscale audit``."""
    graph = _load_graph()
    manifest = cirs_router.load_manifest_safe(REPO_ROOT, graph)
    report = _build_audit_report(graph, manifest)
    if args.json:
        _emit_json(report)
        return 0 if report["veto_pass"] else 1
    print(f"HearthScale Architectural Health Audit — veto_pass={report['veto_pass']}")
    print(f"  AHI_DRH={report['ahi_drh']} | AHI_undir={report['ahi_undir']}")
    print(f"  PC_sub={report['pc_sub_pct']}% (cap {report['pc_sub_cap_pct']}%) | max_SCC={report['max_scc']} | upward={report['upward_stratum_edges']} | Q={report['newman_q']}")
    print(f"  DL_DRH(py_root)={report['dl_drh_py_root']} | DL_undir(py_root)={report['dl_undir_py_root']}")
    print(f"  TCB={report['tcb']['privileged_kernel_total_loc']} / {report['tcb']['cap']} LOC (within_freeze={report['tcb']['within_freeze']})")
    if report["abi"].get("available"):
        a = report["abi"]
        print(f"  ABI={a['active_core_covered']}/{a['total_static_asserts']} ({a['overall_coverage_pct']}%) | known_divergences={a['known_divergences']}")
    return 0 if report["veto_pass"] else 1


def _cmd_backtest(args: argparse.Namespace) -> int:
    """Handle ``hearthscale backtest`` (H10/H11/H12/H12b benchmark)."""
    graph = _load_graph()
    manifest = cirs_router.load_manifest_safe(REPO_ROOT, graph)
    rs = cirs_router.backtest_router_and_sentinel(REPO_ROOT, graph, manifest=manifest)
    ctx = context_slicer.benchmark_context_packs(REPO_ROOT, graph, manifest=manifest)
    payload = {
        "router_and_sentinel": rs,
        "context_packs": ctx,
        "verdicts": {
            "H10_context_slicer": ctx["h10_pass"],
            "H11_cirs_router": rs["h11_pass"],
            "H12_sentinel_blocking": rs["h12_blocking_pass"],
            "H12b_sentinel_advisory": rs["h12b_advisory_pass"],
        },
    }
    if args.json:
        _emit_json(payload)
        return 0
    print("HearthScale C5 Backtest Summary:")
    print(f"  H10 Context Slicer: mean={ctx['mean_pack_loc']} LOC ({ctx['mean_compression_factor_vs_prod']}x compression, {ctx['mean_reduction_vs_full_prod_pct']}% reduction, direct_cov={ctx['direct_contract_coverage_pct']}%) -> {ctx['h10_pass']}")
    print(f"  H11 CIRS Router: hr_recall={rs['hr_recall_pct']}%, xlang_recall={rs['xlang_recall_pct']}%, T0+T1={rs['fast_path_t01_pct']}% -> {rs['h11_pass']}")
    print(f"  H12 Sentinel Blocking: prec@3={rs['sentinel_prec_at_3_pct']}% (gate >= 60%) -> {rs['h12_blocking_pass']}")
    print(f"  H12b Sentinel Advisory: hit@3={rs['sentinel_hit_at_3_pct']}% (exit 0 always, gate >= 25%) -> {rs['h12b_advisory_pass']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser for ``hearthscale.py``."""
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    p_rt = sub.add_parser("route", help="classify a change set into CIRS Tier 0-3")
    p_rt.add_argument("--diff", default=None, help="git revision for diff --name-only")
    p_rt.add_argument("--files", nargs="+", default=None, help="explicit file paths")
    p_rt.add_argument("--json", action="store_true")
    p_rt.set_defaults(func=_cmd_route)

    p_sn = sub.add_parser("sentinel", help="strictly advisory coupling and parity hints (always exit 0)")
    p_sn.add_argument("--diff", default=None, help="git revision for diff --name-only")
    p_sn.add_argument("--files", nargs="+", default=None, help="explicit file paths")
    p_sn.add_argument("--window-days", type=int, default=90)
    p_sn.add_argument("--json", action="store_true")
    p_sn.set_defaults(func=_cmd_sentinel)

    p_cx = sub.add_parser("context", help="emit task-scoped AI/auditor context pack")
    p_cx.add_argument("targets", nargs="+", help="module names, paths, or Rust crates")
    p_cx.add_argument("--format", choices=("md", "json"), default="md")
    p_cx.add_argument("--out", default=None, help="write output to file path")
    p_cx.set_defaults(func=_cmd_context)

    p_th = sub.add_parser("thermostat", help="rank debt hotspots, cap drains, and triage queues")
    p_th.add_argument("--top", type=int, default=10)
    p_th.add_argument("--window-days", type=int, default=90)
    p_th.add_argument("--json", action="store_true")
    p_th.set_defaults(func=_cmd_thermostat)

    p_rc = sub.add_parser("rc-compile", help="verify Red-Team RC-* classes mapped to static invariants")
    p_rc.add_argument("--json", action="store_true")
    p_rc.set_defaults(func=_cmd_rc_compile)

    p_hy = sub.add_parser("hygiene", help="read-only audit of merged subagent-*/research/* branches")
    p_hy.add_argument("--check", action="store_true", help="exit 1 if merged candidate pointers remain")
    p_hy.add_argument("--json", action="store_true")
    p_hy.set_defaults(func=_cmd_hygiene)

    p_au = sub.add_parser("audit", help="print full Architectural Health Report and veto status")
    p_au.add_argument("--json", action="store_true")
    p_au.set_defaults(func=_cmd_audit)

    p_bt = sub.add_parser("backtest", help="run leak-free 70/30 CIRS + Sentinel + Context-Pack benchmark")
    p_bt.add_argument("--json", action="store_true")
    p_bt.set_defaults(func=_cmd_backtest)
    return p


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint (``sentinel`` ALWAYS exits 0 even on malformed CLI flags)."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    is_sentinel = bool(raw_argv) and raw_argv[0] == "sentinel"
    parser = build_parser()
    if is_sentinel:
        try:
            args = parser.parse_args(raw_argv)
        except SystemExit as exc:
            if exc.code in (0, None):
                return 0
            msg = f"Sentinel argument advisory (exit 0): invalid arguments {raw_argv[1:]!r}"
            if "--json" in raw_argv:
                _emit_json({"advisory_only": True, "exit_code": 0, "parity_warnings": [], "coupling_warnings": [], "error": msg})
            else:
                print(msg, file=sys.stderr)
            return 0
        return 0 if _cmd_sentinel(args) is None else 0
    args = parser.parse_args(raw_argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())

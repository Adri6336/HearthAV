#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Turnkey, safe-by-default orchestrator for the HearthAV Systemwide Efficacy Test Kit.

By default (or with --plan / --dry-run), prints the execution plan and exact argv
arrays WITHOUT running any efficacy tests or mutating results/ or ledger/. Pass
--execute explicitly when ready to run the selected stages as a non-root user.

Pure Python 3 stdlib only. Zero eval, exec, shell=True, or pickle.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Mapping, Sequence

_KIT_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _KIT_DIR.parents[1]
_TOOLS_DIR = _REPO_ROOT / "HearthAV" / "tools"
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))

from audit_lab import schema  # noqa: E402

STAGE_ORDER: tuple[str, ...] = (
    "preflight",
    "governance",
    "audit_s0",
    "audit_s1",
    "unit_tests",
    "rust_workspace",
    "benchmarks",
    "kvm_lab",
    "redteam_meta",
    "external_merge",
    "report",
)
DEFAULT_STAGES: tuple[str, ...] = (
    "preflight",
    "governance",
    "audit_s0",
    "audit_s1",
    "unit_tests",
    "benchmarks",
    "redteam_meta",
    "report",
)
_MANIFEST_PATH = _KIT_DIR / "config" / "stages_manifest.json"
_EXAMPLE_CONFIG_PATH = _KIT_DIR / "config" / "run_config.example.json"


def _atomic_write_text(target: Path, text: str) -> None:
    """Atomically write UTF-8 text to target, refusing symlinks."""
    dest = Path(target)
    if dest.is_symlink():
        raise ValueError(f"Refusing to write to symlink: {dest}")
    if dest.exists() and not dest.is_file():
        raise ValueError(f"Refusing to write to non-regular path: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    data = text.encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=".efficacy.", suffix=".tmp", dir=os.fspath(dest.parent))
    tmp_path = Path(tmp_name)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
        os.close(fd)
        fd = -1
        if dest.is_symlink():
            raise ValueError(f"Refusing to replace symlink: {dest}")
        os.replace(os.fspath(tmp_path), os.fspath(dest))
        dir_fd = os.open(os.fspath(dest.parent), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except Exception:
        if fd >= 0:
            os.close(fd)
        if tmp_path.exists():
            tmp_path.unlink()
        raise


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _load_config(config_path: Path | None) -> dict[str, Any]:
    target = config_path if config_path is not None else _EXAMPLE_CONFIG_PATH
    data = schema.read_bounded_json(target, max_bytes=256 * 1024, max_depth=8)
    if not isinstance(data, dict):
        raise ValueError(f"Config root must be a JSON object: {target}")
    return data


def _load_manifest() -> dict[str, Any]:
    data = schema.read_bounded_json(_MANIFEST_PATH, max_bytes=512 * 1024, max_depth=16)
    if not isinstance(data, dict):
        raise ValueError(f"Stages manifest root must be a JSON object: {_MANIFEST_PATH}")
    return data


def _resolve_stages(raw: str | None) -> list[str]:
    if not raw:
        return list(DEFAULT_STAGES)
    tokens = [tok.strip().lower() for tok in raw.split(",") if tok.strip()]
    if not tokens:
        raise ValueError("--stage must name at least one stage or 'all'")
    if "all" in tokens:
        return list(STAGE_ORDER)
    unknown = [tok for tok in tokens if tok not in STAGE_ORDER]
    if unknown:
        raise ValueError(f"Unknown stage(s): {', '.join(unknown)} (valid: {', '.join(STAGE_ORDER)}, all)")
    selected_set = set(tokens)
    return [sid for sid in STAGE_ORDER if sid in selected_set]


def _resolve_repo_path(raw: str) -> Path:
    p = Path(raw)
    return p if p.is_absolute() else (_REPO_ROOT / p)


def _git_head() -> str:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=os.fspath(_REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        return proc.stdout.strip() if proc.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _build_stage_commands(
    stage_id: str,
    run_dir: Path,
    cfg: Mapping[str, Any],
    *,
    allow_kvm: bool,
    allow_rust: bool,
    allow_check_source: bool,
    full_unit_tests: bool,
    external_patch: Path | None,
    append_ledger: bool,
    ledger_path: Path,
) -> tuple[str, list[dict[str, Any]], str]:
    """Return (mode, command_specs, note) for a stage without executing anything."""
    py = sys.executable
    sessions_root = _resolve_repo_path(str(cfg.get("sessions_root", "research")))
    mc_trials = int(cfg.get("mc_trials", 1000))
    tail_samples = int(cfg.get("tail_samples", 300))
    kvm_timeout = int(cfg.get("kvm_timeout_s", 300))
    kvm_mem = int(cfg.get("kvm_memory_mb", 2048))
    kvm_cpus = int(cfg.get("kvm_cpus", 2))
    ha = str(_REPO_ROOT / "HearthAV" / "tools" / "hearthaudit.py")

    if stage_id == "preflight":
        return "in_process", [], "Read-only tool SHA-256 fingerprint, env check, and catalog parity validation."
    if stage_id == "governance":
        return "exec", [
            {"name": "gen_docs_check", "argv": [py, "-IB", str(_REPO_ROOT / "HearthAV/tools/gen_docs.py"), "--check"]},
            {"name": "hearth_contracts", "argv": [py, "-IB", str(_REPO_ROOT / "HearthAV/tools/hearth_contracts.py"), "--check", "--verify-c"]},
            {"name": "hearthscale_audit", "argv": [py, "-IB", str(_REPO_ROOT / "HearthAV/tools/hearthscale.py"), "audit", "--json"]},
            {"name": "hearthscale_rc_compile", "argv": [py, "-IB", str(_REPO_ROOT / "HearthAV/tools/hearthscale.py"), "rc-compile", "--json"]},
        ], "Static architecture, ABI contract, and governance gates."
    if stage_id == "audit_s0":
        out_s0 = str(run_dir / "s0_bundle.json")
        return "exec", [
            {"name": "hearthaudit_s0", "argv": [py, "-IB", ha, "run", "--tier", "S0", "--out", out_s0, "--json"]},
            {"name": "verify_s0", "argv": [py, "-IB", ha, "verify-bundle", out_s0, "--json"]},
        ], "Tier-S0 static epistemic census and Axiom A1-A10 validation."
    if stage_id == "audit_s1":
        out_s1 = str(run_dir / "s1_bundle.json")
        elder_s1 = str(run_dir / "elder_report_s1.md")
        argv = [
            py, "-IB", ha, "run", "--tier", "S1",
            "--mc-trials", str(mc_trials),
            "--tail-samples", str(tail_samples),
            "--out", out_s1,
            "--elder-report", elder_s1,
            "--json",
        ]
        if sessions_root.is_dir():
            argv.extend(["--sessions-root", str(sessions_root)])
        return "exec", [
            {"name": "hearthaudit_s1", "argv": argv},
            {"name": "verify_s1", "argv": [py, "-IB", ha, "verify-bundle", out_s1, "--json"]},
        ], "Live Tier-S1 probes (31/72 metrics) and sanitized Elder summary."
    if stage_id == "unit_tests":
        cmds: list[dict[str, Any]] = [
            {
                "name": "targeted_unit_tests",
                "argv": [
                    py, "-B", "-m", "unittest",
                    "HearthAV/tests/docs/test_hearthaudit.py",
                    "HearthAV/tests/docs/test_doc_generation.py",
                    "HearthAV/tests/docs/test_shipping_closure.py",
                    "HearthAV/tests/setup/test_source_bundle.py",
                    "-v",
                ],
            }
        ]
        if full_unit_tests:
            cmds.append({
                "name": "full_python_tests",
                "argv": [py, "-B", "-m", "unittest", "discover", "-s", "HearthAV/tests", "-p", "test_*.py"],
            })
        if allow_check_source:
            cmds.append({
                "name": "check_source",
                "argv": [py, "-IB", str(_REPO_ROOT / "HearthAV/packaging/check-source.py")],
            })
        return "exec", cmds, "Offline Python unit tests (plus optional full discovery & check-source.py)."
    if stage_id == "rust_workspace":
        if not allow_rust:
            return "skip", [], "Skipped (pass --allow-rust or set enable_rust=true in config)."
        if not shutil.which("cargo"):
            return "skip", [], "Skipped (cargo not installed on host)."
        core_dir = str(_REPO_ROOT / "HearthAV" / "core")
        return "exec", [
            {"name": "cargo_test", "argv": ["cargo", "test", "--workspace", "--locked", "--offline"], "cwd": core_dir},
            {
                "name": "cargo_doc",
                "argv": ["cargo", "doc", "--workspace", "--no-deps", "--locked", "--offline"],
                "cwd": core_dir,
                "env_extra": {"RUSTDOCFLAGS": "-D warnings"},
            },
        ], "Rust workspace locked offline tests and strict rustdoc check."
    if stage_id == "benchmarks":
        return "exec", [
            {"name": "core_replay", "argv": [py, "-IBS", str(_REPO_ROOT / "benchmarks/core_replay.py")]},
            {"name": "rapid_process", "argv": [py, "-IB", str(_REPO_ROOT / "benchmarks/rapid_process.py"), "--run"]},
            {"name": "response_timing", "argv": [py, "-IB", str(_REPO_ROOT / "benchmarks/response_timing.py"), "--run"]},
            {"name": "test_rollout", "argv": [py, "-IBS", str(_REPO_ROOT / "benchmarks/test_rollout.py"), "-v"]},
        ], "Deterministic synthetic replay, rapid-process, EICAR timing, and rollout tests."
    if stage_id == "kvm_lab":
        if not allow_kvm:
            return "skip", [], "Skipped (pass --allow-kvm or set enable_kvm=true in config)."
        if not Path("/dev/kvm").exists() or not shutil.which("docker"):
            return "skip", [], "Skipped (/dev/kvm or docker unavailable on host)."
        vm_runner = str(_REPO_ROOT / "HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py")
        kvm_out = str(run_dir / "kvm_out")
        cmds = [
            {"name": "kvm_smoke", "argv": [py, "-IB", vm_runner, "smoke", "--json"]},
            {
                "name": "kvm_hearthaudit_s1",
                "argv": [
                    py, "-IB", vm_runner, "exec",
                    "--cmd", "python3 -IB HearthAV/tools/hearthaudit.py run --tier S1 --out /out/kvm_s1_bundle.json --elder-report /out/kvm_elder.md --json",
                    "--out-dir", kvm_out,
                    "--timeout", str(kvm_timeout),
                    "--memory-mb", str(kvm_mem),
                    "--cpus", str(kvm_cpus),
                ],
            },
        ]
        am1 = _REPO_ROOT / "research/auditing-methods/corpus/run_am1_bench.py"
        if am1.is_file():
            cmds.append({
                "name": "kvm_am1_bench",
                "argv": [
                    py, "-IB", vm_runner, "exec",
                    "--cmd", "python3 -IB research/auditing-methods/corpus/run_am1_bench.py --mode kvm --out /out/kvm_am1_bench.json",
                    "--out-dir", kvm_out,
                    "--timeout", str(kvm_timeout),
                    "--memory-mb", str(kvm_mem),
                    "--cpus", str(kvm_cpus),
                ],
            })
        return "exec", cmds, "Air-gapped Linux 6.8 QEMU/KVM smoke, S1 audit, and optional AM-1 benchmark."
    if stage_id == "redteam_meta":
        cmds = []
        if sessions_root.is_dir():
            cmds.append({
                "name": "meta_audit_sessions",
                "argv": [py, "-IB", ha, "meta-audit", "--sessions-root", str(sessions_root), "--json"],
            })
        for wave in ("r1", "r2", "r3"):
            wg = _REPO_ROOT / "research" / "auditing-methods" / "redteam" / f"wargame_{wave}.py"
            if wg.is_file():
                cmds.append({"name": f"redteam_wargame_{wave}", "argv": [py, "-IB", str(wg)]})
        if not cmds:
            return "skip", [], "Skipped (no sessions root or wargame scripts found)."
        return "exec", cmds, "D12 session meta-audit and existing Red-Team wave replays."
    if stage_id == "external_merge":
        if external_patch is None:
            return "skip", [], "Skipped (supply --external-patch <filled_patch.json> to merge P1-P8 results)."
        return "exec", [
            {
                "name": "merge_external",
                "argv": [
                    py, "-IB", str(_KIT_DIR / "merge_external_evidence.py"),
                    "--base", str(run_dir / "s1_bundle.json"),
                    "--external", str(external_patch),
                    "--out", str(run_dir / "merged_72_bundle.json"),
                    "--elder-report", str(run_dir / "elder_report_merged.md"),
                    "--json",
                ],
            }
        ], "Strict Axiom A1-A10 merge of COMPLETED P1-P8 external study entries."
    if stage_id == "report":
        note = "Assemble run_summary.json, SHA-256 artifact manifest, and Markdown summary"
        if append_ledger:
            note += f" (append to {ledger_path})"
        return "report", [], note + "."
    raise ValueError(f"Unhandled stage: {stage_id}")


def _run_preflight() -> dict[str, Any]:
    """Perform strictly read-only environment probes and catalog integrity checks."""
    cat = schema.load_catalog()
    cat_errs = schema.validate_catalog(cat)
    ext_cat_path = _REPO_ROOT / "research" / "auditing-methods" / "metrics_catalog.json"
    parity_ok: bool | None = None
    if ext_cat_path.is_file():
        ext_cat = schema.read_bounded_json(ext_cat_path, max_bytes=2 * 1024 * 1024, max_depth=16)
        parity_ok = (ext_cat == cat)

    audit_lab_hashes: dict[str, str] = {}
    ha_cli = _TOOLS_DIR / "hearthaudit.py"
    audit_lab_hashes["HearthAV/tools/hearthaudit.py"] = _sha256_file(ha_cli)
    for fpath in sorted((_TOOLS_DIR / "audit_lab").iterdir()):
        if fpath.is_file() and fpath.suffix in (".py", ".json"):
            rel = fpath.relative_to(_REPO_ROOT).as_posix()
            audit_lab_hashes[rel] = _sha256_file(fpath)

    return {
        "ok": (not cat_errs) and (parity_ok is not False),
        "python_version": sys.version.split()[0],
        "git_head": _git_head(),
        "euid": os.geteuid(),
        "has_dev_kvm": Path("/dev/kvm").exists(),
        "has_docker": bool(shutil.which("docker")),
        "has_cargo": bool(shutil.which("cargo")),
        "has_clamav_header": Path("/usr/include/clamav.h").is_file(),
        "catalog_errors": cat_errs,
        "catalog_parity_with_research": parity_ok,
        "tool_sha256": audit_lab_hashes,
    }


def _timing_result(name: str, text: str) -> dict[str, Any]:
    """Require a measured result. Both timing tools also exit zero after printing help."""
    if len(text) > 65536:
        raise ValueError("Oversized timing result")
    report = schema.parse_bounded_json_text(text, max_depth=8)
    if not isinstance(report, dict):
        raise ValueError("Expected a timing report")
    if name == "rapid_process":
        trials, probed = report.get("trials"), report.get("probed")
        if type(trials) is not int or trials <= 0 or type(probed) is not int or not 0 <= probed <= trials:
            raise ValueError("Invalid process probe counts")
        # Zero probes is useful negative evidence. Do not invent a latency.
        if not probed:
            return {"trials": trials, "probed": 0}
        duration = report.get("probe_median_ms")
        result = {"trials": trials, "probed": probed, "probe_median_ms": duration}
    elif name == "response_timing":
        elapsed = report.get("elapsed_ms")
        if report.get("verified") is not True or not isinstance(elapsed, dict):
            raise ValueError("Expected a verified quarantine timing")
        duration = elapsed.get("response_to_completion")
        result = {"response_to_completion_ms": duration, "verified": True}
    else:
        raise ValueError("Unknown timing tool")
    if type(duration) not in (int, float) or duration < 0:
        raise ValueError("Missing or invalid duration")
    return result


def _execute_command(spec: Mapping[str, Any], log_dir: Path, timeout_s: int) -> dict[str, Any]:
    log_dir.mkdir(parents=True, exist_ok=True)
    name = str(spec["name"])
    argv = [str(a) for a in spec["argv"]]
    cwd = str(spec.get("cwd", _REPO_ROOT))
    env = dict(os.environ)
    env.setdefault("LANG", "C.UTF-8")
    env.update({k: str(v) for k, v in (spec.get("env_extra") or {}).items()})
    proc = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout_s, check=False)
    _atomic_write_text(log_dir / f"{name}.stdout.txt", proc.stdout)
    _atomic_write_text(log_dir / f"{name}.stderr.txt", proc.stderr)
    result = {
        "name": name,
        "argv": argv,
        "returncode": proc.returncode,
        "ok": proc.returncode == 0,
        "stdout_log": f"logs/{name}.stdout.txt",
        "stderr_log": f"logs/{name}.stderr.txt",
    }
    if result["ok"] and name in {"rapid_process", "response_timing"}:
        try:
            result["measurement"] = _timing_result(name, proc.stdout)
        except ValueError:
            result.update(ok=False, evidence_error="Missing or invalid benchmark output")
    return result


def _choose_best_bundle(run_dir: Path) -> Path | None:
    for name in ("merged_72_bundle.json", "s1_bundle.json", "s0_bundle.json"):
        cand = run_dir / name
        if cand.is_file() and not cand.is_symlink():
            return cand
    return None


def _render_plan_text(plan: Mapping[str, Any]) -> str:
    lines = [
        "HearthAV Systemwide Efficacy Test Kit — Execution Plan (NOT EXECUTED)",
        f"Mode: {plan['mode']} | Repo: {plan['repo_root']} | Planned run dir: {plan['run_dir']}",
        f"Selected stages ({len(plan['stages'])}): {', '.join(s['id'] for s in plan['stages'])}",
        "",
    ]
    for st in plan["stages"]:
        lines.append(f"- [{st['mode'].upper()}] {st['id']} ({st.get('estimated_runtime', '?')}): {st['note']}")
        for cmd in st["commands"]:
            lines.append(f"    $ {' '.join(cmd['argv'])}")
    lines.append("")
    lines.append("To execute when ready, pass --execute explicitly as a non-root user.")
    return "\n".join(lines) + "\n"


def _render_summary_md(summary: Mapping[str, Any]) -> str:
    lines = [
        f"# Systemwide Efficacy Run Summary ({summary['run_id']})",
        "",
        f"- **Generated (UTC):** `{summary['generated_at_utc']}`",
        f"- **Git HEAD:** `{summary.get('git_head', '') or 'unknown'}`",
        f"- **Overall OK:** `{summary['ok']}`",
        f"- **Best bundle:** `{summary.get('best_bundle') or 'none'}`",
        "",
        "## Stage Outcomes",
        "",
        "| Stage | Status | Detail |",
        "| :--- | :---: | :--- |",
    ]
    for sr in summary["stages"]:
        lines.append(f"| `{sr['id']}` | **{sr['status']}** | {sr['note']} |")
    lines.extend([
        "",
        "## Honest Epistemic Scope Note",
        "",
        "External-only metrics (`AM-11`, `AM-50`, `AM-53`, `AM-56`, `AM-72`) remain locked at `u = 1.0`, "
        "and partial-external metrics (`AM-07`, `AM-65`) remain locked at `u >= 0.50` until completed "
        "under protocols `P1`-`P8` and merged with valid `external_study_attestation` records.",
    ])
    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    """Plan, dry-run, or execute selected HearthAV systemwide efficacy stages."""
    parser = argparse.ArgumentParser(description=__doc__)
    mode_grp = parser.add_mutually_exclusive_group()
    mode_grp.add_argument("--plan", action="store_true", help="Print execution plan without running anything (default).")
    mode_grp.add_argument("--dry-run", action="store_true", help="Print exact resolved argv arrays without running anything.")
    mode_grp.add_argument("--execute", action="store_true", help="Actually execute selected stages as a non-root user.")
    parser.add_argument("--stage", default=None, help=f"Comma-separated stages or 'all' (valid: {', '.join(STAGE_ORDER)}).")
    parser.add_argument("--config", default=None, help="Optional JSON config file (defaults to config/run_config.example.json).")
    parser.add_argument("--out-dir", default=None, help="Optional run output directory override.")
    parser.add_argument("--ledger", default=None, help="Optional SAV-Audit JSONL ledger path override.")
    parser.add_argument("--external-patch", default=None, help="Optional filled external_evidence_patch JSON for external_merge.")
    parser.add_argument("--allow-kvm", action="store_true", help="Enable air-gapped QEMU/KVM lab stage.")
    parser.add_argument("--allow-rust", action="store_true", help="Enable Rust workspace cargo test/doc stage.")
    parser.add_argument("--allow-check-source", action="store_true", help="Include HearthAV/packaging/check-source.py in unit_tests.")
    parser.add_argument("--full-unit-tests", action="store_true", help="Run full unittest discover across HearthAV/tests.")
    parser.add_argument("--no-ledger", action="store_true", help="Do not append to SAV-Audit ledger during report stage.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output to stdout.")
    args = parser.parse_args(argv)

    try:
        cfg = _load_config(Path(args.config) if args.config else None)
        manifest = _load_manifest()
        selected = _resolve_stages(args.stage)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"run_systemwide_efficacy error: {exc}", file=sys.stderr)
        return 1

    stage_meta = {s["id"]: s for s in manifest.get("stages", []) if isinstance(s, Mapping) and "id" in s}
    now_utc = _dt.datetime.now(_dt.timezone.utc)
    run_id = f"efficacy-{now_utc.strftime('%Y%m%dT%H%M%SZ')}"
    out_root = _resolve_repo_path(str(cfg.get("output_root", "benchmarks/systemwide-efficacy/results")))
    run_dir = Path(args.out_dir) if args.out_dir else (out_root / run_id)
    ledger_path = Path(args.ledger) if args.ledger else _resolve_repo_path(str(cfg.get("ledger_path", "benchmarks/systemwide-efficacy/ledger/audit_ledger.jsonl")))
    external_patch = Path(args.external_patch) if args.external_patch else None

    allow_kvm = bool(args.allow_kvm or cfg.get("enable_kvm", False))
    allow_rust = bool(args.allow_rust or cfg.get("enable_rust", False))
    allow_check_source = bool(args.allow_check_source or cfg.get("enable_check_source", False))
    full_unit_tests = bool(args.full_unit_tests or cfg.get("full_unit_tests", False))
    append_ledger = bool(cfg.get("append_ledger", True)) and (not args.no_ledger)
    timeout_s = int(cfg.get("stage_timeout_s", 900))

    planned_stages: list[dict[str, Any]] = []
    for sid in selected:
        mode, cmds, note = _build_stage_commands(
            sid, run_dir, cfg,
            allow_kvm=allow_kvm,
            allow_rust=allow_rust,
            allow_check_source=allow_check_source,
            full_unit_tests=full_unit_tests,
            external_patch=external_patch,
            append_ledger=append_ledger,
            ledger_path=ledger_path,
        )
        planned_stages.append({
            "id": sid,
            "mode": mode,
            "note": note,
            "estimated_runtime": str(stage_meta.get(sid, {}).get("estimated_runtime", "?")),
            "metrics_covered": list(stage_meta.get(sid, {}).get("metrics_covered", [])),
            "commands": cmds,
        })

    if not args.execute:
        plan_obj = {
            "mode": "dry-run" if args.dry_run else "plan",
            "executed": False,
            "repo_root": str(_REPO_ROOT),
            "run_dir": str(run_dir),
            "ledger_path": str(ledger_path),
            "stages": planned_stages,
        }
        if args.json:
            sys.stdout.write(json.dumps(plan_obj, indent=2) + "\n")
        else:
            sys.stdout.write(_render_plan_text(plan_obj))
        return 0

    if os.geteuid() == 0:
        print("run_systemwide_efficacy error: refuse to execute as root (run as ordinary user).", file=sys.stderr)
        return 1

    run_dir.mkdir(parents=True, exist_ok=True)
    log_dir = run_dir / "logs"
    stage_results: list[dict[str, Any]] = []
    overall_ok = True
    git_head = _git_head()

    for st in planned_stages:
        sid = st["id"]
        mode = st["mode"]
        if mode == "skip":
            stage_results.append({"id": sid, "status": "SKIPPED", "note": st["note"], "commands": []})
            continue
        if mode == "in_process" and sid == "preflight":
            pf = _run_preflight()
            _atomic_write_text(run_dir / "preflight.json", json.dumps(pf, indent=2) + "\n")
            stage_results.append({
                "id": sid,
                "status": "PASS" if pf["ok"] else "FAIL",
                "note": st["note"],
                "commands": [],
            })
            if not pf["ok"]:
                overall_ok = False
            continue
        if mode == "report":
            best = _choose_best_bundle(run_dir)
            rep_cmds: list[dict[str, Any]] = []
            st_ok = True
            if best is not None and append_ledger:
                ha = str(_REPO_ROOT / "HearthAV" / "tools" / "hearthaudit.py")
                for spec in (
                    {"name": "ledger_append", "argv": [sys.executable, "-IB", ha, "ledger", "append", "--path", str(ledger_path), "--bundle", str(best), "--json"]},
                    {"name": "ledger_verify", "argv": [sys.executable, "-IB", ha, "ledger", "verify", "--path", str(ledger_path), "--json"]},
                    {"name": "ledger_status", "argv": [sys.executable, "-IB", ha, "ledger", "status", "--path", str(ledger_path), "--json"]},
                ):
                    res = _execute_command(spec, log_dir, timeout_s)
                    rep_cmds.append(res)
                    if not res["ok"]:
                        st_ok = False
            stage_results.append({
                "id": sid,
                "status": "PASS" if st_ok else "FAIL",
                "note": st["note"],
                "commands": rep_cmds,
            })
            if not st_ok:
                overall_ok = False
            continue

        cmd_results: list[dict[str, Any]] = []
        st_ok = True
        for spec in st["commands"]:
            res = _execute_command(spec, log_dir, timeout_s)
            cmd_results.append(res)
            if not res["ok"]:
                st_ok = False
        stage_results.append({
            "id": sid,
            "status": "PASS" if st_ok else "FAIL",
            "note": st["note"],
            "commands": cmd_results,
        })
        if not st_ok:
            overall_ok = False

    artifacts: dict[str, str] = {}
    for item in sorted(run_dir.iterdir()):
        if item.is_file() and not item.is_symlink():
            artifacts[item.name] = _sha256_file(item)
    best_bundle = _choose_best_bundle(run_dir)
    summary = {
        "schema_version": 1,
        "run_id": run_id,
        "generated_at_utc": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "git_head": git_head,
        "ok": overall_ok,
        "run_dir": str(run_dir),
        "best_bundle": str(best_bundle) if best_bundle else None,
        "artifacts_sha256": artifacts,
        "stages": stage_results,
    }
    _atomic_write_text(run_dir / "run_summary.json", json.dumps(summary, indent=2) + "\n")
    _atomic_write_text(run_dir / "SYSTEMWIDE_EFFICACY_SUMMARY.md", _render_summary_md(summary))

    if args.json:
        sys.stdout.write(json.dumps(summary, indent=2) + "\n")
    else:
        print(f"Systemwide efficacy run {run_id}: ok={overall_ok} dir={run_dir}")
    return 0 if overall_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

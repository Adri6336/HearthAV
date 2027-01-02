#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""HearthAudit v1 command-line interface for epistemic, tamper-evident auditing.

Exposes unified S0/S1/S2 audit execution with CIRS-coupled domain selection,
Axiom A1-A10 evidence-bundle verification, corpus disjointness and session
meta-auditing, RFC 6962 Merkle SAV-Audit ledger management, and sanitized
plain-English report rendering. Pure Python 3 stdlib only.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Any, Mapping, Sequence

_TOOLS_DIR = Path(__file__).resolve().parent
_DEFAULT_REPO_ROOT = _TOOLS_DIR.parent.parent
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))

from audit_lab import ledger, meta_audit, runner, schema, stats  # noqa: E402

_GIT_TIMEOUT_S = 10


def _atomic_write_text(target: Path, text: str) -> None:
    """Atomically write UTF-8 text to target, refusing symlinks."""
    dest = Path(target)
    if dest.is_symlink() or dest.parent.is_symlink():
        raise ValueError(f"Refusing to write through symlink: {dest}")
    if dest.exists() and not dest.is_file():
        raise ValueError(f"Refusing to write to non-regular path: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    data = text.encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=".hearthaudit.", suffix=".tmp", dir=os.fspath(dest.parent))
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
        dir_fd = os.open(
            os.fspath(dest.parent),
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
        )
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


def _git_stdout(repo_root: Path, argv: Sequence[str]) -> str | None:
    """Run a read-only git command with list argv and bounded timeout."""
    try:
        proc = subprocess.run(
            ["git", *argv],
            cwd=os.fspath(repo_root),
            capture_output=True,
            text=True,
            timeout=_GIT_TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout


def _resolve_git_sha(repo_root: Path) -> str:
    """Return short HEAD SHA when git is available, else empty string."""
    out = _git_stdout(repo_root, ("rev-parse", "HEAD"))
    return out.strip() if out else ""


def _resolve_diff_files(repo_root: Path, rev: str) -> list[str]:
    """Resolve changed file paths for a git revision safely without a shell."""
    if not rev or rev.startswith("-"):
        raise ValueError(f"Invalid git revision: {rev!r}")
    out = _git_stdout(repo_root, ("diff", "--name-only", rev, "--"))
    if out is None:
        raise ValueError(f"git diff --name-only failed for revision: {rev!r}")
    return [line.strip() for line in out.splitlines() if line.strip()]


def _emit_json(payload: Mapping[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, indent=2, sort_keys=False) + "\n")


def _extract_corpus_items(data: Any, source: Path) -> list[Any]:
    """Normalize loaded corpus JSON (list or dict containing items/samples/entries)."""
    if isinstance(data, list):
        return data
    if isinstance(data, Mapping):
        for key in ("items", "samples", "entries", "probes", "records"):
            val = data.get(key)
            if isinstance(val, list):
                return val
    raise ValueError(f"Corpus JSON must be a list or contain an items list: {source}")


def _cmd_run(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    diff_files: list[str] | None = None
    if args.diff or args.files:
        combined: list[str] = []
        if args.diff:
            combined.extend(_resolve_diff_files(repo_root, args.diff))
        if args.files:
            combined.extend(str(f) for f in args.files if str(f).strip())
        diff_files = combined

    domains: list[str] | None = None
    if args.domains is not None:
        parsed = [d.strip().upper() for d in args.domains.split(",") if d.strip()]
        if not parsed:
            raise ValueError("--domains must specify at least one valid domain ID (D1..D12)")
        invalid = [d for d in parsed if d not in runner.ALL_DOMAINS]
        if invalid:
            raise ValueError(
                f"Unknown domain ID(s): {', '.join(invalid)} (valid: {', '.join(runner.ALL_DOMAINS)})"
            )
        domains = parsed
    sessions_root = Path(args.sessions_root) if args.sessions_root else None

    bundle = runner.run_audit(
        repo_root,
        tier=args.tier,
        domains=domains,
        diff_files=diff_files,
        sessions_root=sessions_root,
        mc_trials=args.mc_trials,
        tail_samples=args.tail_samples,
    )
    if args.out:
        _atomic_write_text(Path(args.out), json.dumps(bundle, indent=2) + "\n")
    if args.ledger:
        git_sha = _resolve_git_sha(repo_root)
        ledger.append_entry(Path(args.ledger), bundle, git_sha=git_sha)
    if args.elder_report:
        _atomic_write_text(Path(args.elder_report), runner.render_elder_report(bundle))

    if args.json:
        _emit_json(bundle)
    else:
        vs = bundle["verdict_summary"]
        print(
            f"HearthAudit {bundle['tier']}: auto={bundle['automated_scope_verdict']} "
            f"global72={bundle['global_72_verdict']} "
            f"measured={bundle['measured_count']}/{bundle['total_metrics']} "
            f"veto_failures={len(vs['veto_failures'])} "
            f"schema_errors={len(bundle['schema_errors'])}"
        )

    if bundle["schema_errors"]:
        return 1
    if (
        bundle["global_72_verdict"] == "FALSIFIED"
        or bundle["automated_scope_verdict"] == "FALSIFIED"
        or bool(bundle["verdict_summary"]["veto_failures"])
    ):
        return 1
    if args.strict_auto and bundle["automated_scope_verdict"] == "EPISTEMICALLY_INCONCLUSIVE":
        return 2
    return 0


def _cmd_verify_bundle(args: argparse.Namespace) -> int:
    bundle = schema.read_bounded_json(Path(args.bundle), max_bytes=16 * 1024 * 1024, max_depth=32)
    if not isinstance(bundle, Mapping):
        raise ValueError("Bundle JSON root must be an object")
    catalog = schema.load_catalog()
    errs = schema.validate_evidence_bundle(bundle, catalog, strict_external=args.strict_external)
    entries = bundle.get("metrics") if isinstance(bundle.get("metrics"), list) else []
    agg: dict[str, Any] = {}
    if not errs and entries:
        agg = stats.dual_scope_aggregate(entries)
        for vkey in ("global_72_verdict", "automated_scope_verdict"):
            if vkey in bundle and bundle[vkey] != agg.get(vkey):
                errs.append(f"Top-level {vkey} ({bundle[vkey]!r}) disagrees with recomputed ({agg.get(vkey)!r})")
    falsified = (
        agg.get("global_72_verdict") == "FALSIFIED"
        or agg.get("automated_scope_verdict") == "FALSIFIED"
        or bool(agg.get("veto_failures"))
    )
    ok = (not errs) and (not falsified)
    payload = {
        "valid": not errs,
        "ok": ok,
        "strict_external": bool(args.strict_external),
        "schema_errors": errs,
        "verdict_summary": agg,
    }
    if args.json:
        _emit_json(payload)
    else:
        status = "OK" if ok else "FAIL"
        auto_v = agg.get("automated_scope_verdict", "N/A")
        print(f"verify-bundle: {status} (schema_errors={len(errs)}, auto={auto_v})")
    return 0 if ok else 1


def _cmd_meta_audit(args: argparse.Namespace) -> int:
    if bool(args.dev_corpus) != bool(args.rt_corpus):
        raise ValueError("Both --dev-corpus and --rt-corpus must be supplied together")
    if not args.dev_corpus and not args.sessions_root:
        raise ValueError("Provide --dev-corpus/--rt-corpus and/or --sessions-root")

    report: dict[str, Any] = {}
    veto_pass = True

    if args.dev_corpus and args.rt_corpus:
        dev_path = Path(args.dev_corpus)
        rt_path = Path(args.rt_corpus)
        dev_items = _extract_corpus_items(schema.read_bounded_json(dev_path, max_bytes=16 * 1024 * 1024), dev_path)
        rt_items = _extract_corpus_items(schema.read_bounded_json(rt_path, max_bytes=16 * 1024 * 1024), rt_path)
        disj = meta_audit.audit_corpus_disjointness(
            dev_items,
            rt_items,
            jaccard_threshold=args.jaccard_threshold,
            mode=args.mode,
        )
        report["disjointness"] = disj
        if not disj["veto_pass"]:
            veto_pass = False

    if args.sessions_root:
        sess = meta_audit.scan_research_sessions(Path(args.sessions_root))
        report["sessions"] = sess
        if sess.get("veto_pass") is False:
            veto_pass = False

    report["veto_pass"] = veto_pass
    if args.json:
        _emit_json(report)
    else:
        parts = [f"veto_pass={veto_pass}"]
        if "disjointness" in report:
            d = report["disjointness"]
            parts.append(
                f"exact={d['exact_sha256_overlaps']} near={d['near_duplicate_count']} mode={d['mode']}"
            )
        if "sessions" in report:
            parts.append(f"sessions={len(report['sessions'].get('sessions', []))}")
        print("meta-audit: " + " ".join(parts))
    return 0 if veto_pass else 1


def _cmd_ledger(args: argparse.Namespace) -> int:
    lpath = Path(args.path)
    action = args.action
    if action == "append":
        if not args.bundle:
            raise ValueError("ledger append requires --bundle <bundle.json>")
        bundle = schema.read_bounded_json(Path(args.bundle), max_bytes=16 * 1024 * 1024, max_depth=32)
        if not isinstance(bundle, Mapping):
            raise ValueError("Bundle JSON root must be an object")
        errs = schema.validate_evidence_bundle(bundle, schema.load_catalog(), strict_external=True)
        if errs:
            if args.json:
                _emit_json({"appended": False, "schema_errors": errs})
            else:
                print(f"ledger append: FAIL ({len(errs)} schema error(s))", file=sys.stderr)
            return 1
        git_sha = args.git_sha if args.git_sha is not None else _resolve_git_sha(_DEFAULT_REPO_ROOT)
        entry = ledger.append_entry(lpath, bundle, git_sha=git_sha)
        if args.json:
            _emit_json({"appended": True, "entry": entry})
        else:
            print(f"ledger append: seq={entry['seq']} entry_hash={entry['entry_hash'][:12]}")
        return 0

    if action == "verify":
        res = ledger.verify_ledger(lpath)
        if args.json:
            _emit_json(res)
        else:
            print(
                f"ledger verify: valid={res['valid']} entries={res['entries']} "
                f"errors={len(res['errors'])}"
            )
        return 0 if res["valid"] else 1

    res = ledger.sav_audit_status(lpath)
    if args.json:
        _emit_json(res)
    else:
        print(
            f"ledger status: valid={res['ledger_valid']} entries={res['entries']} "
            f"alerts={len(res['alerts'])}"
        )
    return 0 if res["ledger_valid"] else 1


def _cmd_elder_report(args: argparse.Namespace) -> int:
    if args.bundle:
        bundle = schema.read_bounded_json(Path(args.bundle), max_bytes=16 * 1024 * 1024, max_depth=32)
        if not isinstance(bundle, Mapping):
            raise ValueError("Bundle JSON root must be an object")
        catalog = schema.load_catalog()
        errs = schema.validate_evidence_bundle(bundle, catalog, strict_external=True)
        if errs:
            raise ValueError(f"Bundle failed schema validation: {'; '.join(errs[:3])}")
        entries = bundle.get("metrics") if isinstance(bundle.get("metrics"), list) else []
        if entries:
            agg = stats.dual_scope_aggregate(entries)
            bundle = {**bundle, "global_72_verdict": agg["global_72_verdict"], "automated_scope_verdict": agg["automated_scope_verdict"]}
    else:
        bundle = runner.run_audit(Path(args.repo_root).resolve(), tier=args.tier)
    md = runner.render_elder_report(bundle)
    if args.out:
        _atomic_write_text(Path(args.out), md)
    else:
        sys.stdout.write(md)
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hearthaudit",
        description="HearthAudit v1 epistemic, tamper-evident auditing CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="Run S0/S1/S2 audit and produce evidence bundle.")
    p_run.add_argument("--tier", choices=("S0", "S1", "S2"), default="S0")
    p_run.add_argument("--domains", default=None, help="Comma-separated domain IDs (e.g. D2,D4).")
    p_run.add_argument("--diff", default=None, help="Git revision for CIRS-coupled file selection.")
    p_run.add_argument("--files", nargs="*", default=None, help="Explicit changed paths for CIRS selection.")
    p_run.add_argument("--sessions-root", default=None, help="Optional directory for D12 session scan.")
    p_run.add_argument("--mc-trials", type=int, default=1000)
    p_run.add_argument("--tail-samples", type=int, default=300)
    p_run.add_argument("--out", default=None, help="Write JSON bundle atomically to path.")
    p_run.add_argument("--ledger", default=None, help="Append validated bundle to SAV-Audit ledger.")
    p_run.add_argument("--elder-report", default=None, help="Write sanitized Markdown summary atomically.")
    p_run.add_argument("--strict-auto", action="store_true", help="Exit 2 when automated scope is inconclusive.")
    p_run.add_argument("--repo-root", default=str(_DEFAULT_REPO_ROOT), help=argparse.SUPPRESS)
    p_run.add_argument("--json", action="store_true")

    p_vb = sub.add_parser("verify-bundle", help="Validate an evidence bundle against Axioms A1-A10.")
    p_vb.add_argument("bundle", help="Path to evidence bundle JSON.")
    ext_grp = p_vb.add_mutually_exclusive_group()
    ext_grp.add_argument("--strict-external", dest="strict_external", action="store_true", default=True)
    ext_grp.add_argument("--no-strict-external", dest="strict_external", action="store_false")
    p_vb.add_argument("--json", action="store_true")

    p_ma = sub.add_parser("meta-audit", help="Run AM-67 disjointness or D12 session meta-audit.")
    p_ma.add_argument("--dev-corpus", default=None)
    p_ma.add_argument("--rt-corpus", default=None)
    p_ma.add_argument("--sessions-root", default=None)
    p_ma.add_argument("--mode", choices=("h4_raw", "h4b_structural"), default="h4b_structural")
    p_ma.add_argument("--jaccard-threshold", type=float, default=0.80)
    p_ma.add_argument("--json", action="store_true")

    p_lg = sub.add_parser("ledger", help="Manage the append-only Merkle SAV-Audit ledger.")
    p_lg.add_argument("action", choices=("append", "verify", "status"))
    p_lg.add_argument("--path", required=True, help="Path to ledger JSONL file.")
    p_lg.add_argument("--bundle", default=None, help="Bundle JSON path (required for append).")
    p_lg.add_argument("--git-sha", default=None, help="Optional commit SHA override for append.")
    p_lg.add_argument("--json", action="store_true")

    p_er = sub.add_parser("elder-report", help="Render sanitized plain-English Markdown summary.")
    p_er.add_argument("--bundle", default=None, help="Existing bundle JSON path.")
    p_er.add_argument("--tier", choices=("S0", "S1"), default="S0")
    p_er.add_argument("--out", default=None, help="Write Markdown atomically to path.")
    p_er.add_argument("--repo-root", default=str(_DEFAULT_REPO_ROOT), help=argparse.SUPPRESS)
    return parser


def _check_diff_flag_arg(argv: Sequence[str]) -> str | None:
    """Reject leading-dash or missing value on every '--diff' occurrence with exit 1."""
    for idx, tok in enumerate(argv):
        if tok == "--":
            break
        if tok == "--diff":
            if idx + 1 >= len(argv):
                return "Missing git revision for --diff"
            nxt = argv[idx + 1]
            if not nxt or nxt.startswith("-"):
                return f"Invalid git revision: {nxt!r}"
        elif tok.startswith("--diff="):
            val = tok.split("=", 1)[1]
            if not val or val.startswith("-"):
                return f"Invalid git revision: {val!r}"
    return None


def main(argv: Sequence[str] | None = None) -> int:
    """Parse CLI arguments and dispatch to the requested HearthAudit subcommand."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    diff_err = _check_diff_flag_arg(raw_argv)
    if diff_err is not None:
        print(f"hearthaudit error: {diff_err}", file=sys.stderr)
        return 1
    args = _build_parser().parse_args(raw_argv)
    handlers = {
        "run": _cmd_run,
        "verify-bundle": _cmd_verify_bundle,
        "meta-audit": _cmd_meta_audit,
        "ledger": _cmd_ledger,
        "elder-report": _cmd_elder_report,
    }
    try:
        return handlers[args.command](args)
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"hearthaudit error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

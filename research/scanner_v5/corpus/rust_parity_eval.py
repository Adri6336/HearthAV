#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline Rust `hearth-probe` parity evaluator for HearthAV Custom Scanner v5 (PYRS).

Materializes all `rust_shared` cases from `scanner_v5_corpus.json` into a temporary
directory, compiles & runs the existing zero-unsafe `hearth-probe` `probe_cli` example
inside the offline air-gapped `hearthav-lab:phase3` container (`--network none`,
read-only mounts of `HearthAV/core` and `$HOME/.cargo`), and writes a structured
`rust_parity.json` report that `scanner_benchmark_runner.py --rust-parity-json` merges.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from typing import Any

CORPUS_DIR = Path(__file__).resolve().parent
RESEARCH_ROOT = CORPUS_DIR.parent
REPO_ROOT = RESEARCH_ROOT.parent.parent
DEFAULT_CORPUS = CORPUS_DIR / "scanner_v5_corpus.json"
DEFAULT_IMAGE = "hearthav-lab:phase3"

if str(RESEARCH_ROOT) not in sys.path:
    sys.path.insert(0, str(RESEARCH_ROOT))

from corpus.payload_factory import materialize_payload  # noqa: E402


def _safe_name(filename: str) -> str:
    cleaned = filename.replace("/", "_").replace("\x00", "_")
    return cleaned if cleaned not in ("", ".", "..") else "sample.bin"


def run_rust_parity(
    corpus_path: Path = DEFAULT_CORPUS,
    *,
    image: str = DEFAULT_IMAGE,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Build & execute Rust `hearth-probe` `probe_cli` offline against all `rust_shared` cases."""
    t0 = time.perf_counter()
    corpus_doc = json.loads(corpus_path.read_text(encoding="utf-8"))
    shared_cases = [c for c in corpus_doc["cases"] if c.get("rust_shared")]

    core_dir = (repo_root / "HearthAV" / "core").resolve()
    cargo_home = (Path.home() / ".cargo").resolve()
    if not core_dir.is_dir():
        raise FileNotFoundError(f"Rust workspace not found: {core_dir}")
    if not cargo_home.is_dir():
        raise FileNotFoundError(f"Host offline Cargo cache not found: {cargo_home}")

    with tempfile.TemporaryDirectory(prefix="hearthav-rust-parity-") as td:
        work = Path(td)
        files_dir = work / "files"
        files_dir.mkdir(parents=True, exist_ok=True)
        manifest_path = work / "manifest.jsonl"
        out_jsonl = work / "rust_out.jsonl"

        path_to_case_id: dict[str, str] = {}
        manifest_lines: list[str] = []
        for case in shared_cases:
            cid = case["id"]
            cdir = files_dir / cid
            cdir.mkdir(parents=True, exist_ok=True)
            fname = _safe_name(case["filename"])
            fpath = cdir / fname
            fpath.write_bytes(materialize_payload(case))
            guest_path = f"/work/input/files/{cid}/{fname}"
            path_to_case_id[guest_path] = cid
            manifest_lines.append(json.dumps({"path": guest_path, "hint": case["filename"]}, ensure_ascii=False))

        manifest_path.write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")

        # Build & run offline with zero writes to HearthAV/core (CARGO_TARGET_DIR=/tmp/target)
        bash_cmd = (
            "set -euo pipefail; "
            "export CARGO_TARGET_DIR=/tmp/hearth-probe-target; "
            "export CARGO_HOME=/opt/cargo_cache; "
            "cd /work/core; "
            "cargo build --release --offline --locked -p hearth-probe --example probe_cli >&2; "
            "/tmp/hearth-probe-target/release/examples/probe_cli "
            "--mode hinted --manifest-jsonl /work/input/manifest.jsonl > /work/input/rust_out.jsonl"
        )
        cmd = [
            "docker", "run", "--rm",
            "--network", "none",
            "-v", f"{core_dir}:/work/core:ro",
            "-v", f"{cargo_home}:/opt/cargo_cache:ro",
            "-v", f"{work}:/work/input:rw",
            image,
            "bash", "-c", bash_cmd,
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(
                f"Offline Rust probe_cli execution failed (rc={proc.returncode}):\n"
                f"STDERR:\n{proc.stderr[-3000:]}\nSTDOUT:\n{proc.stdout[-1000:]}"
            )

        results_by_id: dict[str, dict[str, Any]] = {}
        rust_panics = 0
        for line in out_jsonl.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            cid = path_to_case_id.get(row.get("path", ""))
            if cid is None:
                continue
            if row.get("error"):
                rust_panics += 1
            results_by_id[cid] = {
                "detected": bool(row.get("detected")),
                "tier": int(row.get("tier", 0)),
                "score": float(row.get("score", 0.0)),
                "top_signal": str(row.get("top_signal", "")),
                "incomplete": bool(row.get("incomplete")),
                "coverage_gaps": list(row.get("coverage_gaps") or ()),
                "elapsed_ms": float(row.get("elapsed_ms", 0.0)),
                "error": row.get("error"),
            }

    return {
        "corpus_sha256": corpus_doc.get("corpus_sha256", ""),
        "image": image,
        "shared_cases_expected": len(shared_cases),
        "shared_cases_evaluated": len(results_by_id),
        "rust_panics": rust_panics,
        "elapsed_s": round(time.perf_counter() - t0, 3),
        "results_by_id": results_by_id,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run offline Rust hearth-probe parity evaluator.")
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS, help="Path to scanner_v5_corpus.json.")
    parser.add_argument("--image", default=DEFAULT_IMAGE, help="Offline Rust container image.")
    parser.add_argument("--output", type=Path, required=True, help="Output JSON path for Rust verdicts.")
    args = parser.parse_args()

    res = run_rust_parity(args.corpus, image=args.image)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(
        f"Rust hearth-probe parity capture complete: "
        f"{res['shared_cases_evaluated']}/{res['shared_cases_expected']} cases, "
        f"panics={res['rust_panics']}, {res['elapsed_s']}s -> {args.output}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

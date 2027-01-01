#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise real status, verification, rollback and undo on inert guest fixtures."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "HearthAV/tests"))
import _paths  # noqa: F401
import hearth_immune


def episode(root, client):
    home, state, system = (root / name for name in ("home", "state", "system"))
    docs = home / "Documents"
    docs.mkdir(parents=True)
    system.mkdir()
    hearth_immune.initialize_baseline(home=home, state_dir=state, sys_root=system)
    engine = hearth_immune.ImmuneEngine(
        state_dir=state, home_root=home, sys_root=system, protected_roots=[docs],
    )
    try:
        scratch = docs / "journal.txt"
        scratch.write_bytes(b"first revision")
        engine.shadow.snapshot_existing_baseline(docs, capture_files=True)
        engine.shadow.record_pre_write(scratch, "fixture", 0)
        scratch.write_bytes(b"second revision")
        if client:
            result = subprocess.run(
                [sys.executable, "-IB", __file__, "--client", client, "--fixture", str(root)],
                capture_output=True, check=True, timeout=30, text=True,
            )
            json.loads(result.stdout)
        report = engine.shadow.rollback_lineage("check", {"fixture"})
        restored = scratch.read_bytes() == b"first revision"
        if not restored:
            return {"restored": False, "undo_left_later_save": None}
        scratch.write_bytes(b"third revision")
        engine.shadow.undo_proof(report.proofs[0])
        return {"restored": True, "undo_left_later_save": scratch.read_bytes() == b"third revision"}
    finally:
        engine.close()


def run():
    results = {}
    for client in ("", "status", "verify"):
        with TemporaryDirectory(prefix="hearth-recovery-") as directory:
            results[client or "control"] = episode(Path(directory), client)
    print(json.dumps(results, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--client", choices=("status", "verify"))
    parser.add_argument("--fixture", type=Path)
    args = parser.parse_args()
    if (args.client is None) != (args.fixture is None):
        parser.error("--client and --fixture must be supplied together")
    if args.client:
        raise SystemExit(hearth_immune.cli([
            "--state-dir", str(args.fixture / "state"), "--home-root", str(args.fixture / "home"),
            "--sys-root", str(args.fixture / "system"), args.client,
        ]))
    run()

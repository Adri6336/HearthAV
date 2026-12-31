#!/usr/bin/env python3
"""Regrade the public H2, H8 and H9 archive using Git and Python, offline."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import study_tracker
import paired_baselines

HP = study_tracker.PROGRAMS["hearthproof"]
UT = study_tracker.PROGRAMS["unified"]
ROOT = HP.parents[1]
H2 = HP / "h2"
C1 = UT / "c1"
PREVIOUS = "46fcaa8e293a316e6cc27fdb9e04b4a8e4c2beb2"
EVIDENCE = "12a4d50ff7542e45f32a17c2aaac0453970adca7"
PUBLISHED = "86322a156a94add605d48106d0bfdd0d6335bfba"
INTEGRATED = "955ad162f5eac03f29737307c6077e6f0919646e"
SEMANTICS = "8d784da0272e8ca44040888662a75af79f546ad0ee4086bdc8129b38fe234e17"
TARGETS = {"hearth_streq", "home_prefix_match", "unsafe_managed_image",
           "is_quarantine_path", "is_python_site_persist", "classify_access"}
PUBLIC = {"graph": 1024, "defect": 1024, "timing": 64, "may": 885, "execution": 2163,
          "full": 2163, "hidden": 2163, "unsupported": 885}
TRIALS = {HP: {"C1_H2": 2, "C1_H2_KERNEL": 4}, UT: {"C1_H8_H9": 2, "C1_SCANNER_REPEAT": 2}}
LEVEL = {"H2": "V1", "H8": "V0", "H9": "V0"}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def read(path):
    return json.loads(path.read_bytes())


def git(*args):
    return subprocess.check_output(["git", "--no-replace-objects", *args], cwd=ROOT, timeout=60)


def check_script(path, *args):
    return subprocess.check_output([sys.executable, "-IBS", str(path), *map(str, args)],
                                   cwd=ROOT, timeout=120)


def archived(home, file, revision=PREVIOUS):
    return git("show", f"{revision}:{(home / 'state' / file).relative_to(ROOT)}")


def freeze():
    for parent, child in ((PREVIOUS, INTEGRATED), (INTEGRATED, EVIDENCE),
                          (EVIDENCE, PUBLISHED), (PUBLISHED, "HEAD")):
        git("merge-base", "--is-ancestor", parent, child)
    paths = [str(p.relative_to(ROOT)) for p in (H2, C1)]
    git("diff", "--no-ext-diff", "--quiet", EVIDENCE, "--", *paths)
    require(not git("ls-files", "--others", "--exclude-standard", "--", *paths),
            "unexpected untracked C1 inputs")
    git("diff", "--no-ext-diff", "--quiet", PREVIOUS, "--", "HearthAV/confinement/lsm/policy.h",
        "HearthAV/confinement/lsm/gate.h", "HearthAV/proofs", "HearthAV/tools/hearthproof.py",
        "HearthAV/tools/proof_gate", "HearthAV/src/audit_policy/shipping_manifest.json")


def cards(home, data):
    """Verify all earlier observations and the precise limits on each new decision."""
    state, registry, trials, events = data
    require(state["git"]["c1_base"] == PREVIOUS and state["git"]["c1_evidence_commit"] == EVIDENCE
            and state["git"]["scanner_integration"] == INTEGRATED, "incorrect study revision")
    require((home / "state/events.jsonl").read_bytes().startswith(archived(home, "events.jsonl")),
            "rewritten C0/H1 history")
    old = json.loads(archived(home, "hypotheses.json"))
    require(all(old[key] == registry[key] for key in ("program", "baseline_revision", "proposal_revision")),
            "changed study registration")
    for original, current in zip(old["hypotheses"], registry["hypotheses"], strict=True):
        name = original["id"]
        if name not in LEVEL:
            require(current == original, f"unrelated change to {name}")
            continue
        for key in ("id", "cycle", "title", "problem", "hypothesis", "null_hypothesis",
                    "acceptance_criteria", "mechanism"):
            require(current[key] == original[key], f"changed registered {name} {key}")
        require(current["status"] == "ACCEPTED" and current["verification_tier"] == LEVEL[name]
                and current["commit_sha"] == EVIDENCE and current["peer_review"].startswith("ACCEPT")
                and current["production_eligible"] is False, f"unbound {name} decision")
        if name in {"H8", "H9"}:
            require(current["unseen_generalization"] == "UNMEASURED", "unseen data claim")
        for item in [current["challenge_ref"], *current["vm_evidence"]]:
            target = (home / item).resolve(strict=True)
            require(target.is_relative_to(home) and target.is_file(), "wrong evidence path")
    previous = json.loads(archived(home, "benchmarks.json"))["cycles"]
    require(trials["cycles"][:len(previous)] == previous, "rewritten earlier trials")
    current = trials["cycles"][len(previous):]
    require({row["cycle_id"]: row["boots"] for row in current} == TRIALS[home], "C1 boot accounting")
    # Local digests alone permit a coordinated rewrite of a claim, its digest
    # and the notebook. Anchor the interpretation separately from the raw data.
    published = json.loads(archived(home, "STATE.json", PUBLISHED))
    require(state == published, "changed published C1 scope or study metadata")
    for filename, record in (("hypotheses.json", registry), ("benchmarks.json", trials)):
        require(study_tracker.digest(study_tracker.encode(record)) == published["sha256"][filename],
                f"changed published C1 record in {filename}")
    require(events == [json.loads(line) for line in archived(home, "events.jsonl", PUBLISHED).splitlines()],
            "changed published C1 history")


def solver_summary(summary):
    required = {"attributed_arm_failures": 37, "cbmc_gate": "PASS", "clean_pairs": 22,
                "detected_pairs": 22, "inside_wall_limit": True, "mutation_twin_checks_passed": 44,
                "passed_jobs": 54, "seeded_cases": 22, "targets": dict.fromkeys(TARGETS, True),
                "wall_limit_seconds": 120}
    require(summary == required and all(value is True for value in summary["targets"].values()),
            "changed solver endpoint")


def repetitions(reports):
    require(len(reports) == 5, "expected five separate solver receipts")
    require(len({r["sha256"]["results.json"] for r in reports}) == 5, "duplicated solver receipt")
    for result in reports:
        cores = result["cpu_affinity"]
        proof, mutations = result["proof_seconds"], result["mutation_seconds"]
        require(result["semantic_sha256"] == SEMANTICS and result["seeded_trace_count"] == 37
                and result["property_totals"] == {"clean": 13815, "mutation": 13667, "proof": 4356}
                and 0 < proof and 0 < mutations and proof + mutations <= result["wall_seconds"] <= 120
                and len(cores) == len(set(cores)) == 4,
                "inconsistent replay or budget")


def hearthproof():
    sys.path.insert(0, str(H2 / "review"))
    import audit
    inventory, cases = audit.lock()
    raw = H2 / "evidence"
    recorded = read(raw / "replays.json")["reports"]
    independent = read(H2 / "review/replay.json")["reports"]
    require(len(recorded) == 3 and len(independent) == 2, "unexpected review breakdown")
    repetitions(recorded + independent)
    for index, run in enumerate((raw / "host", raw / "regression/solver")):
        solver_summary(read(run / "results.json")["summary"])
        require(audit.review(run, inventory, cases) == recorded[index], "independent regrade mismatch")
    # These tests regenerate the model sources and regrade both CBMC archives
    # in addition to checking the host and two offline user-space boots.
    check_script(H2 / "test_regressions.py")
    check_script(H2 / "kernel/replay.py", "--verify", H2 / "kernel/receipt.json")
    check_script(H2 / "bridge/test_bridge.py")


def public_score(result):
    require(result["denominators"] == result["exact"] == PUBLIC and result["all_exact"] is True
            and not result["first_discrepancy_per_group"] and result["candidate_summary_unions"] == 885
            and result["ordered_and_included"] == {"full": 2163, "hidden": 2163},
            "incomplete public score")
    require(sorted(result["graphs_by_plane"].values()) == [128] * 8 and
            sorted(result["defects_by_plane_and_kind"].values()) == [32] * 32, "plane imbalance")


def timings(result):
    require(result["measured"] == 7200 and result["warmups"] == 720 and result["distinct_batches"] == 1320
            and result["limit_ns"] == 250_000_000 and result["at_or_above_limit"] == 0
            and len(result["processes"]) == 6, "wrong timing denominator or threshold")
    outputs = result["outputs"]
    require(outputs["h8_statuses_with_boundary"] == {"invalid": 512, "ok": 1088, "unknown": 512}
            and outputs["h9_null"] == 885, "unexpected defect or unsupported results")
    require(all(outputs["static"][k] == 885 for k in ("programs", "rows", "predicate_agrees", "shell_agrees"))
            and outputs["static"]["source_forms"] == 858, "static comparison drift")


def stage_scanner_repeat(root):
    """Materialize the exact C1 checker, evidence and declared product inputs from Git."""
    study = C1.relative_to(ROOT)
    manifest = json.loads(git("show", f"{EVIDENCE}:{study}/postfix/manifest.json"))
    files = set(manifest["production"])
    require(files and all(p.startswith("HearthAV/") and ".." not in Path(p).parts for p in files),
            "invalid scanner repeat paths")
    entries = git("ls-tree", "-rz", EVIDENCE, "--", str(study), *sorted(files))
    for entry in entries.rstrip(b"\0").split(b"\0"):
        info, raw = entry.split(b"\t", 1)
        mode, kind, oid = info.decode().split()
        path = Path(raw.decode())
        require(kind == "blob" and mode in {"100644", "100755"} and ".." not in path.parts
                and (path.is_relative_to(study) or str(path) in files), "unexpected C1 input")
        dest = root / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("xb") as stream:
            stream.write(git("cat-file", "blob", oid))
        files.discard(str(path))
    require(not files, "missing scanner repeat inputs")
    return root / study


def archive_env(root):
    """Give the staged checkers read access to local Git objects and a disposable index."""
    return dict(os.environ, GIT_DIR=git("rev-parse", "--absolute-git-dir").decode().strip(),
                GIT_WORK_TREE=str(root), GIT_INDEX_FILE=str(root / "index"), GIT_NO_REPLACE_OBJECTS="1")


def scanner_repeat(root, staged):
    """Keep the original source-drift checks intact even after later parser changes."""
    result = subprocess.run([sys.executable, "-IBS", str(staged / "postfix.py"),
                             "--verify", str(staged / "postfix")],
                            env=archive_env(root), cwd=root, timeout=120, capture_output=True)
    require(result.returncode == 0, "C1 scanner repeat failed: " + result.stderr.decode(errors="replace"))
    return json.loads(result.stdout)


def unified():
    evidence = C1 / "review/results"
    public_score(read(evidence / "public.json"))
    timings(json.loads(check_script(C1 / "report.py")))
    with tempfile.TemporaryDirectory(prefix="c1-scanner-repeat-") as tmp:
        root = Path(tmp)
        timings(scanner_repeat(root, stage_scanner_repeat(root)))
    check_script(C1 / "proofs/test_verify.py")
    with tempfile.TemporaryDirectory(prefix="utd-regrade-") as tmp:
        for name, wanted in (("campaign_review", "campaign"), ("probes", "probes-v2")):
            target = Path(tmp) / f"{wanted}.json"
            check_script(C1 / f"review/{name}.py", "--output", target)
            require(target.read_bytes() == (evidence / target.name).read_bytes(), "independent score drift")
    failure = read(evidence / "probes-v1-failure.json")
    repair = read(evidence / "probes-v2.json")
    require(failure["matched"] == 36 and failure["input_sha256"] == repair["inputs"]
            and repair["rows"] == 48 and repair["public_h9_control_reuse"] == 12
            and [row["matched"] for row in repair["runs"]] == [48, 48],
            "reviewer correction changed the control set")


def verify():
    freeze()
    snapshots = []
    for home in (HP, UT):
        data = study_tracker.load(home, check_notebook=True)
        cards(home, data)
        snapshots.append(data)
    for line in paired_baselines.verify(snapshots):
        print(line)
    hearthproof()
    unified()
    print("C1 verified. Regraded two raw solver archives, checked five receipts, "
          "two public campaigns, 22 distinct proposition bindings and the recorded guest results.")
    print("No fresh kernel, solver, VM or unseen trial was scored.")


if __name__ == "__main__":
    verify()

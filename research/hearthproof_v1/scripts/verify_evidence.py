#!/usr/bin/env python3
"""Regrade C0, C1 and the independent checks in a full Git checkout without a VM, Lean or network."""

from __future__ import annotations

import csv
import hashlib
import json
import math
from pathlib import Path
import subprocess
import sys

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parents[1] / "history")]
import study_tracker
import verify_c1
import paired_baselines
import static_reference
from grading import schema

HP = Path(__file__).resolve().parents[1]
ROOT = HP.parents[1]
UT = ROOT / "research/unified_threat_detection_v1"
BENCH = HP / "benchmarks"
REVIEW = HP / "redteam/review"
BASE = "68b4324a9787d6a86e5c2236fe0a1b555c6af09a"
REGISTER = "8828eae44166da408782ca37aa6d7eadfffdc286"
GATE = "683e7873f244f53a972753f374275610b0107ac3"
BUNDLE = "46dc22f28b10ecb5cec3bf050ba98f7c508a2347"
REVIEW_RECEIPT = "73a80b9ebc2107af9704dedc526c44088fe7c8bd"
PACKAGE_RECEIPT = "11f1f7de9d16e1eec4e781693c02555630b8df33"
ACTIVITY_RECEIPT = "a53b460146e3b801c83d5496a62902a7aa5a9a88"


def require(ok, issue):
    if not ok:
        raise ValueError(issue)


def git(*args):
    return subprocess.check_output(["git", "--no-replace-objects", *args], cwd=ROOT, timeout=60)


def review_sources(folder):
    """Show which earlier fixtures still cover the integrated product's exact sources."""
    products = {title: (old, new) for title, old, new in paired_baselines.PRODUCT_PAIRS}
    before, after = products["Integration"]
    guests = read(folder / "gates/guests/receipt.json")["identity"]
    desktop = read(folder / "gates/paired_results.json")
    require(guests["baseline"] == desktop["base"] == before, "different service or desktop baseline")
    require(set(read(folder / "docs/integration.json")["runs"]) == {before, after},
            "different integrated documentation revisions")
    for revision, paths in (
        (desktop["candidate"], ("src/desktop_ui", "tests/desktop_ui")),
        (guests["revision"], ("confinement", "native", "system", "prebuilt", "packaging", "tests/vm")),
        (products["Quote runs"][1], ("src/hearthshell",)),
    ):
        git("merge-base", "--is-ancestor", revision, after)
        git("diff", "--quiet", "--no-ext-diff", "--no-textconv", revision, after, "--",
            *("HearthAV/" + path for path in paths))
    previous, package = products["Optional build"]
    build = read(folder / "packaging/builds.json")
    site = read(folder / "packaging/guest/receipt.json")["identity"]
    require(previous == after and build["revisions"] == [after, package] and site["revision"] == package,
            "different package comparison or guest")
    git("merge-base", "--is-ancestor", after, package)
    changes = git("diff", "--name-only", "--no-ext-diff", "--no-renames", after, package, "--",
                  "HearthAV", ":(exclude)HearthAV/docs")
    require(set(changes.decode().splitlines()) == {
        "HearthAV/src/audit_policy/guard.py", "HearthAV/tests/confinement/test_lsm_package.py",
    }, "unexpected product changes in package comparison")


def check_review_tree(folder, revision):
    """Check all recorded inputs and replay programs at their own publication revision."""
    git("merge-base", "--is-ancestor", revision, "HEAD")
    names = git("ls-tree", "-rz", "--name-only", revision, "--", str(folder.relative_to(ROOT)))
    checked = 0
    for name in names.decode().split("\0"):
        if not name or ROOT / name == HP / "reviews/README.md":
            continue
        expected = git("show", f"{revision}:{name}")
        current = schema._read_regular_bytes(ROOT / name, 4 << 20)
        require(current == expected, f"changed review evidence: {name}")
        checked += 1
    require(checked, "missing review archive")
    return checked


def review_archive():
    """Pin both series before launching any regrade. Never build, install or boot here."""
    folder = HP / "reviews"
    checked = check_review_tree(folder, REVIEW_RECEIPT)
    packages = check_review_tree(folder / "packaging", PACKAGE_RECEIPT)
    images = check_review_tree(folder / "activity", ACTIVITY_RECEIPT)
    review_sources(folder)
    print(f"Verified {checked} original review files, {packages} package records and {images} screenshots.", flush=True)
    subprocess.run([sys.executable, "-IBS", folder / "replay.py", "--archive-only"],
                   cwd=ROOT, check=True, timeout=120)
    subprocess.run([sys.executable, "-IBS", folder / "packaging/verify.py"], cwd=ROOT, check=True, timeout=120)


def read(path):
    return json.loads(path.read_bytes())


def rows(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def frozen():
    """Compare tracked artifacts to the integrated review. Keep later prose separate."""
    for pin in (REGISTER, GATE, BUNDLE):
        git("merge-base", "--is-ancestor", pin, "HEAD")
    git("diff", "--no-ext-diff", "--quiet", BUNDLE, "--",
        "HearthAV/proofs", "HearthAV/tools/hearthproof.py", "HearthAV/tools/proof_gate",
        "HearthAV/tests/qa/test_hearthproof.py", "research/proposals/hearthproof_v1",
        "research/proposals/unified_threat_detection_v1",
        *(str(p.relative_to(ROOT)) for p in (BENCH, HP / "replication", HP / "redteam",
           UT / "fixtures", UT / "challenge", UT / "c0", UT / "evidence",
           HP / "DEFENSE_METRICS_SPEC.md", UT / "DEFENSE_METRICS_SPEC.md")))
    lock = read(HP / "redteam/pa/challenge.lock.json")
    git("merge-base", "--is-ancestor", lock["revision"], GATE)
    git("diff", "--quiet", lock["revision"], GATE, "--",
        *(f"HearthAV/proofs/{name}" for name in lock["sha256"]))
    changes = git("diff", "--no-renames", "--name-only", BASE, BUNDLE, "--", "HearthAV").decode()
    for path in changes.splitlines():
        require(path.startswith(("HearthAV/docs/", "HearthAV/proofs/", "HearthAV/tools/proof_gate/"))
                or path in ("HearthAV/tools/hearthproof.py", "HearthAV/tests/qa/test_hearthproof.py"),
                f"unexpected change in measured revision: {path}")


def proof_cases():
    """Count public and post-freeze pairs separately. Include the reference exactly once."""
    sys.path.insert(0, str(BENCH))
    import score_pa

    suite = read(BENCH / "pa.json")
    expected = {row["id"]: row["expected"] for row in score_pa.cases()}
    data = suite["results"]
    require({r["id"]: r["expected"] for r in data} == expected, "different P-A cohort")
    metrics = score_pa.summarize(data)
    require(metrics == suite["summary"] and metrics["pass"] and
            metrics["all_rejected_cp95_lower"] >= 0.832, "failed registered denominators")
    ref = suite["reference"]
    require(ref["verifier_sha256"] == sha(score_pa.GATE), "different verifier")
    controls = {r["id"]: r for r in data if r["expected"] == "accept"} | {"reference": ref}
    for row in controls.values():
        require(row["standalone_replay"] == "success" and row["kernels"] == ref["kernels"]
                and len(row["kernels"]) == 6 and set(row["kernels"].values()) == {"success"}
                and row["lean4lean_declarations"] > 0, "incomplete public control")
    expected["reference"] = "accept"
    for pair in read(REVIEW / "pairs.json")["pairs"]:
        for label in ("accept", "reject"):
            expected[f"{pair['id']}-{label}"] = label
    independent = rows(REVIEW / f"{GATE[:8]}.jsonl")
    require(len(expected) == len(independent) == 75 and
            {r["id"]: r["expected"] for r in independent} == expected, "different review cohort")
    exports = set()
    for row in independent:
        require(row["verdict"] == row["expected"] + "ed", f"failed review case {row['id']}")
        if row["expected"] == "accept":
            require(row["replayed"] > 0 and len(row["export_sha256"]) == 64, "missing real replay")
            exports.add(row["export_sha256"])
        if row["id"] in controls:
            direct = controls[row["id"]]
            require((direct["export_sha256"], direct["lean4lean_declarations"]) ==
                    (row["export_sha256"], row["replayed"]), "independent export differs")
    require(len(exports) == 27, "duplicate or missing accepted export")
    return controls


def diagnostics():
    """Re-evaluate real checker transcripts with no Lean installation."""
    for extra, filename in (([], "reports"), (["--twins"], "twins")):
        output = subprocess.check_output(
            [sys.executable, "-IB", str(REVIEW / "report_checks.py"), str(ROOT),
             "--revision", GATE[:8], *extra], cwd=ROOT, timeout=30)
        require(output == (REVIEW / f"{filename}-{GATE[:8]}.jsonl").read_bytes(),
                "report classification drift")
    probes = rows(REVIEW / f"exports-{GATE[:8]}.jsonl")
    require(len(probes) == 13 and probes[0]["id"] == "reference" and probes[0]["both_pass"]
            and all(not p["both_pass"] for p in probes[1:]), "export control unexpectedly passed")


def guest(controls):
    report = read(BENCH / "kvm.json")
    for name, digest in report["inputs"].items():
        require(sha(ROOT / name) == digest, f"guest experiment input changed: {name}")
    result = report["common_guest_result"]
    require(report["boots"] == 2 and result["uid"] == 1000 and result["interfaces"] == ["lo"]
            and set(report["complete_streams"]) == controls.keys(), "guest scope mismatch")
    require(result["binary_sha256"] == read(ROOT / "HearthAV/tools/proof_gate/h1.json")[
        "toolchain"]["bin/lean4lean"], "guest kernel binary differs")
    for name, row in controls.items():
        require(result["outputs"][name] == {
            "sha256": row["export_sha256"], "stdout": f"checked {row['lean4lean_declarations']} declarations"
        }, "guest export differs from measured submission")
    require(set(report["inconclusive_controls"]) == {"prefix", "empty"} and
            report["stale_host_trial"]["verdict"] == "rejected", "missing negative controls")


def audit_cost():
    pair = [read(BENCH / f"{name}.json") for name in ("before", "after")]
    require(pair[0]["revision"] == BASE, "audit baseline mismatch")
    git("merge-base", "--is-ancestor", GATE, pair[1]["revision"])
    git("merge-base", "--is-ancestor", pair[1]["revision"], BUNDLE)
    for run in pair:
        samples = sorted(run["wall_ns"])
        require(run["warmups"] == 3 and len(samples) == 100 and samples[0] > 0, "audit sample size")
        for q in (50, 95, 99, 100):
            rank = math.ceil(len(samples) * q / 100)
            require(run["nearest_rank_ms"][str(q)] == samples[rank - 1] / 1e6, "audit quantile")
        require(run["nearest_rank_ms"]["99"] <= 1000 and run["tcb_loc"] == 147461 and
                run["shipping_sha256"] == sha(ROOT / "HearthAV/src/audit_policy/shipping_manifest.json")
                and run["global_72_verdict"] == "EPISTEMICALLY_INCONCLUSIVE"
                and run["measured_count"] == 7, "audit or TCB regression")


def registration(program):
    state, registry, _, _ = study_tracker.load(program, check_notebook=True)
    require(state["git"]["baseline"] == BASE and state["git"]["evidence_commit"] == BUNDLE,
            "registration mismatch")
    path = (program / "state/hypotheses.json").relative_to(ROOT)
    original = json.loads(git("show", f"{REGISTER}:{path}"))
    require(registry["proposal_revision"] == original["proposal_revision"], "proposal pin drift")
    fields = ("id", "cycle", "title", "problem", "hypothesis", "null_hypothesis",
              "acceptance_criteria", "mechanism")
    for old, new in zip(original["hypotheses"], registry["hypotheses"], strict=True):
        require(all(old[name] == new[name] for name in fields), "post-registration change")
        status = "ACCEPTED" if old["id"] in {"H1", "H5a", *verify_c1.LEVEL} else old["status"]
        require(new["status"] == status, f"unsupported conclusion for {old['id']}")


def baselines():
    for program in (HP, UT):
        registration(program)
    for test in (HP / "redteam/pa/test_manifest.py", HP / "redteam/pb/test_policy.py",
                 HP / "redteam/pc/test_certificates.py", HP / "replication/test_replication.py",
                 UT / "fixtures/sealed/verify_commitments.py", UT / "c0/report.py"):
        subprocess.run([sys.executable, "-IB", str(test)], check=True, cwd=ROOT, timeout=90)
    output = subprocess.check_output([sys.executable, "-IB", str(HP / "replication/replay.py"),
                                      "--archive-only"], cwd=ROOT, timeout=90)
    require(json.loads(output) == read(HP / "replication/results.json"), "H5a archive drift")
    with (HP / "redteam/pc/observed.csv").open() as source:
        cases = list(csv.DictReader(source))
    require(len(cases) == 35 and sum(r["control"] == "no" and r["result"] == "no-schema-error"
                                    for r in cases) == 10, "unexpected P-C interpretation")
    transfer = read(UT / "evidence/summary.json")["transfer"]
    require((transfer["completed"], transfer["decisive"], transfer["unsupported_definite"]) ==
            (12, 0, 0), "transfer denominator or measured result changed")


def main():
    # Bind the additional decisions to independently graded, pinned inputs
    # before accepting any change in status from the original registration.
    verify_c1.verify()
    print(static_reference.summary(static_reference.replay()))
    for line in paired_baselines.verify_parser_followup(BASE):
        print(line)
    for line in paired_baselines.describe_products():
        print(line)
    review_archive()
    frozen()
    guest(proof_cases())
    diagnostics()
    audit_cost()
    baselines()
    print("Verified archived C0 and H1 evidence. No new kernel, KVM or field trial was scored.")


if __name__ == "__main__":
    main()

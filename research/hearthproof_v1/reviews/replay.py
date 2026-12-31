#!/usr/bin/python3 -IBS
"""Replay the independent checks from trusted Git history without launching any service or VM."""

import argparse
import hashlib
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def receipts(folder, checks, manifest=True):
    if manifest:
        for row in (folder / "SHA256SUMS").read_text(encoding="ascii").splitlines():
            expected, name = row.split()
            if hashlib.sha256((folder / name).read_bytes()).hexdigest() != expected:
                raise SystemExit(f"Review file changed: {folder.name}/{name}")
    for script, receipt in checks:
        actual = subprocess.check_output(
            [sys.executable, "-IBS", folder / f"{script}.py"], cwd=ROOT, timeout=180)
        if actual != (folder / f"{receipt}.json").read_bytes():
            raise SystemExit(f"Review replay differs: {folder.name}/{receipt}")


def run(script, *args, summary=None):
    """Keep detailed failure diagnostics while summarising successful archive checks."""
    result = subprocess.run([sys.executable, "-IBS", HERE / script, *args], cwd=ROOT, timeout=180,
                            stdout=subprocess.PIPE if summary else None)
    if result.returncode and result.stdout:
        sys.stderr.buffer.write(result.stdout)
    result.check_returncode()
    if summary:
        print(summary, flush=True)


def archived():
    """Regrade recorded evidence. No desktop, compiler, guest boot or live measurement."""
    run("gates/guest.py", summary="Verified seven guest logs including both historical failures.")
    run("docs/measure.py", summary="Verified four documentation timing comparisons.")
    run("clipboard/check.py", summary="Verified stored clipboard checks and timings.")
    run("../history/parser_check.py", "verify", "56085b3675fb73fa9a70339d38ff4d462c453e2f",
        HERE / "quotes/parser_profile.json", summary="Verified the quote-run profile and parser controls.")


def followups():
    docs = HERE / "docs"
    receipts(HERE / "gates/law4", (("inventory", "inventory"), ("review", "results")))
    for folder in ("law4", "correction", "final-law4", "inventory-law4"):
        receipts(docs / folder, (("review", "results"),))
    run("docs/docs_review.py", "--verify")
    receipts(docs / "final-law5", (("recheck", "results"),), manifest=False)
    run("docs/inventory-law5/replay.py", "--verify")
    run("rescue_check.py")
    receipts(HERE / "clipboard/law4", (("review", "results"),))
    run("clipboard/law5/replay.py", "--verify")
    run("clipboard/check.py", "--replay")
    run("clipboard/correction.py")
    receipts(HERE / "quotes/law4", (("review", "results"),))
    run("quotes/law5/replay.py", "--verify")
    print("Reproduced the non-GTK follow-up receipts and regraded the stored guest and timing records.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--archive-only", action="store_true", help="only regrade archived follow-ups")
    modes.add_argument("--followups", action="store_true",
                       help="also check native, rescue, documentation and clipboard evidence")
    args = parser.parse_args()
    if args.archive_only or args.followups:
        archived()
    if args.archive_only:
        return
    receipts(HERE / "law4", (("controls", "inventory"), ("review", "functional"), ("accounting", "accounting")))
    print("Law 4 reproduced, including the shared 2,048-word expectation miss", flush=True)
    run("law5_review.py", "--verify")
    if args.followups:
        followups()


if __name__ == "__main__":
    main()

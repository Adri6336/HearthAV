"""Require a source comparison for every decided card in either programme."""

from collections import defaultdict
from pathlib import Path
import json
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "history"))
import compare
from grading import schema
from snapshots import ANCHOR, HERE, ROOT, git, objects, pin, require

PROGRAMMES = {"HearthProof v1": "hearthproof_v1",
              "Unified Threat Detection v1": "unified_threat_detection_v1"}
PUBLISHED = "86322a156a94add605d48106d0bfdd0d6335bfba"
DECIDED = {"ACCEPTED", "REJECTED"}
PARSER_REFERENCE = "cf212c42c2d8ba84ac047bcfb789ad722f0b08a9"
PARSER_CANDIDATE = "d0c7636c46030d3334698098db47e3fb68020bca"
PARSER_RECEIPT = "58f0819dbc7458a551768de7666f7d2a878a76e1"
TEST_FIX = "6a20a2f4f56c438c5a2cd132c448925d7aef5df4"
SUPPLEMENT = "809f9fe4b2c09388ce04d52e8c311e0bb3f7aff5"
PRODUCT_PAIRS = (
    ("Clipboard", "f930ee890e415bba4515bedb4c6c2a143cd19fdd", "4201d1f56537e45b7e04c76ade87e00f8cad7ef2"),
    ("Quote runs", "b8de75e9e2499ec41856c4c77099b188c9fd58ab", "56085b3675fb73fa9a70339d38ff4d462c453e2f"),
    ("Integration", "6041cee670ec769768b95f9844b3054f9e5d0e89", "71fc4e45e758499505bcd88535f0d87059df44be"),
    ("Optional build", "71fc4e45e758499505bcd88535f0d87059df44be", "98822095612d5ed297bbb0d1c6c049d59547758b"),
)


def pairs(data):
    """H1 was implemented before C1. Later decisions use their own phase's frozen base."""
    state, registry = data[:2]
    grouped = defaultdict(list)
    for card in registry["hypotheses"]:
        if card["status"] not in DECIDED:
            continue
        key = "baseline" if card["id"] == "H1" or card["cycle"] == "C0" else card["cycle"].lower() + "_base"
        base = state["git"].get(key)
        after = card["commit_sha"]
        for rev in (base, after):
            require(isinstance(rev, str) and re.fullmatch("[a-f0-9]{40}", rev),
                    f"{card['id']} requires full baseline and evidence commits")
        grouped[base, after].append(card["id"])
    return grouped


def check_registration(data):
    """Retain the published bindings and require a prior Git registration for new decisions."""
    state, registry = data[:2]
    directory = PROGRAMMES[state["program"]]
    folder = f"research/{directory}/state"
    published = json.loads(git("show", f"{PUBLISHED}:{folder}/STATE.json"))
    prior = json.loads(git("show", f"{PUBLISHED}:{folder}/hypotheses.json"))
    previous = {r["id"]: r for r in prior["hypotheses"]}
    require(state["git"]["baseline"] == registry["baseline_revision"] == prior["baseline_revision"],
            "programme baseline changed")
    require(state["git"]["c1_base"] == published["git"]["c1_base"], "changed joint C1 base")
    require({c["id"] for c in registry["hypotheses"]} == previous.keys(), "changed card inventory")
    for card in registry["hypotheses"]:
        original = previous[card["id"]]
        require(card["cycle"] == original["cycle"], "reassigned phase")
        if original["status"] in DECIDED:
            require(card["status"] == original["status"] and card["commit_sha"] == original["commit_sha"],
                    "changed published decision")
        elif card["status"] in DECIDED:
            check_phase(state, card, folder + "/STATE.json")


def check_phase(state, card, path):
    """A new phase must record its baseline in Git while that product tree is still intact."""
    key = card["cycle"].lower() + "_base"
    base, candidate = pin(state["git"].get(key)), pin(card["commit_sha"])
    changes = git("log", "--reverse", "--format=%H", "-S", f'"{key}"', f"{candidate}^",
                  "--", path).splitlines()
    require(changes, "register phase baseline before evidence")
    first = changes[0].decode()
    git("merge-base", "--is-ancestor", base, first)
    require(objects(first, ["HearthAV"]) == objects(base, ["HearthAV"]), "late phase baseline")
    for revision in (first, candidate + "^", candidate):
        recorded = json.loads(git("show", f"{revision}:{path}"))
        require(recorded["git"].get(key) == base, "changed phase baseline")


def registered_pair(base, candidate):
    folder = compare.ARCHIVE / compare.name(base, candidate)
    return compare.verify(folder, base, candidate, registered=True)


def card_reports(snapshots):
    """Regrade each shared pair once for both the CLI and the local notebook viewer."""
    grouped = defaultdict(list)
    for data in snapshots:
        check_registration(data)
        for key, cards in pairs(data).items():
            grouped[key].extend(cards)
    return [(", ".join(cards), registered_pair(base, candidate))
            for (base, candidate), cards in grouped.items()]


def verify(snapshots):
    return [f"{title}  {compare.describe(report)}" for title, report in card_reports(snapshots)]


def product_reports():
    """Regrade each follow-up at its own endpoints, preserving earlier target losses."""
    return [(title, registered_pair(before, after)) for title, before, after in PRODUCT_PAIRS]


def hardening_summary(report):
    """AM-38's scalar can stay constant when the strict service target changes."""
    audit = report["S1"]
    metric = audit["metrics"]["AM-38"]
    runs = audit["runs_per_side"]
    sides = ("before", "after")
    hits = " → ".join(f"{runs - len(metric[s]['misses'])}/{runs}" for s in sides)
    values = " → ".join(f"{metric[s]['median']:.2f}" for s in sides)
    return (f"AM-38 target met in {hits} S1 runs. The target also requires strict system protection. "
            f"Median NoNewPrivileges coverage {values}.")


def target_losses(reports):
    """Identify individual pairs that crossed a target, even if the median improved."""
    for name, report in reports:
        for mid, pair in report["S1"]["metrics"].items():
            lost = sorted(set(pair["after"]["misses"]) - set(pair["before"]["misses"]))
            if lost:
                blocks = ", ".join(map(str, lost))
                noun = "blocks" if len(lost) > 1 else "block"
                yield f"{name} missed {mid} where the baseline passed ({noun} {blocks})."


def describe_products(programme_base=None):
    if programme_base is not None:
        for title, report in parser_reports(programme_base):
            yield f"{title}  {compare.describe(report)}"
    for title, report in product_reports():
        yield f"{title}  {compare.describe(report)}\n  {hardening_summary(report)}"


def parser_pairs(programme_base):
    return (("Immediate", ANCHOR, PARSER_CANDIDATE),
            ("Cumulative", programme_base, PARSER_CANDIDATE),
            ("Test only", PARSER_CANDIDATE, TEST_FIX))


def parser_reports(programme_base):
    """Keep the final test fixture control separate from the timed implementation."""
    files = git("diff", "--no-ext-diff", "--no-renames", "--name-only",
                PARSER_CANDIDATE, TEST_FIX, "--", "HearthAV")
    require(set(files.decode().splitlines()) == {
        "HearthAV/docs/generated/PYTHON_DEPENDENCIES.md",
        "HearthAV/docs/generated/codebase_graph.json",
        "HearthAV/tests/hearthshell/test_hearthshell_cert_chain.py",
    }, "unexpected change in test-only control")
    return [(label, registered_pair(before, after))
            for label, before, after in parser_pairs(programme_base)]


def verify_parser_followup(programme_base):
    """Regrade the follow-ups separately from the original hypothesis decisions."""
    import parser_check

    git("merge-base", "--is-ancestor", PARSER_REFERENCE, PARSER_CANDIDATE)
    git("merge-base", "--is-ancestor", PARSER_CANDIDATE, PARSER_RECEIPT)
    git("merge-base", "--is-ancestor", PARSER_RECEIPT, "HEAD")
    folder = HERE.relative_to(ROOT).as_posix()
    git("merge-base", "--is-ancestor", SUPPLEMENT, "HEAD")
    git("diff", "--quiet", "--no-ext-diff", SUPPLEMENT, "--", f"{folder}/supplementary.json")
    git("diff", "--quiet", "--no-ext-diff", PARSER_REFERENCE, "--",
        f"{folder}/parser_check.py", f"{folder}/parser_reference.json")
    raw = schema._read_regular_bytes(HERE / "parser_profile.json", 1 << 20)
    require(raw == git("show", f"{PARSER_RECEIPT}:{folder}/parser_profile.json"),
            "changed parser profile")
    receipt = schema.parse_bounded_json_text(raw.decode("utf-8"))
    timings = parser_check.regrade(receipt, PARSER_CANDIDATE)
    lines = []
    for label, report in parser_reports(programme_base):
        if report["metadata"]["sources"]["before"]["commit"] == ANCHOR:
            require(report["metadata"] == receipt["metadata"], "different parser environment")
        lines.append(f"{label}  {compare.describe(report)}")
    count = sum(r["count"] for r in receipt["fingerprints"]["before"].values())
    lines.append(f"Verified {count} parser controls and {len(parser_check.PAIRS)} "
                 f"stage pairs on {len(timings['after'])} AM-23 cases.")
    return lines

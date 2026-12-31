"""Require a source comparison for every decided card in either programme."""

from collections import defaultdict
from pathlib import Path
import json
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "history"))
import compare
from snapshots import git, objects, pin, require

PROGRAMMES = {"HearthProof v1": "hearthproof_v1",
              "Unified Threat Detection v1": "unified_threat_detection_v1"}
PUBLISHED = "86322a156a94add605d48106d0bfdd0d6335bfba"
DECIDED = {"ACCEPTED", "REJECTED"}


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
    for revision in (first, candidate + "^"):
        recorded = json.loads(git("show", f"{revision}:{path}"))
        require(recorded["git"].get(key) == base, "changed phase baseline")


def verify(snapshots):
    """Regrade shared pairs once. A recorded regression must remain visible to the reviewer."""
    grouped = defaultdict(list)
    for data in snapshots:
        check_registration(data)
        for key, cards in pairs(data).items():
            grouped[key].extend(cards)
    lines = []
    for (base, candidate), cards in grouped.items():
        folder = compare.ARCHIVE / compare.name(base, candidate)
        report = compare.verify(folder, base, candidate, registered=True)
        lines.append(f"{', '.join(cards)}  {compare.describe(report)}")
    return lines

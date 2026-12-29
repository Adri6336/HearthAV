#!/usr/bin/env python3
"""Reproduce the four local reports and check their scope, arithmetic and references."""
import json
from math import comb, isclose
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
PAPER = HERE.parent
REPO = PAPER.parents[2]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def replay(number):
    script, = HERE.glob(f"exp{number}_*.py")
    result = subprocess.run([sys.executable, "-IBS", str(script)], cwd=PAPER,
                            check=True, stdout=subprocess.PIPE, timeout=60)
    saved = (PAPER / "reports" / f"exp{number}_results.json").read_bytes()
    require(result.stdout == saved, f"E{number} differs from the audited report")
    print(f"E{number} byte-identical")
    return json.loads(saved)


def check_patterns(data):
    for row in data["runs"]:
        n = row["expected_scopes"]
        require(row["patterns"] == 6**n and row["all_actually_met"] == 3**n, "E2 sample")
        formulas = {
            "last_available": (5**n - 2**n, 3**n - 1),
            "fresh_responders": (5**n - 4**n, 3**n - 2**n),
            "complete_inventory": (1, 1),
        }
        for rule, (all_green, correct) in formulas.items():
            require(row["decisions"][rule] == {"true_green": correct, "false_green": all_green-correct},
                    f"E2 inconsistent decisions for {rule}")


def check_sampling(data):
    # Dual calculation. First mark observable affected machines, then draw the sample.
    n, m = sum(data["sizes"]), data["budget"]
    settings = {"perfect": (1, 0), "partial": (0.8, 0), "partial_shared_outage": (0.8, 0.1)}
    for scene, (q, blind) in settings.items():
        for case, counts in data["affected"].items():
            for name, allocation in data["allocations"].items():
                cells = [(n, sum(counts), m)] if allocation is None else zip(data["sizes"], counts, allocation)
                miss = 1
                for size, k, draw in cells:
                    miss *= sum(comb(k, j) * q**j * (1-q)**(k-j)
                                * (comb(size-j, draw) / comb(size, draw)) for j in range(k+1))
                value = data["p_at_least_one_signal"][scene][case][name]
                require(isclose(value, (1-blind)*(1-miss), rel_tol=0, abs_tol=5.01e-10),
                        f"E3 sampling {scene} {case} {name}")
    plan = data["independent_zero_failure_planning"]
    alpha = plan["one_sided_alpha"]
    require(isclose((1-plan["upper_at_100"])**100, alpha), "E3 probability")
    for rate, count in plan["required_n"].items():
        base = 1-float(rate)
        require(base**count <= alpha < base**(count-1), "E3 minimal sample size")


def check_delivery(data):
    seen = set()
    for row in data["runs"]:
        key = (tuple(sorted(row["rates"].items())), row["policy"], row["outage_ticks"],
               tuple(row["admission_order"]))
        require(key not in seen, "E4 repeated case")
        seen.add(key)
        require(row["peak"] <= data["capacity"], "E4 queue bound")
        for source, rate in row["rates"].items():
            expected = rate * (row["outage_ticks"] + data["connected_ticks"])
            require(expected == row["generated"][source] ==
                    row["refused"][source]+row["unique_received"][source], "E4 record balance")
        require(sum(row["unique_received"].values()) + row["retry_attempts"] <=
                data["attempts_per_tick"] * data["connected_ticks"], "E4 service budget")
    require(len(seen) == 48, "E4 scenario count")


def references():
    cards = json.loads((PAPER / "hypotheses.json").read_text())["hypotheses"]
    require([item["id"] for item in cards] == [f"H{i}" for i in range(1, 11)], "hypothesis IDs")
    for item in cards:
        require(item["status"] == "PROPOSED" and not item["vm_evidence"]
                and item["null_hypothesis"] and item["acceptance_criteria"], "hypothesis scope")
    review = (PAPER / "LITERATURE_REVIEW.md").read_text()
    for prefix, n in {"W": 8, "U": 9, "A": 9, "M": 6, "T": 9}.items():
        for i in range(1, n+1):
            label = f"| T{i} |" if prefix == "T" else f"**{prefix}{i}."
            require(review.count(label) == 1, f"reference {prefix}{i}")
    links = 0
    for document in PAPER.glob("*.md"):
        body = document.read_text()
        require(body.count(chr(96)*3) % 2 == 0, f"unclosed fence in {document}")
        for url in re.findall(r"\]\(([^)]+)\)", body):
            if url.startswith("https://"):
                continue
            path, _, anchor = url.partition("#")
            target = (PAPER / path).resolve()
            require(target.is_relative_to(REPO) and target.exists(), f"missing local link {url}")
            if anchor:
                require(re.fullmatch(r"L[0-9]+", anchor) and
                        1 <= int(anchor[1:]) <= len(target.read_text().splitlines()), f"line {url}")
            links += 1
    print(f"{links} local references checked, 32 works, 9 technical sources, 10 proposed hypotheses")


if __name__ == "__main__":
    require(replay(1)["rosters"]["mixed"]["selected_uids"] == [1000], "E1 mixed roster")
    check_patterns(replay(2))
    check_sampling(replay(3))
    check_delivery(replay(4))
    references()
    print("Offline checks passed. No VM, field or network validation.")

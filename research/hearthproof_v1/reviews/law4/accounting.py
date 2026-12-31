"""Recalculate the six archived comparisons directly from frozen blobs, without product imports."""

from collections import defaultdict
from functools import lru_cache
from statistics import median
from pathlib import Path
import gzip
import json
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from review import BASE, HEAD, HISTORY, canonical, digest, git

SIDES = ("before", "after")
PARSER = "d0c7636c46030d3334698098db47e3fb68020bca"
DRAWER = "6a20a2f4f56c438c5a2cd132c448925d7aef5df4"
S0 = {38, 41, 61, 63, 64, 66, 70}
S1 = S0 | {8, 9, 10, 13, 15, 16, 17, 18, 19, 20, 21, 22, 23,
           39, 42, 46, 51, 52, 55, 57, 58, 59, 60, 65}
ALL = {f"AM-{i:02}" for i in range(1, 73)}
CASES = ["nested_quotes_96k", "nested_parens_96k", "unicode_combining_128k", "redos_slashes_128k", "deep_braces_128k"]
STATIC_FILES = ["HearthAV/" + name for name in (
    "docs/generated/codebase_graph.json", "docs/subsystems.json", "contracts/bpf_abi.json",
    "contracts/native_ffi.json", "contracts/ipc_protocols.json", "src/audit_policy/shipping_manifest.json")]
SCOPES = ("global_72_verdict", "automated_scope_verdict")


def check(ok, message):
    if not ok:
        raise ValueError(message)


def blob(path, rev=HEAD):
    return git("show", rev + ":" + path)


@lru_cache(maxsize=None)
def census_hash(revision):
    return digest(canonical({path: digest(blob(path, revision)) for path in STATIC_FILES}))


def registered_pairs():
    pairs = defaultdict(list)
    for programme in ("hearthproof_v1", "unified_threat_detection_v1"):
        root = "research/" + programme + "/state/"
        state = json.loads(blob(root + "STATE.json"))["git"]
        for card in json.loads(blob(root + "hypotheses.json"))["hypotheses"]:
            if card["status"] in ("ACCEPTED", "REJECTED"):
                key = "baseline" if card["id"] == "H1" or card["cycle"] == "C0" else card["cycle"].lower() + "_base"
                pairs[state[key], card["commit_sha"]].append(card["id"])
    pairs[BASE, PARSER].append("Immediate")
    pairs[state["baseline"], PARSER].append("Cumulative")
    pairs[PARSER, DRAWER].append("Test only")
    names = set(git("ls-tree", "--name-only", HEAD + ":" + HISTORY + "/archive").decode().splitlines())
    check({left[:12] + "-" + right[:12] for left, right in pairs} == names, "incomplete archive")
    return pairs


def order(n):
    return [(i, side) for i in range(1, n + 1) for side in (SIDES if i % 2 else SIDES[::-1])]


def audit_one(observation, tier, num, side, source):
    bundle = observation["bundle"]
    check((observation["block"], observation["side"], observation["commit"], bundle["tier"]) ==
          (num, side, source, tier), "order")
    metrics = bundle["metrics"]
    rows = {m["id"]: m for m in metrics if m["sample_size"] > 0}
    ids = {f"AM-{i:02}" for i in (S0 if tier == "S0" else S1)}
    check(len(metrics) == 72 and {m["id"] for m in metrics} == ALL and rows.keys() == ids, "catalogue")
    check(bundle["measured_count"] == len(rows) and bundle["coverage_pct"] == round(100 * len(rows) / 72, 2),
          "coverage")
    check(not bundle["schema_errors"] and bundle["routing"] is None and bundle["meta_audit_summary"] is None,
          "selective runs")
    details = {m["id"]: digest(canonical({"id": m["id"], "payload": m["details"]})) for m in metrics}
    check(all(details[m["id"]] == m["reproducibility_hash"] for m in metrics), "detail hash")
    expected = digest(canonical({"census": census_hash(source), "tier": tier, "domains": bundle["selected_domains"],
                                 "metrics": details}))
    check(bundle["reproducibility_hash"] == expected, "bundle hash")
    failures = sorted(k for k, row in rows.items() if not row["veto_pass"])
    check(bundle["verdict_summary"]["veto_failures"] == failures, "vetoes")
    # In these records AM-66 is a measured high-uncertainty veto. External coverage is absent.
    check(rows["AM-66"]["is_veto"] and rows["AM-66"]["epistemic_u"] > .15, "AM-66")
    verdict = "FALSIFIED" if failures else "EPISTEMICALLY_INCONCLUSIVE"
    check(all(bundle[k] == verdict for k in SCOPES) and observation["exit"] == int(bool(failures)), "verdict")
    service = rows["AM-38"]
    check(not service["target_pass"] and service["details"]["cap_protect_system_strict"] == 10 and
          service["details"]["cap_nnp_yes"] == service["details"]["cap_holding_services"] == 12, "AM-38")
    if tier == "S1":
        check(rows["AM-13"]["sample_size"] == 1000 and rows["AM-51"]["sample_size"] == 300, "sample sizes")
        metric = rows["AM-23"]
        trials = metric["details"]["cases"]
        check([x["bomb"] for x in trials] == CASES and all(x["timeout"] is False for x in trials), "timed inputs")
        peak = max(x["ms"] for x in trials)
        check(peak == metric["details"]["max_ms"] and abs(peak - metric["value"]) <= .000501, "case maximum")
        check(metric["target_pass"] is (metric["value"] <= 100) and metric["veto_pass"] is (metric["value"] <= 250),
              "AM-23 thresholds")
    return rows


def recompute(measurements, mid):
    pair = {}
    both = []
    for side in SIDES:
        records = [row[mid] for row in measurements[side]]
        values = [r["value"] for r in records]
        both.append(values)
        pair[side] = {"range": [min(values), max(values)], "median": round(median(values), 7),
                      "samples": sorted({r["sample_size"] for r in records}),
                      "misses": [n for n, r in enumerate(records, 1) if not r["target_pass"]],
                      "vetoes": [n for n, r in enumerate(records, 1) if not r["veto_pass"]]}
    deltas = [round(b - a, 6) for a, b in zip(*both, strict=True)]
    pair.update(changed_pairs=sum(d != 0 for d in deltas), median_paired_delta=round(median(deltas), 7))
    return pair


def inspect(left, right):
    root = f"{HISTORY}/archive/{left[:12]}-{right[:12]}/"
    names = ("runs.json.gz", "comparison.json")
    raw, report_raw = (blob(root + name) for name in names)
    data = json.loads(gzip.decompress(raw))
    report = json.loads(report_raw)
    check(report["runs_sha256"] == digest(raw), "recording hash")
    first = git("log", "--reverse", "--format=%H", "--diff-filter=A", HEAD, "--", root + names[0]).decode().splitlines()[0]
    git("merge-base", "--is-ancestor", left, right)
    git("merge-base", "--is-ancestor", right, first)
    check((raw, report_raw) == tuple(blob(root + name, first) for name in names), "publication bytes")
    meta = data["metadata"]
    check(meta == report["metadata"] and data["rv_a_05"] == report["rv_a_05"], "metadata")
    check(meta["collector_sha256"] == digest(blob(HISTORY + "/snapshots.py")), "collector")
    sources = dict(zip(SIDES, (left, right)))
    for side, rev in sources.items():
        tree = meta["sources"][side]
        check(tree["commit"] == rev, "commit")
        claimed = {**tree["objects"], **meta["instruments"]}
        actual = git("rev-parse", *(rev + ":" + p for p in claimed)).decode().splitlines()
        check(actual == list(claimed.values()), "source IDs")
    flags = ["RV-A-05"] if data["rv_a_05"]["after"] == "FAIL" else []
    result = {"sources": sources, "first_publication": first, "runs_sha256": digest(raw),
              "report_sha256": digest(report_raw), "scanner": data["rv_a_05"]}
    all_runs = data["observations"]
    check(len(all_runs) == 14, "run count")
    for tier, runs, n in (("S0", all_runs[:2], 1), ("S1", all_runs[2:], 6)):
        info = report[tier]
        collected = {s: [] for s in SIDES}
        for row, (num, side) in zip(runs, order(n), strict=True):
            collected[side].append(audit_one(row, tier, num, side, sources[side]))
            bundle = row["bundle"]
            check(all(bundle[v] == info["verdicts"][side][v][num - 1] for v in SCOPES), "scope summary")
            check(bundle["architecture_health"]["tcb"]["privileged_kernel_total_loc"] == info["privileged_loc"][side],
                  "privileged LOC")
        mids = collected["before"][0].keys()
        check(info["runs_per_side"] == n and info["unmeasured"] == sorted(ALL - mids), "missing metrics")
        summary = {k: recompute(collected, k) for k in sorted(mids)}
        check(summary == info["metrics"], "metric accounting")
        for key, pair in summary.items():
            if pair["after"]["vetoes"]:
                flags.append(f"{tier} {key} veto")
            if set(pair["after"]["misses"]) - set(pair["before"]["misses"]):
                flags.append(f"{tier} {key} lost target")
        result[tier] = {"measured": len(mids), "changed": [k for k, p in summary.items() if p["changed_pairs"]],
                        "misses": {s: {k: p[s]["misses"] for k, p in summary.items() if p[s]["misses"]} for s in SIDES}}
        if tier == "S1":
            result[tier]["AM-23"] = summary["AM-23"]
            result[tier]["AM-51_median"] = {s: summary["AM-51"][s]["median"] for s in SIDES}
            result[tier]["case_median_ms"] = {s: [median(x["AM-23"]["details"]["cases"][i]["ms"] for x in collected[s])
                                                   for i in range(5)] for s in SIDES}
    check(report["review"] == flags, "review flags")
    result["flags"] = flags
    return result


def diagnostics():
    inputs = {f: blob(HISTORY + "/" + f + ".json")
              for f in ("parser_profile", "parser_reference", "short_commands", "supplementary")}
    out = {"sha256": {f: digest(buf) for f, buf in inputs.items()}}
    profile = json.loads(inputs["parser_profile"])
    check(profile["diagnostic_sha256"] == digest(blob(HISTORY + "/parser_check.py")), "profile tool")
    check(profile["fingerprints"]["before"] == profile["fingerprints"]["after"] ==
          json.loads(inputs["parser_reference"]), "profile fingerprints")
    for x, expected in zip(profile["profiles"], order(12), strict=True):
        check((x["block"], x["side"]) == expected and set(x["nanoseconds"]) == set(CASES), "timing order")
    out["stage_median_ms"] = {
        side: {case: {stage: round(median(r["nanoseconds"][case][stage] for r in profile["profiles"]
                                          if r["side"] == side) / 1e6, 3) for stage in ("gate", "parse", "display")}
               for case in CASES} for side in SIDES}
    commands = json.loads(inputs["short_commands"])
    check(commands["repeats"] * len(commands["commands"]) == 4000 and
          commands["sources"] == dict(zip(SIDES, (BASE, PARSER))), "short workload")
    hashes = set()
    for label, records in commands["observations"].items():
        by_side = defaultdict(list)
        for row, expected in zip(records, order(6), strict=True):
            check((row["pair"], row["side"]) == expected and row["calls"] == 4000, "short order")
            by_side[row["side"]].append(row["elapsed_ns"] / 4e6)
            hashes.add(row["sha256"])
        deltas = [b - a for a, b in zip(by_side["before"], by_side["after"])]
        out[label] = {"median_us": {s: median(by_side[s]) for s in SIDES}, "paired_delta_us": median(deltas),
                      "slower": sum(x > 0 for x in deltas)}
    check(len(hashes) == 1, "short warmup mismatch")
    out["short_digest"] = hashes.pop()
    extra = json.loads(inputs["supplementary"])
    out["supplementary"] = {}
    for s in SIDES:
        blocks = extra["documentation"]["observations"][s]["warm_checks"]
        medians = [median(r["times_ms"]) for r in blocks]
        check(medians == [r["median_ms"] for r in blocks] and
              [m <= 500 for m in medians] == [r["pass"] for r in blocks], "cache medians")
        groups = extra["gate"]["observations"][s]["groups"]
        out["supplementary"][s] = {"cache_median_ms": median(medians), "cache_passes": sum(m <= 500 for m in medians),
                                  "gate_median_ms": {name: median(v for g in groups for r in g if r["case"] == name
                                                                  for v in r["ms"]) for name in
                                                     ["operators", "path", "mixed_script", "spaces"]}}
    return out


def main():
    check(git("rev-parse", HEAD + ":HearthAV/src") == git("rev-parse", PARSER + ":HearthAV/src"), "runtime changed")
    results = {", ".join(cards): inspect(*revs) for revs, cards in registered_pairs().items()}
    return {"base": BASE, "candidate": HEAD, "pairs": results, "diagnostics": diagnostics()}


if __name__ == "__main__":
    print(json.dumps(main(), sort_keys=True, indent=2))

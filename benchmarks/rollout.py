#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Check opt-in aggregate evidence offline. No collection or deployment actions."""
import argparse
import json
import math
import sys

MAX_BYTES = 32768
COHORTS = ("internal", "1%", "5%", "25%", "all")
STOPS = ("lost_recovery_routes", "unauthorized_probe_accesses", "material_reporting_regressions",
         "signed_update_failures", "irreversible_mistakes", "lockouts", "data_loss",
         "required_decision_failures", "unexplained_gaps", "false_healthy_states",
         "unreported_event_losses")
EVIDENCE = ("matched_baseline_and_run_metadata", "offline_upgrade_and_recovery",
            "all_accounts_before_login_and_after_transitions", "home_and_network_variants",
            "packet_and_alert_counts_reconciled", "independently_labeled_holdouts",
            "outcomes_and_recovery_by_class", "physical_resource_measurements",
            "bounded_queues_retry_and_visible_degradation", "user_failures_reviewed")
CYCLES = ("boot", "crash", "suspend", "rollback")
PILOT = ("days", "device_days", "missing_device_days", "devices", "households",
         "mistaken_automatic_containments", "household_upper_95_per_million")
STUDY = ("participants", "screen_reader_participants", "unaided_both")
PLATFORM = ("supported_combinations", "tested_combinations", "whole_system_cpu_basis_points")
SECTIONS = {"stops": STOPS, "evidence": EVIDENCE, "minimum_cycles": CYCLES,
            "platform": PLATFORM, "pilot": PILOT, "user_study": STUDY}


def template():
    return {"opt_in_only": None, "target": None, "reviewed_cohorts": [],
            **{group: dict.fromkeys(fields) for group, fields in SECTIONS.items()}}


def upper_95(count, exposure):
    """One-sided Poisson upper limit per 1,000 device-days. Assumes independent events."""
    if type(count) is not int or not 0 <= count <= 1_000_000 or type(exposure) is not int or exposure <= 0:
        raise ValueError()
    if not count:
        return -math.log(0.05) * 1000 / exposure
    # Invert P(X <= count | mean) = 0.05. Scale by P(X = count) and
    # recurse downwards to keep every term <= 1 even for large counts.
    lo, hi = count, 2*count + 10
    log_factorial = math.lgamma(count+1)
    for _ in range(60):
        mean = (lo+hi)/2
        total = term = 1.0
        for i in range(count, 0, -1):
            term *= i/mean
            total += term
            if term < 1e-16:
                break
        if count*math.log(mean) - mean - log_factorial + math.log(total) > math.log(0.05):
            lo = mean
        else:
            hi = mean
    return hi * 1000 / exposure


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError()
    return result


def parse(raw):
    if not 0 < len(raw) <= MAX_BYTES:
        raise ValueError()
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)


def evaluate(record):
    """Return only known reason codes and aggregate counts, never arbitrary input text."""
    if not isinstance(record, dict) or record.get("opt_in_only") is not True:
        return {"decision": "hold", "reasons": ["opt_in_unconfirmed"]}
    # Missing or malformed evidence elsewhere must not downgrade a known stop.
    stops = record.get("stops")
    halt = [name for name in STOPS if isinstance(stops, dict)
            and type(stops.get(name)) is int and stops[name] > 0]
    try:
        result = _assess(record)
    except ValueError:
        result = {"decision": "hold", "reasons": ["invalid_aggregate_input"]}
    if halt:
        result.update(decision="halt", stops=halt)
    return result


def _assess(record):
    if record.keys() - template().keys():
        raise ValueError()
    target = record.get("target")
    reviewed = record.get("reviewed_cohorts", [])
    if (target not in COHORTS[1:] or type(reviewed) is not list or
            any(stage not in COHORTS for stage in reviewed)):
        raise ValueError()
    missing = []
    groups = {}
    for group, names in SECTIONS.items():
        data = record.get(group, {})
        if not isinstance(data, dict) or data.keys() - set(names):
            raise ValueError()
        groups[group] = {}
        for name in names:
            value = data.get(name)
            if value is None:
                if name != "household_upper_95_per_million" or target == "all":
                    missing.append(group+"."+name)
            elif group == "evidence":
                if type(value) is not bool:
                    raise ValueError()
            elif type(value) is not int or not 0 <= value <= 10**12:
                raise ValueError()
            groups[group][name] = value

    reasons = []
    if reviewed != list(COHORTS[:COHORTS.index(target)]):
        reasons.append("cohort_review_sequence")
    result = {"decision": "hold", "reasons": reasons, "target": target, "missing": missing}
    if missing:
        reasons.append("missing_evidence")
        return result

    for name, reviewed_ok in groups["evidence"].items():
        if not reviewed_ok:
            reasons.append(name)
    for name, minimum in groups["minimum_cycles"].items():
        if minimum < 100:
            reasons.append("minimum_cycles."+name)
    platform = groups["platform"]
    if not platform["supported_combinations"] or platform["tested_combinations"] != platform["supported_combinations"]:
        reasons.append("platform_coverage")
    if platform["whole_system_cpu_basis_points"] > 170:
        reasons.append("whole_system_cpu")

    study = groups["user_study"]
    if not (0 < study["screen_reader_participants"] <= study["participants"]
            and 95 * study["participants"] <= 100 * study["unaided_both"] <= 100 * study["participants"]):
        reasons.append("unaided_recovery_and_reversal")

    pilot = groups["pilot"]
    exposure = pilot["device_days"]
    errors = pilot["mistaken_automatic_containments"]
    adjusted = pilot["household_upper_95_per_million"]
    result.update(pilot_days=pilot["days"], device_days=exposure, missing_device_days=pilot["missing_device_days"],
                  devices=pilot["devices"], households=pilot["households"], mistaken_automatic_containments=errors,
                  household_upper_95_per_million=adjusted)
    if pilot["missing_device_days"]:
        reasons.append("missing_device_days")
    if not (0 < pilot["households"] <= pilot["devices"] <= exposure <= pilot["days"] * pilot["devices"]):
        reasons.append("inconsistent_exposure")
    elif errors > 1_000_000:
        reasons.append("outside_count_limit")
    else:
        upper = upper_95(errors, exposure)
        result["independent_poisson_upper_95_per_1000"] = upper
        if target == "all":
            if pilot["days"] < 30:
                reasons.append("pilot_under_30_days")
            if exposure < 10000:
                reasons.append("under_10000_device_days")
            if upper >= 1 or math.isclose(upper, 1, rel_tol=1e-11):
                reasons.append("independent_upper_limit")
            if adjusted >= 1000 or adjusted * exposure < 1_000_000 * errors or adjusted == 0:
                reasons.append("household_upper_limit")
    if not reasons:
        result["decision"] = "review"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--template", action="store_true", help="emit a blank aggregate evidence form")
    if parser.parse_args().template:
        print(json.dumps(template(), indent=2))
        return 0
    try:
        result = evaluate(parse(sys.stdin.buffer.read(MAX_BYTES+1)))
    except (ValueError, OSError, RecursionError):
        result = {"decision": "hold", "reasons": ["invalid_aggregate_input"]}
    print(json.dumps(result, sort_keys=True, allow_nan=False))
    return {"halt": 3, "hold": 2, "review": 0}[result["decision"]]


if __name__ == "__main__":
    sys.exit(main())

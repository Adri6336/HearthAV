"""Black-box paired clipboard checks. All sample strings stay in process memory."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
PIN = "e70a0447f8711fb21c94f54da5e68d574460a9f95bac846c16eda0433e50708c"
SCOPE = "HearthAV/src/hearthshell"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def inputs():
    raw = (HERE / "sample.json").read_bytes()
    require(digest(raw) == PIN, "fixture or expectation changed")
    plan = json.loads(raw)
    rows = {f"{name}/{i}": ("\n".join([pattern] * n), labels[i] == "Y")
            for name, labels, *sides in plan["pairs"] for i, (pattern, n) in enumerate(sides)}
    require(len(rows) == len({text for text, _ in rows.values()}) == 36, "duplicate or missing record")
    return plan, rows


def worker(reverse):
    import_root = Path.cwd() / SCOPE
    sys.path.insert(0, str(import_root))
    import hearthshell_gate as api
    require(Path(api.__file__).resolve().parent == import_root, "unexpected gate source")
    _, rows = inputs()
    records = {}
    for key in (reversed(rows) if reverse else rows):
        value = rows[key][0]
        records[key] = {
            "verdict": api.classify_clipboard_text(value).to_dict(),
            "view": api.normalize_broken_paste(value),
            "selection": api.extract_cli_segments(value),
            "boolean": api.looks_like_bash(value),
        }
    print(encode(records).decode())


def collect(revision):
    raw = subprocess.check_output(["git", "--no-replace-objects", "archive", revision, "--", SCOPE], timeout=30)
    with tempfile.TemporaryDirectory(prefix="law5-clipboard-") as tmp:
        with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
            for member in archive:
                path = Path(member.name)
                require(not path.is_absolute() and ".." not in path.parts, "unsafe archive path")
                if not member.isfile() or path.suffix != ".py":
                    continue
                target = Path(tmp) / path
                target.parent.mkdir(exist_ok=True, parents=True)
                target.write_bytes(archive.extractfile(member).read())
        out = [subprocess.check_output([sys.executable, "-IBS", str(Path(__file__).resolve()), order],
                                       cwd=tmp, timeout=30) for order in ("forward", "reverse")]
    require(out[0] == out[1], "output depends on sample order")
    return json.loads(out[0])


def summarize(plan, inputs_by_id, observed):
    require(observed.keys() == inputs_by_id.keys(), "incomplete sample")
    flags, skipped, ordered, unequal = {}, [], [], []
    for case, (text, expected) in inputs_by_id.items():
        row = observed[case]
        decision = row["verdict"]
        flags[case] = decision["is_cli"]
        if flags[case] != expected or row["boolean"] != expected:
            skipped.append(dict(case=case, expected=expected, gate=flags[case], boolean=row["boolean"],
                                reasons=decision["reasons"], vetoes=decision["vetoes"]))
        if case.split("/")[0] in plan["ordered_extraction"]:
            original = "\n".join(line.removeprefix("$ ") for line in text.splitlines())
            if decision["extracted_cli"] != original or row["selection"] != [original, True]:
                ordered.append(case)
    for pair in plan["equal_normalized"]:
        if observed[f"{pair}/0"]["view"][0] != observed[f"{pair}/1"]["view"][0]:
            unequal.append(pair)
    return dict(cli=sum(flags.values()), non_cli=len(flags) - sum(flags.values()),
                flag_disagreements=skipped, extraction_disagreements=ordered,
                normalization_disagreements=unequal, all_outputs_sha256=digest(encode(observed)),
                stages={field: digest(encode({k: value[field] for k, value in observed.items()}))
                        for field in ("verdict", "view", "selection", "boolean")})


def main():
    require(sys.argv[1:] in ([], ["--verify"]), "use --verify for receipt comparison")
    plan, rows = inputs()
    a, b = [collect(plan[key]) for key in ("before", "after")]
    diffs = {key: [field for field in a[key] if a[key][field] != b[key][field]] for key in rows if a[key] != b[key]}
    report = dict(before=plan["before"], after=plan["after"], pairs=len(plan["pairs"]), inputs=len(rows),
                  plan_sha256=PIN, replay_sha256=digest(Path(__file__).read_bytes()),
                  expanded_inputs_sha256=digest(encode(rows)), differences=diffs,
                  forward_matches_reverse=True,
                  results={side: summarize(plan, rows, obs) for side, obs in (("before", a), ("after", b))})
    if sys.argv[1:]:
        require(report == json.loads((HERE / "results.json").read_bytes()), "receipt changed")
        print("Reproduced the clipboard observations")
    else:
        print(json.dumps(report, indent=2, sort_keys=True))
    return int(bool(diffs or any(v for result in report["results"].values()
                                  for k, v in result.items() if k.endswith("_disagreements"))))


if __name__ == "__main__":
    if sys.argv[1:] in (["forward"], ["reverse"]):
        worker(sys.argv[1] == "reverse")
    else:
        sys.exit(main())

"""Read-only paired HearthShell quote review. Fixture text is only parsed as data."""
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
PIN = "d4fb9ef4a2a6b0c164d0f0c93cb4ab05432692cdf654270bb135ab2f276a3e7c"
FOLDER = "HearthAV/src/hearthshell"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def fixtures():
    content = (HERE / "inputs.json").read_bytes()
    require(sha(content) == PIN, "input label drift")
    return json.loads(content)


def source(row):
    _, first, arg, _, _, comment = row
    return first + " " + arg + (" " + comment if comment else "")


def part(label):
    kind, text = label[:1], label[1:]
    if kind == "D":
        return dict(type="DoubleQuotedPart", parts=[dict(type="LiteralPart", text=text)])
    return dict(type={"L": "LiteralPart", "S": "SingleQuotedPart"}[kind], text=text)


def expected(row):
    _, first, arg, labels, open_quote, comment = row
    words = [dict(type="Word", raw=first, parts=[part("L" + first)]),
             dict(type="Word", raw=arg, parts=list(map(part, labels)))]
    command = dict(type="SimpleCommand", assignments=[], words=words, redirections=[], heredocs=[])
    comments = []
    if comment:
        prefix = first + " " + arg + " "
        comments.append(dict(type="Comment", text=comment, line=prefix.count("\n") + 1, offset=len(prefix)))
    return dict(type="Script", statements=[command], comments=comments,
                parse_anomalies=["UNCLOSED_SINGLE_QUOTE"] if open_quote else [], budget_exceeded=False)


def worker(reverse):
    folder = Path.cwd() / FOLDER
    sys.path.insert(0, str(folder))
    import hearthshell_parser
    require(Path(hearthshell_parser.__file__).resolve().parent == folder, "wrong parser")
    cases = fixtures()["cases"]
    outputs = {}
    for row in reversed(cases) if reverse else cases:
        value = source(row)
        outputs[row[0]] = hearthshell_parser.parse_bash(value.encode() if reverse else value).to_dict()
    print(canonical(outputs).decode())


def observe(revision):
    raw = subprocess.check_output(["git", "--no-replace-objects", "archive", revision, "--", FOLDER], timeout=30)
    with tempfile.TemporaryDirectory(prefix="review-quotes-") as tmp:
        with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
            for item in archive:
                path = Path(item.name)
                require(not path.is_absolute() and ".." not in path.parts, "invalid archive path")
                if item.isfile() and path.suffix == ".py":
                    dest = Path(tmp) / path
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(archive.extractfile(item).read())
        return {mode: json.loads(subprocess.check_output(
                    [sys.executable, "-IBS", str(Path(__file__).resolve()), mode], cwd=tmp, timeout=30))
                for mode in ("text", "bytes-reversed")}


def grade():
    plan = fixtures()
    rows = plan["cases"]
    labels = {row[0]: expected(row) for row in rows}
    require(len(labels) == len({source(row) for row in rows}) == len(rows), "duplicate case")
    outcomes = {side: observe(plan[side]) for side in ("before", "after")}
    summaries, differences, errors = {}, {}, {}
    for side, modes in outcomes.items():
        summaries[side] = {}
        for mode, output in modes.items():
            require(output.keys() == labels.keys(), "missing case")
            summaries[side][mode] = sha(canonical(output))
            for key, value in output.items():
                if value != labels[key]:
                    errors[f"{side}/{mode}/{key}"] = dict(expected=labels[key], observed=value)
                if value != outcomes["before"]["text"][key]:
                    differences[f"{side}/{mode}/{key}"] = value
    report = dict(before=plan["before"], after=plan["after"], sample_sha256=PIN,
                  replay_sha256=sha(Path(__file__).read_bytes()), expected_sha256=sha(canonical(labels)),
                  output_sha256=summaries, cases=len(rows), unclosed=sum(row[4] for row in rows),
                  comment_cases=sum(bool(row[5]) for row in rows), label_errors=errors, differences=differences)
    if sys.argv[1:] == ["--verify"]:
        require(report == json.loads((HERE / "results.json").read_bytes()), "receipt changed")
        print("Reproduced the quote review")
    else:
        require(len(sys.argv) == 1, "use --verify to compare the receipt")
        print(json.dumps(report, indent=2, sort_keys=True))
    return int(bool(errors or differences))


if __name__ == "__main__":
    if sys.argv[1:] in (["text"], ["bytes-reversed"]):
        worker(sys.argv[1] == "bytes-reversed")
    else:
        sys.exit(grade())

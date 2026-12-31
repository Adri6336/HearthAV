"""Replay the frozen permission and Activity checks from the repository root."""
from __future__ import annotations

from collections import Counter
import hashlib
import io
import itertools
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from paired_matrix import INPUTS, TREES, verify

SOURCES = ("HearthAV/src", "HearthAV/native/shield", "HearthAV/confinement/exec-gate")
FIELDS = ["horizontal_scroll_px", "buttons_outside_view", "action_rows", "tab_order_ok",
          "search_hint_width_excess_px"]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def export(root):
    data = (HERE / "paired_controls.json").read_bytes()
    require(hashlib.sha256(data).hexdigest() == INPUTS, "changed manifest")
    plan = json.loads(data)
    for key in TREES:
        revision = plan[key]
        archived = subprocess.check_output(
            ["git", "--no-replace-objects", "archive", revision, "--", *SOURCES], timeout=90)
        with tarfile.open(fileobj=io.BytesIO(archived)) as bundle:
            for member in bundle:
                path = Path(member.name)
                require(not path.is_absolute() and ".." not in path.parts, "unexpected path")
                if member.isfile() and path.suffix in (".py", ".c", ".h", ".json"):
                    target = root / revision / path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with target.open("xb") as file:
                        file.write(bundle.extractfile(member).read())


def native(root, build, plan):
    results = {}
    for side, direct in itertools.product(TREES, (False, True)):
        new = side == "candidate"
        label = "direct" if direct else "input"
        pairs = plan[f"{label}_pairs"]
        target = build / f"{side}-{label}"
        compiler = ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-ffunction-sections",
                    "-fdata-sections", "-Wl,--gc-sections", "-I", str(root / plan[side]),
                    f"-DNEW={int(new)}", f"-DDIRECT={int(direct)}", str(HERE / "paired_events.c"),
                    "-o", str(target)]
        subprocess.run(compiler, check=True, timeout=90, env=dict(os.environ, TMPDIR=str(build)))
        symbols = subprocess.check_output(["nm", "-Du", str(target)], timeout=15)
        require(not re.search(rb"\b(fanotify_init|fanotify_mark|socket|connect|poll|readlinkat|statx|syscall)\b",
                              symbols), "unexpected system call linked")
        batches = {}
        for i, mount in enumerate(plan["mount_ids"]):
            items = list(itertools.chain.from_iterable(pairs))
            expected = "AD" * len(pairs)
            if i == 1:
                items.reverse()
                expected = expected[::-1]
            elif i == 2:
                items = items[::2] + items[1::2]
                expected = expected[::2] + expected[1::2]
            raw = subprocess.check_output([str(target), str(mount), *items], timeout=15)
            out = raw.decode().splitlines()
            want = ["10" if direct else expected, expected if direct or new else "classifier-only"]
            if new:
                want.append("1" + "0" * (len(plan["manager_controls"]) - 1))
            require(out == want, f"unexpected {side} {label} replies for {mount}: {out}")
            batches[str(mount)] = out
        results[f"{side}/{label}"] = batches
    return results


def activity(root, work):
    env = dict(PATH=os.environ["PATH"], HOME=str(work), TMPDIR=str(work), XDG_RUNTIME_DIR=str(work),
               LC_ALL="C.UTF-8", LANG="C.UTF-8", NO_AT_BRIDGE="1", TZ="UTC")
    process = subprocess.run(
        ["xvfb-run", "-a", "-e", "/dev/stderr", "-s", "-screen 0 3000x1800x24 -dpi 96 -nolisten tcp -extension GLX",
         sys.executable, "-IB", str(HERE / "paired_matrix.py")], cwd=root, env=env, stdout=subprocess.PIPE, timeout=2000)
    lines = []
    for line in process.stdout.splitlines():
        if line.startswith(b"{"):
            lines.append(line)
        else:
            print(line.decode(errors="replace"), file=sys.stderr)
    process.check_returncode()
    require(len(lines) == 1, "expected one matrix receipt")
    return json.loads(lines[0])


def score(root, work, observations):
    plan = verify(root)
    native_results = native(root, work, plan)
    summaries = {side: Counter() for side in TREES}
    states = itertools.product(plan["skins"], plan["width_height"], plan["enabled"])
    keys = {f"{skin}/{size[0]}/{state}" for skin, size, state in states}
    scales = itertools.product(TREES, plan["pixel_scales"], plan["dpi_percent"])
    groups = {f"{side}/{scale}/{percent}" for side, scale, percent in scales}
    require(observations.keys() == groups, "missing scale group")
    issues = []
    for name, run in sorted(observations.items()):
        side, pixel, pct = name.split("/")
        require(run["scale"] == int(pixel) and abs(run["dpi"] - int(pct) * .96) < 1, "scale")
        rows = run["observations"]
        require(rows.keys() == keys, "missing width, theme or state")
        summary = summaries[side]
        for key, (overflow, outside, lines, tab, hint) in sorted(rows.items()):
            require(lines in (1, 2), "unexpected row count")
            summary.update(views=1, horizontal_scroll=int(overflow > 0), actions_beyond_view=int(outside > 0),
                           wrapped=int(lines == 2), tab_order=tab, hint_excess=int(hint > 0))
            if not tab or (side == "candidate" and (overflow or outside or hint)):
                issues.append(f"{name}/{key}")
    code = ["paired_activity.py", "paired_matrix.py", "paired_review.py", "paired_events.c", "paired_controls.json"]
    return dict(base=plan["base"], candidate=plan["candidate"], source_sha256=TREES,
                controls_sha256={p: hashlib.sha256((HERE / p).read_bytes()).hexdigest() for p in code},
                native=native_results, fields=FIELDS, summary=summaries, issues=issues, activity=observations)


def main():
    require(sys.argv[1:] in ([], ["--verify"]), "use --verify for exact receipt comparison")
    with tempfile.TemporaryDirectory(prefix="paired-gates-") as scratch:
        root = Path(scratch)
        export(root)
        work = root / "private"
        work.mkdir(mode=0o700)
        report = score(root, work, activity(root, work))
    if sys.argv[1:]:
        require(report == json.loads((HERE / "paired_results.json").read_bytes()), "receipt differs")
        print("Reproduced the paired event and layout measurements")
    else:
        print(json.dumps(report, sort_keys=True, indent=2))
    return int(bool(report["issues"]))


if __name__ == "__main__":
    sys.exit(main())

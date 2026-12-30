"""Separate the committed C1 source set from the follow-up RV-A-05 replay."""

import json
from pathlib import Path
import re
import subprocess

import sources
from wire import digest

FREEZE = "57e61fd8318c7ac8e0d8ac4ed7160233bb87a692"
ARCHIVE = "6805247c06e4234668459bbc14e639f5f653502a"
FIXED = "955ad162f5eac03f29737307c6077e6f0919646e"
CHANGES = {"HearthAV/src/scanning/hearthprobe_acg.py", "HearthAV/src/scanning/hearthprobe_acg_rules.py"}


def git(*args):
    return subprocess.check_output(["git", *args], cwd=sources.ROOT, timeout=30)


def original():
    """Require the exact run manifest and recompute hashes from the measured Git objects."""
    path = sources.relative(sources.HERE / "evidence/manifest.json")
    git("merge-base", "--is-ancestor", ARCHIVE, "HEAD")
    pin = json.loads(git("show", f"{ARCHIVE}:{path}"))
    live = {
        "harness": sources._verify(sources.HARNESS, FREEZE),
        "adapters": sources._verify((*sources.CANDIDATES, sources.HERE / "PROTOCOL.md"), sources.CANDIDATE),
    }
    paths = tuple(map(sources.relative, (*sources.PRODUCTION, *sources.LAB_FILES)))
    production = {name: digest(git("show", f"{sources.BASELINE}:{name}")) for name in paths}
    if (pin["head"] != FREEZE or pin["baseline"] != sources.BASELINE or pin["production"] != production
            or pin["pack_roots"] != list(map(sources.relative, sources.PACK))
            or any(pin[name] != value for name, value in live.items())):
        raise ValueError("Archived inputs do not match the registered source set")
    return pin


def fixed(head):
    """Permit only the two measured scanner file changes and the separate replay driver."""
    if not isinstance(head, str) or not re.fullmatch("[a-f0-9]{40}", head):
        raise ValueError("Expected a full Git revision")
    git("merge-base", "--is-ancestor", FIXED, head)
    git("merge-base", "--is-ancestor", head, "HEAD")
    pin = original()
    paths = (*sources.PRODUCTION, *sources.LAB_FILES)
    actual = sources._verify(paths, FIXED)
    if {key for key in actual if actual[key] != pin["production"][key]} != CHANGES:
        raise ValueError("Unexpected scanner comparison source set")
    controller = (Path(__file__).resolve(), sources.HERE / "postfix.py", sources.HERE / "seal.py",
                  sources.HERE / "report.py")
    inputs = (*paths, *sources.HARNESS, *sources.CANDIDATES, sources.HERE / "PROTOCOL.md", *controller)
    sources._verify(inputs, head)
    return pin | {"head": head, "baseline": FIXED, "production": actual}

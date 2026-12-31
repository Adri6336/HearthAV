"""Export reviewed Git revisions and run the same offline probes in disposable homes."""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
GIT = ("git", "--no-replace-objects")
ANCHOR = "b68164fa9272130dcae3da68a985ad665012b973"
AUDIT = "HearthAV/tools/hearthaudit.py"
GUARD = "HearthAV/tests/setup/test_v2_reverify_py.py"
BUILD = ("HearthAV/packaging/build-hearthshell.sh", "HearthAV/packaging/build-immune.sh")
HELPERS = ("libhi_core.so", "libhs_lex_core.so", "libhs_confinement.so", "libhs_atlas.so",
           "hs_sandbox_launcher", "hs_atlas.bin")
INSTRUMENTS = (AUDIT, "HearthAV/tools/audit_lab", GUARD, "HearthAV/tests/_paths.py",
               *BUILD, "HearthAV/tools/build_hs_atlas.py", "HearthAV/tools/atlas_catalog")
PRODUCT = ("HearthAV", "HearthAV/src", "HearthAV/native", "HearthAV/core",
           "HearthAV/docs/generated/codebase_graph.json",
           "HearthAV/src/audit_policy/shipping_manifest.json")
SIDES = ("before", "after")
ORDER = (SIDES, SIDES[::-1]) * 3
METHOD = {"mc_trials": 1000, "tail_samples": 300, "order": [list(p) for p in ORDER],
          "scanner": "TestRVA05ProseDocExecSyntaxGuard", "protocol": "paired-hearthaudit-v1"}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def git(*args):
    return subprocess.check_output([*GIT, *args], cwd=ROOT, timeout=60)


def pin(revision):
    require(isinstance(revision, str) and re.fullmatch("[0-9a-f]{40}", revision),
            "use a full local commit ID")
    require(git("cat-file", "-t", revision) == b"commit\n", "expected a Git commit")
    return revision


def objects(revision, paths):
    ids = git("rev-parse", *(f"{revision}:{name}" for name in paths)).decode().splitlines()
    return dict(zip(paths, ids, strict=True))


def identify(before, after):
    """Do not use a moving branch name or silently measure a different test suite."""
    require(pin(before) != pin(after), "select two distinct commits")
    git("merge-base", "--is-ancestor", before, after)
    git("merge-base", "--is-ancestor", after, "HEAD")
    expected = objects(ANCHOR, INSTRUMENTS)
    sources = {}
    for side, rev in zip(SIDES, (before, after)):
        require(objects(rev, INSTRUMENTS) == expected, f"{side} instruments changed")
        sources[side] = {"commit": rev, "objects": objects(rev, PRODUCT)}
    return {"sources": sources, "instruments": expected, "method": METHOD,
            "collector_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}


def export(revision, dest):
    """Read exact blobs, independent of ignored files, checkout filters and archive attributes."""
    records = []
    for entry in git("ls-tree", "-r", "-z", pin(revision), "--", "HearthAV", "LICENSE").split(b"\0"):
        if not entry:
            continue
        meta, name = entry.split(b"\t", 1)
        mode, kind, oid = meta.split()
        path = Path(os.fsdecode(name))
        require(kind == b"blob" and not path.is_absolute() and ".." not in path.parts
                and (path.parts[0] == "HearthAV" or path == Path("LICENSE")), "invalid tree entry")
        records.append((path, mode, oid))

    dest.mkdir(mode=0o700)
    # Supply the whole request on disk so neither pipe can block the other.
    with tempfile.TemporaryFile() as requests, tempfile.TemporaryFile() as blobs:
        requests.writelines(oid + b"\n" for _, _, oid in records)
        requests.seek(0)
        subprocess.run([*GIT, "cat-file", "--batch"], cwd=ROOT, stdin=requests, stdout=blobs,
                       timeout=90, check=True)
        blobs.seek(0)
        for path, mode, oid in records:
            digest, kind, size = blobs.readline().split()
            require((digest, kind) == (oid, b"blob") and int(size) <= 64 << 20, "bad Git object")
            raw = blobs.read(int(size))
            require(len(raw) == int(size) and blobs.read(1) == b"\n", "incomplete source export")
            file = dest / path
            file.parent.mkdir(parents=True, exist_ok=True)
            if mode == b"120000" and path == Path("HearthAV/LICENSE") and raw == b"../LICENSE":
                file.symlink_to("../LICENSE")
                continue
            require(mode in (b"100644", b"100755"), "unexpected link or special file")
            with file.open("xb") as stream:
                stream.write(raw)
            file.chmod(int(mode, 8) & 0o777)
        require(not blobs.read(1), "unexpected trailing Git data")


def invoke(root, *args, timeout=90):
    """Give every worker fresh state, a bounded lifetime and no inherited application settings."""
    with tempfile.TemporaryDirectory(prefix="paired-home-") as home:
        env = {"HOME": home, "TMPDIR": home, "XDG_CACHE_HOME": home + "/cache",
               "XDG_CONFIG_HOME": home + "/config", "XDG_DATA_HOME": home + "/data",
               "PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", "TZ": "UTC"}
        return subprocess.run(args, cwd=root, env=env, stdin=subprocess.DEVNULL, timeout=timeout,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def build(root):
    # The build scripts return success without compiling on unsupported platforms.
    for name in HELPERS:
        file = root / "HearthAV/prebuilt" / name
        file.unlink()
    for script in BUILD:
        invoke(root, "/bin/sh", script).check_returncode()
    return {name: hashlib.sha256((root / "HearthAV/prebuilt" / name).read_bytes()).hexdigest()
            for name in HELPERS}


@contextmanager
def pair(before, after):
    require(os.geteuid() != 0, "run as an ordinary user")
    metadata = identify(before, after)
    with tempfile.TemporaryDirectory(prefix="paired-hearthav-") as temp:
        roots = {side: Path(temp) / side for side in SIDES}
        for side, path in roots.items():
            export(metadata["sources"][side]["commit"], path)
        native = build(roots["before"])
        require(build(roots["after"]) == native, "different native helpers require separate review")
        metadata["native_sha256"] = native
        metadata["host"] = {"system": platform.system(), "kernel": platform.release(),
                            "machine": platform.machine(), "python": platform.python_version(),
                            "compiler": subprocess.check_output(["/usr/bin/cc", "--version"],
                                                                timeout=10).decode().splitlines()[0]}
        yield metadata, roots


def scanner(root):
    """An assertion failure is evidence. A missing, skipped or broken test is not."""
    result = invoke(root, sys.executable, "-IB", GUARD, METHOD["scanner"], "-v")
    output = result.stderr.decode("utf-8", "replace")
    require("Ran 1 test in " in output and "test_runnable_scripts_with_prose_and_man_extensions_detected"
            in output, "scanner control missing")
    if result.returncode == 0 and output.rstrip().endswith("\nOK"):
        return "PASS"
    require(result.returncode == 1 and re.search(r"FAILED \(failures=[1-9]\d*\)\s*\Z", output)
            and "AssertionError" in output, "scanner control infrastructure failure")
    return "FAIL"


def audit(root, tier):
    result = invoke(root, sys.executable, "-IB", AUDIT, "run", "--tier", tier, "--json",
                    "--mc-trials", str(METHOD["mc_trials"]), "--tail-samples", str(METHOD["tail_samples"]))
    require(result.returncode in (0, 1) and result.stdout, f"no {tier} result")
    return {"exit": result.returncode, "bundle": json.loads(result.stdout)}


def measure(before, after):
    with pair(before, after) as (metadata, roots):
        controls = {s: scanner(r) for s, r in roots.items()}
        rows = []
        for tier, schedule in (("S0", (SIDES,)), ("S1", ORDER)):
            for block, sides in enumerate(schedule, 1):
                for side in sides:
                    rev = metadata["sources"][side]["commit"]
                    print(tier, block, side, rev[:12], file=sys.stderr, flush=True)
                    rows.append({"commit": rev, "block": block, "side": side,
                                 **audit(roots[side], tier)})
        return {"metadata": metadata, "rv_a_05": controls, "observations": rows}

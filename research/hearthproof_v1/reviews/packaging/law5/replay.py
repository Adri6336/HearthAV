# SPDX-License-Identifier: GPL-2.0-only
"""Replay private payload controls against local Git objects. No package builds."""
import argparse
import ast
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import py_compile
import re
import subprocess
import sys
import tempfile
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
FROZEN = "1ce2d0dd7b96dfb96a7177d727c746bb432043bc91732d52399a80b14b9e49a6"
ROSTER = "6c2789c2b583e05a6a2db71532e0e7b67cfbe69d20861eb03a64053e6b9e99ff"
SOURCE = "src/audit_policy/shipping_manifest.json"
PREFIX = "usr/lib/hearthav/"
TAG = sys.implementation.cache_tag


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def check(test, detail):
    if not test:
        raise ValueError(detail)


def git_blob(revision, name):
    check(re.fullmatch("[0-9a-f]{40}", revision), "Expected full Git commit")
    return subprocess.check_output(["git", "--no-replace-objects", "show", revision + ":HearthAV/" + name])


def write(path, data, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(mode)


def read_api(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def apis(work, blobs, labels):
    """Read the two trusted tooling modules separately from the synthetic payload."""
    api = work / "api"
    for name in ("guard.py", "package.py", "shipping_manifest.json"):
        write(api / name, blobs[name])
    if labels["gate"]:
        write(api / "hearth-exec-gate", b"fixture")
    if labels["policy"]:
        write(api / "_hearthav_policy.so", b"fixture")
    guard = read_api("guard", api / "guard.py")
    # Supply package metadata locally and hide system package directories.
    write(api / "libclamav.pc", b"Version: 1.4\n")
    is_dir = Path.is_dir
    with patch.dict(sys.modules, {"guard": guard}), patch.dict(os.environ, {"PKG_CONFIG_PATH": str(api)}), \
            patch.object(Path, "is_dir", lambda p: p.is_relative_to(work) and is_dir(p)):
        package = read_api("package", api / "package.py")
    package.ROOT = work / "supply"
    return guard, package


def inert(name, prior=False):
    template = F["prior_template" if prior else "source_template"]
    return template.format(module=Path(name).stem).encode()


def setup(work, guard, package, blobs, roster):
    """Create the private source tree. Native entries are inert architecture markers."""
    helpers = guard.EXEC - {PREFIX + "hearthav"}
    if guard.SYSTEM_PYTHON:
        helpers.add(PREFIX + guard.SITE_SO)
    machine = {"amd64": 62, "arm64": 183, "riscv64": 243, "ppc64el": 21}[package.ARCH]
    header = b"\x7fELF\x02\x01" + bytes(12) + machine.to_bytes(2, "little")
    for dest, src in guard.SOURCES.items():
        if dest in guard.BYTECODE:
            continue
        if dest in roster:
            body = inert(dest)
        elif dest in helpers:
            body = header
        elif dest == guard.SITE_FILE:
            body = blobs["hearthav-policy.pth"]
        elif src == "shipping_manifest.json":
            body = blobs[src]
        else:
            body = F["non_python"].encode()
        path = package.ROOT / src
        check(path.resolve().is_relative_to(package.ROOT), src)
        write(path, body)
    stale = {}
    preseed = set(guard.BYTECODE.values()) | {PREFIX + name for name in F["load_samples"]}
    for dest in sorted(preseed):
        filename = Path(dest).stem + "." + TAG + ".pyc"
        source = work / "prior.py"
        write(source, inert(dest, prior=True))
        output = package.ROOT / "__pycache__" / filename
        py_compile.compile(str(source), str(output), "/" + dest, doraise=True, optimize=0,
                           invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
        stale[dest] = output.read_bytes()
    return stale


class InspectLoader(importlib.machinery.SourceFileLoader):
    """Track source compilation without executing the returned code object."""
    compiled = False

    def source_to_code(self, *args, **kwargs):
        self.compiled = True
        return super().source_to_code(*args, **kwargs)


def read_literal(root, dest, cached):
    loader = InspectLoader(Path(dest).stem, str(root / dest))
    body = inert(dest)
    assignment, = ast.parse(body).body
    check(isinstance(assignment, ast.Assign), dest)
    literal = ast.literal_eval(assignment.value)
    code = loader.get_code(loader.name)
    check(literal in code.co_consts and code.co_names == ("MUSEUM_TEXT",), dest)
    check(loader.compiled == (not cached), "Unexpected loader path for " + dest)
    return "checked_hash" if cached else "source"


def check_files(guard, package, labels, data, roster, stale):
    check((guard.SYSTEM, guard.SYSTEM_PYTHON) == (labels["gate"], labels["policy"]), "Edition")
    check(bool(guard.BYTECODE) == labels["bytecode"], "Cache selection")
    check(package.MAX_PACKAGE_BYTES == F["max_package_bytes"] and guard.MAX == F["max_file_bytes"], "Caps")
    major, minor = sys.version_info[:2]
    high = f"python3 (<< {major}.{minor + 1})"
    low = f"python3 (>= {major}.{minor})"
    check((high in package.DEPS and low in package.DEPS) if labels["pinned_minor"]
          else "python3 (<<" not in package.DEPS, "Dependency bounds")
    check(all((path in data) == labels["policy"] for path in (guard.SITE_FILE, PREFIX + guard.SITE_SO)),
          "Python policy isolation")
    check(all((path in data) == labels["gate"] for path in (guard.EXEC_UNIT, PREFIX + "hearth-exec-gate")),
          "Execution gate isolation")
    manifest = json.loads(data[guard.MANIFEST])
    records = {name: digest(body) for name, body in data.items() if name != guard.MANIFEST}
    check(manifest == {"version": guard.RELEASE, "sha256": records, "links": guard.LINKS}, "Manifest")
    check(set(records) == set(guard.SOURCES), "Payload names")
    received = {name for name in records if name.endswith(".py") or name == PREFIX + "hearthav"}
    check(received == roster and all(data[dest] == inert(dest) for dest in roster), "Source inventory")
    caches = {name for name in records if name.endswith(".pyc") or "__pycache__" in Path(name).parts}
    check(caches == set(guard.BYTECODE), "Cache inventory")
    for name, src in guard.BYTECODE.items():
        check(src in roster and name == PREFIX + "__pycache__/" + Path(src).stem + "." + TAG + ".pyc", name)
        body = data[name]
        check(body[:4] == importlib.util.MAGIC_NUMBER and int.from_bytes(body[4:8], "little") == 3, name)
        check(body[8:16] == importlib.util.source_hash(inert(src)) and body != stale[src], name)
    return manifest


def exercise(root, edition, guard, stale, manifest):
    verdicts = {}
    cache = min(guard.BYTECODE, default=None)
    source = guard.BYTECODE.get(cache, PREFIX + F["load_samples"][0])

    def verify(label, expected_path=None):
        result = guard.verify(root, os.getuid())
        actual = [(row["path"], row["cause"]) for row in result["failures"]]
        cause = F["checks"][label]
        check(result["ok"] == (cause == "ok"), (edition, label, actual))
        check(actual == ([] if cause == "ok" else [(expected_path, cause)]), (label, actual))
        verdicts[label] = cause

    def change(label, target, body, fail_path=None):
        path = root / target
        original = path.read_bytes()
        if body is None:
            path.unlink()
        else:
            write(path, body)
        try:
            verify(label, fail_path or target)
        finally:
            write(path, original)
        verify("restore")

    def omit(target, label):
        edited = {**manifest, "sha256": dict(manifest["sha256"])}
        del edited["sha256"][target]
        change(label, guard.MANIFEST, (json.dumps(edited, separators=(",", ":")) + "\n").encode())

    verify("intact")
    names = {PREFIX + name for name in F["load_samples"]}
    if cache and F["also_load_first_cached_when_present"]:
        names.add(source)
    paths = {Path(name).name: read_literal(root, name, name in guard.BYTECODE.values()) for name in sorted(names)}
    # Additional coverage of the frozen text, beyond the named samples.
    cached_loads = sum(read_literal(root, name, True) == "checked_hash"
                       for name in sorted(guard.BYTECODE.values()))
    check(cached_loads == len(guard.BYTECODE), "Selected cache load count")
    check(len(inert(source)) == len(inert(source, True)), "Expected equal-size controls")
    change("replace_source_with_prior", source, inert(source, True))
    omit(source, "omit_source_digest")
    if cache:
        change("replace_selected_cache_with_prior", cache, stale[source])
        omit(cache, "omit_selected_cache_digest")
        change("remove_selected_cache", cache, None)
    extra = root / guard.LIB / "__pycache__" / (F["unlisted_cache"] + "." + TAG + ".pyc")
    write(extra, stale[source])
    verify("add_unlisted_cache_" + edition, guard.LIB + ("/__pycache__" if cache else ""))
    extra.unlink()
    if not cache:
        extra.parent.rmdir()
    verify("restore")
    return {"literal_loads": paths, "all_selected_loads": cached_loads, "checks": verdicts,
            "source_control": Path(source).name}


def review(rev, roster):
    blobs = {Path(name).name: git_blob(rev, name) for name in
             (SOURCE, "src/audit_policy/guard.py", "packaging/package.py", "confinement/python-policy/hearthav-policy.pth")}
    results = {}
    for edition, labels in F["editions"].items():
        with tempfile.TemporaryDirectory(prefix="porcelain-") as private:
            work = Path(private)
            guard, package = apis(work, blobs, labels)
            stale = setup(work, guard, package, blobs, roster)
            data, _ = package.files()
            manifest = check_files(guard, package, labels, data, roster, stale)
            root = work / "tree"
            for dest, body in data.items():
                check((root / dest).resolve().is_relative_to(root), dest)
                write(root / dest, body, 0o755 if dest in guard.EXEC else 0o644)
            for dest, target in guard.LINKS.items():
                path = root / dest
                check(path.resolve().is_relative_to(root), dest)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.symlink_to(target)
            row = exercise(root, edition, guard, stale, manifest)
            cached = sorted(Path(src).name for src in guard.BYTECODE.values())
            row.update(source_count=len(roster), cache_count=len(cached), cache_sources=cached)
            results[edition] = row
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--candidate")
    choice.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    if args.verify:
        saved = json.loads((HERE / "results.json").read_bytes())
        candidate = saved["candidate"]
    else:
        candidate = args.candidate
    before = F["baseline"]
    baseline = git_blob(before, SOURCE)
    check(digest(baseline) == ROSTER, "Baseline shipping manifest changed")
    config = json.loads(baseline)
    roster = {PREFIX + name for name in config["desktop_py"]}
    roster.update(PREFIX + name + ".py" for key in ("shell_modules", "immune_modules") for name in config[key])
    runs = {rev: review(rev, roster) for rev in dict.fromkeys((before, candidate))}
    report = dict(baseline=before, candidate=candidate, inputs_sha256=FROZEN,
                  replay_sha256=digest(Path(__file__).read_bytes()), shipping_sha256=ROSTER, runs=runs)
    if args.verify:
        check(saved == report, "Replay differs from saved receipt")
        print("Verified fixed payload controls for all three editions.")
    else:
        print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    os.umask(0o022)
    raw = (HERE / "inputs.json").read_bytes()
    check(digest(raw) == FROZEN, "Frozen fixture changed")
    F = json.loads(raw)
    main()

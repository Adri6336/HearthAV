"""Read the two pinned source trees, stage local fixtures and stop before administration."""

import ast
from contextlib import contextmanager
from hashlib import sha256
import importlib.util as ilu
from itertools import product
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
from unittest.mock import patch

BASE = "71fc4e45e758499505bcd88535f0d87059df44be"
HEAD = "98822095612d5ed297bbb0d1c6c049d59547758b"
LIB = "usr/lib/hearthav/"
CACHE = LIB + "__pycache__/"
SHIP = "src/audit_policy/shipping_manifest.json"
GUARD = "src/audit_policy/guard.py"
WORKER = "src/hearthshell/hearthshell_sandbox_worker.py"
SCAN = set("scanner scan_files scan_preflight inspection mountpolicy events decisions ledger "
           "preservation intake_policy vault notify preferences_store preferences".split())
FLAGS = ["hearth-exec-gate", "_hearthav_policy.so", "hearthav-session.profile", "hearth-lsm.enabled"]
VALID = {"0000": "ordinary", "1000": "execution", "1100": "site", "0010": "session", "0001": "lsm"}


def digest(blob):
    return sha256(blob).hexdigest()


def fingerprint(obj):
    return digest(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode())


def git(*args, payload=None):
    return subprocess.check_output(["git", "--no-replace-objects", *args], input=payload, timeout=60)


def export(rev, root):
    """Use Git object IDs. No build products from the checkout participate."""
    entries = git("ls-tree", "-r", rev, "--", "HearthAV", "LICENSE").decode().splitlines()
    ids = {}
    for entry in entries:
        attrs, path = entry.split("\t", 1)
        mode, kind, oid = attrs.split()
        if path == "HearthAV/LICENSE":
            assert mode == "120000" and git("cat-file", "blob", oid) == b"../LICENSE"
            continue
        rel = path.removeprefix("HearthAV/")
        if rel in ("LICENSE", "hearthav", "packaging/installer.py", "packaging/package.py",
                   "packaging/portable.py", "packaging/build-offline.py", "confinement/apparmor/hearthav-session",
                   "confinement/apparmor/hearthav-session-alex", "confinement/python-policy/hearthav-policy.pth",
                   "confinement/python-policy/launcher.c", "confinement/exec-gate/hearthav-exec-gate.service",
                   "native/hearthshell/hs_sandbox_launcher.c", SHIP) or (
                rel.startswith(("src/", "boot_rescue/")) and rel.endswith(".py")) or (
                rel.startswith(("prebuilt/", "system/")) and not rel.endswith((".deb", ".wav", ".py"))):
            assert mode in ("100644", "100755") and kind == "blob"
            assert not Path(rel).is_absolute() and ".." not in Path(rel).parts
            ids[rel] = oid
    raw = git("cat-file", "--batch", payload="".join(v + "\n" for v in ids.values()).encode())
    pos = 0
    for rel, oid in ids.items():
        end = raw.index(b"\n", pos)
        name, kind, count = raw[pos:end].decode().split()
        assert name == oid and kind == "blob"
        pos = end + 1
        path = root / rel
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(raw[pos:pos + int(count)])
        pos += int(count) + 1
    assert pos == len(raw)
    return ids


def closure(root):
    data = json.loads((root / SHIP).read_bytes())
    assert fingerprint({k: v for k, v in data.items() if k != "sha256"}) == data["sha256"]
    editions = data["editions"]
    assert len(editions) == 167 and all((root / src).is_file() for src in editions)
    routes = {ed: [v[ed] for v in editions.values() if ed in v]
              for ed in ("desktop", "portable", "setup", "offline", "rescue")}
    assert sum(map(len, routes.values())) == sum(map(len, editions.values()))
    assert all(len(paths) == len(set(paths)) for paths in routes.values())
    assert set(routes["desktop"]) == {"/" + LIB + f for f in data["desktop_py"]}
    assert set(routes["portable"]) == set(data["portable_py"])
    assert set(routes["setup"]) == set(data["portable_py"] + data["setup_extra_py"]) | {
        f for f in data["offline_build_files"] if f.endswith(".py")}
    assert set(routes["rescue"]) == {"/usr/lib/hearthav-rescue/" + f for f in data["rescue_py"]}
    off = {f"runtime/{f}" for f in data["offline_runtime_py"]}
    off.update(["runtime/premount.py", "host.py", "crossview_snap.py", "offline_report.py", "tpm2_lsk.py"])
    assert set(routes["offline"]) == {"/usr/lib/hearthav-offline/" + f for f in off}
    fn = next(n for n in ast.parse((root / WORKER).read_bytes()).body
              if isinstance(n, ast.FunctionDef) and n.name == "_preload_hearthshell_modules")
    local = [a.name for n in fn.body if isinstance(n, ast.Import) for a in n.names if a.name != "codecs"]
    assert sorted(local) == sorted(data["worker_preloads"]) and len(set(local)) == 37
    assert len(set(data["shell_modules"])) == 44 and len(set(data["immune_modules"])) == 8
    assert len(set(local) & set(data["shell_modules"])) == 36
    assert all(f + ".py" in data["desktop_py"] for f in local + data["shell_modules"] + data["immune_modules"])
    launcher = (root / "native/hearthshell/hs_sandbox_launcher.c").read_text()
    assert all('child_argv[ai++] = "' + arg + '";' in launcher for arg in ("-I", "-B", "-S"))
    assert "#if PY_MAJOR_VERSION != 3 || PY_MINOR_VERSION != 10" in (
        root / "confinement/python-policy/launcher.c").read_text()
    return data, {ed: len(paths) for ed, paths in routes.items()}


def load(name, file):
    spec = ilu.spec_from_file_location(name, file)
    mod = ilu.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@contextmanager
def selector(root, flags):
    # Only selectable native inputs lack a tracked build. Use inert copies as layout fixtures.
    engine = (root / "prebuilt/hearth-engine").read_bytes()
    template = (root / "confinement/apparmor/hearthav-session-alex").read_bytes()
    selected = {k: v for k, v in zip(FLAGS, (engine, engine, template, b"1\n")) if flags[FLAGS.index(k)] == "1"}
    if flags[2] == "1":
        selected["hearth-python3"] = engine
    if flags[3] == "1":
        selected["hearth-desk"] = selected["hearth-gate"] = engine
    for name, blob in selected.items():
        assert not (root / name).exists()
        (root / name).write_bytes(blob)
    try:
        with patch.dict(sys.modules), patch.object(sys, "path", sys.path[:]), \
                patch.object(subprocess, "Popen", side_effect=AssertionError("unexpected process")):
            guard = load("guard", root / GUARD)
            actual = (guard.SYSTEM, guard.SYSTEM_PYTHON, guard.SESSION, guard.LSM)
            assert tuple(int(v) for v in flags) == actual
            pkg = load("package", root / "packaging/package.py")
            assert pkg.MAX_PACKAGE_BYTES == 12582912 and guard.MAX == 4194304
            yield guard, pkg
    finally:
        for name in selected:
            (root / name).unlink()


def layout(root, ship, guard, pkg, edition, before):
    pinned = edition in ("lsm", "session", "site")
    assert ("python3 (<< 3.11)" in pkg.DEPS) == pinned and "python3 (>= 3.10)" in pkg.DEPS
    shell = set(ship["shell_modules"])
    retained = SCAN | set(ship["immune_modules"])
    assert len(retained) == 22 and not shell & retained
    names = (retained | (shell if before else set())) if pinned else set()
    tag = sys.implementation.cache_tag
    expected = {CACHE + k + "." + tag + ".pyc": LIB + k + ".py" for k in names}
    assert guard.BYTECODE == expected
    desktop = {v["desktop"].lstrip("/"): src for src, v in ship["editions"].items() if "desktop" in v}
    assert {k for k in guard.SOURCES if k.startswith(LIB) and k.endswith(".py")} == desktop.keys() - {LIB+"hearthav"}
    assert guard._SHIPPING_MANIFEST == ship
    payload = pkg.files()
    files, meta = payload
    assert {k for k in files if k.endswith(".pyc")} == expected.keys()
    assert files.keys() == guard.SOURCES.keys() | {guard.MANIFEST}
    assert all(files[k] == (root / rel).read_bytes() for k, rel in desktop.items())
    assert files[LIB+"shipping_manifest.json"] == (root / SHIP).read_bytes()
    for key, src in guard.SOURCES.items():
        if key in expected:
            cache = files[key]
            assert src == guard.SOURCES[expected[key]] and files[expected[key]]
            assert cache[:8] == ilu.MAGIC_NUMBER + (3).to_bytes(4, "little")
            assert cache[8:16] == ilu.source_hash(files[expected[key]]) and len(cache) > 16
        elif key not in desktop and key != LIB+"shipping_manifest.json":
            assert files[key] == (root / src).read_bytes()
    manifest = json.loads(files[guard.MANIFEST])
    hashes = {k: digest(v) for k, v in files.items() if k != guard.MANIFEST}
    assert manifest == {"version": guard.RELEASE, "links": guard.LINKS, "sha256": hashes}
    assert max(map(len, files.values())) <= guard.MAX and len(files[guard.MANIFEST]) <= 65536
    return payload, {
        "inventory_sha256": fingerprint(sorted(files)),
        "source_map_sha256": fingerprint(guard.SOURCES),
        "files_with_manifest": len(files), "checked_caches": len(expected),
        "noncache_sha256": fingerprint({k: v for k, v in hashes.items() if k not in expected}),
    }


class Stopped(Exception):
    """Reached a transition or administration boundary and stopped."""


def admission(inst, pkg, payload, guard, target, prior, expected_cause=None, *, accepted=False):
    """Use real installer.activate and real guard.verify, stopping before any administrative action."""
    real_verify = guard.verify
    observed = []

    def check():
        result = real_verify(target, os.getuid())
        observed.append(result)
        return result

    with patch.object(pkg, "files", return_value=payload), patch.object(guard, "verify", check), \
            patch.object(inst, "admin", side_effect=AssertionError("admin reached")), \
            patch.object(inst, "authorize_rebuild_transition", side_effect=Stopped) as transition:
        try:
            inst.activate(None, None, prior_manifest=prior)
        except Stopped:
            assert accepted
            transition.assert_called_once_with(prior, digest(payload[0][guard.MANIFEST]))
        except ValueError as e:
            assert str(e) == "Installed file verification failed." and not accepted
            transition.assert_not_called()
        else:
            raise AssertionError("installer did not stop")
    assert len(observed) == 1
    result = observed[0]
    assert result["ok"] == (expected_cause is None)
    if expected_cause:
        assert expected_cause in {f["cause"] for f in result["failures"]}, result
    return "transition_requested" if accepted else expected_cause or "wrong_manifest_digest"


def controls(inst, pkg, payload, guard, staged, prior_tree, old, removed):
    files = payload[0]
    previous = old[0]
    prior = digest(previous[guard.MANIFEST])
    assert prior != digest(files[guard.MANIFEST])
    check = lambda tree, cause=None, ok=False: admission(inst, pkg, payload, guard, tree, prior, cause, accepted=ok)
    tests = {"clean": check(staged, ok=True),
             "previous_tree": check(prior_tree, "manifest_invalid" if removed else None)}
    source = LIB + "hearthshell_lex.py"
    (staged / source).write_bytes(files[source] + b"\n")
    tests["altered_shell"] = check(staged, "content")
    (staged / source).unlink()
    tests["missing_shell"] = check(staged, "missing")
    (staged / source).write_bytes(files[source])
    (staged / source).chmod(0o644)
    if removed:
        dest = CACHE + "hearthshell_lex." + sys.implementation.cache_tag + ".pyc"
        assert dest in removed and previous[source] == files[source]
        stale = staged / dest
        stale.write_bytes(previous[dest])
        tests["previous_cache"] = check(staged, "unexpected_entries")
        assert stale.read_bytes() == previous[dest]
        stale.unlink()
        for name in removed:
            (staged / name).write_bytes(previous[name])
        tests["all_previous_shell_caches"] = check(staged, "unexpected_entries")
        for name in removed:
            (staged / name).unlink()
        for module in ("scanner", "hi_bindings"):
            name = CACHE + module + "." + sys.implementation.cache_tag + ".pyc"
            (staged / name).write_bytes(files[name] + b"\x00")
            tests["altered_" + module + "_cache"] = check(staged, "content")
            (staged / name).write_bytes(files[name])
    else:
        (staged / CACHE).mkdir()
        tests["extra_cache_directory"] = check(staged, "unexpected_entries")
        (staged / CACHE).rmdir()
    tests["restored"] = check(staged, ok=True)
    return tests


def compare(old_root, new_root, ship, work, flags, edition):
    with selector(old_root, flags) as (g0, p0), selector(new_root, flags) as (g1, p1):
        first, before = layout(old_root, ship, g0, p0, edition, True)
        second, after = layout(new_root, ship, g1, p1, edition, False)
        assert g0.EXEC == g1.EXEC and g0.LINKS == g1.LINKS and p0.CONTROL == p1.CONTROL
        removed = g0.BYTECODE.keys() - g1.BYTECODE.keys()
        assert {g0.BYTECODE[k] for k in removed} == (
            {LIB + name + ".py" for name in ship["shell_modules"]} if g1.BYTECODE else set())
        assert g1.SOURCES == {k: v for k, v in g0.SOURCES.items() if k not in removed}
        assert first[0].keys() - second[0].keys() == removed and not second[0].keys() - first[0].keys()
        changed = sorted(k for k, v in second[0].items() if v != first[0][k])
        assert changed == sorted([LIB + "guard.py", g1.MANIFEST]), changed
        assert all(first[0][k] == second[0][k] for k in g1.BYTECODE)
        original, staged = work / "prior", work / "current"
        for module, payload, tree in ((p0, first, original), (p1, second, staged)):
            with patch.object(module, "files", return_value=payload):
                module.stage(tree)
            installed = load("installed", tree / LIB / "guard.py")
            assert installed.SOURCES == module.guard.SOURCES and installed.BYTECODE == module.guard.BYTECODE
            assert installed.verify(tree, os.getuid())["ok"]
        inst = load("installer", new_root / "packaging/installer.py")
        assert inst.guard is g1 and inst.package is p1
        tests = controls(inst, p1, second, g1, staged, original, first, removed)
        return {"before": before, "after": after, "changed": changed, "removed": len(removed),
                "removed_paths_sha256": fingerprint(sorted(removed)), "activation_checks": tests}


def main():
    if not __debug__ or os.getuid() == 0 or sys.implementation.cache_tag != "cpython-310" or platform.machine() != "x86_64":
        raise SystemExit("Use CPython 3.10 x86-64 as an ordinary account with assertions enabled")
    git("merge-base", "--is-ancestor", BASE, HEAD)
    with tempfile.TemporaryDirectory() as tmp:
        parent = Path(tmp)
        left, right = parent / "left", parent / "right"
        a, b = export(BASE, left), export(HEAD, right)
        assert a.keys() == b.keys() and [k for k in a if a[k] != b[k]] == [GUARD]
        data, counts = closure(left)
        assert closure(right) == (data, counts)
        result = {"base": BASE, "candidate": HEAD, "inputs_sha256": [fingerprint(a), fingerprint(b)],
                  "shipping_sha256": data["sha256"], "shipping_counts": counts, "worker_preloads": len(data["worker_preloads"]),
                  "invalid_selectors": [], "editions": {}}
        for bits in product("01", repeat=4):
            flags = "".join(bits)
            if flags in VALID:
                with tempfile.TemporaryDirectory(dir=parent) as work:
                    name = VALID[flags]
                    result["editions"][name] = compare(left, right, data, Path(work), flags, name)
            else:
                for root in (left, right):
                    with selector(root, flags) as (_, pkg):
                        try:
                            pkg.files()
                        except ValueError as e:
                            assert str(e) in ("Invalid system execution gate edition",
                                              "Session and BPF LSM are separate optional builds")
                        else:
                            raise AssertionError(flags)
                result["invalid_selectors"].append(flags)
        assert len(result["editions"]) == 5 and len(result["invalid_selectors"]) == 11
        print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()

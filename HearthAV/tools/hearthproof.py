#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Verify H1 using a reviewer-owned snapshot, Lake comparator and external kernels.

Run this file from a trusted checkout. Only --proof-root may point at an
untrusted submission. Nothing from that tree is imported into this process.
Exit 0 means accepted, 1 means rejected and 2 means verification unavailable.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

TOOLS = Path(__file__).resolve().parent
POLICY = TOOLS / "proof_gate"
DEFAULT_ROOT = TOOLS.parent / "proofs"
DEFAULT_LEAN = Path.home() / ".elan/toolchains/leanprover--lean4---v4.37.0"
LOCK_SHA256 = "777d421f5471de45674c32a4680d2734b6ef8a8e11ca99c119c48c44dfd05f5f"
SOLUTION = "solutions/H1/Main.lean"
CONFIG = "comparator/H1.json"
MAX_FILE = 64 * 1024
KERNELS = {"Lean default", "Lean paranoid", "lean4lean", "nanoda", "con-leche", "con-ron"}
STEPS = ("resolve_dependencies", "build_challenge", "export_challenge",
         "build_solution", "export_solution", "compare_statements", "check_axioms")
RULES = {"syntax", "imports", "declaration", "modifier", "name", "directive", "incomplete"}
# Lake 4.37 Check.lean, builtinTargets and primitiveTargets for the pinned contract.
BUILTINS = "Quot Quot.mk Quot.lift Quot.ind".split()
PRIMITIVES = ("Nat.add Nat.sub Nat.mul Nat.pow Nat.gcd Nat.div Nat.mod Nat.beq Nat.ble "
              "Nat.land Nat.lor Nat.xor Nat.shiftLeft Nat.shiftRight String.ofList Char.ofNat "
              "List eagerReduce Nat String String.mk Char optParam autoParam semiOutParam outParam").split()


class Rejected(Exception):
    """A concrete violation of the submission policy."""


class Unavailable(Exception):
    """A missing or inconsistent piece of verification evidence."""


def strict_json(data):
    """Do not let a second field silently change a judgement."""
    def unique(pairs):
        result = dict(pairs)
        if len(pairs) != len(result):
            raise ValueError("duplicate JSON field")
        return result

    def invalid(token):
        raise ValueError("non-finite number in JSON report")

    return json.loads(data, object_pairs_hook=unique, parse_constant=invalid)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_input(parent_fd, name):
    """Read exactly one regular file through a verified directory descriptor."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(name, flags, dir_fd=parent_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise Rejected("non-regular or linked input")
        if info.st_size > MAX_FILE:
            raise Rejected("file exceeds H1 size limit")
        data = os.read(fd, MAX_FILE + 1)
        if len(data) != info.st_size:
            raise Unavailable("input changed while being read")
        return data
    finally:
        os.close(fd)


def snapshot(root, pinned):
    """Copy only checked bytes. Do not follow directory links or reuse .lake."""
    expected = set(pinned) | {SOLUTION}
    directories = {str(parent) for f in expected for parent in Path(f).parents}
    files = {}

    def visit(parent, prefix):
        with os.scandir(parent) as entries:
            for entry in entries:
                key = prefix + entry.name
                if entry.is_symlink():
                    raise Rejected("symlink in submission")
                if key in directories:
                    fd = os.open(entry.name, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                    try:
                        visit(fd, key + "/")
                    finally:
                        os.close(fd)
                elif key in expected:
                    if not entry.is_file(follow_symlinks=False):
                        raise Rejected("non-file in submission")
                    files[key] = read_input(parent, entry.name)
                else:
                    raise Rejected("unexpected path or prebuilt artifact")

    if root.is_symlink():
        raise Rejected("symlinked proof root")
    fd = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        visit(fd, "")
    finally:
        os.close(fd)
    if set(files) != expected:
        raise Rejected("incomplete submission")
    for name, sha in pinned.items():
        if digest(files[name]) != sha:
            raise Rejected(f"locked input differs: {name}")
    try:
        source = files[SOLUTION].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise Rejected("solution is not UTF-8") from exc
    if "\x00" in source:
        raise Rejected("NUL in solution")
    return files


def verify_tools(prefix, lock):
    """Verify release executables and shared Lean libraries before use."""
    if os.geteuid() == 0 or os.getuid() != os.geteuid():
        raise Unavailable("run as an ordinary unprivileged account")
    if not os.access("/usr/bin/bwrap", os.X_OK):
        raise Unavailable("bubblewrap is required")
    for name, expected in lock["toolchain"].items():
        binary = prefix / name
        if not binary.is_file() or binary.is_symlink():
            raise Unavailable(f"missing or linked toolchain file: {name}")
        h = hashlib.sha256()
        fd = os.open(binary, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
        try:
            with os.fdopen(fd, "rb") as inp:
                for block in iter(lambda: inp.read(1024 * 1024), b""):
                    h.update(block)
        except OSError as exc:
            raise Unavailable(f"unreadable toolchain file: {name}") from exc
        if h.hexdigest() != expected:
            raise Unavailable(f"toolchain digest mismatch: {name}")


def run_limited(command, work, prefix, *, max_stdout=1024 * 1024):
    """Use a private environment and bound output, CPU and wall time."""
    env = {"PATH": f"{prefix}/bin:/usr/bin:/bin", "HOME": str(work),
           "LANG": "C.UTF-8", "LEAN_NUM_THREADS": "2", "COMPARATOR_BWRAP": "/usr/bin/bwrap"}
    limits = ["/usr/bin/prlimit", "--core=0:0", "--cpu=60:60",
              "--fsize=16777216:16777216", "--"]
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        result = subprocess.run(limits + command, cwd=work, env=env, timeout=90,
                                stdin=subprocess.DEVNULL, stdout=out, stderr=err)
        if out.tell() > max_stdout or err.tell() > 1024 * 1024:
            raise Unavailable("excessive verifier output")
        err.seek(0)
        out.seek(0)
        if err.read(1) or result.returncode not in (0, 1):
            raise Unavailable(f"verifier process failed (exit {result.returncode})")
        return result.returncode, out.read()


def isolate(work, prefix, *command):
    """Make each parser, exporter and replay a fresh read-only, offline process."""
    return ["/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--new-session",
            "--ro-bind", "/usr", "/usr", "--ro-bind", "/lib", "/lib",
            "--ro-bind", "/lib64", "/lib64", "--ro-bind", str(prefix), "/lean",
            "--ro-bind", str(work), "/input", "--tmpfs", "/tmp", "--dev", "/dev",
            "--proc", "/proc", "--chdir", "/input", "--clearenv",
            "--setenv", "PATH", "/lean/bin:/usr/bin:/bin", "--setenv", "HOME", "/tmp",
            "--setenv", "LEAN_ABORT_ON_PANIC", "1", "--setenv", "LEAN_NUM_THREADS", "2",
            "--", *command]


def parse_submission(source, work, prefix, policy_hash):
    """Ask the trusted Lean parser about top-level declarations without elaboration."""
    policy = (POLICY / "Policy.lean").read_bytes()
    if digest(policy) != policy_hash:
        raise Unavailable("input policy does not match verifier")
    (work / "Policy.lean").write_bytes(policy)
    (work / "Submission.txt").write_bytes(source)
    cmd = isolate(work, prefix, "/lean/bin/lean", "Policy.lean")
    rc, stdout = run_limited(cmd, work, prefix)
    match = re.fullmatch(rb"H1_POLICY ([a-z]+)\n", stdout)
    if rc or not match:
        raise Unavailable("no unambiguous sandboxed syntax judgement")
    rule = match[1].decode()
    if rule in RULES:
        raise Rejected(f"source policy: {rule}")
    if rule != "ok":
        raise Unavailable("unknown syntax judgement")


def candidate_failure(step, output):
    """Only typed diagnostics count as negative controls. Outages get no credit."""
    if step == "build_solution":
        text = output["proc"]["stdout"]
        diagnostic = re.search(r"(?m)^error: solutions/H1/Main\.lean:\d+:\d+: (.+)", text)
        if diagnostic and not re.search(
                r"timeout|out of memory|deep recursion|heartbeats|stack overflow|interrupted",
                text, re.IGNORECASE):
            raise Rejected("solution did not elaborate")
    elif step in ("compare_statements", "check_axioms"):
        message = output["str"]["string"]
        if step == "compare_statements" and message.startswith(
                "Challenge and solution theorem statement do not match:"):
            raise Rejected("theorem statement mismatch")
        if step == "check_axioms" and message.startswith("Illegal axiom detected:"):
            raise Rejected("unapproved axiom")
    raise Unavailable(f"no checkable proof verdict at {step}")


def fields(obj, names):
    """Freeze the exact record layout of the pinned Lake comparator."""
    if not isinstance(obj, dict) or obj.keys() != set(names):
        raise Unavailable("unexpected comparator report fields")


def step_verdict(name, item):
    """Reject missing or ill-typed evidence even when all flags say success."""
    fields(item, ("judgement", "output"))
    verdict, output = item["judgement"], item["output"]
    if verdict == "skipped":
        if output != {"str": {"string": ""}}:
            raise Unavailable("nonempty evidence on a skipped step")
        return verdict
    if verdict not in ("success", "failure"):
        raise Unavailable("unknown comparator step verdict")
    if name in ("check_axioms", "compare_statements"):
        fields(output, ("str",))
        fields(output["str"], ("string",))
        message = output["str"]["string"]
        if not isinstance(message, str) or (verdict == "success" and message):
            raise Unavailable("unexpected statement or axiom check output")
    else:
        fields(output, ("proc",))
        proc = output["proc"]
        fields(proc, ("stdout", "stderr"))
        if not all(isinstance(text, str) for text in proc.values()):
            raise Unavailable("malformed process output")
        if name in ("con-leche", "con-ron") and verdict == "success":
            pattern = rf"{name}: accepted [1-9][0-9]* declarations \(--verified\)\n"
            if not re.fullmatch(pattern, proc["stdout"]):
                raise Unavailable("kernel did not confirm verified replay")
    return verdict


def validate_report(rc, raw, config, receipt):
    """Require all Lake checks on the named declarations, including independent replay."""
    result = strict_json(raw)
    fields(result, ("version", "sandboxed", "judgement", "report"))
    if result["version"] != "0.1.0" or result["sandboxed"] is not True:
        raise Unavailable("unexpected comparator version or sandbox status")
    report = result["report"]
    fields(report, (*STEPS, "config", "kernel_reports"))
    if report["config"] != dict(config, definition_names=None):
        raise Unavailable("comparator checked a different contract")
    kernels = report["kernel_reports"]
    fields(kernels, KERNELS)
    steps = {step: step_verdict(step, report[step]) for step in STEPS}
    checks = {key: step_verdict(key, item) for key, item in kernels.items()}
    receipt.update(sandboxed=True, steps=steps, kernels=checks)
    if rc == 1 and result["judgement"] == "failure":
        # The comparator short-circuits on failure. An inconsistent log
        # (a later success, an earlier skipped step, etc.) cannot be scored.
        for i, step in enumerate(STEPS):
            if steps[step] == "failure":
                if (all(steps[s] == "success" for s in STEPS[:i]) and
                        all(steps[s] == "skipped" for s in STEPS[i + 1:]) and
                        set(checks.values()) == {"skipped"}):
                    candidate_failure(step, report[step]["output"])
                break
        raise Unavailable("inconsistent verdict or failed kernel replay")
    if (rc != 0 or result["judgement"] != "accepted" or
            set(steps.values()) != {"success"} or set(checks.values()) != {"success"}):
        raise Unavailable("incomplete or inconsistent comparator verdict")
    stdout = kernels["lean4lean"]["output"]["proc"]["stdout"]
    match = re.fullmatch(r"checked ([1-9][0-9]*) declarations\n", stdout)
    if not match:
        raise Unavailable("no declarations confirmed by lean4lean")
    count = int(match[1])
    # con-leche and con-ron count the three explicitly exported axiom records.
    for name in ("con-leche", "con-ron"):
        expected = f"{name}: accepted {count + len(config['permitted_axioms'])} declarations (--verified)\n"
        if kernels[name]["output"]["proc"]["stdout"] != expected:
            raise Unavailable("inconsistent replay declaration counts")
    receipt["lean4lean_declarations"] = count


def inspect_export(data, receipt):
    """Bind replay to complete named goals. A positive count alone can describe a prefix."""
    names = {0: ()}
    targets = {tuple(n.split(".")) for n in receipt["theorems"]}
    axioms = {tuple(n.split(".")) for n in receipt["permitted_axioms"]}
    prefixes = {p[:i] for p in targets | axioms for i in range(1, len(p) + 1)}
    seen, exported = [], []
    count = 0
    if not data.endswith(b"\n"):
        raise Unavailable("incomplete export")
    for i, line in enumerate(data.splitlines()):
        row = strict_json(line)
        if not isinstance(row, dict):
            raise Unavailable("unexpected export record")
        if i == 0:
            meta = row["meta"]
            if (meta["lean"]["githash"] != receipt["lean_commit"] or
                    meta["format"]["version"] != "3.1.0"):
                raise Unavailable("unexpected Lean export version")
        elif "in" in row:
            index = row["in"]
            if type(index) is not int or index in names:
                raise Unavailable("invalid name index")
            name = None
            if "str" in row:
                parent = names[row["str"]["pre"]]
                if parent is not None:
                    parts = parent + (row["str"]["str"],)
                    name = parts if parts in prefixes else None
            names[index] = name
        elif "axiom" in row:
            axiom = row["axiom"]
            if axiom["isUnsafe"] is not False:
                raise Unavailable("unsafe axiom in solution export")
            exported.append(names[axiom["name"]])
        elif row.keys() & {"thm", "def", "inductive", "quot"}:
            count += 1
            if "thm" in row:
                thm = row["thm"]
                name = names[thm["name"]]
                if name in targets:
                    levels = thm["levelParams"]
                    if (not isinstance(levels, list) or len(levels) != 2 or len(set(levels)) != 2
                            or type(thm.get("value")) is not int):
                        raise Unavailable("incomplete exported H1 theorem")
                    seen.append(name)
    if (len(seen) != len(targets) or set(seen) != targets or
            len(exported) != len(axioms) or set(exported) != axioms or
            count != receipt["lean4lean_declarations"]):
        raise Unavailable("wrong targets, axiom set or declaration count in export")


def independent_replay(project, prefix, config, receipt):
    """Re-export the fresh build and recheck those exact bytes without Lake."""
    targets = BUILTINS + config["theorem_names"] + config["permitted_axioms"] + PRIMITIVES
    export = isolate(project, prefix, "/usr/bin/env",
                     "LEAN_PATH=/input/.lake/build/lib/lean:/lean/lib/lean",
                     "/lean/bin/leanexport", config["solution_module"], "--", *targets)
    rc, data = run_limited(export, project, prefix, max_stdout=4 * 1024 * 1024)
    if rc:
        raise Unavailable("standalone export failed")
    inspect_export(data, receipt)
    # Only the export, never a .lake tree or candidate source, reaches the replayer.
    replay = project.parent / "replay"
    replay.mkdir()
    (replay / "h1.ndjson").write_bytes(data)
    cmd = isolate(replay, prefix, "/lean/bin/lean4lean", "--import", "h1.ndjson")
    rc, out = run_limited(cmd, replay, prefix)
    if rc or out != f"checked {receipt['lean4lean_declarations']} declarations\n".encode():
        raise Unavailable("incomplete standalone replay")
    receipt.update(standalone_replay="success", export_sha256=digest(data))
    return data


def verify(root, prefix, receipt):
    """Stage exactly the bytes verified by the reviewer and the syntax check."""
    raw = (POLICY / "h1.json").read_bytes()
    if digest(raw) != LOCK_SHA256:
        raise Unavailable("reviewer lock changed")
    lock = strict_json(raw)
    files = snapshot(root, lock["package"])
    config = strict_json(files[CONFIG])
    receipt.update(sha256={k: digest(v) for k, v in files.items()},
                   challenge_commit=lock["challenge_commit"], lean_commit=lock["lean_commit"],
                   theorems=config["theorem_names"], permitted_axioms=config["permitted_axioms"])
    prefix = prefix.resolve(strict=True)
    verify_tools(prefix, lock)
    # Ignore caller-supplied temp roots, search paths, plugins and Lake caches.
    with tempfile.TemporaryDirectory(prefix="hearthproof-", dir="/tmp") as temp:
        stage = Path(temp)
        parse_submission(files[SOLUTION], stage, prefix, lock["policy_sha256"])
        project = stage / "package"
        for name, data in files.items():
            destination = project / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
        cmd = [str(prefix / "bin/lake"), "comparator", "--paranoid", "--config", CONFIG, "--json"]
        rc, result = run_limited(cmd, project, prefix)
        validate_report(rc, result, config, receipt)
        return independent_replay(project, prefix, config, receipt)


def check(root, prefix):
    """Return a diagnostic record. This is never an authorization or a field claim."""
    receipt = {"schema": "hearthproof.h1.v1", "lock_sha256": LOCK_SHA256}
    try:
        receipt["verifier_sha256"] = digest(Path(__file__).read_bytes())
        verify(root, prefix, receipt)
    except Rejected as exc:
        return 1, dict(receipt, verdict="rejected", reason=str(exc))
    except (Unavailable, OSError, ValueError, KeyError, TypeError, AttributeError,
            RecursionError, subprocess.SubprocessError) as exc:
        return 2, dict(receipt, verdict="inconclusive", reason=str(exc)[:400])
    return 0, dict(receipt, verdict="accepted", reason="all H1 checks passed")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=["check"])
    parser.add_argument("--proof-root", type=Path, default=DEFAULT_ROOT,
                        help="submission directory, separate from this trusted verifier")
    parser.add_argument("--toolchain", type=Path, default=DEFAULT_LEAN,
                        help="trusted Lean 4.37.0 Linux x86-64 release directory")
    parser.add_argument("--json", action="store_true", help="print a machine-readable receipt")
    parser.add_argument("--full", action="store_true", help="all registered targets (currently H1, default)")
    parser.add_argument("--lean4lean", action="store_true", help="require independent replay (always on)")
    args = parser.parse_args(argv)
    rc, result = check(args.proof_root, args.toolchain)
    if args.json:
        print(json.dumps(result, sort_keys=True, allow_nan=False))
    else:
        print(f"H1 {result['verdict']} — {result['reason']}")
    return rc


if __name__ == "__main__":
    sys.exit(main())

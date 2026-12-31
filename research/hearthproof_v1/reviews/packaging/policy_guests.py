#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Run or regrade the packaged AppArmor session and LSM policy-only guest controls."""

import argparse
import gzip
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import site_guest as site

require, sha = site.require, site.sha
LIB = "/usr/lib/x86_64-linux-gnu/libpython3.10.so"
EXTRA = (LIB, LIB + ".1.0", "/usr/sbin/apparmor_parser", "/usr/bin/aa-exec", "/etc/apparmor.d/abi/3.0")
BUNDLE = ("hearth-gate", "hearth-desk", "hearth-lsm.enabled")
MODES = {"session": "--session", "lsm": "--plain /lab/bundle", "unavailable": "--plain /lab/bundle --no-bpf"}


def check_log(mode, raw):
    lines = raw.decode(errors="replace").splitlines()
    for item in ("Python 3.10.12", "/opt/vm-lab/vmlinuz: OK", "Detected virtualization kvm.", site.H2["RELEASE"]):
        require(lines.count(item) == 1, "wrong guest")
    require(sum(s.startswith("systemd 255 (") for s in lines) == 1, "wrong systemd")
    require([s for s in lines if s.startswith("MANAGED-VM-")] ==
            ["MANAGED-VM-PASS", "MANAGED-VM-EXIT 0"], "failed guest")

    def check_result(marker, **expected):
        results = [json.loads(line.split(" ", 1)[1]) for line in lines if line.startswith(marker + " ")]
        require(results == [expected], f"missing or wrong {marker}")

    if mode == "session":
        markers = ["SESSION_NO_PROFILE_REFUSED", "SESSION_ABSOLUTE_PASS", "SESSION_UNLOADED_REFUSED",
                   "SESSION_COMPLAIN_REFUSED", "SESSION_DRIFT_REFUSED"]
        check_result("SESSION_RESULT", denied_native=20, denied_python=49, allowed_reads=64,
                     denied_exec_maps=20, allowed_read_maps=20, outside_allowed=6, mountpoint=False,
                     label="hearthav-session-alex (enforce)")
    elif mode == "lsm":
        markers = ["PLAIN_UPGRADE_PASS", "PLAIN_DETACH_PASS"]
        site.guest.check_status(lines, 1)
        check_result("PLAIN_RESULT", denied=160, cat_allowed=160, new=80, moved=80,
                     empty=True, outside_allowed=18, mountpoint=False)
        check_result("PLAIN_SCOPE_PASS", sibling_allowed=4, file_alias_denied=4,
                     directory_alias_denied=4, alias_reads_allowed=8, replacement_native_denied=1,
                     replacement_python_denied=1, moved_out_allowed=2, original_restored=True)
    else:
        require(mode == "unavailable" and not any(s.startswith("PLAIN_RESULT") for s in lines), "wrong profile")
        markers = ["PLAIN_UNAVAILABLE_PASS"]
    require([s for s in lines if s in markers] == markers, "missing policy control")


def command(stage, mode):
    args = site.command(stage)
    for path in EXTRA:
        pos = args.index("--entrypoint")
        args[pos:pos] = ["--mount", f"type=bind,src={stage}/support{path},dst={path},readonly"]
    suffix = "--system-gate --python-site"
    require(args[-1].endswith(suffix), "changed managed command")
    args[-1] = args[-1].removesuffix(suffix) + MODES[mode]
    return args


def identity(archive):
    return dict(site=site.identity(archive), runner_sha256=sha(Path(__file__).read_bytes()))


def verify(folder, archive):
    record = json.loads((folder / "receipt.json").read_bytes())
    require(record["identity"] == identity(archive), "identity changed")
    require(set(record["boots"]) == set(MODES), "missing boot")
    site_inputs = json.loads((HERE / "guest/receipt.json").read_bytes())["support"]
    require(record["support"] == site_inputs, "changed site inputs")
    require(set(record["extra"]) == set(EXTRA) and all(len(bytes.fromhex(h)) == 32 for h in record["extra"].values()),
            "missing interpreter or session input")
    expected = json.loads((HERE / "host/builds.json").read_bytes())["helpers"]["after"]
    require(record["bundle"] == {k: expected[k] for k in BUNDLE}, "different LSM build")
    for mode, receipt in record["boots"].items():
        with gzip.open(folder / (mode + ".log.gz")) as stream:
            raw = stream.read(site.LIMIT)
        require(len(raw) < site.LIMIT and sha(raw) == receipt["sha256"], "log changed")
        require(type(receipt["exit"]) is int and receipt["exit"] == 0, "host failure")
        check_log(mode, raw)
    print("Verified enforcing AppArmor session, active LSM and refusal without BPF LSM")


def capture(folder, headers, lsm, archive):
    folder.mkdir(mode=0o700)
    result = dict(identity=identity(archive), boots={}, bundle={}, extra={})
    with tempfile.TemporaryDirectory() as scratch:
        stage = Path(scratch)
        subprocess.run(["tar", "-xf", "-"], cwd=stage, input=archive, check=True)
        result["support"] = site.stage_inputs(stage, headers)
        for path in EXTRA:
            dest = stage / "support" / path[1:]
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(path, dest)
            result["extra"][path] = sha(dest.read_bytes())
        (stage / "bundle").mkdir()
        for key in BUNDLE:
            dest = stage / "bundle" / key
            shutil.copy(lsm / key, dest)
            result["bundle"][key] = sha(dest.read_bytes())
        plan = (HERE / "HOST_PLAN.md").read_text()
        require(all(result["bundle"][k] in plan for k in ("hearth-gate", "hearth-desk")) and
                (stage / "bundle/hearth-lsm.enabled").read_bytes() == b"1\n", "unregistered LSM inputs")
        for mode in MODES:
            proc = subprocess.run(command(stage, mode), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, timeout=360)
            (folder / (mode + ".log.gz")).write_bytes(gzip.compress(proc.stdout, mtime=0))
            result["boots"][mode] = dict(exit=proc.returncode, sha256=sha(proc.stdout))
            (folder / "receipt.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
            print(mode, "exit", proc.returncode, flush=True)
    verify(folder, archive)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", nargs=3, type=Path, metavar=("NEW_DIRECTORY", "HEADER_ROOT", "LSM_DIRECTORY"))
    args = parser.parse_args()
    if args.capture:
        capture(*args.capture, site.sources())
    else:
        verify(HERE / "policies", site.sources())

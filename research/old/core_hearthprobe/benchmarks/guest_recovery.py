#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Acceptance trials for the standalone recovery ISO in a disposable UEFI VM.

Use a dedicated Ubuntu cloud guest named hearth-rescueqa. Prepare a current
signature database, disable LVM autoactivation in the guest, disconnect
external networking and mount the verified ISO under /mnt/hearthav-tools.
Requires e2fsprogs, dosfstools, mtools, pexpect and guest sudo. All ext4 and
FAT filesystems are created in new regular files as the ordinary user. The
only loops exposed to the scanner here are read-only views of those files.
"""
import argparse
from contextlib import contextmanager, ExitStack
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import zipfile

MEDIA = Path("/mnt/hearthav-tools")
MARKER = (b"X5O!P%@AP[4" + bytes([92]) + b"PZX54(P^)7CC)7}$" +
          b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
DOCUMENT = b"Workshop schedule and ordinary minutes.\n"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(*command, cwd=None):
    return subprocess.run(command, check=True, timeout=90, text=True, cwd=cwd,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.strip()


def preflight():
    require(os.geteuid() == os.getuid() != 0 and os.uname().nodename == "hearth-rescueqa"
            and Path("/sys/firmware/efi").is_dir() and run("systemd-detect-virt", "--vm") == "kvm",
            "Use the dedicated unprivileged UEFI recovery guest")
    require(run("findmnt", "-no", "FSTYPE", MEDIA) == "iso9660"
            and os.statvfs(MEDIA).f_flag & os.ST_RDONLY, "Missing read-only recovery media")
    run("sha256sum", "--check", "--quiet", "checksums", cwd=MEDIA)
    activation = run("sudo", "-n", "lvm", "config", "--typeconfig", "current", "--mergedconfig",
                     "activation/auto_activation_volume_list")
    require("".join(activation.split()) == "auto_activation_volume_list=[]" and not mappings(),
            "Unexpected mapper or autoactivation state")


def mappings():
    return set(Path("/sys/block").glob("dm-*"))


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def new_image(folder, name, mib):
    path = folder / (name + ".img")
    with path.open("xb") as image:
        image.truncate(mib * 1024**2)
    return path


def fixtures(folder, case):
    root = folder / "root"
    (root / "etc").mkdir(parents=True)
    (root / "etc/sudoers").write_bytes(b"" if case == "gap" else DOCUMENT)
    (root / "etc/sudoers").chmod(0o600)
    (root / "note.txt").write_bytes(DOCUMENT)
    (root / "link").symlink_to("note.txt")
    expected = {}
    if case in ("multi", "cancel"):
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr(zipfile.ZipInfo("sample.txt"), MARKER, compress_type=zipfile.ZIP_DEFLATED)
        (root / "sample.txt").write_bytes(MARKER)
        (root / "sample.zip").write_bytes(out.getvalue())
        for p in ("sample.txt", "sample.zip"):
            expected["root/" + p] = sha256(root / p)
    image = new_image(folder, "root", 48)
    run("mke2fs", "-q", "-t", "ext4", "-F", "-d", root, image)
    for field in ("uid", "gid"):
        run("debugfs", "-w", "-R", f"set_inode_field /etc/sudoers {field} 0", image)
    images = {"--device": image}
    if case in ("multi", "cancel"):
        boot = folder / "boot"
        boot.mkdir()
        (boot / "vmlinuz-1.0-qa").write_bytes(DOCUMENT)
        if case == "cancel":
            for i in range(1024):
                (boot / f"note-{i}.txt").write_bytes(DOCUMENT)
        images["--boot"] = new_image(folder, "boot", 32)
        run("mke2fs", "-q", "-t", "ext4", "-F", "-d", boot, images["--boot"])
        images["--esp"] = new_image(folder, "esp", 32)
        run("mkfs.fat", images["--esp"])
        run("mcopy", "-i", images["--esp"], root / "sample.txt", "::/sample.txt")
        if case == "multi":
            expected["esp/sample.txt"] = expected["root/sample.txt"]
    return images, expected


@contextmanager
def protected_loop(image):
    require(image.is_file() and not image.is_symlink(), "Expected a new private image")
    name = run("sudo", "-n", "losetup", "--find", "--show", "--read-only", image)
    require(re.fullmatch(r"/dev/loop[0-9]+", name), "Unexpected loop name")
    node = Path("/sys/block") / Path(name).name
    try:
        require((node / "ro").read_text().strip() == "1" and
                Path((node / "loop/backing_file").read_text().strip()).samefile(image), "Wrong loop")
        yield name
    finally:
        run("sudo", "-n", "losetup", "--detach", name)


def launch(folder, args, case):
    import pexpect
    output = folder / "report.json"
    # Only the scanner receives this terminal. Report bytes go to a separate private file.
    command = ["-c", 'umask 077; exec /usr/bin/python3 -IBS "$@" > report.json',
               "qa", str(MEDIA / "recovery.py"), *args]
    start = time.monotonic()
    child = pexpect.spawn("/bin/sh", command, cwd=str(folder), timeout=250,
                          encoding="utf-8", codec_errors="replace")
    try:
        if case == "cancel":
            child.expect_exact("Scanning boot read-only")
            child.sendcontrol("c")
        child.expect(pexpect.EOF)
        console = child.before
    finally:
        child.close()
    if child.signalstatus is not None or not output.is_file() or not output.stat().st_size:
        raise RuntimeError(f"No complete document for {case}, exit {child.exitstatus}, "
                           f"signal {child.signalstatus}. Guest output {console[-500:]}")
    require(re.findall(r"Report SHA-256 ([0-9a-f]{64})", console) == [sha256(output)],
            "Digest did not match delivered bytes")
    return json.loads(output.read_bytes()), child.exitstatus, round(time.monotonic() - start, 3)


def validate(case, report, code, expected):
    require(report["format"] == "hearthav-recovery-v1", "Unexpected document")
    require(code == {"clean": 0, "gap": 2, "multi": 1, "cancel": 2}[case], "Unexpected exit")
    require(report["symlinks"] == 1 and report["reviews"] == 0, "Unexpected link or review count")
    observed = {item["path"]: item["sha256"] for item in report["first_matches"]
                if "eicar" in item["reason"].lower()}
    require(observed == expected and report["matches"] == len(expected), "Incorrect signature evidence")
    if case == "gap":
        require(any("Empty protected file" in row["reason"] for row in report["first_gaps"]),
                "Empty protected file went unreported")
    else:
        protected = report["protected_files"]["root/etc/sudoers"]
        require(protected["uid"] == protected["gid"] == 0 and protected["mode"] == "0o600"
                and protected["sha256"] == hashlib.sha256(DOCUMENT).hexdigest(),
                "Protected digest or metadata mismatch")
    require(report["incomplete"] == (case in ("cancel", "gap")) and
            report["gaps"] == int(case in ("cancel", "gap")), "Coverage state mismatch")
    if case == "cancel":
        require(report["partial"] is True and report["status"] == "cancelled"
                and 4 <= report["submitted"] < 1030, "Interruption was not preserved")
    else:
        require(report["submitted"] == {"clean": 2, "gap": 1, "multi": 6}[case]
                and not report.get("partial"), "Unexpected scan coverage")


def trial(case):
    with tempfile.TemporaryDirectory() as work:
        folder = Path(work)
        images, expected = fixtures(folder, case)
        before = {label: sha256(image) for label, image in images.items()}
        try:
            with ExitStack() as stack:
                arguments = []
                for label, image in images.items():
                    arguments.extend((label, stack.enter_context(protected_loop(image))))
                report, code, seconds = launch(folder, arguments, case)
                validate(case, report, code, expected)
        finally:
            require(not mappings(), "Unexpected device mapper state on return")
            require(all(sha256(image) == before[label] for label, image in images.items()),
                    "A guest image changed")
            require(all(not run("sudo", "-n", "losetup", "-j", image) for image in images.values()),
                    "Loop remained attached")
        print(json.dumps(dict(case=case, seconds=seconds, exit=code, volumes=len(images),
                              verified=True, partial=report.get("partial", False),
                              **{k: report[k] for k in ("submitted", "matches", "reviews", "gaps",
                                                        "incomplete", "symlinks", "scanner")})), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("cases", nargs="+", choices=("clean", "gap", "multi", "cancel"))
    options = parser.parse_args()
    preflight()
    for selected in options.cases:
        trial(selected)

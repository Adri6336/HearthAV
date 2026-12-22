# SPDX-License-Identifier: GPL-2.0-only
"""Small privileged broker for the ephemeral Debian Live session."""
from contextlib import ExitStack
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import select
import signal
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
if __name__ == "__main__":
    if (HERE != Path("/usr/lib/hearthav-rescue") or not sys.flags.isolated or not sys.flags.no_site
            or os.getresuid() != (0, 0, 0)):
        sys.exit("Start the Debian Live image.")
    sys.path.insert(0, str(HERE))
import offline_report as reports
import recovery as scan
import premount

ERRORS = (OSError, ValueError, RecursionError, subprocess.SubprocessError)
UUID = r"[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}"


def boot(args):
    keys = ["hearthav.rescue=", "hearthav.esp=", "hearthav.cert="]
    values = [[s[len(k):] for s in args if s.startswith(k)] for k in keys]
    if not any(values):
        return None
    scan.require(all(len(v) == 1 and re.fullmatch(pattern, v[0])
                     for v, pattern in zip(values, (r"[a-f0-9]{32}", UUID, r"[a-f0-9]{64}"))),
                 "Invalid return destination")
    return tuple(v[0] for v in values)


def probe(path, field="TYPE"):
    return scan.run("blkid", "-p", "-s", field, "-o", "value", path, capture=True).strip()


def partitions():
    for entry in sorted(Path("/sys/class/block").glob("*/partition")):
        path = "/dev/" + entry.parent.name
        if scan.SOURCE.fullmatch(path) and not path.startswith("/dev/loop"):
            yield path


def devices():
    found = {}
    for path in partitions():
        try:
            identity = scan.source(path)
            kind = probe(path)
            if kind in ("crypto_LUKS", "ext4", "LVM2_member"):
                size = int((scan.sysblock(identity[0])/"size").read_text()) / 2097152
                found[path] = (identity, kind, round(size, 2))
        except ERRORS:
            continue
    return found


def _fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def deliver(destination, raw):
    request, part, fingerprint = destination
    reports.decode(raw, request)
    candidates = []
    for path in partitions():
        try:
            if probe(path, "PART_ENTRY_UUID").lower() == part:
                candidates.append(path)
        except ERRORS:
            continue
    scan.require(len(candidates) == 1, "Cannot uniquely locate the prepared EFI partition.")
    path, = candidates
    dev = scan.source(path)[0]
    scan.require(probe(path) == "vfat", "Expected a FAT EFI partition.")
    with tempfile.TemporaryDirectory(dir="/run") as folder, ExitStack() as stack:
        options = "nosuid,nodev,noexec,umask=0077"
        scan.run("mount", "-i", "-n", "-t", "vfat", "-o", "ro,"+options, path, folder)
        stack.callback(scan.unmount, Path(folder))
        slot = Path(folder)/"EFI"/("hearthav-" + request + ".cms")
        scan.require(os.stat(folder).st_dev == dev, "Unexpected EFI device.")
        public = reports.read(slot, 8192, 0)
        scan.require(hashlib.sha256(public).hexdigest() == fingerprint, "The return slot changed.")
        sealed = subprocess.run([scan.tool("openssl"), "cms", "-encrypt", "-binary", "-aes-256-gcm",
                                 "-outform", "DER", str(slot)], env=scan.ENV, input=raw,
                                stdout=subprocess.PIPE, timeout=30, check=True).stdout
        scan.require(0 < len(sealed) <= reports.MAX_REPORT + 8192, "Invalid encrypted report size.")
        scan.run("mount", "-i", "-n", "-o", "remount,rw,"+options, path, folder)
        with slot.open("r+b") as out:
            scan.require(out.read(8193) == public, "Report slot changed before delivery.")
            out.seek(0)
            out.write(sealed)
            out.truncate()
            out.flush()
            os.fsync(out.fileno())
        _fsync_dir(slot.parent)
        scan.require(reports.read(slot, len(sealed), 0) == sealed, "Could not verify saved report.")
        scan.run("mount", "-i", "-n", "-o", "remount,ro,"+options, path, folder)
    os.sync()


class RescueWalk(premount.OfflineWalk):
    """Use the issuing host's account pin, never the scanned volume's user database."""

    def __init__(self, channels, ui, reference, index):
        super().__init__(channels, ui, reference, reports.system_sources(index))
        self.desktop = index["desktop"]

    def source_entry(self, key, st):
        if not self.ui.account or not self.ui.destination or not key.startswith("root/home/"):
            return super().source_entry(key, st)
        home, marker, name = key[4:].partition("/.local/share/hearthav-desktop/")
        if (marker and name in self.desktop and
                reports.account_pin(self.ui.destination[0], home, st.st_uid, st.st_gid) == self.ui.account):
            return [st.st_uid, st.st_gid, *self.desktop[name]]
        return None


class Session:
    def __init__(self, ui, destination, account=None):
        self.ui = ui
        self.destination = destination
        self.account = account
        self.doc = None
        self.saved = False
        self.inputs = {}
        self.scanner_meta = None

    def send(self, event, **data):
        # The UI pipe is unbuffered. A short write can split even one report.
        pending = memoryview(scan.encode(dict(event=event, **data)) + b"\n")
        while pending:
            count = self.ui.stdin.write(pending)
            if type(count) is not int or not 0 < count <= len(pending):
                raise BrokenPipeError("Offline report delivery interrupted")
            pending = pending[count:]
        self.ui.stdin.flush()

    def read(self):
        line = self.ui.stdout.readline(256)
        if not line or not line.endswith(b"\n"):
            raise BrokenPipeError()
        return line.decode("ascii").strip().split()

    def refresh(self):
        self.inputs = devices()
        self.send("drives", disks=[[k, kind, size] for k, (_, kind, size) in self.inputs.items()],
                  desktop=bool(self.destination))

    def waiting(self, stats):
        if select.select([self.ui.stdout], [], [], 0)[0] and self.read() == ["stop"]:
            scan.cancel()
        if time.monotonic() >= self.next_update:
            self.next_update = time.monotonic() + .45
            pct = self.stats.percent() if self.stats is not None else None
            self.send("progress", stopping=scan.CANCELLED, elapsed=int(time.monotonic()-self.start),
                      percent=pct,
                      counts={key: stats[key] for key in reports.COUNTS} if stats else {})

    def progress(self, stats=None):
        self.waiting(stats)
        scan.checkpoint()

    def worker_ready(self, ready, total):
        self.send("starting", workers=total, ready=ready, percent=int(ready * 100 / max(1, total)))

    def inspect(self, path, lv):
        identity, kind, _ = self.inputs[path]
        scan.require(scan.source(path) == identity and probe(path) == kind, "Drive changed. Refresh the list.")
        scan.isolated_lvm()
        with ExitStack() as scope:
            mapped, dev = scan.new_mapping(scope, identity[0])
            if kind == "crypto_LUKS":
                self.send("unlock")
                mapped, dev = scan.new_mapping(scope, dev, encrypted=mapped, display_name=path)
                kind = probe(mapped)
            if kind == "LVM2_member":
                if lv == "auto":
                    mapped, dev = scan.lvm_auto(scope, mapped, dev, probe_fn=probe)
                else:
                    mapped, dev = scan.lvm(scope, mapped, dev, lv)
            scan.require(probe(mapped) == "ext4", "Select an ext4 volume or a linear LVM volume containing ext4.")
            count = premount.worker_count()
            self.send("starting", workers=count, ready=0, percent=0)
            with ExitStack() as workers:
                self.info, channels = premount.start_workers(workers, count, self.progress)
                scanner_meta = dict(self.info)
                try:
                    ver = tuple(int(p) for p in self.info["engine"].split(".")[:2])
                except ValueError:
                    ver = (0, 0)
                scanner_meta["nested_review_callback"] = ver >= (1, 5)
                if ver < (1, 5):
                    scanner_meta["engine_note"] = "ClamAV LTS engine (without 1.5 nested-layer review callback)."
                self.scanner_meta = scanner_meta
                reference = json.loads((HERE/"reference.json").read_bytes())
                installed = json.loads((HERE/"sources.json").read_bytes())
                self.stats = RescueWalk(channels, self, reference, installed)
                self.stats.track_definitions(self.info, workers)
                self.send("scanning", scanner=scanner_meta)
                folder = scan.scan_folder(scope, "/run")
                fd = scan.mount(scope, "root", mapped, dev, folder)
                self.stats.set_volume_budget(fd)
                scope.enter_context(workers.pop_all())
                self.stats.run(fd)
                if not self.stats.d["submitted"]:
                    self.stats.record("gaps", "root", "No non-empty regular files inspected")
        scan.checkpoint()
        return dict(status="complete", scanner=self.scanner_meta, incomplete=bool(self.stats.d["gaps"]),
                    message="", **self.stats.d)

    def scan(self, path, lv):
        scan.require(path in self.inputs and (lv == "auto" or scan.LV.fullmatch(lv)) and not self.saved,
                     "Invalid selection.")
        scan.CANCELLED = False
        self.stats = None
        self.scanner_meta = None
        self.next_update = 0
        self.start = time.monotonic()
        started = scan.timestamp()
        try:
            result = self.inspect(path, lv)
        except ERRORS as exc:
            stopped = isinstance(exc, ValueError) and str(exc) == "Cancelled"
            message = "Stopped by request." if stopped else "Scan incomplete. " + reports.text(str(exc), 360)
            result = dict(status="cancelled" if stopped else "failed", message=message)
            if self.stats is not None:
                result.update(partial=True, incomplete=True,
                              scanner=self.scanner_meta or self.info, **self.stats.d)
        doc = dict(format=reports.FORMAT, origin="rescue", device=path,
                   request=self.destination[0] if self.destination else secrets.token_hex(16),
                   scope="One selected ext4 volume. Paths and indicators are untrusted.",
                   started_utc=started, finished_utc=scan.timestamp(), **result)
        raw = scan.encode(doc) + b"\n"
        self.send("result", doc=reports.decode(raw, doc["request"]))
        self.doc = raw

    def run(self):
        self.refresh()
        while True:
            args = self.read()
            try:
                if args == ["refresh"]:
                    self.refresh()
                elif len(args) == 3 and args[0] == "scan":
                    self.scan(*args[1:])
                elif args == ["save"] and self.destination and self.doc and not self.saved:
                    deliver(self.destination, self.doc)
                    self.saved = True
                    self.send("saved")
                elif args in (["reboot"], ["poweroff"]):
                    os.sync()
                    subprocess.run([scan.tool("systemctl"), "--no-block", args[0]], env=scan.ENV,
                                   check=True, timeout=30, start_new_session=True)
                    return
            except ERRORS as exc:
                self.send("error", message=reports.text(str(exc), 300))


def main():
    os.umask(0o077)
    args = Path("/proc/cmdline").read_text().split()
    scan.require("boot=live" in args and Path("/run/live/medium/live/rescue.squashfs").is_file(),
                 "Debian Live required")
    for ns in ("mnt", "net"):
        scan.require(os.stat("/proc/1/ns/"+ns).st_ino != os.stat("/proc/self/ns/"+ns).st_ino,
                     "Private namespaces required")
    for flags in (["--bind", HERE, HERE], ["-o", "remount,bind,ro,nosuid,nodev", HERE]):
        scan.run("mount", "-n", "-i", *flags)
    scan.media()
    for sig in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, scan.cancel)
    user = pwd.getpwnam("hearth")
    env = dict(scan.ENV, HOME=user.pw_dir, DISPLAY=os.environ["DISPLAY"], XAUTHORITY=os.environ["XAUTHORITY"],
               LC_ALL="C.UTF-8", XDG_RUNTIME_DIR="/run/hearth", NO_AT_BRIDGE="1")
    with subprocess.Popen(["/usr/bin/python3", "-IB", str(HERE/"app.py")],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env,
                          user=user.pw_uid, group=user.pw_gid, extra_groups=[grp.getgrnam("audio").gr_gid],
                          bufsize=0) as ui:
        try:
            pins = [s.partition("=")[2] for s in args if s.startswith("hearthav.account=")]
            Session(ui, boot(args), pins[0] if len(pins) == 1 else None).run()
        except BrokenPipeError:
            if ui.poll() is None:
                raise
        finally:
            ui.terminate()


if __name__ == "__main__":
    main()

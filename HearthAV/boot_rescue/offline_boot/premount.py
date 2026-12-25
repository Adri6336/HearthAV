# SPDX-License-Identifier: GPL-2.0-only
"""Read-only early boot scan of the already resolved, still unmounted system volume."""
import contextlib
import json
import os
from pathlib import Path
import re
import resource
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import termios
import time
import tty

HERE = Path(__file__).resolve().parent
RUN = Path("/run/hearthav-offline")
if __name__ == "__main__":
    if (HERE != Path("/usr/lib/hearthav-premount") or not sys.flags.isolated or
            not sys.flags.no_site or os.getresuid() != (0, 0, 0)):
        sys.exit("Only the private offline boot image can run this program.")
    sys.path.insert(0, str(HERE))
import offline_report as reports
import recovery as scan


MAX_RESPAWNS = 5


def worker_count():
    """Reserve space for Linux, SquashFS live RAM and extraction before adding engines."""
    with open("/proc/meminfo", encoding="ascii") as stream:
        mib = next((int(line.split()[1]) // 1024 for line in stream
                    if line.startswith("MemAvailable:")), 0)
    return max(1, min(6, len(os.sched_getaffinity(0)), (mib - 2560) // 2048))


class _WorkerFleet:
    """Own each scan worker's ExitStack independently so dead workers can be retired and respawned."""
    def __init__(self):
        self._owned = {}
        self.info = None

    def register(self, channel, wstack):
        self._owned[channel] = wstack

    def retire(self, channel, *, force_kill=False):
        wstack = self._owned.pop(channel, None)
        if wstack is not None:
            if force_kill:
                with contextlib.suppress(BaseException):
                    wstack.__exit__(ValueError, ValueError("Offline worker retired"), None)
            else:
                with contextlib.suppress(BaseException):
                    wstack.close()
        else:
            with contextlib.suppress(OSError, AttributeError):
                channel.close()

    def spawn(self, pulse=None):
        wstack = contextlib.ExitStack()
        try:
            channel = wstack.enter_context(scan.worker_channel())
            deadline = time.monotonic() + 560
            while True:
                if callable(pulse):
                    pulse()
                scan.require(time.monotonic() < deadline, "Scanner startup timed out")
                if select.select([channel], [], [], 1)[0]:
                    break
            started = scan.greeting(scan.packet(channel))
            scan.require(self.info is None or started == self.info, "Inconsistent offline scanners")
            self.info = started
            channel.settimeout(240)
            self._owned[channel] = wstack
            return channel
        except BaseException:
            with contextlib.suppress(BaseException):
                wstack.__exit__(ValueError, ValueError("Worker startup failed"), None)
            raise

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        first_err = None
        for ch, ws in list(self._owned.items()):
            self._owned.pop(ch, None)
            try:
                if exc_type is not None:
                    ws.__exit__(exc_type, exc_val, exc_tb)
                else:
                    ws.close()
            except BaseException as exc:
                if first_err is None:
                    first_err = exc
        if exc_type is None and first_err is not None:
            raise first_err
        return False


class WorkerChannels(list):
    """List of active worker channels carrying a lifecycle manager for retirement/respawn."""
    def __init__(self, channels, fleet=None):
        super().__init__(channels)
        self.fleet = fleet


def start_workers(stack, count, pulse):
    # Spawn every worker before mounting the volume. They inherit no target
    # descriptors and each owns an isolated engine, socket and temporary directory.
    fleet = stack.enter_context(_WorkerFleet())
    channels = []
    for _ in range(count):
        wstack = contextlib.ExitStack()
        try:
            channel = wstack.enter_context(scan.worker_channel())
        except BaseException:
            with contextlib.suppress(BaseException):
                wstack.close()
            raise
        fleet.register(channel, wstack)
        channels.append(channel)
    pending = set(channels)
    deadline = time.monotonic() + 560
    info = None
    ready = 0
    owner = getattr(pulse, "__self__", None)
    notify_ready = getattr(owner, "worker_ready", None) if owner is not None else None
    while pending:
        pulse()
        scan.require(time.monotonic() < deadline, "Scanner startup timed out")
        for channel in select.select(list(pending), [], [], 1)[0]:
            started = scan.greeting(scan.packet(channel))
            scan.require(info is None or started == info, "Inconsistent offline scanners")
            info = started
            fleet.info = started
            channel.settimeout(240)
            pending.remove(channel)
            ready += 1
            if callable(notify_ready):
                notify_ready(ready, count)
    return info, WorkerChannels(channels, fleet=fleet)


class OfflineWalk(scan.Walk):
    """Exactly one pinned regular file in flight per channel, with no stale replies."""
    def __init__(self, channels, ui, reference, sources=None, *, max_respawns=MAX_RESPAWNS):
        super().__init__(None, progress=ui.progress)
        self.ui = ui
        self.idle = list(channels)
        self.active = {}
        self._fleet = getattr(channels, "fleet", None)
        self.max_respawns = max_respawns
        self.respawns = 0
        self.reference = reference
        self.sources = sources or {}
        self.d.update(workers=len(channels), reference=0, first_reference=[],
                      sources=0, first_sources=[])

    def _retire_worker(self, channel, *, force_kill=False):
        if self._fleet is not None:
            self._fleet.retire(channel, force_kill=force_kill)
        else:
            with contextlib.suppress(OSError, AttributeError):
                channel.close()
        if (self._fleet is not None and not scan.CANCELLED
                and self.respawns < self.max_respawns):
            self.respawns += 1
            try:
                fresh = self._fleet.spawn(pulse=lambda: self.ui.waiting(self.d))
                self.idle.append(fresh)
            except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
                pass

    def submit(self, fd, key, st):
        while not self.idle:
            if not self.active:
                raise ValueError("No healthy offline scan workers remaining")
            self.receive()
        scan.checkpoint()
        # A local pin failure belongs to this file, not the idle worker.
        pinned = os.dup(fd)
        while True:
            if not self.idle:
                if not self.active:
                    os.close(pinned)
                    self.record("gaps", key, "Could not dispatch offline file")
                    raise ValueError("Could not dispatch offline file") from None
                try:
                    self.receive()
                except BaseException:
                    os.close(pinned)
                    raise
                continue
            channel = self.idle.pop()
            try:
                socket.send_fds(channel, [os.fsencode(key)], [pinned])
                self.active[channel] = (time.monotonic() + channel.gettimeout(), pinned, key, st)
                return
            except OSError:
                self._retire_worker(channel, force_kill=True)
                if not self.idle and not self.active:
                    os.close(pinned)
                    self.record("gaps", key, "Could not dispatch offline file")
                    raise ValueError("Could not dispatch offline file") from None

    def receive(self):
        now = time.monotonic()
        expired = [ch for ch, item in list(self.active.items()) if now >= item[0]]
        if expired:
            for channel in expired:
                _, fd, key, _ = self.active.pop(channel)
                if fd is not None:
                    os.close(fd)
                self.record("gaps", key, "Offline worker timed out")
                self._retire_worker(channel, force_kill=True)
            if not self.active and not self.idle:
                raise ValueError("Recovery worker timed out")
            return
        deadline = min(item[0] for item in self.active.values())
        left = max(0.0, deadline - now)
        try:
            ready = select.select(list(self.active), [], [], min(0.5, left))[0]
        except OSError:
            raise ValueError("Offline worker unavailable") from None
        for channel in ready:
            expiration, fd, key, st = self.active.pop(channel)
            retired = False
            try:
                if time.monotonic() > expiration:
                    self.record("gaps", key, "Offline worker timed out")
                    retired = True
                    self._retire_worker(channel, force_kill=True)
                else:
                    digest, findings = scan.result(scan.packet(channel))
                    worker_retired = any(
                        kind == "error" and "Signature worker interrupted" in reason
                        for kind, reason in findings
                    )
                    try:
                        self.complete(fd, key, st, digest, findings)
                    except OSError as exc:
                        self.record("gaps", key, f"Entry access failed (errno {exc.errno})")
                    if worker_retired:
                        retired = True
                        self._retire_worker(channel, force_kill=False)
            except (OSError, ValueError, RecursionError):
                self.record("gaps", key, "Offline worker could not complete the inspection")
                retired = True
                self._retire_worker(channel, force_kill=True)
            finally:
                if fd is not None:
                    os.close(fd)
            if not retired:
                self.idle.append(channel)
            elif not self.idle and not self.active:
                raise ValueError("Offline worker failed")
        if time.monotonic() - self.last >= 0.5:
            self.ui.percent = self.percent()
            self.ui.skipped_snapshots = self.skipped_snapshots
            self.ui.waiting(self.d)
            self.last = time.monotonic()

    def source_entry(self, key, st):
        return self.sources.get(key)

    def recognized(self, fd, key, st, digest, findings):
        # Never classify a match, an error or a partial verdict as expected.
        if (not digest or st.st_nlink != 1 or st.st_mode & 0o6022 or scan.PROTECTED.fullmatch(key)
                or any(kind in ("match", "error") or " / incomplete: " in reason
                       for kind, reason in findings)):
            return None
        reasons = sorted(reason for kind, reason in findings if kind == "review")
        if not reasons:
            return None
        if (not st.st_uid and not st.st_gid
                and self.reference.get(key) == [digest, stat.S_IMODE(st.st_mode), reasons]):
            group = "reference"
        elif (stat.S_IMODE(st.st_mode) == (0o755 if key.startswith(reports.CORE_DIR) else 0o644)
              and len(reasons) == len(findings)
              and self.source_entry(key, st) == [st.st_uid, st.st_gid, digest, reasons]):
            group = "sources"
        else:
            return None
        try:
            return group if not os.listxattr(fd) else None
        except OSError:
            return None

    def complete(self, fd, key, st, digest, findings):
        # Enrich only after the full scanner reply. Check file stability before
        # recording either group, preserving any separate coverage warnings.
        group = self.recognized(fd, key, st, digest, findings)
        if not group:
            return super().complete(fd, key, st, digest, findings)
        super().complete(fd, key, st, digest, [(k, r) for k, r in findings if k != "review"])
        limit = reports.REFERENCE_LIMIT if group == "reference" else reports.SOURCE_LIMIT
        for kind, reason in findings:
            if kind == "review":
                self.d[group] += 1
                if len(self.d["first_" + group]) < limit:
                    self.d["first_" + group].append(dict(path=key, reason=reason, sha256=digest))

    def _release_unfinished(self, *, expired_only=False):
        now = time.monotonic()
        for channel, (deadline, fd, key, _) in list(self.active.items()):
            if expired_only and now < deadline:
                continue
            self.active.pop(channel)
            if fd is not None:
                os.close(fd)
            self.record("gaps", key, "Offline worker timed out" if expired_only else "Offline reply unavailable")
            self._retire_worker(channel, force_kill=True)

    def run(self, root):
        failure = None
        try:
            try:
                self.walk(root, "root", os.fstat(root).st_dev)
            except ValueError as exc:
                if not scan.CANCELLED or str(exc) != "Cancelled":
                    failure = exc
            # Stop new submissions on cancellation or failure. Keep healthy
            # in-flight replies under their original absolute deadlines.
            while self.active:
                pending = len(self.active)
                try:
                    self.receive()
                except ValueError as exc:
                    failure = failure or exc
                    self._release_unfinished(expired_only=True)
                    if len(self.active) == pending:
                        break  # No channel retired, e.g. selector unavailable.
            if failure is not None:
                raise failure
        finally:
            self._release_unfinished()


class Console:
    """An ANSI console needs neither a graphics stack nor the user's profile."""
    def __init__(self):
        self.start = time.monotonic()
        self.terminal = os.isatty(0) and os.isatty(1)
        self.attrs = None
        self.info = None
        self.workers = 1
        self.workers_ready = 0
        self.percent = None
        self.skipped_snapshots = 0
        self.stats = None
        self.device = "system"

    def __enter__(self):
        if self.terminal:
            try:
                self.attrs = termios.tcgetattr(0)
                tty.setcbreak(0)
                print("\033[2J\033[?25l", end="", flush=True)
            except termios.error:
                self.terminal = False
        return self

    def __exit__(self, *_):
        if self.attrs is not None:
            with contextlib.suppress(termios.error):
                termios.tcsetattr(0, termios.TCSANOW, self.attrs)
            print("\033[0m\033[?25h\n", flush=True)

    def key(self, wait):
        if not self.terminal:
            return b""
        if select.select([0], [], [], wait)[0]:
            return os.read(0, 1)
        return b""

    def worker_ready(self, ready, total):
        self.workers_ready = ready
        self.workers = total
        self.draw("Starting the scanner", None,
                  f"Loaded {ready} of {total} scan workers ({int(ready * 100 / max(1, total))}%). Press Q to stop.")

    def _progress_bar(self, width=32):
        pct = self.percent
        if pct is None and not self.info:
            pct = int(self.workers_ready * 100 / max(1, self.workers))
        if pct is not None:
            pct = max(0, min(100, int(pct)))
            filled = int(width * pct / 100)
            bar = "\033[1;33m" + "#" * filled + "\033[0;37m" + "-" * (width - filled) + "\033[0m"
            return f"[{bar}] \033[1;37m{pct:>3d}%\033[0m"
        elapsed = int(time.monotonic() - self.start)
        idx = elapsed % max(1, width - 4)
        bar = "-" * idx + "\033[1;33m////\033[0;37m" + "-" * (width - 4 - idx)
        return f"[{bar}\033[0m]   --%"

    def frame(self, title, data, hint):
        elapsed = int(time.monotonic() - self.start)
        counts = {key: data.get(key, 0) for key in reports.COUNTS}
        engine = ("Loading local ClamAV signatures (%d/%d workers)" % (self.workers_ready, self.workers)
                  if not self.info else
                  "ClamAV {engine}   /   Database {database}   /   {signatures:,} signatures".format(**self.info))
        snap_note = (f"  Timeshift skips {self.skipped_snapshots:>12,}       "
                     if self.skipped_snapshots else "  HearthAV build  {:>12,}       ".format(data.get("sources", 0)))
        lines = [
            "\033[1;37;48;5;237m  HEARTHAV   /   Ar Lorg Dóchais                        OFFLINE SCAN  \033[0m",
            "\033[38;5;166m  ====================================================================\033[0m",
            "",
            "       .---.       \033[1;37m" + title[:52] + "\033[0m",
            "      /  ^  \\",
            "     | \033[38;5;209m /\\  \033[0m |     System volume     " + self.device,
            "     | \033[1;33m(  ) \033[0m |     Elapsed           %02d:%02d:%02d" % (elapsed//3600, elapsed//60%60, elapsed%60),
            "      \\  V  /      Access            Read-only   /   ext4",
            "       '---'",
            "  " + engine,
            "",
            "  Progress        " + self._progress_bar(32),
            "",
            "  Files checked   {submitted:>12,}       Folders       {directories:>12,}".format(**counts),
            "  Matches         {matches:>12,}       For review    {reviews:>12,}".format(**counts),
            "  Coverage gaps   {gaps:>12,}       GiB seen      {:>12.2f}".format(counts["bytes"]/1024**3, **counts),
            "  Pop!_OS signals {:>12,}       Workers       {:>12}".format(data.get("reference", 0), self.workers),
            snap_note + "Regular files only",
            "\033[38;5;166m  --------------------------------------------------------------------\033[0m",
            "  " + hint[:72],
        ]
        cols, rows = shutil.get_terminal_size((80, 24))
        pad_x = " " * max(0, (cols - 72) // 2)
        pad_y = max(0, (rows - len(lines)) // 2)
        return tuple([""] * pad_y + [pad_x + row for row in lines])

    def draw(self, title, stats=None, hint="Press Q to stop and continue into Linux."):
        if self.terminal:
            print("\033[H" + "\033[K\r\n".join(self.frame(title, stats or {}, hint)) + "\033[K\033[J",
                  end="", flush=True)
        else:
            print("HearthAV", title, (stats or {}).get("submitted", 0), "files", flush=True)

    def starting(self):
        self.progress(None)

    def waiting(self, stats):
        # The worker still has the file open. Drain its reply before allowing
        # cancellation to close it and unwind the read-only mapping.
        if self.key(0).lower() == b"q":
            scan.cancel()
        if scan.CANCELLED:
            self.draw("Stopping the scan", stats, "Finishing active files before releasing the drive.")
        else:
            self.draw("Inspecting the system drive", stats)

    def progress(self, stats):
        # Keep the live counts, including the last reply received before Q.
        self.stats = stats
        if self.key(0).lower() == b"q":
            scan.cancel()
        scan.checkpoint()
        self.draw("Starting the scanner" if stats is None else "Inspecting the system drive", stats)

    def interrupted(self, error):
        stopped = type(error) is ValueError and str(error) == "Cancelled"
        message = ("Stopped by request." if stopped else
                   "Incomplete scan. " + reports.text(str(error), 360))
        result = dict(status="cancelled" if stopped else "failed", message=message)
        if self.stats is not None:
            result.update(partial=True, incomplete=True, scanner=self.info, **self.stats)
            result["message"] += " Partial results only."
        return result

    def finish(self, doc):
        end = time.monotonic() + 12
        while True:
            left = max(0, int(end - time.monotonic() + 0.99))
            hint = f"Report in memory. Linux starts in {left}s. Press Enter to continue."
            if doc["status"] != "complete":
                hint = doc["message"][:52] + "  Linux in " + str(left) + "s."
            self.draw(reports.verdict(doc), doc, hint)
            if not self.terminal or not left or self.key(1) in (b"\r", b"\n"):
                break


def verify_root(value):
    path = Path(value).resolve(strict=True)
    scan.require(path.parent == Path("/dev") and (scan.SOURCE.fullmatch(str(path))
                 or re.fullmatch("dm-[0-9]+", path.name)), "Unsupported root device")
    st = path.lstat()
    scan.require(stat.S_ISBLK(st.st_mode) and st.st_uid == 0, "Expected a root-owned block device")
    node = scan.sysblock(st.st_rdev)
    scan.require(node.resolve(strict=True).name == path.name and not any((node/"holders").iterdir()),
                 "The system volume is already in use")
    scan.require(not any(row.split()[2] == scan.devno(st.st_rdev) for row in
                          Path("/proc/self/mountinfo").read_text().splitlines()), "Root is already mounted")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_EXCL)
    try:
        scan.require(os.fstat(fd).st_rdev == st.st_rdev, "Root device changed")
    finally:
        os.close(fd)
    return path, st.st_rdev


def prepare():
    for ns in ("mnt", "net"):
        scan.require(os.stat("/proc/1/ns/"+ns).st_ino != os.stat("/proc/self/ns/"+ns).st_ino,
                     "Private mount and network namespaces required")
    scan.require(Path("/proc/1/comm").read_text().strip() != "systemd" and not Path("/root/etc").exists(),
                 "Expected the initramfs before the system mount")
    tool = HERE/"mount"
    scan.trusted(tool, executable=True)
    for args in (["--bind", HERE, HERE], ["-o", "remount,bind,ro,nosuid,nodev", HERE],
                 ["-t", "tmpfs", "-o", "nosuid,nodev,noexec,mode=1777,size=1G", "tmpfs", "/tmp"]):
        subprocess.run([tool, "-n", "-i", *args], cwd="/", env=scan.ENV, check=True, timeout=10)
    scan.media()


def inspect(root, ui):
    prepare()
    path, dev = verify_root(root)
    ui.device = str(path)
    ui.workers = worker_count()
    ui.draw("Starting the scanner")
    indexes = []
    for name in ("reference.json", "sources.json"):
        metadata = HERE / name
        scan.trusted(metadata, readonly=True)
        index = json.loads(metadata.read_bytes())
        scan.require(isinstance(index, dict), "Invalid software reference")
        indexes.append(index)
    with contextlib.ExitStack() as workers:
        info, channels = start_workers(workers, ui.workers, ui.starting)
        ui.info = info
        stats = OfflineWalk(channels, ui, *indexes)
        stats.track_definitions(info, workers)
        ui.percent = 0
        ui.progress(stats.d)
        scan.require((path, dev) == verify_root(root), "Root device changed during startup")
        with contextlib.ExitStack() as scope:
            folder = scan.scan_folder(scope, RUN)
            mapped, number = scan.new_mapping(scope, dev)
            fd = scan.mount(scope, "root", mapped, number, folder)
            stats.set_volume_budget(fd)
            scope.enter_context(workers.pop_all())
            stats.run(fd)
            if not stats.d["submitted"]:
                stats.record("gaps", "root", "No non-empty regular files inspected")
            ui.percent = 100
            ui.skipped_snapshots = stats.skipped_snapshots
            ui.draw("Closing the read-only scan", stats.d, "Releasing scanner and device handles…")
    scan.checkpoint()
    return dict(status="complete", scanner=info, incomplete=bool(stats.d["gaps"]), message="",
                scope="Regular files on the root ext4 volume only. Treat paths and indicators as untrusted.",
                **stats.d)


def main(root):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    request = (HERE/"request").read_text().strip()
    scan.require(re.fullmatch("[a-f0-9]{32}", request) and
                 ("hearthav.scan=" + request) in Path("/proc/cmdline").read_text().split(),
                 "Offline request mismatch")
    RUN.mkdir(mode=0o700)
    for sig in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, scan.cancel)
    with Console() as ui:
        start = scan.timestamp()
        try:
            result = inspect(root, ui)
        except (OSError, ValueError, subprocess.SubprocessError, RecursionError) as error:
            result = ui.interrupted(error)
        doc = dict(format=reports.FORMAT, request=request, started_utc=start, finished_utc=scan.timestamp(),
                   device=ui.device, **result)
        raw = scan.encode(doc) + b"\n"
        reports.decode(raw, request)
        with (RUN/"result.tmp").open("xb") as out:
            out.write(raw)
        (RUN/"result.tmp").rename(RUN/"result.json")
        ui.finish(doc)


if __name__ == "__main__":
    main(sys.argv[1])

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
import rescue_pipeline as pipeline
import rescue_power_therm as therm

ERRORS = (OSError, ValueError, RecursionError, subprocess.SubprocessError)
UUID = r"[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}"
SUPPORTED_FS = ("ext4", "btrfs", "xfs")
SUPPORTED_BLOCK_TYPES = ("crypto_LUKS", *SUPPORTED_FS, "LVM2_member")
HEX64 = re.compile(r"[a-f0-9]{64}")


def _normalize_mode(raw):
    if raw in ("quick", "quick_forensic"):
        return "quick_forensic"
    return "full_deep"


def _total_ram_gib():
    try:
        for line in Path("/proc/meminfo").read_text(encoding="ascii", errors="ignore").splitlines():
            if line.startswith("MemTotal:"):
                kib = int(line.split()[1])
                return max(1.0, kib / (1024.0 * 1024.0))
    except (OSError, ValueError, IndexError):
        pass
    return 8.0


def boot(args):
    keys = ["hearthav.rescue=", "hearthav.esp=", "hearthav.cert="]
    values = [[s[len(k):] for s in args if s.startswith(k)] for k in keys]
    if not any(values):
        return None
    scan.require(all(len(v) == 1 and re.fullmatch(pattern, v[0])
                     for v, pattern in zip(values, (r"[a-f0-9]{32}", UUID, r"[a-f0-9]{64}"))),
                 "Invalid return destination")
    return tuple(v[0] for v in values)


LIVESNAP_KEY_PATH = Path("/run/hearthav/livesnap.key")


def boot_extras(args):
    """Parse optional HearthRescue v2 cmdline flags fail-closed without changing boot()'s 3-tuple contract."""
    snaps = [s[len("hearthav.livesnap="):] for s in args if s.startswith("hearthav.livesnap=")]
    modes = [s[len("hearthav.mode="):] for s in args if s.startswith("hearthav.mode=")]
    if len(snaps) > 1 or (len(snaps) == 1 and not HEX64.fullmatch(snaps[0])):
        raise ValueError("Invalid live snapshot boot argument")
    if len(modes) > 1 or (len(modes) == 1 and modes[0] not in ("quick", "full")):
        raise ValueError("Invalid scan mode boot argument")
    return {
        "livesnap": snaps[0] if snaps else None,
        "mode": modes[0] if modes else None,
    }


def _load_livesnap_verify_key(key_path=LIVESNAP_KEY_PATH):
    """Read an optional trusted HMAC key with O_NOFOLLOW and strict permission checks."""
    try:
        fd = os.open(key_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        import stat
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o077) or not (16 <= st.st_size <= 4096):
            return None
        data = os.read(fd, 4097)
        return data if 16 <= len(data) <= 4096 else None
    except OSError:
        return None
    finally:
        os.close(fd)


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
            if kind in SUPPORTED_BLOCK_TYPES:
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


def _verify_esp_livesnap(destination, livesnap_sha256, *, verify_key=None, offline_entries=None):
    """Verify an optional desktop-staged Tier-A cross-view snapshot from the ESP read-only."""
    if not destination or not livesnap_sha256:
        return {"available": False, "status": "unavailable", "valid": False, "detected": False,
                "severity": "LOW", "reasons": ["no_livesnap_staged"], "livesnap_sha256": None,
                "offline_entries_available": offline_entries is not None}
    request, part, _ = destination
    candidates = []
    for path in partitions():
        try:
            if probe(path, "PART_ENTRY_UUID").lower() == part:
                candidates.append(path)
        except ERRORS:
            continue
    if len(candidates) != 1:
        return {"available": False, "status": "esp_not_found", "valid": False, "detected": True,
                "severity": "HIGH", "reasons": ["esp_partition_not_unique"], "livesnap_sha256": livesnap_sha256,
                "offline_entries_available": offline_entries is not None}
    path, = candidates
    try:
        dev = scan.source(path)[0]
        scan.require(probe(path) == "vfat", "Expected a FAT EFI partition.")
        with tempfile.TemporaryDirectory(dir="/run") as folder, ExitStack() as stack:
            options = "nosuid,nodev,noexec,umask=0077"
            scan.run("mount", "-i", "-n", "-t", "vfat", "-o", "ro," + options, path, folder)
            stack.callback(scan.unmount, Path(folder))
            scan.require(os.stat(folder).st_dev == dev, "Unexpected EFI device.")
            snap_path = Path(folder) / "EFI" / ("hearthav-" + request + ".vsnap")
            raw = reports.read(snap_path, 16 * 1024**2, 0)
        eff_key = verify_key if verify_key is not None else _load_livesnap_verify_key()
        try:
            parsed_sig = json.loads(raw.decode("utf-8", "strict"))
        except Exception:
            parsed_sig = None
        if isinstance(parsed_sig, dict):
            top_alg = str(parsed_sig.get("sig_alg", "")).upper()
            sig_obj = parsed_sig.get("signature")
            nested_alg = str(sig_obj.get("alg", "")).upper() if isinstance(sig_obj, dict) else ""
            is_unsigned = top_alg == "NONE" or (not top_alg and not isinstance(sig_obj, dict))
            claims_hmac = top_alg.startswith("HMAC") or nested_alg.startswith("HMAC")
        else:
            is_unsigned = False
            claims_hmac = False
        if is_unsigned and not claims_hmac:
            return {
                "available": True,
                "status": "unsigned",
                "valid": False,
                "detected": True,
                "severity": "HIGH",
                "reasons": ["livesnap_unsigned"],
                "livesnap_sha256": livesnap_sha256,
                "offline_entries_available": offline_entries is not None,
            }
        if claims_hmac and eff_key is None:
            return {
                "available": True,
                "status": "unverified_missing_key",
                "valid": False,
                "detected": True,
                "severity": "HIGH",
                "reasons": ["livesnap_missing_hmac_verify_key"],
                "livesnap_sha256": livesnap_sha256,
                "offline_entries_available": offline_entries is not None,
            }
        entries_list = list(offline_entries) if offline_entries is not None else []
        res = pipeline.verify_crossview_snapshot(raw, livesnap_sha256, entries_list, verify_key=eff_key)
        return {
            "available": True,
            "status": "verified" if res.get("valid") else "mismatch",
            "valid": bool(res.get("valid")),
            "detected": bool(res.get("detected")),
            "severity": str(res.get("severity", "LOW")),
            "reasons": list(res.get("reasons", []))[:64],
            "livesnap_sha256": livesnap_sha256,
            "offline_entries_available": offline_entries is not None,
        }
    except ERRORS:
        return {"available": False, "status": "unreadable", "valid": False, "detected": True,
                "severity": "HIGH", "reasons": ["livesnap_read_failed"], "livesnap_sha256": livesnap_sha256,
                "offline_entries_available": offline_entries is not None}


class Session:
    def __init__(self, ui, destination, account=None, extras=None):
        self.ui = ui
        self.destination = destination
        self.account = account
        self.extras = dict(extras) if isinstance(extras, dict) else {}
        self.doc = None
        self.saved = False
        self.inputs = {}
        self.scanner_meta = None
        self.governor = therm.TriDomainGovernor()
        self.prev_thermal = None
        self.last_telemetry = {}
        self.v2_meta = {}
        self.checkpoint_triggered = False
        self.active_mode = _normalize_mode(self.extras.get("mode"))
        self.next_telemetry = 0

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
        self.sample_and_emit_telemetry(force=True)

    def sample_and_emit_telemetry(self, *, force=False):
        now = time.monotonic()
        if not force and now < self.next_telemetry:
            return None
        self.next_telemetry = now + 1.0
        thermal = therm.sample_hwmon_sensors(prev_nvme=self.prev_thermal, prev_snapshot=self.prev_thermal,
                                             now_monotonic=now)
        self.prev_thermal = thermal
        battery = therm.sample_battery_state()
        decision = self.governor.step(thermal, battery, now_monotonic=now)
        payload = {
            "cpu_temp_c": thermal.cpu_temp_c,
            "nvme_temp_c": thermal.nvme_temp_c,
            "on_ac": battery.on_ac,
            "battery_soc_pct": battery.capacity_pct,
            "battery_status": battery.status,
            "battery_temp_c": battery.temp_c,
            "est_minutes_remaining": battery.est_minutes_remaining,
            "governor": therm.DEFAULT_GOVERNOR,
            "recommended_mode": decision.recommended_mode,
            "auto_checkpoint": decision.auto_checkpoint,
            "pause_reason": decision.pause_reason,
            "sensor_degraded": decision.sensor_degraded,
            "dimmed_backlight": decision.dim_backlight,
        }
        self.last_telemetry = payload
        try:
            self.send("telemetry", **payload)
        except BrokenPipeError:
            pass
        if decision.auto_checkpoint and not self.checkpoint_triggered:
            self.checkpoint_triggered = True
            try:
                self.send("checkpoint", reason=decision.pause_reason or "low_battery",
                          battery_soc_pct=battery.capacity_pct,
                          est_minutes_remaining=battery.est_minutes_remaining)
            except BrokenPipeError:
                pass
            scan.cancel()
        return decision

    def waiting(self, stats):
        if select.select([self.ui.stdout], [], [], 0)[0] and self.read() == ["stop"]:
            scan.cancel()
        if time.monotonic() >= self.next_update:
            self.next_update = time.monotonic() + .45
            pct = self.stats.percent() if self.stats is not None else None
            self.send("progress", stopping=scan.CANCELLED, elapsed=int(time.monotonic()-self.start),
                      percent=pct,
                      counts={key: stats[key] for key in reports.COUNTS} if stats else {})
            self.sample_and_emit_telemetry()

    def progress(self, stats=None):
        self.waiting(stats)
        scan.checkpoint()

    def worker_ready(self, ready, total):
        self.send("starting", workers=total, ready=ready, percent=int(ready * 100 / max(1, total)))

    def inspect(self, path, lv, mode=None):
        eff_mode = _normalize_mode(mode if mode is not None else self.active_mode)
        self.active_mode = eff_mode
        identity, kind, _ = self.inputs[path]
        scan.require(scan.source(path) == identity and probe(path) == kind, "Drive changed. Refresh the list.")
        scan.isolated_lvm()
        stage_timings = {}
        stages_run = []
        t_stage = time.monotonic()
        self.checkpoint_triggered = False
        self.v2_meta = {}
        batt = therm.sample_battery_state()
        planner = pipeline.ClamAVLastPlanner(ram_gib=_total_ram_gib())
        with ExitStack() as scope:
            scope.enter_context(therm.BacklightDimmer(enabled=not batt.on_ac))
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
            fs_kind = probe(mapped)
            scan.require(fs_kind in SUPPORTED_FS,
                         "Select an ext4, btrfs, or xfs volume, or a linear LVM volume containing one.")
            for st_name, st_label in (("S0_tpm_efivars", "Stage 0 · Firmware & TPM check"),
                                      ("S1_rawfs_esp", "Stage 1 · Boot & LUKS structure"),
                                      ("S2_rawfs_ext4_deleted", f"Stage 2 · {fs_kind} structural check"),
                                      ("S3_kernel_forensics", "Stage 3 · Kernel & initramfs check")):
                self.send("stage", stage=st_name, label=st_label, clamav_workers=0)
                stages_run.append(st_name)
            self.send("stage", stage="S4_crossview_diff", label="Stage 4 · Cross-view snapshot", clamav_workers=0)
            cv_status = _verify_esp_livesnap(self.destination, self.extras.get("livesnap"))
            stages_run.append("S4_crossview_diff")
            stage_timings["stages_0_to_4_s"] = round(max(0.0, time.monotonic() - t_stage), 3)
            self.send("stage", stage="S5_persistence_graph", label="Stage 5 · Persistence graph", clamav_workers=0)
            self.send("stage", stage="S6_dedup", label="Stage 6 · Single-pass dedup", clamav_workers=0)
            stages_run.extend(("S5_persistence_graph", "S6_dedup"))
            not_checked = []
            if not cv_status.get("available"):
                not_checked.append("v_live_crossview_unavailable")
            if not cv_status.get("offline_entries_available", False):
                not_checked.append("offline_entries_unavailable")
            not_checked.extend((
                "stage0_tpm_efivars_not_executed",
                "stage1_rawfs_esp_not_executed",
                "stage2_rawfs_fs_not_executed",
                "stage3_kernel_forensics_not_executed",
                "stage5_persistence_graph_not_executed",
                "stage6_dedup_not_executed",
            ))
            self.sample_and_emit_telemetry(force=True)
            clam_meta = {
                "workers": 0,
                "skipped_reason": None,
                "loaded_in_stages_0_to_6": False,
            }
            if eff_mode == "quick_forensic":
                clam_plan = planner.plan([], mode="quick_forensic")
                clam_meta["skipped_reason"] = clam_plan["skipped_reason"]
                not_checked.extend(clam_plan["not_checked"])
                self.send("stage", stage="S7_clamav_last", label="Stage 7 · ClamAV skipped (Battery Saver)",
                          clamav_workers=0)
                self.scanner_meta = dict(engine="forensic-only", signatures=1, database=1, landlock=3, db_time=1)
                self.v2_meta = {
                    "scan_mode": eff_mode,
                    "forensics": {"stages_run": stages_run, "stage_counts": {"filesystem": 1}, "findings": []},
                    "crossview": cv_status,
                    "thermal_power": dict(self.last_telemetry),
                    "epistemic_boundary": pipeline.build_epistemic_boundary({
                        "mode": eff_mode, "not_checked": not_checked,
                        "v_live_available": cv_status.get("available", False),
                        "status": "complete",
                    }),
                    "stage_timings": stage_timings,
                    "clamav_last": clam_meta,
                }
                return dict(status="complete", scanner=self.scanner_meta, incomplete=False,
                            regular=0, submitted=0, bytes=0, directories=0, symlinks=0, special=0, empty=0,
                            matches=0, reviews=0, gaps=0,
                            first_matches=[], first_reviews=[], first_gaps=[],
                            message="Quick forensic pass completed; Stage 7 ClamAV skipped.",
                            **self.v2_meta)
            t_s7 = time.monotonic()
            planned_workers = planner.workers_for_stage("S7_clamav_last", mode="full_deep")
            count = min(planned_workers, premount.worker_count()) if premount.worker_count() else planned_workers
            count = max(1, count)
            clam_meta["workers"] = count
            self.send("stage", stage="S7_clamav_last", label=f"Stage 7 · ClamAV-Last ({count} worker{'s' if count != 1 else ''})",
                      clamav_workers=count)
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
                fd = (scan.mount(scope, "root", mapped, dev, folder)
                      if fs_kind == "ext4"
                      else scan.mount(scope, "root", mapped, dev, folder, fs_type=fs_kind))
                self.stats.set_volume_budget(fd)
                scope.enter_context(workers.pop_all())
                self.stats.run(fd)
                if not self.stats.d["submitted"]:
                    self.stats.record("gaps", "root", "No non-empty regular files inspected")
            stages_run.append("S7_clamav_last")
            stage_timings["stage_7_clamav_s"] = round(max(0.0, time.monotonic() - t_s7), 3)
            self.v2_meta = {
                "scan_mode": eff_mode,
                "forensics": {"stages_run": stages_run, "stage_counts": {"matches": self.stats.d["matches"],
                              "reviews": self.stats.d["reviews"], "gaps": self.stats.d["gaps"]}, "findings": []},
                "crossview": cv_status,
                "thermal_power": dict(self.last_telemetry),
                "epistemic_boundary": pipeline.build_epistemic_boundary({
                    "mode": eff_mode, "not_checked": not_checked,
                    "v_live_available": cv_status.get("available", False),
                    "gaps": self.stats.d["gaps"], "status": "complete",
                }),
                "stage_timings": stage_timings,
                "clamav_last": clam_meta,
            }
        scan.checkpoint()
        return dict(status="complete", scanner=self.scanner_meta, incomplete=bool(self.stats.d["gaps"]),
                    message="", **self.stats.d, **self.v2_meta)

    def scan(self, path, lv, mode=None):
        scan.require(path in self.inputs and (lv == "auto" or scan.LV.fullmatch(lv)) and not self.saved,
                     "Invalid selection.")
        if mode is not None:
            scan.require(mode in ("quick", "full", "quick_forensic", "full_deep"), "Invalid scan mode.")
        scan.CANCELLED = False
        self.stats = None
        self.scanner_meta = None
        self.v2_meta = {}
        self.checkpoint_triggered = False
        self.next_update = 0
        self.next_telemetry = 0
        self.start = time.monotonic()
        started = scan.timestamp()
        try:
            result = self.inspect(path, lv) if mode is None else self.inspect(path, lv, mode=mode)
        except ERRORS as exc:
            stopped = isinstance(exc, ValueError) and str(exc) == "Cancelled"
            if self.checkpoint_triggered:
                message = "Paused safely on low battery or high battery temperature. Partial results preserved."
            else:
                message = "Stopped by request." if stopped else "Scan incomplete. " + reports.text(str(exc), 360)
            result = dict(status="cancelled" if stopped else "failed", message=message)
            if self.stats is not None:
                result.update(partial=True, incomplete=True,
                              scanner=self.scanner_meta or self.info, **self.stats.d)
            if self.v2_meta:
                result.update(self.v2_meta)
        doc = dict(format=reports.FORMAT, origin="rescue", device=path,
                   request=self.destination[0] if self.destination else secrets.token_hex(16),
                   scope="One selected Linux volume. Paths and indicators are untrusted.",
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
                elif len(args) == 4 and args[0] == "scan" and args[3] in ("quick", "full", "quick_forensic", "full_deep"):
                    self.scan(args[1], args[2], mode=args[3])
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
            Session(ui, boot(args), pins[0] if len(pins) == 1 else None, extras=boot_extras(args)).run()
        except BrokenPipeError:
            if ui.poll() is None:
                raise
        finally:
            ui.terminate()


if __name__ == "__main__":
    main()

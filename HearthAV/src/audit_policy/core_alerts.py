# SPDX-License-Identifier: GPL-2.0-only
"""Read redacted advisories and denial counters from the two optional services."""
import json
import os
from pathlib import Path
import socket
import stat
import struct
import time

from correlation import SUMMARIES
from firewall_adaptive import INBOUND_RULE_CATALOG as _WALL_INBOUND_RULES
from hearth_mesh_rules import MESH_RULE_CATALOG as _MESH_RULES

SHIELD = {
    "shield.blocked": "Direct execution from Downloads denied by kernel policy",
    "shield.configuration": "Protected system configuration event observed",
}
DENIALS = {
    "downloads": "Kernel policy blocked execution from Downloads.",
    "ssh": "Kernel policy blocked access to the SSH directory.",
    "gnupg": "Kernel policy blocked access to the GnuPG directory.",
    "cloud": "Kernel policy blocked access to cloud credentials.",
    "developer": "Kernel policy blocked access to developer credentials.",
    "startup": "Kernel policy blocked a change to a user startup or agent configuration file.",
    "browser": "Kernel policy blocked access to a browser profile.",
    "documents": "Kernel policy blocked a change to Documents.",
    "hardlink": "Kernel policy blocked a hard link involving a protected path.",
    "mapping": "Kernel policy blocked an executable mapping for a granted program.",
    "ptrace": "Kernel policy blocked process access involving a granted program.",
    "unresolved": "Kernel policy denied an operation because it could not resolve the path.",
}
COUNTER_SCOPES = {1: DENIALS.keys() - {"developer", "startup"}, 2: DENIALS.keys()}
NOTICES = {
    "sensor_unavailable": "Kernel alert stream unavailable. Check the sensor service.",
    "sensor_expired": "Some alerts expired before delivery. Check the service journal.",
    "telemetry_loss": "Kernel events were lost. Related activity may be missing.",
    "unified_initial": "No initial report from the additional protection service. Check its status.",
    "unified_backlog": "The desktop received only recent service alerts. Earlier history may be missing.",
    "unified_gap": "Some service alerts were missed between desktop checks. Review the service history.",
    "sensor_history": "Earlier sensor alerts are available in the service journal.",
    "policy_unavailable": "Kernel denial counters unavailable. Check the file policy service.",
    "policy_history": "Earlier kernel policy denials are available in the service journal.",
}


def endpoint(role, uid):
    # /run is administrator-owned. The service grants search to the enrolled UID.
    folder = Path(f"/run/hearthav-{role}-{uid}")
    try:
        info = folder.lstat()
    except FileNotFoundError:
        # An enabled instance can fail before the first successful connection.
        unit = f"/etc/systemd/system/multi-user.target.wants/hearthav-{role}@{uid}.service"
        if os.path.lexists(unit):
            raise ValueError("Enabled service has no runtime directory")
        return None, None
    if (not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o710 or
            not 61184 <= info.st_uid <= 65519 or info.st_uid == uid):
        raise ValueError("Unexpected service directory")
    return folder, info.st_uid


def snapshot(uid):
    folder, owner = endpoint("sensor", uid)
    if folder is None:
        return None
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as sock:
        sock.settimeout(.05)
        sock.connect(str(folder/"alerts"))
        _, peer, _ = struct.unpack("iII", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if peer != owner or peer == 0xFFFFFFFF:
            raise ValueError("Unexpected sensor peer")
        packet = sock.recv(4097)
        if len(packet) > 4096:
            raise ValueError("Oversized sensor response")
        return json.loads(packet.decode("ascii"))


def validate(packet, now):
    if type(packet) is not list or len(packet) != 2:
        raise ValueError("Invalid sensor packet")
    generation, rows = packet
    if (type(generation) is not int or not 0 < generation <= now or
            type(rows) is not list or len(rows) > 32):
        raise ValueError("Invalid sensor header")
    previous = 0
    for row in rows:
        if type(row) is not list or len(row) != 4:
            raise ValueError("Invalid sensor alert")
        number, rule, pid, ts = row
        if (type(number) is not int or not 0 < number < 1 << 64 or
                (previous and number != previous + 1) or type(rule) is not str or
                (rule not in SUMMARIES and rule != "telemetry_loss") or
                type(pid) is not int or not 0 <= pid < 1 << 31 or
                (pid == 0) != (rule == "telemetry_loss") or type(ts) is not int or not 0 < ts <= now):
            raise ValueError("Invalid sensor alert fields")
        previous = number
    return generation, rows


class Alerts:
    def __init__(self):
        self.generation = self.number = 0
        self.state = "off"

    def poll(self, emit):
        try:
            packet = snapshot(os.getuid())
            if packet is None and not self.generation:
                self.state = "off"
                return
            now = time.monotonic_ns()
            generation, rows = validate(packet, now)
        except (ValueError, OSError, RecursionError):
            if self.state != "unavailable":
                emit("error", "Kernel sensor", NOTICES["sensor_unavailable"], rule_id="coverage.sensor_unavailable")
            self.state = "unavailable"
            return
        self.state = "connected"
        if generation != self.generation:
            self.generation, self.number = generation, 0
        if rows and rows[0][0] > self.number + 1:
            emit("error", "Kernel sensor", NOTICES["sensor_expired"], rule_id="coverage.sensor_expired")
        historical = False
        for number, rule, pid, ts in rows:
            if number <= self.number:
                continue
            if now - ts > 60_000_000_000:
                historical = True
            elif rule == "telemetry_loss":
                emit("error", "Kernel sensor", NOTICES["telemetry_loss"], rule_id="coverage.telemetry_loss")
            else:
                emit("review", "Kernel sensor", f"{SUMMARIES[rule]} (PID {pid})", rule_id="sensor." + rule)
            self.number = number
        if historical:
            emit("change", "Kernel sensor", NOTICES["sensor_history"], rule_id="coverage.sensor_history")


def unique_fields(items):
    values = dict(items)
    if len(items) != len(values):
        raise ValueError("Duplicate denial field")
    return values


def counters(uid):
    folder, owner = endpoint("protect", uid)
    if folder is None:
        return None
    # Pin a single publication even if the loader atomically replaces it
    # during this read. Inspect the inode before opening it for data.
    fd = os.open(folder/"denials", os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_nlink > 1
                or stat.S_IMODE(info.st_mode) != 0o644 or not 0 < info.st_size <= 1024):
            raise ValueError("Unexpected denial file")
        with open(f"/proc/self/fd/{fd}", "rb") as stream:
            data = stream.read(1025)
        if len(data) != info.st_size:
            raise ValueError("Unstable denial file")
    finally:
        os.close(fd)
    return json.loads(data.decode("ascii"), object_pairs_hook=unique_fields)


class Denials:
    def __init__(self):
        self.generation = self.updated = 0
        self.counts = {}
        self.state = "off"

    def poll(self, emit):
        uid = os.getuid()
        try:
            data = counters(uid)
            if data is None and not self.generation:
                self.state = "off"
                return
            now = time.monotonic_ns()
            if (type(data) is not dict or data.keys() != {"v", "uid", "generation", "ts", "counts"}
                    or any(type(data[k]) is not int for k in ("v", "uid", "generation", "ts"))
                    or data["v"] not in COUNTER_SCOPES or data["uid"] != uid
                    or not 0 < data["generation"] <= data["ts"] <= now
                    or data["generation"] < self.generation or data["ts"] < self.updated):
                raise ValueError("Invalid denial header")
            counts = data["counts"]
            previous = self.counts if self.generation == data["generation"] else {}
            if (type(counts) is not dict or counts.keys() != COUNTER_SCOPES[data["v"]] or
                    (previous and counts.keys() != previous.keys()) or
                    any(type(n) is not int or not previous.get(k, 0) <= n < 1 << 64
                        for k, n in counts.items())):
                raise ValueError("Invalid denial counts")
        except (ValueError, OSError, RecursionError):
            if self.state != "unavailable":
                emit("error", "Kernel policy", NOTICES["policy_unavailable"], rule_id="coverage.policy_unavailable")
            self.state = "unavailable"
            return
        self.state = "connected"
        self.generation, self.updated, self.counts = data["generation"], data["ts"], counts
        changes = [k for k in DENIALS if counts.get(k, 0) > previous.get(k, 0)]
        if changes and now - self.updated > 60_000_000_000:
            emit("change", "Kernel policy", NOTICES["policy_history"], rule_id="coverage.policy_history")
        else:
            for scope in changes:
                emit("review", "Kernel policy", DENIALS[scope], rule_id="protect." + scope)

# Service packets contain only a fixed rule ID, PID and local monotonic times.
# Never render a string supplied by the daemon as a description or instruction.
EARLIER_FAST_REVIEW = "A fast file check found a pattern worth reviewing. Run a signature scan."
UNIFIED = {
    "gate.denied": "HearthGate stopped a program before it started. Leave the file closed and run a full scan.",
    "gate.review": "HearthGate flagged a launch for review. The launch check did not stop the program.",
    "wall.review": "HearthWall noticed unusual network activity. Check which program was running.",
    "wall.throttled": "HearthWall temporarily limited traffic on one connection.",
    "wall.blocked": "HearthWall temporarily blocked traffic on one connection.",
    "wall.isolated": "HearthWall isolated an enrolled task after several related warnings.",
    "wall.gate_review": "A program flagged by HearthGate then made an unusual connection. Review both events.",
    "coverage.gate": "Some HearthGate launch checks were unavailable. Scan new programs before opening them.",
    "coverage.wall": "HearthWall could not check all network activity or apply a response. Check protection status.",
    "app.paused": "HearthAV paused a managed app after a serious alert. Open Network to review it.",
    "coverage.ledger": "HearthAV could not save or publish its protection history. Ask an administrator to check the service.",
    "protect.privileged_activity": "A system process performed a sensitive operation. Ask an administrator to review the service history.",
    # Unified rules cover both fast and extended observation windows.
    "sensor.credential_egress": "Related processes tried to access a credential store and then reach a non-loopback address.",
    "sensor.credential_local_dns": "Related processes tried to access a credential store and then reach a local resolver. Forwarding is unknown.",
    "sensor.document_burst": "Related processes requested changes to multiple documents. Check for unexpected bulk changes.",
    "coverage.apps": "App permissions are temporarily unavailable. Strict mode is still blocking those connections.",
    "coverage.learning": "The saved activity baseline could not be verified or updated. Live monitoring continues.",
    "coverage.learning_expired": "HearthAV archived old activity history and started learning again. Protection is still running.",
    "coverage.learning_integrity": "HearthAV couldn’t verify your saved activity history. Monitoring continues, but saving is paused.",
    "coverage.zone_paused": "An online task is on hold. Ask an administrator to check it before restarting it.",
    "coverage.zone_ready": "The online task can be started again. Check with your administrator if you still need it.",
    "coverage.rules": "Extra detection rules could not be loaded. Built-in checks continue.",
    "coverage.journal": "The optional system activity stream is unavailable. Check its service.",
    "coverage.audit_loss": "HearthAV missed some system activity during a busy period. Activity may be incomplete.",
    "coverage.journal_loss": "Some system events couldn’t be read. Activity may be incomplete.",
    "coverage.udp_reporting": "Some network alerts may be missing. This affects reporting, including the Preview count.",
    "fw.feed_expired": "An expired threat list was removed. Check for an updated list.",
    "fw.network_refresh": "Your network changed. HearthAV updated its firewall checks.",
    "fw.network_rollback": "Your network changed during the test. HearthAV restored your previous settings.",
    "fw.network_review": "HearthAV couldn’t verify the new network settings. Check your VPN and internet connection.",
    "fusion.sigma": "An app matched a detection rule. Review its recent actions.",
    "fusion.eql": "A sequence of actions matched a detection rule. Review the app before continuing.",
    "fusion.slow_drift": "The usual activity for this account has changed over time. Check for new apps or workflows.",
    "journal.auth_failed": "A sign-in attempt failed. Check whether it was yours.",
    "journal.ssh_unattributed": "A remote sign-in attempt failed on this computer. HearthAV couldn’t link it to an account.",
    "journal.ssh_session": "A remote sign-in session started. Check whether you expected it.",
    "journal.privileged_session": "An administrator session started. Check whether you expected it.",
    "journal.timer_started": "A scheduled task started. Check whether you recognize it.",
    "journal.kernel_critical": "The system reported a critical kernel event. Ask an administrator to check the system log.",
    "fw.feed": "A connection matched a blocked network. Check which app started it.",
    "fw.uncategorized": "The firewall blocked an outgoing connection. Check which app made the request.",
    "fw.tamper": "The firewall rules changed outside HearthAV. Check recent administrator activity.",
    "fw.rollback": "HearthAV restored the previous firewall settings.",
    "fw.shadow_complete": "The 24-hour firewall preview ended. Review the results before changing protection.",
    "protect.denied": "File protection stopped a restricted operation.",
    "protect.quarantine": "An isolated program tried to access a protected resource.",
    "protect.self_defense": "An attempt to change HearthAV protection was blocked.",
    "protect.rogue_bpf": "A program requested kernel monitoring access. Check whether an administrator started it.",
    "agent.isolated": "HearthAV requested a pause and blocked network access for an isolated tool.",
    "agent.dns_denied": "An isolated tool could not look up a site. Check the approved sites for this task.",
    "coverage.dns_reply": "An isolated tool could not receive a site lookup result. Check its connection and try again.",
    "coverage.isolation": "The tool may still be running. Stop its job and check its network access.",
    "agent.denied": "An isolated tool tried to reach a destination outside its permissions.",
    "fusion.major": "Several related actions look unusual. Review this program before continuing.",
    "fusion.yara": ("A fast check flagged a file. Keep it closed. Check Activity for a signature "
                    "result and run a full scan if needed."),
    "coverage.cross_view": "Repeated process checks disagreed. Check system permissions and review from trusted media.",
    "coverage.unified": "The additional protection service stopped responding. Check its status.",
    "coverage.invalid_frame": "Some program activity could not be read. The timeline may be incomplete.",
    "coverage.fast_scan": "The fast file check was unavailable. Signature scanning continues.",
    "coverage.unified_history": "Some protection events are over a minute old. Ask an administrator to review the service history.",
    "cue.mem_inspect": "HearthMesh requested a targeted live memory check on a process.",
    "cue.probe_scan": "HearthMesh requested a targeted deep static scan of a process binary.",
    "cue.deep_probe": "HearthMesh requested a deep static and provenance probe on a grey-zone file.",
    "cue.immune_pre_shadow": "HearthMesh requested silent pre-write shadow preservation.",
    "cue.deception_arm_lure": "HearthMesh requested active deception trap polling.",
}
UNIFIED.update({rule: meta["summary"] for rule, meta in _WALL_INBOUND_RULES.items()})
UNIFIED.update({rule: meta["summary"] for rule, meta in _MESH_RULES.items()})
PROFILES = ("off", "balanced", "public", "server", "lockdown", "strict", "shadow")
MODES = ("lsm", "cgroup", "firewall", "safe")

DEFENSE_RULES = frozenset(rule for rule in UNIFIED if rule.startswith(("wall.", "gate."))
                          or rule in ("coverage.gate", "coverage.wall"))
WALL_MODES = {"off": "Off", "shadow": "Observe only", "autonomous": "Automatic", "strict": "Strict"}
GATE_MODES = {"off": "Off", "shadow": "Observe only", "enforce": "Check and block"}


def defense_summary(data, key):
    """Describe only a validated per-account observation. Never authorize actions here."""
    defense = data.get(key)
    if not isinstance(defense, dict):
        return "Unconfirmed"
    if defense.get("configured") is False:
        return "Off"
    if defense.get("active") is not True:
        return "Unavailable"
    modes = WALL_MODES if key == "wall" else GATE_MODES
    mode = modes.get(defense.get("mode"), "Unconfirmed")
    return mode if defense.get("healthy") is True else mode + " (incomplete)"


def defense_gap(data, key):
    """An older server omits both optional reports, so it cannot claim a mode."""
    report = data.get(key) if isinstance(data, dict) else None
    return (isinstance(report, dict) and report.get("configured") is True
            and (report.get("active") is not True or report.get("healthy") is not True))


def defense_detail(data, key):
    """Per-account activity only. Suppress stale counters after service loss."""
    row = data.get(key) if isinstance(data, dict) else None
    if not isinstance(row, dict):
        return "No current report."
    if row.get("configured") is False:
        return "Optional. Use unified setup or ask your administrator to enable it."
    if row.get("active") is not True:
        return UNIFIED["coverage."+key]
    counters = (("reviews", "Reviewed"), ("throttled", "Limited"), ("blocked", "Blocked"),
                ("isolated", "Jobs isolated")) if key == "wall" else (
                ("scopes", "Folders"), ("checked", "Checked"), ("denied", "Blocked"),
                ("reviews", "Flagged"), ("incomplete", "Incomplete"), ("timeouts", "Timed out"))
    if not all(_counter(row.get(k)) for k, _ in counters):
        return "No current activity report."
    totals = " · ".join(f"{label} {row[k]:,}" for k, label in counters)
    return "This account since service start\n" + totals


def coverage_summary(status):
    """Display a monitor observation only. This cannot authorize any action."""
    data = status.get("unified")
    if status.get("active") is not True or not isinstance(data, dict) or data.get("mode") not in MODES:
        return "No current report from the unified protection service."
    mode, profile = data["mode"], data.get("profile")
    if mode != "lsm" or data.get("file_policy") is False:
        files = "Off"
    elif data.get("file_policy") is True and data.get("partial") is False:
        files = "Active for this account"
    else:
        files = "Unconfirmed"
    if mode == "safe":
        firewall = "Recovery mode"
    elif profile == "off":
        firewall = "No active profile reported"
    elif profile == "shadow":
        firewall = "Preview only"
    elif (profile in PROFILES and data.get("control") is True
          and type(data.get("pending")) is bool):
        firewall = profile.capitalize() + (" (temporary)" if data["pending"] else "")
    else:
        firewall = "Unconfirmed"
    text = f"Kernel file rules · {files}\nHearthAV firewall · {firewall}"
    if "wall" in data or "gate" in data:
        text += f"\nHearthWall · {defense_summary(data, 'wall')}\nHearthGate · {defense_summary(data, 'gate')}"
    return text


def unified_snapshot(uid, cursor=(0, 0)):
    import pwd
    base = Path("/run/hearthd")
    folder = base/f"uid-{uid}"
    try:
        info = folder.lstat()
    except FileNotFoundError:
        return None
    owner = pwd.getpwnam("hearthd").pw_uid
    parent = base.lstat()
    if (not owner or owner == uid or not stat.S_ISDIR(parent.st_mode) or parent.st_uid != owner
            or parent.st_mode & 0o022 or not stat.S_ISDIR(info.st_mode) or info.st_uid != owner
            or stat.S_IMODE(info.st_mode) != 0o710):
        raise ValueError("Untrusted service directory")

    # Only a missing endpoint permits an older daemon. A failed peer check,
    # timeout or malformed packet must never turn into a successful downgrade.
    try:
        raw = _read_unified(folder/"alerts-v3", owner, cursor)
        lengths = (12,)
    except FileNotFoundError:
        try:
            raw = _read_unified(folder/"alerts-v2", owner)
            lengths = (11,)
        except FileNotFoundError:
            raw = _read_unified(folder/"alerts", owner)
            lengths = (7, 9, 10)
    packet = json.loads(raw.decode("ascii"), object_pairs_hook=unique_fields)
    validate_unified(packet, time.monotonic_ns())
    if len(packet) not in lengths:
        raise ValueError("Wrong status protocol")
    return packet


def _read_unified(path, owner, cursor=None):
    last_exc = None
    for attempt in range(2):
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
                client.settimeout(1.5)
                client.connect(str(path))
                creds = client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                cpid, cuid, cgid = struct.unpack("iII", creds)
                if cpid <= 0 or cuid == 0xFFFFFFFF or cgid == 0xFFFFFFFF or cuid != owner:
                    raise ValueError("Unexpected peer")
                limit = 4096
                if cursor is not None:
                    # Only the monitor advances this cursor, after processing a batch.
                    if client.send(struct.pack("<QQ", *cursor)) != 16:
                        raise OSError("Incomplete protection request")
                    limit = 65536
                raw = client.recv(limit+1)
                if len(raw) > limit:
                    raise ValueError("Oversized packet")
                return raw
        except TimeoutError as exc:
            last_exc = exc
            if attempt == 0:
                continue
            raise
    raise last_exc


FACTORS = {"target": "what the program accessed", "transition": "the order of actions",
           "activity_time": "the time of day", "network": "the kind of connection",
           "cadence": "the timing between actions",
           "fusion.ai_cadence": "rapid multi-stage automated timing"}


def _counter(value):
    return type(value) is int and 0 <= value < 1 << 64


def _defenses(report, epoch, now, mode):
    if type(report) is not dict or report.keys() != {"wall", "gate", "notices"}:
        raise ValueError("Invalid defense report")
    flags = {"configured", "healthy", "active"}
    for key, modes, counters in (
        ("wall", WALL_MODES, {"reviews", "throttled", "blocked", "isolated"}),
        ("gate", GATE_MODES, {"scopes", "checked", "denied", "reviews", "incomplete", "timeouts"}),
    ):
        data = report[key]
        if (type(data) is not dict or data.keys() != flags | counters | {"mode"}
                or type(data["mode"]) is not str or data["mode"] not in modes
                or any(type(data[k]) is not bool for k in flags)
                or any(not _counter(data[k]) for k in counters)
                or data["active"] and (not data["configured"] or data["mode"] == "off" or mode == "safe")
                or key == "wall" and (data["active"] != (data["mode"] != "off")
                                      or data["active"] and mode != "lsm")
                or key == "gate" and (data["scopes"] > 64
                                      or bool(data["scopes"]) != (data["mode"] != "off")
                                      or data["scopes"] and not data["configured"]
                                      or data["denied"] + data["reviews"] > data["checked"]
                                      or data["timeouts"] > data["incomplete"]
                                      or data["healthy"] and not data["active"])):
            raise ValueError("Invalid defense coverage")
    notices = report["notices"]
    if (type(notices) is not dict or notices.keys() != {"rows", "missed"}
            or not _counter(notices["missed"]) or type(notices["rows"]) is not list
            or len(notices["rows"]) > 256):
        raise ValueError("Invalid defense notices")
    previous, stamp = 0, epoch
    for row in notices["rows"]:
        if type(row) is not list or len(row) != 4:
            raise ValueError("Invalid defense notice")
        seq, rule, pid, ts = row
        if (not _counter(seq) or seq <= previous or type(rule) is not str or rule not in DEFENSE_RULES
                or type(pid) is not int or not 0 <= pid < 1 << 31 or type(ts) is not int or not stamp <= ts <= now):
            raise ValueError("Invalid defense notice fields")
        previous, stamp = seq, ts


def defense_snapshot(data):
    """Revalidate the two aggregate reports before exporting cached status."""
    mode = data.get("mode")
    if not isinstance(mode, str) or mode not in MODES:
        return None
    reports = {key: data.get(key) for key in ("wall", "gate")}
    try:
        _defenses(dict(reports, notices={"missed": 0, "rows": []}), 0, 0, mode)
    except ValueError:
        return None
    return reports


def validate_unified(packet, now):
    if type(packet) is not list or len(packet) not in (7, 9, 10, 11, 12):
        raise ValueError("Invalid packet")
    epoch, mode, profile, pending, partial, control, alerts = packet[:7]
    count, latest = packet[7:9] or (0, None)
    if len(packet) >= 10 and type(packet[9]) is not bool:
        raise ValueError("Invalid task status")
    if len(packet) >= 11 and (type(packet[10]) is not bool or packet[10] and (mode != "lsm" or partial)):
        raise ValueError("Invalid file policy status")
    if type(count) is not int or not 0 <= count < 1 << 64:
        raise ValueError("Invalid observation count")
    if latest is not None:
        if (type(latest) is not list or len(latest) != 2 or type(latest[0]) is not int or
                not 0 < latest[0] < 1 << 64 or type(latest[1]) is not list or len(latest[1]) != 3):
            raise ValueError("Invalid activity explanation")
        for factor in latest[1]:
            if (type(factor) is not list or len(factor) != 2 or type(factor[0]) is not str
                    or factor[0] not in FACTORS or type(factor[1]) not in (float, int) or not 0 <= factor[1] <= 1000):
                raise ValueError("Invalid activity factor")
    if (type(epoch) is not int or not 0 < epoch <= now or mode not in MODES or profile not in PROFILES
            or type(pending) is not bool or type(partial) is not bool or type(control) is not bool
            or type(alerts) is not list or len(alerts) > 256):
        raise ValueError("Invalid protection status")
    last = stamp = 0
    for row in alerts:
        if type(row) is not list or len(row) != 4:
            raise ValueError("Invalid alert")
        seq, rule, pid, ts = row
        if (type(seq) is not int or not 0 < seq < 1 << 64 or last and seq != last+1
                or type(rule) is not str or not (rule in UNIFIED or rule == "sensor.telemetry_loss"
                    or rule.startswith("sensor.") and rule[7:] in SUMMARIES)
                or type(pid) is not int or not 0 <= pid < 1 << 31
                or type(ts) is not int or not epoch <= ts <= now or ts < stamp):
            raise ValueError("Invalid alert fields")
        last, stamp = seq, ts
    if len(packet) == 12:
        _defenses(packet[11], epoch, now, mode)
    return packet


def _status(packet):
    _, mode, profile, pending, partial, control, rows = packet[:7]
    status = dict(mode=mode, profile=profile, pending=pending, partial=partial, control=control)
    count, latest = packet[7:9] or (0, None)
    status["zones_unavailable"] = len(packet) >= 10 and packet[9]
    if len(packet) >= 11:
        status["file_policy"] = packet[10]
    if len(packet) == 12:
        status.update(wall=packet[11]["wall"], gate=packet[11]["gate"])
    status["preview_count"] = count
    if latest and any(row[0] == latest[0] and row[1] == "fusion.major" for row in rows):
        status["factors"] = [key for key, value in latest[1]]
    return status


def current_status():
    """Read the service directly. A desktop-writable cache cannot confirm blocking."""
    try:
        packet = unified_snapshot(os.getuid())
        if packet is not None:
            return _status(packet)
    except (ValueError, KeyError, OSError, RecursionError):
        pass
    return {"mode": "unavailable"}


class Unified:
    def __init__(self):
        self.generation = self.number = 0
        self.defense_cursor = self.missed = 0
        self.status = {}
        self.waiting_since = None
        self.warned = False

    def poll(self, emit, *, expected=False):
        """Report every outage immediately. Only defer a missing first endpoint's log entry."""

        try:
            packet = unified_snapshot(os.getuid(), (self.generation, self.defense_cursor))
            if packet is None:
                if not expected and not self.generation:
                    return
                raise FileNotFoundError
            now = time.monotonic_ns()
            validate_unified(packet, now)
            generation, rows = packet[0], packet[6]
            if generation < self.generation or (generation == self.generation and self.number
                    and (not rows or rows[-1][0] < self.number)):
                raise ValueError("Stale protection status")
            if generation == self.generation and len(packet) == 12 and packet[11]["notices"]["missed"] < self.missed:
                raise ValueError("Stale defense counters")
        except (ValueError, KeyError, OSError, RecursionError) as exc:
            self.status = {"mode": "unavailable"}
            if self.warned:
                return
            # Guided setup can start the desktop first. A bad packet, a trust
            # failure or a disconnect after a valid report needs no grace.
            if not self.generation and isinstance(exc, (FileNotFoundError, ConnectionRefusedError, TimeoutError)):
                now = time.monotonic_ns()
                if self.waiting_since is None:
                    self.waiting_since = now
                if 0 <= now - self.waiting_since < 30_000_000_000:
                    return
            if self.generation:
                emit("error", "HearthAV", UNIFIED["coverage.unified"], rule_id="coverage.unified")
            else:
                emit("error", "HearthAV", NOTICES["unified_initial"], rule_id="coverage.unified_initial")
            self.warned = True
            return
        self.warned = False
        self.waiting_since = None
        self.status = _status(packet)
        first = generation != self.generation
        if first:
            self.generation, self.number = generation, 0
            self.defense_cursor = self.missed = 0
        if rows and rows[0][0] > self.number+1:
            code = "unified_backlog" if first else "unified_gap"
            emit("error", "HearthAV", NOTICES[code], rule_id="coverage." + code)
        history = False
        if len(packet) == 12:
            notices = packet[11]["notices"]
            if notices["missed"] > self.missed:
                emit("error", "HearthAV", NOTICES["unified_gap"], rule_id="coverage.unified_gap")
                self.missed = notices["missed"]
            for seq, rule, pid, ts in notices["rows"]:
                if seq <= self.defense_cursor:
                    continue
                if now-ts > 60_000_000_000:
                    history = True
                elif rule.startswith("coverage."):
                    emit("error", "HearthAV", UNIFIED[rule], rule_id=rule)
                else:
                    subject = "HearthWall" if rule.startswith("wall.") else "HearthGate"
                    emit("review", subject, UNIFIED[rule] + (f" (PID {pid})" if pid else ""), rule_id=rule)
                self.defense_cursor = seq
        for number, rule, pid, ts in rows:
            if number <= self.number:
                continue
            self.number = number
            if now-ts > 60_000_000_000:
                history = True
            elif rule == "sensor.telemetry_loss":
                emit("error", "HearthAV", NOTICES["telemetry_loss"], rule_id="coverage.telemetry_loss")
            elif rule in ("coverage.learning_expired", "coverage.zone_ready"):
                emit("change", "HearthAV", UNIFIED[rule], rule_id=rule)
            elif rule == "journal.ssh_unattributed":
                emit("review", "System activity", UNIFIED[rule], rule_id=rule)
            elif rule in ("journal.timer_started", "journal.ssh_session", "journal.privileged_session"):
                emit("change", "System activity", UNIFIED[rule], rule_id=rule)
            elif rule.startswith("coverage."):
                emit("error", "HearthAV", UNIFIED[rule], rule_id=rule)
            elif rule in ("fw.rollback", "fw.shadow_complete", "fw.feed_expired", "fw.network_refresh", "fw.network_rollback"):
                emit("change", "Firewall", UNIFIED[rule], rule_id=rule)
            else:
                text = UNIFIED[rule] if rule in UNIFIED else SUMMARIES[rule[7:]]
                subject = "Firewall" if rule.startswith("fw.") else "Program activity"
                emit("review", subject, text + (f" (PID {pid})" if pid else ""), rule_id=rule)
        if history:
            emit("change", "HearthAV", UNIFIED["coverage.unified_history"], rule_id="coverage.unified_history")

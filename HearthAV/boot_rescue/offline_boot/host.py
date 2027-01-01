# SPDX-License-Identifier: GPL-2.0-only
"""Administrator side of the Debian Live Rescue systemd-boot companion. No desktop imports."""
from datetime import datetime, timezone
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
if __name__ == "__main__":
    if (HERE != Path("/usr/lib/hearthav-offline") or os.getresuid() != (0, 0, 0)
            or not sys.flags.isolated or not sys.flags.no_site):
        sys.exit("Run the installed companion via the desktop or its system service.")
    sys.path.insert(0, str(HERE))
import offline_report as reports
try:
    import crossview_snap
except ImportError:
    crossview_snap = None

STATE = reports.STATE
PENDING = STATE / "pending.json"
RUNTIME = Path("/run/hearthav-offline")
DEFAULT_ESP = Path("/boot/efi")
ESP = DEFAULT_ESP
ESP_CANDIDATES = (Path("/boot/efi"), Path("/efi"), Path("/boot"))
ENTRY = "hearthav-offline.conf"
CONF = ESP / "loader/entries" / ENTRY
IMAGE = ESP / "EFI/hearthav-offline.img"
RESCUE = Path("/usr/lib/hearthav-rescue-image")
KERNEL = ESP / "EFI/hearthav-rescue.efi"
KEY = STATE / "rescue.key"
MAX_SEALED = reports.MAX_REPORT + 8192
RESCUE_ESP_MARGIN = 16 * 1024**2
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
EFI = Path("/sys/firmware/efi/efivars")
SECURE_BOOT_VAR = "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "HOME": "/"}
MAX_IMAGE = 768 * 1024**2
ID = re.compile(r"[0-9a-f]{32}")
USER = re.compile(r"[1-9][0-9]{3}|[1-5][0-9]{4}")


class EspNotMountedError(OSError):
    """Raised when the EFI System Partition is not mounted yet so collection retries cleanly."""


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def note(text):
    print(text, flush=True)


def digest(path, limit=MAX_IMAGE):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as src:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and not st.st_uid and st.st_nlink == 1
                and 0 < st.st_size <= limit and not st.st_mode & 0o022, "Unsafe startup file.")
        h = hashlib.sha256()
        while chunk := src.read(1024**2):
            h.update(chunk)
        return h.hexdigest()


def directory(path, create=False):
    if create:
        if not os.path.lexists(path):
            path.mkdir(mode=0o711)
            path.chmod(0o711)
    for parent in (path, *path.parents):
        st = parent.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
                "Unsafe system directory. Check " + str(parent))


def store(path, data, uid=0):
    # The caller never controls the directory, filename or permissions.
    directory(path.parent)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(data)
            f.flush()
            if uid:
                os.fchmod(f.fileno(), 0o440)
                if os.geteuid() == 0:
                    os.fchown(f.fileno(), 0, pwd.getpwuid(uid).pw_gid)
                else:
                    os.fchown(f.fileno(), -1, -1)
            else:
                os.fchmod(f.fileno(), 0o600)
                os.fchown(f.fileno(), 0, -1)
            os.fsync(f.fileno())
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)
    d = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(d)
    finally:
        os.close(d)


def efivar(name):
    path = EFI / (name + "-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f")
    return path.read_bytes()[4:].decode("utf-16-le").rstrip("\0")


def secure_boot_enabled():
    """Return True only when UEFI Secure Boot is explicitly enabled; False if disabled or absent."""
    try:
        data = (EFI / SECURE_BOOT_VAR).read_bytes()
        return len(data) >= 5 and data[4:] != b"\x00"
    except OSError:
        return False


def _unescape_mount_path(raw):
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), raw)


def _esp_fstype(path):
    try:
        target = str(path)
        fstype = ""
        for line in Path("/proc/self/mountinfo").read_text(encoding="utf-8", errors="replace").splitlines():
            before, sep, after = line.partition(" - ")
            if not sep:
                continue
            fields = before.split()
            if len(fields) >= 5 and _unescape_mount_path(fields[4]) == target:
                after_fields = after.split()
                if after_fields:
                    fstype = after_fields[0]
        return fstype
    except OSError:
        return ""


def _touch_automount(path):
    """Trigger an autofs ESP mount safely without following symlinks and re-read its fstype."""
    fstype = _esp_fstype(path)
    if fstype != "autofs":
        return fstype
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return fstype
    try:
        os.fstatvfs(fd)
    except OSError:
        return fstype
    finally:
        os.close(fd)
    return _esp_fstype(path)


def discover_esp():
    """Locate the mounted root-owned FAT EFI System Partition dynamically."""
    if ESP != DEFAULT_ESP:
        return ESP
    candidates = []
    try:
        out = subprocess.check_output(
            ["/usr/bin/bootctl", "--print-esp-path"],
            env=ENV, timeout=5, stderr=subprocess.DEVNULL, text=True,
        ).strip()
        if out and out.startswith("/") and ".." not in Path(out).parts:
            candidates.append(Path(out))
    except (OSError, subprocess.SubprocessError):
        pass
    for fallback in ESP_CANDIDATES:
        if fallback not in candidates:
            candidates.append(fallback)
    for candidate in candidates:
        try:
            if not os.path.ismount(candidate):
                continue
            directory(candidate)
            if _touch_automount(candidate) in ("vfat", "msdos"):
                directory(candidate)
                return candidate
        except (OSError, ValueError):
            continue
    return candidates[0] if candidates else ESP


def _esp_paths(esp):
    default_conf = DEFAULT_ESP / "loader/entries" / ENTRY
    default_image = DEFAULT_ESP / "EFI/hearthav-offline.img"
    default_kernel = DEFAULT_ESP / "EFI/hearthav-rescue.efi"
    conf = CONF if CONF != default_conf else esp / "loader/entries" / ENTRY
    image = IMAGE if IMAGE != default_image else esp / "EFI/hearthav-offline.img"
    kernel = KERNEL if KERNEL != default_kernel else esp / "EFI/hearthav-rescue.efi"
    return conf, image, kernel


def check_esp(esp=None):
    base = discover_esp() if esp is None else esp
    if not os.path.ismount(base):
        raise EspNotMountedError(f"The EFI partition is not mounted at {base}.")
    if ESP == DEFAULT_ESP:
        fstype = _touch_automount(base)
        if fstype == "autofs":
            raise EspNotMountedError(f"The EFI partition automount at {base} is not active yet.")
        require(fstype in ("vfat", "msdos"),
                f"The EFI partition at {base} must be a FAT (vfat/msdos) mount.")
    if os.statvfs(base).f_flag & os.ST_RDONLY:
        raise EspNotMountedError(f"The EFI partition is mounted read-only at {base}.")
    conf, image, _ = _esp_paths(base)
    for folder in (conf.parent, image.parent):
        directory(folder)
        require(folder.stat().st_dev == base.stat().st_dev, "Unexpected nested EFI mount.")
    return base


def preflight_rescue(esp=None):
    """Validate only what Debian Live Rescue staging requires on UEFI systemd-boot."""
    base = check_esp(esp)
    try:
        loader = efivar("LoaderInfo")
    except OSError:
        loader = ""
    require(loader.startswith("systemd-boot "),
            "Debian Live one-time staging requires UEFI with systemd-boot. "
            "On GRUB2 or unsupported boot loaders, boot HearthAV-Rescue-amd64.iso from USB.")
    require(not list(EFI.glob("LoaderEntryOneShot-*")),
            "Another one-time boot is already scheduled.")
    try:
        current = efivar("LoaderEntrySelected")
    except OSError:
        current = ""
    require(current.lower() != ENTRY,
            "Restart normally before preparing another offline scan.")
    require(not secure_boot_enabled(),
            "Debian Live Rescue requires UEFI Secure Boot to be disabled in firmware settings "
            "(or boot HearthAV-Rescue-amd64.iso from USB).")
    directory(RESCUE)
    vmlinuz = RESCUE / "vmlinuz"
    initrd = RESCUE / "initrd.img"
    require(vmlinuz.is_file() and initrd.is_file(),
            "Debian Live Rescue image is missing. Re-run ./install-hearthav.sh --install-rescue.")
    needed = vmlinuz.stat().st_size + initrd.stat().st_size + RESCUE_ESP_MARGIN
    free = shutil.disk_usage(base).free
    require(needed < free,
            f"Not enough EFI space on {base} for Debian Live Rescue "
            f"(need {needed // (1024**2)} MiB including 16 MiB margin, {free // (1024**2)} MiB free).")
    return base


def installed_sources(index, account):
    # Derive the expected paths from the requesting account, never by reading
    # desktop files, asking the desktop for hashes or searching arbitrary homes.
    rows = reports.system_sources(index)
    if re.fullmatch(r"/home/[a-zA-Z0-9_][a-zA-Z0-9_.-]*", account.pw_dir):
        desktop = "root" + account.pw_dir + "/.local/share/hearthav-desktop/"
        rows.update({desktop + name: [account.pw_uid, account.pw_gid, *entry]
                     for name, entry in index["desktop"].items()})
    return rows


def publish(path, src):
    # No replacement of foreign EFI files, including if an earlier preparation was interrupted.
    with path.open("xb") as out:
        try:
            shutil.copyfileobj(src, out, 1024**2)
            out.flush()
            os.fsync(out.fileno())
        except BaseException:
            path.unlink()
            raise


def pending():
    data = json.loads(reports.read(PENDING, 4096, 0))
    require(isinstance(data, dict) and ID.fullmatch(str(data.get("request"))) and
            type(data.get("uid")) is int and USER.fullmatch(str(data["uid"])) and
            all(isinstance(data.get(k), str) and re.fullmatch(r"[a-f0-9]{64}", data[k])
                for k in ("config", "image")), "Invalid offline receipt.")
    if data.get("rescue"):
        require(data["rescue"] is True and all(re.fullmatch("[a-f0-9]{64}", str(data.get(field)))
                for field in ("key", "kernel", "cert")), "Invalid Rescue receipt.")
    if "livesnap" in data and data["livesnap"] is not None:
        require(isinstance(data["livesnap"], str) and re.fullmatch("[a-f0-9]{64}", data["livesnap"]),
                "Invalid live snapshot digest.")
    return data


def slot(request, esp=None):
    require(ID.fullmatch(request), "Invalid return request.")
    base = discover_esp() if esp is None else esp
    return base / "EFI" / ("hearthav-" + request + ".cms")


def livesnap_slot(request, esp=None):
    require(ID.fullmatch(request), "Invalid snapshot request.")
    base = discover_esp() if esp is None else esp
    return base / "EFI" / ("hearthav-" + request + ".vsnap")


def stage_live_snapshot(work, request, esp):
    """Best-effort bounded Tier-A live snapshot capture written to work/livesnap.json.

    Returns the lowercase SHA-256 hex digest when staged, or None if unavailable.
    Never fails Rescue staging when crossview_snap or TPM/state paths are absent.
    """
    require(ID.fullmatch(request), "Invalid snapshot request.")
    if crossview_snap is None:
        return None
    target = livesnap_slot(request, esp)
    if os.path.lexists(target):
        return None
    try:
        key_path = STATE / "lsk.key"
        signing_key = crossview_snap.load_lsk_key(key_path) if key_path.is_file() else None
        snap = crossview_snap.collect_live_snapshot(
            "/",
            signing_key=signing_key,
            quiesced=False,
            max_entries=20_000,
            max_total_bytes=256 * 1024**2,
        )
        raw = crossview_snap.canonical_json_bytes(snap)
        if not (0 < len(raw) <= 16 * 1024**2):
            return None
        out_path = Path(work) / "livesnap"
        out_path.write_bytes(raw)
        return hashlib.sha256(raw).hexdigest()
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        return None


def read_esp_slot(path, limit=MAX_SEALED, owner=0):
    """Read the AES-256-GCM CMS return file from a root-owned FAT32 ESP (0600, 0644, or 0755)."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as src:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != owner
                or st.st_mode & 0o022 or st.st_size > limit):
            raise ValueError("Unsafe or oversized Rescue return file.")
        data = src.read(limit + 1)
        try:
            named = os.lstat(path)
        except FileNotFoundError as exc:
            raise reports.ReportChanged("Rescue return file disappeared during reading.") from exc
        if (len(data) != st.st_size or not os.path.samestat(st, named)
                or named.st_size != st.st_size or named.st_ctime_ns != st.st_ctime_ns
                or named.st_mtime_ns != st.st_mtime_ns or named.st_uid != owner
                or named.st_mode != st.st_mode or named.st_nlink != 1):
            raise reports.ReportChanged("Rescue return file changed during reading.")
        return data


def rescue_entry(request, cert, uid=None, esp=None, *, livesnap_sha256=None):
    require(ID.fullmatch(request) and re.fullmatch("[0-9a-f]{64}", cert), "Invalid Rescue request.")
    if livesnap_sha256 is not None:
        require(isinstance(livesnap_sha256, str) and re.fullmatch("[0-9a-f]{64}", livesnap_sha256),
                "Invalid live snapshot digest.")
    require(not secure_boot_enabled(), "This Rescue build does not support Secure Boot.")
    base = ESP if esp is None else esp
    device = subprocess.check_output(["/usr/bin/findmnt", "-nro", "SOURCE", "--mountpoint", str(base)],
                                     env=ENV, timeout=10, text=True).strip()
    require(re.fullmatch("/dev/[a-zA-Z0-9]+", device), "A direct EFI partition is required.")
    part = subprocess.check_output(["/usr/sbin/blkid", "-s", "PARTUUID", "-o", "value", device],
                                   env=ENV, timeout=10, text=True).strip().lower()
    require(re.fullmatch("[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", part), "A GPT EFI partition is required.")
    options = (HERE / "rescue-options").read_text().strip()
    if uid is not None:
        user = pwd.getpwuid(uid)
        pin = reports.account_pin(request, user.pw_dir, user.pw_uid, user.pw_gid)
        if pin:
            options += " hearthav.account=" + pin
    extra = f" hearthav.livesnap={livesnap_sha256}" if livesnap_sha256 else ""
    return ("title HearthAV Rescue (Debian Live, one restart)\nlinux /EFI/hearthav-rescue.efi\n"
            "initrd /EFI/hearthav-offline.img\noptions " + options +
            f" hearthav.rescue={request} hearthav.esp={part} hearthav.cert={cert}{extra}\n").encode("ascii")


def rescue_payload(work, request, esp=None):
    directory(RESCUE)
    base = discover_esp() if esp is None else esp
    _, _, kernel_path = _esp_paths(base)
    require(not any(os.path.lexists(p) for p in (kernel_path, KEY, slot(request, base))),
            "Reserved Rescue files already exist.")
    note("Progress: 40% · Verifying Debian Live and preparing a private report return…")
    digest(RESCUE / "initrd.img")
    kernel = digest(RESCUE / "vmlinuz")
    subprocess.run(["/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes",
                    "-days", "3", "-subj", "/CN=HearthAV Rescue", "-keyout", work / "key",
                    "-out", work / "cert"], env=ENV, stderr=subprocess.DEVNULL, check=True, timeout=45)
    return dict(rescue=True, kernel=kernel, cert=digest(work / "cert"), key=digest(work / "key"))


def prepare(uid, rescue=True):
    require(rescue is True,
            "Barebones early-boot console scan is disabled. Use Debian Live Rescue ('rescue').")
    require(not os.path.lexists(PENDING), "A preparation already exists. Refresh or discard it first.")
    request = secrets.token_hex(16)
    note("Progress: 15% · Checking UEFI, systemd-boot, and Debian Live Rescue files…")
    esp = preflight_rescue()
    conf_path, image_path, kernel_path = _esp_paths(esp)
    slot_path = slot(request, esp)
    require(not any(os.path.lexists(p) for p in (image_path, conf_path, kernel_path, KEY, slot_path)),
            "Reserved EFI files already exist.")
    user = STATE / str(uid)
    directory(user, create=True)
    with tempfile.TemporaryDirectory(dir=STATE) as folder:
        work = Path(folder)
        extra = rescue_payload(work, request, esp=esp)
        image = RESCUE / "initrd.img"
        needed = (RESCUE / "vmlinuz").stat().st_size + image.stat().st_size + RESCUE_ESP_MARGIN
        free = shutil.disk_usage(esp).free
        require(needed < free,
                f"Not enough EFI space on {esp} for Debian Live Rescue "
                f"(need {needed // (1024**2)} MiB including 16 MiB margin, {free // (1024**2)} MiB free).")
        require(preflight_rescue(esp) == esp, "Startup environment changed. Try again.")
        snap_sha = stage_live_snapshot(work, request, esp)
        config = rescue_entry(request, extra["cert"], uid, esp=esp, livesnap_sha256=snap_sha)
        data = dict(uid=uid, request=request, config=hashlib.sha256(config).hexdigest(),
                    image=digest(image), boot=BOOT_ID.read_text().strip(),
                    created=int(time.time()), **extra)
        if snap_sha:
            data["livesnap"] = snap_sha
        note("Progress: 75% · Staging Debian Live Rescue and temporary boot entry…")
        created = []
        try:
            copies = [(work / "key", KEY, "key"),
                      (work / "cert", slot_path, "cert"),
                      (RESCUE / "vmlinuz", kernel_path, "kernel")]
            if snap_sha:
                copies.append((work / "livesnap", livesnap_slot(request, esp), "livesnap"))
            for source, target, field in copies:
                with source.open("rb") as src:
                    publish(target, src)
                created.append(target)
                require(digest(target) == data[field], "Rescue copy verification failed.")
            note("Progress: 90% · Saving a separate boot entry. The normal entry stays in place…")
            with image.open("rb") as src:
                publish(image_path, src)
            created.append(image_path)
            require(digest(image_path) == data["image"], "Failed to verify the copied image.")
            publish(conf_path, io.BytesIO(config))
            created.append(conf_path)
            require(digest(conf_path) == data["config"], "Failed to verify the boot entry.")
            store(PENDING, json.dumps(data).encode())
            created.append(PENDING)
            store(user / "ready.json", json.dumps({"request": request, "rescue": True}).encode(), uid)
        except BaseException:
            for item in reversed(created):
                item.unlink(missing_ok=True)
            raise
    note("Progress: 100% · Ready. Save your work before restarting.")


def cleanup(data):
    user = STATE / str(data["uid"])
    directory(user)
    esp = discover_esp()
    check_esp(esp)
    conf_path, image_path, kernel_path = _esp_paths(esp)
    files = [(conf_path, "config"), (image_path, "image")]
    if data.get("rescue"):
        files.extend([(kernel_path, "kernel"), (KEY, "key"),
                      (slot(data["request"], esp), "sealed" if "sealed" in data else "cert")])
    if data.get("livesnap"):
        files.append((livesnap_slot(data["request"], esp), "livesnap"))
    for path, key in files:
        if os.path.lexists(path):
            require(digest(path) == data[key], "Temporary startup files changed. Administrator review required.")
    for path, _ in files:
        path.unlink(missing_ok=True)
    (user / "ready.json").unlink(missing_ok=True)
    PENDING.unlink()


def rescue_result(data):
    esp = discover_esp()
    check_esp(esp)
    target = slot(data["request"], esp)
    require(digest(KEY) == data["key"], "The private return key changed.")
    raw = read_esp_slot(target, MAX_SEALED, 0)
    data["sealed"] = hashlib.sha256(raw).hexdigest()
    if data["sealed"] == data["cert"]:
        raise FileNotFoundError()
    proc = subprocess.run(["/usr/bin/openssl", "cms", "-decrypt", "-binary", "-inform", "DER",
                           "-inkey", KEY], input=raw, env=ENV, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=45, check=True)
    doc = reports.decode(proc.stdout, data["request"])
    require(doc.get("origin") == "rescue", "Unexpected report type.")
    return proc.stdout


def already_saved(path, data):
    # Publication and the collected receipt are two separate durable writes.
    # The private copy may veto overwriting it with a synthetic skipped result.
    # Never use its contents to populate the system receipt or guide cleanup.
    try:
        owner = 0 if os.geteuid() == 0 else data["uid"]
        raw = reports.read(path, reports.MAX_REPORT, owner)
        report = reports.decode(raw, data["request"])
    except reports.ReportChanged:
        raise
    except (FileNotFoundError, ValueError, RecursionError):
        return False
    return report.get("origin") == ("rescue" if data.get("rescue") else None)


def collect(data):
    """Called only by systemd on the returned OS. Never write results into the scan mount."""
    if data["boot"] == BOOT_ID.read_text().strip():
        return
    user = STATE / str(data["uid"])
    directory(user)
    # If the ESP was unavailable, retry cleanup without replacing a saved scan
    # with a skipped result on the next boot. Only root writes this receipt.
    if data.get("collected") is True:
        cleanup(data)
        return
    latest = user / "latest.json"
    try:
        if data.get("rescue"):
            raw = rescue_result(data)
        else:
            directory(RUNTIME)
            raw = reports.read(RUNTIME / "result.json", reports.MAX_REPORT, 0)
            reports.decode(raw, data["request"])
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError) as exc:
        # A failed read or unmounted ESP is not a missing or invalid return.
        # Leave the previous report and pending receipt untouched so collection can be retried.
        if (isinstance(exc, reports.ReportChanged)
                or isinstance(exc, OSError) and not isinstance(exc, FileNotFoundError)):
            raise
        stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        reason = ("No complete result reached Linux. The offline startup may have been skipped."
                  if isinstance(exc, FileNotFoundError) else "Invalid result. The scan could not be verified.")
        if data.get("rescue") and isinstance(exc, FileNotFoundError):
            reason = "No report was saved from HearthAV Rescue."
        raw = json.dumps(dict(format=reports.FORMAT, status="skipped", request=data["request"],
                              started_utc="", finished_utc=stamp, device="system", message=reason)).encode()
        if already_saved(latest, data):
            raw = None
    if raw is not None:
        store(latest, raw, data["uid"])
    store(PENDING, json.dumps(dict(data, collected=True)).encode())
    cleanup(data)


def authorized(action, request, uid):
    if action == "prepare":
        raise ValueError("Barebones early-boot console scan is disabled. Use Debian Live Rescue ('rescue').")
    if action == "rescue" and request == "-":
        prepare(uid, rescue=True)
        return
    data = pending()
    require(request == data["request"] and uid == data["uid"], "This request belongs to another session.")
    if action == "cancel":
        cleanup(data)
        return
    require(action == "restart" and data["boot"] == BOOT_ID.read_text().strip() and
            0 <= time.time() - data["created"] <= 24 * 3600,
            "Preparation expired. Discard it and prepare a fresh scan.")
    require(data.get("rescue") is True,
            "Barebones early-boot console scan is disabled. Discard this preparation and prepare Debian Live Rescue.")
    esp = preflight_rescue()
    conf_path, image_path, kernel_path = _esp_paths(esp)
    require(digest(KEY) == data["key"] and digest(kernel_path) == data["kernel"] and
            digest(slot(request, esp)) == data["cert"], "Rescue files changed. Discard and prepare again.")
    snap_sha = data.get("livesnap")
    if snap_sha:
        require(digest(livesnap_slot(request, esp)) == snap_sha,
                "Live snapshot changed. Discard and prepare again.")
    config = rescue_entry(request, data["cert"], uid, esp=esp, livesnap_sha256=snap_sha)
    require(digest(conf_path) == data["config"] == hashlib.sha256(config).hexdigest()
            and digest(image_path) == data["image"], "Startup files have changed. Discard and prepare again.")
    note("Requesting the one-time Debian Live Rescue startup…")
    subprocess.run(["/usr/bin/systemctl", "reboot", "--boot-loader-entry=" + ENTRY],
                   env=ENV, timeout=45, check=True)


def main(args):
    caller = os.environ.get("PKEXEC_UID", "")
    os.environ.clear()
    os.environ.update(ENV)
    os.chdir("/")
    os.umask(0o077)
    directory(STATE, create=True)
    lock_fd = os.open(STATE / "lock", os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(lock_fd, "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args == ["collect"] and not caller:
            if PENDING.exists():
                collect(pending())
        else:
            require(len(args) == 2 and USER.fullmatch(caller), "Use the desktop authorization prompt.")
            uid = int(caller)
            pwd.getpwuid(uid)
            authorized(*args, uid)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, LookupError, ValueError, RecursionError, subprocess.SubprocessError) as exc:
        note(str(exc) if isinstance(exc, ValueError) else
             "Could not complete the offline request. Check EFI access, free space and startup dependencies. "
             + str(exc)[:180])
        sys.exit(1)

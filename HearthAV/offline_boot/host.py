# SPDX-License-Identifier: GPL-2.0-only
"""Administrator side of the optional systemd-boot companion. No desktop imports."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

HERE = Path(__file__).resolve().parent
if __name__ == "__main__":
    if (HERE != Path("/usr/lib/hearthav-offline") or os.getresuid() != (0, 0, 0)
            or not sys.flags.isolated or not sys.flags.no_site):
        sys.exit("Run the installed companion via the desktop or its system service.")
    sys.path.insert(0, str(HERE))
import offline_report as reports

STATE = reports.STATE
PENDING = STATE/"pending.json"
RUNTIME = Path("/run/hearthav-offline")
ESP = Path("/boot/efi")
ENTRY = "hearthav-offline.conf"
CONF = ESP/"loader/entries"/ENTRY
IMAGE = ESP/"EFI/hearthav-offline.img"
RESCUE = Path("/usr/lib/hearthav-rescue-image")
KERNEL = ESP/"EFI/hearthav-rescue.efi"
KEY = STATE/"rescue.key"
MAX_SEALED = reports.MAX_REPORT + 8192
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
EFI = Path("/sys/firmware/efi/efivars")
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "HOME": "/"}
MAX_IMAGE = 768 * 1024**2
ID = re.compile(r"[0-9a-f]{32}")
USER = re.compile(r"[1-9][0-9]{3}|[1-5][0-9]{4}")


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
            os.fchmod(f.fileno(), 0o400 if uid else 0o600)
            os.fchown(f.fileno(), uid, -1)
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
    path = EFI/(name + "-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f")
    return path.read_bytes()[4:].decode("utf-16-le").rstrip("\0")


def boot_entry(original, request):
    """Accept one distribution kernel, one stock initramfs and one root argument."""
    require(ID.fullmatch(request), "Invalid request identifier.")
    values = {}
    for row in original.splitlines():
        if not row.strip() or row.lstrip().startswith("#"):
            continue
        fields = row.split(None, 1)
        require(len(fields) == 2 and fields[0] in
                ("title", "linux", "initrd", "options", "version", "machine-id", "sort-key", "architecture")
                and fields[0] not in values, "Unsupported or ambiguous boot entry.")
        values[fields[0]] = fields[1]
    for kind in ("linux", "initrd"):
        path = values.get(kind, "")
        require(re.fullmatch(r"/[a-zA-Z0-9_./+-]+", path) and ".." not in path.split("/") and
                str(Path(path)) == path and not path.startswith("//"), "Expected a standard Linux boot entry.")
    args = values.get("options", "").split()
    roots = [a for a in args if a.startswith("root=")]
    require(len(roots) == 1 and re.fullmatch(r"root=(?:UUID|PARTUUID)=[0-9a-fA-F-]+", roots[0]),
            "A single UUID or PARTUUID root is required.")
    forbidden = ("init=", "rdinit=", "initrd=", "hearthav.", "systemd.unit=", "break", "boot=",
                 "resume=", "resume_offset=", "rootflags=", "console=", "debug")
    require(len(original) < 8192 and all(re.fullmatch(r"[a-zA-Z0-9_.,:/+=@-]+", a) and
            not a.startswith(forbidden) for a in args), "Custom boot options require independent recovery media.")
    # Keep the distro's quiet startup so kernel messages do not run into
    # the native disk-unlock prompt. The scan draws directly on /dev/console.
    keep = [a for a in args if a not in ("splash", "rw", "ro") and not a.startswith("loglevel=")]
    options = " ".join([*keep, "ro", "noresume", "plymouth.enable=0", "hearthav.scan=" + request])
    body = ("title HearthAV offline scan (one restart)\nlinux " + values["linux"] +
            "\ninitrd /EFI/hearthav-offline.img\noptions " + options + "\n")
    return values["linux"], body.encode("ascii")


def check_esp():
    require(os.path.ismount(ESP) and not os.statvfs(ESP).f_flag & os.ST_RDONLY,
            "The EFI partition must be mounted read-write at /boot/efi.")
    for folder in (CONF.parent, IMAGE.parent):
        directory(folder)
        require(folder.stat().st_dev == ESP.stat().st_dev, "Unexpected nested EFI mount.")


def preflight(request):
    check_esp()
    require(efivar("LoaderInfo").startswith("systemd-boot "), "Start Linux with systemd-boot.")
    require(not list(EFI.glob("LoaderEntryOneShot-*")), "Another one-time boot is already scheduled.")
    current = efivar("LoaderEntrySelected")
    require(re.fullmatch(r"[A-Za-z0-9_+.-]+\.conf", current) and current.lower() != ENTRY,
            "Start from a standard Linux boot entry first.")
    # Never become the implicit default when adding an entry to an unconfigured loader.
    defaults = re.findall(r"(?mi)^\s*default[ \t]+(\S+)", (ESP/"loader/loader.conf").read_text())
    try:
        default = efivar("LoaderEntryDefault")
    except FileNotFoundError:
        default = defaults[-1] if defaults else ""
    require(default.lower() in (current.lower(), current[:-5].lower()),
            "The current Linux entry must be the explicit boot default.")
    original = (CONF.parent/current).read_text()
    kernel, config = boot_entry(original, request)
    linux = ESP/kernel.lstrip("/")
    directory(linux.parent)
    require(digest(linux) == digest(Path("/boot")/("vmlinuz-" + platform.release())),
            "The boot kernel differs from the running version. Restart normally after updates first.")
    rootfs = subprocess.check_output(["/usr/bin/findmnt", "-nro", "FSTYPE", "/"], env=ENV,
                                     timeout=10, text=True).strip()
    require(rootfs == "ext4", "Only a local ext4 system volume is supported.")
    require(int(Path("/proc/meminfo").read_text().split()[1]) >= 5 * 1024**2,
            "At least 5 GiB of usable RAM is required to stage this scan.")
    require(Path("/usr/sbin/mkinitramfs").is_file(), "Install initramfs-tools.")
    return config


def installed_sources(index, account):
    # Derive the expected paths from the requesting account, never by reading
    # desktop files, asking the desktop for hashes or searching arbitrary homes.
    rows = reports.system_sources(index)
    if re.fullmatch(r"/home/[a-zA-Z0-9_][a-zA-Z0-9_.-]*", account.pw_dir):
        desktop = "root" + account.pw_dir + "/.local/share/hearthav-desktop/"
        rows.update({desktop + name: [account.pw_uid, account.pw_gid, *entry]
                     for name, entry in index["desktop"].items()})
    return rows


def build_image(work, request, uid):
    # Use a private initramfs-tools configuration. Never install hooks on regular boots.
    conf = work/"config"
    shutil.copytree("/etc/initramfs-tools", conf, symlinks=True)
    scripts = [("hook", conf/"hooks/hearthav"), ("premount", conf/"scripts/local-premount/hearthav")]
    if (HERE/"unlock-banner").is_file():
        scripts.append(("unlock-banner", conf/"scripts/init-premount/hearthav"))
    for name, dest in scripts:
        dest.parent.mkdir(exist_ok=True, parents=True)
        directory(dest.parent)
        with dest.open("xb") as f:
            f.write((HERE/name).read_bytes())
        dest.chmod(0o755)
    with (conf/"hearthav-request").open("x") as marker:
        marker.write(request)
    with (conf/"hearthav-sources").open("x") as output:
        index = json.loads((HERE/"sources.json").read_bytes())
        json.dump(installed_sources(index, pwd.getpwuid(uid)), output)
    image = work/"scan.img"
    note("Progress: 35% · Building the temporary startup image with local definitions…")
    subprocess.run(["/usr/sbin/mkinitramfs", "-d", str(conf), "-c", "gzip", "-o", str(image),
                    platform.release()], check=True, timeout=900, env={**ENV, "TMPDIR": str(work)},
                   stdout=subprocess.DEVNULL)
    note("Progress: 75% · Checking the scanner, definitions and startup hook…")
    names = set(subprocess.check_output(["/usr/bin/lsinitramfs", str(image)], env=ENV,
                                        text=True, timeout=120).splitlines())
    require({"scripts/local-premount/hearthav", "usr/lib/hearthav-premount/premount.py",
             "usr/lib/hearthav-premount/hearth-engine", "usr/lib/hearthav-premount/request",
             "usr/lib/hearthav-premount/reference.json",
             "usr/lib/hearthav-premount/sources.json",
             "usr/bin/python3", "usr/bin/unshare"}.issubset(names) and
            all(any("var/lib/clamav/"+name+ext in names for ext in (".cld", ".cvd"))
                for name in ("daily", "main", "bytecode")), "The offline image did not pass inspection.")
    return image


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
    return data


def slot(request):
    require(ID.fullmatch(request), "Invalid return request.")
    return ESP/"EFI"/("hearthav-" + request + ".cms")


def rescue_entry(request, cert, uid=None):
    require(ID.fullmatch(request) and re.fullmatch("[0-9a-f]{64}", cert), "Invalid Rescue request.")
    secure = EFI/"SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
    require(secure.read_bytes()[4:] == b"\x00", "This Rescue build does not support Secure Boot.")
    device = subprocess.check_output(["/usr/bin/findmnt", "-nro", "SOURCE", "--mountpoint", str(ESP)],
                                     env=ENV, timeout=10, text=True).strip()
    require(re.fullmatch("/dev/[a-zA-Z0-9]+", device), "A direct EFI partition is required.")
    part = subprocess.check_output(["/usr/sbin/blkid", "-s", "PARTUUID", "-o", "value", device],
                                   env=ENV, timeout=10, text=True).strip().lower()
    require(re.fullmatch("[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", part), "A GPT EFI partition is required.")
    options = (HERE/"rescue-options").read_text().strip()
    if uid is not None:
        user = pwd.getpwuid(uid)
        pin = reports.account_pin(request, user.pw_dir, user.pw_uid, user.pw_gid)
        if pin:
            options += " hearthav.account=" + pin
    return ("title HearthAV Rescue (Debian Live, one restart)\nlinux /EFI/hearthav-rescue.efi\n"
            "initrd /EFI/hearthav-offline.img\noptions " + options +
            f" hearthav.rescue={request} hearthav.esp={part} hearthav.cert={cert}\n").encode("ascii")


def rescue_payload(work, request):
    directory(RESCUE)
    require(not any(os.path.lexists(p) for p in (KERNEL, KEY, slot(request))),
            "Reserved Rescue files already exist.")
    note("Progress: 40% · Verifying Debian Live and preparing a private report return…")
    digest(RESCUE/"initrd.img")
    kernel = digest(RESCUE/"vmlinuz")
    subprocess.run(["/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes",
                    "-days", "3", "-subj", "/CN=HearthAV Rescue", "-keyout", work/"key",
                    "-out", work/"cert"], env=ENV, stderr=subprocess.DEVNULL, check=True, timeout=45)
    return dict(rescue=True, kernel=kernel, cert=digest(work/"cert"), key=digest(work/"key"))


def prepare(uid, rescue=False):
    import io
    require(not os.path.lexists(PENDING), "A preparation already exists. Refresh or discard it first.")
    request = secrets.token_hex(16)
    note("Progress: 15% · Checking systemd-boot, system volume and running kernel…")
    config = preflight(request)
    require(not any(os.path.lexists(p) for p in (IMAGE, CONF)), "Reserved EFI files already exist.")
    user = STATE/str(uid)
    directory(user, create=True)
    with tempfile.TemporaryDirectory(dir=STATE) as folder:
        work = Path(folder)
        extra = rescue_payload(work, request) if rescue else {}
        image = RESCUE/"initrd.img" if rescue else build_image(work, request, uid)
        reserve = (RESCUE/"vmlinuz").stat().st_size + MAX_SEALED if rescue else 0
        require(image.stat().st_size + reserve + 64*1024**2 < shutil.disk_usage(ESP).free,
                "Not enough EFI space for this image and 64 MiB of free space.")
        require(preflight(request) == config, "Startup entry changed. Try again.")
        if rescue:
            config = rescue_entry(request, extra["cert"], uid)
        data = dict(uid=uid, request=request, config=hashlib.sha256(config).hexdigest(), image=digest(image),
                    boot=BOOT_ID.read_text().strip(), created=int(time.time()), **extra)
        note("Progress: 90% · Saving a separate boot entry. The normal entry stays in place…")
        created = []
        try:
            if rescue:
                for source, target, field in ((work/"key", KEY, "key"), (work/"cert", slot(request), "cert"),
                                              (RESCUE/"vmlinuz", KERNEL, "kernel")):
                    with source.open("rb") as src:
                        publish(target, src)
                    created.append(target)
                    require(digest(target) == data[field], "Rescue copy verification failed.")
            with image.open("rb") as src:
                publish(IMAGE, src)
            created.append(IMAGE)
            require(digest(IMAGE) == data["image"], "Failed to verify the copied image.")
            publish(CONF, io.BytesIO(config))
            created.append(CONF)
            require(digest(CONF) == data["config"], "Failed to verify the boot entry.")
            store(PENDING, json.dumps(data).encode())
            created.append(PENDING)
            store(user/"ready.json", json.dumps({"request": request, "rescue": rescue}).encode(), uid)
        except BaseException:
            for item in reversed(created):
                item.unlink(missing_ok=True)
            raise
    note("Progress: 100% · Ready. Save your work before restarting.")


def cleanup(data):
    user = STATE/str(data["uid"])
    directory(user)
    check_esp()
    files = [(CONF, "config"), (IMAGE, "image")]
    if data.get("rescue"):
        files.extend([(KERNEL, "kernel"), (KEY, "key"),
                      (slot(data["request"]), "sealed" if "sealed" in data else "cert")])
    for path, key in files:
        if os.path.lexists(path):
            require(digest(path) == data[key], "Temporary startup files changed. Administrator review required.")
    for path, _ in files:
        path.unlink(missing_ok=True)
    (user/"ready.json").unlink(missing_ok=True)
    PENDING.unlink()


def rescue_result(data):
    check_esp()
    target = slot(data["request"])
    require(digest(KEY) == data["key"], "The private return key changed.")
    raw = reports.read(target, MAX_SEALED, 0)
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
        raw = reports.read(path, reports.MAX_REPORT, data["uid"])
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
    user = STATE/str(data["uid"])
    directory(user)
    # If the ESP was unavailable, retry cleanup without replacing a saved scan
    # with a skipped result on the next boot. Only root writes this receipt.
    if data.get("collected") is True:
        cleanup(data)
        return
    latest = user/"latest.json"
    try:
        if data.get("rescue"):
            raw = rescue_result(data)
        else:
            directory(RUNTIME)
            raw = reports.read(RUNTIME/"result.json", reports.MAX_REPORT, 0)
            reports.decode(raw, data["request"])
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError) as exc:
        # A failed read is not a missing or invalid return. Leave the previous
        # report and pending receipt untouched so collection can be retried.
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
    if action in ("prepare", "rescue") and request == "-":
        prepare(uid, rescue=action == "rescue")
        return
    data = pending()
    require(request == data["request"] and uid == data["uid"], "This request belongs to another session.")
    if action == "cancel":
        cleanup(data)
        return
    require(action == "restart" and data["boot"] == BOOT_ID.read_text().strip() and
            0 <= time.time()-data["created"] <= 24*3600,
            "Preparation expired. Discard it and prepare a fresh scan.")
    config = preflight(request)
    if data.get("rescue"):
        require(digest(KEY) == data["key"] and digest(KERNEL) == data["kernel"] and
                digest(slot(request)) == data["cert"], "Rescue files changed. Discard and prepare again.")
        config = rescue_entry(request, data["cert"], uid)
    require(digest(CONF) == data["config"] == hashlib.sha256(config).hexdigest()
            and digest(IMAGE) == data["image"], "Startup files have changed. Discard and prepare again.")
    note("Requesting the one-time startup scan…")
    subprocess.run(["/usr/bin/systemctl", "reboot", "--boot-loader-entry=" + ENTRY],
                   env=ENV, timeout=45, check=True)


def main(args):
    caller = os.environ.get("PKEXEC_UID", "")
    os.environ.clear()
    os.environ.update(ENV)
    os.chdir("/")
    os.umask(0o077)
    directory(STATE, create=True)
    with (STATE/"lock").open("a") as lock:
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

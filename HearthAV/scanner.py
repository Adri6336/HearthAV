# SPDX-License-Identifier: GPL-2.0-only
"""File access, native scanner lifecycle, and local review rules."""
import contextlib
import hashlib
import functools
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent
HOME = Path.home()
STATE = HOME / ".local/state/hearthav"
LIMIT = 256 * 1024 * 1024
SAMPLE = 512 * 1024
STALE = 72 * 3600
PRIORITY = {"match": 0, "review": 1, "change": 2, "error": 3, "limit": 4}
STARTUP = tuple(HOME / p for p in (
    ".bashrc", ".profile", ".bash_profile", ".bash_login", ".zshrc", ".zprofile",
    ".config/fish/config.fish", ".ssh/authorized_keys", ".config/autostart",
    ".config/systemd/user", ".local/share/systemd/user", ".config/environment.d",
    ".xprofile", ".xinitrc", ".pam_environment", ".xsession", ".xsessionrc",
    ".local/share/dbus-1/services", ".config/systemd/user-generators",
    ".local/share/systemd/user-generators", ".config/autostart-scripts",
    ".local/share/gnome-shell/extensions", ".config/gnome-session/sessions",
)) + tuple(Path(p) for p in ("/etc/ld.so.preload", "/etc/cron.d", "/etc/crontab",
                            "/etc/xdg/autostart", "/etc/systemd/system"))


def xdg_dirs(*names):
    paths = {}
    try:
        with regular(HOME / ".config/user-dirs.dirs") as fd:
            config = os.pread(fd, 65536, 0).decode("utf-8", "replace")
        for key, value in re.findall(r'^XDG_(\w+)_DIR="([^"\n]+)"', config, re.M):
            if value == "$HOME" or value.startswith("$HOME/"):
                value = str(HOME) + value[5:]
            if value.startswith("/"):
                paths[key] = Path(os.path.normpath(value))
    except (OSError, ValueError):
        pass
    out = []
    for name in names:
        key = "DOWNLOAD" if name == "Downloads" else name.upper()
        path = paths.get(key, HOME / name)
        if path not in (HOME, Path("/")) and path not in out:
            out.append(path)
    return out


def desktop_dirs():
    return xdg_dirs("Downloads", "Desktop") + [HOME / ".local/bin"]


def safe(value):
    """Quote nonprintable characters, including terminal controls and bidi overrides."""
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in str(value))


def pinned(path):
    """Open a path without traversing symbolic links or activating devices."""
    path = Path(os.path.abspath(path))
    flags = os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for name in path.parts[1:]:
            new = os.open(name, flags, dir_fd=fd)
            os.close(fd)
            fd = new
        return fd
    except BaseException:
        os.close(fd)
        raise


@contextlib.contextmanager
def regular(path):
    node = pinned(path)
    try:
        if not stat.S_ISREG(os.fstat(node).st_mode):
            raise ValueError("symbolic link or non-regular file")
        fd = os.open(f"/proc/self/fd/{node}", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            yield fd
        finally:
            os.close(fd)
    finally:
        os.close(node)


def walk(root, error, watch=None, *, optional=False, links=False, dirs_only=False):
    """Yield (path, lstat). Walk iteratively, never follow symlinks, skip special files."""
    root = Path(os.path.abspath(root))
    pending = [root]
    while pending:
        path = pending.pop()
        if path == STATE or STATE in path.parents:
            continue
        try:
            node = pinned(path)
            try:
                st = os.fstat(node)
                if stat.S_ISREG(st.st_mode) or (links and stat.S_ISLNK(st.st_mode)):
                    yield path, st
                elif stat.S_ISDIR(st.st_mode):
                    ref = f"/proc/self/fd/{node}"
                    if watch:
                        watch(path, ref)
                        if dirs_only:
                            yield path, st
                    with os.scandir(ref) as it:
                        for item in it:
                            child = path / item.name
                            try:
                                if dirs_only and not item.is_dir(follow_symlinks=False):
                                    continue
                                info = item.stat(follow_symlinks=False)
                                if stat.S_ISDIR(info.st_mode):
                                    pending.append(child)
                                elif stat.S_ISREG(info.st_mode) or (links and stat.S_ISLNK(info.st_mode)):
                                    yield child, info
                            except FileNotFoundError:
                                continue
                            except OSError as exc:
                                error(child, exc.strerror)
                elif path == root:
                    error(path, "skipped symbolic link or special file")
            finally:
                os.close(node)
        except FileNotFoundError:
            if path == root and not optional:
                error(path, "path does not exist")
        except OSError as exc:
            error(path, exc.strerror)


def stamp(st):
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_mode


def digest(fd, size):
    h = hashlib.sha256()
    pos = 0
    while pos < size:
        chunk = os.pread(fd, min(1048576, size-pos), pos)
        if not chunk:
            raise OSError("file changed while hashing")
        h.update(chunk)
        pos += len(chunk)
    return h.hexdigest()


@functools.lru_cache(maxsize=1)
def database_directory():
    if HERE == Path("/usr/lib/hearthav"):
        return Path("/var/lib/clamav")
    path = Path(subprocess.check_output([str(HERE/"hearth-engine"), "--database-directory"],
                cwd="/",env={"PATH":"/usr/bin:/bin","LANG":"C"},timeout=5,text=True).strip())
    if not path.is_absolute() or ".." in path.parts or path == Path("/"):
        raise RuntimeError("Invalid ClamAV database path")
    return path


def database_stamp():
    parts = []
    for base in ("main", "daily", "bytecode"):
        for ext in ("cvd", "cld"):
            p = database_directory() / f"{base}.{ext}"
            try:
                parts.append((p.name, stamp(p.stat())))
            except FileNotFoundError:
                continue
    return tuple(parts)


class Engine:
    def __init__(self):
        self.proc = self.sock = self.tmp = None
        self.info = {}
        try:
            self.db = database_stamp()
            if not all(any(name.startswith(base + ".") for name, _ in self.db)
                       for base in ("main", "daily", "bytecode")):
                raise RuntimeError("Missing ClamAV definitions. Check clamav-freshclam.")
            self.tmp = tempfile.TemporaryDirectory(prefix="hearthav-", dir="/tmp")
            self.sock, child = socket.socketpair(type=socket.SOCK_SEQPACKET)
            with child:
                self.proc = subprocess.Popen(
                    [str(HERE / "hearth-engine"), self.tmp.name], stdin=child,
                    stdout=subprocess.DEVNULL, cwd=self.tmp.name,
                    env={"PATH": "/usr/bin:/bin", "LANG": "C", "TMPDIR": self.tmp.name})
            self.sock.settimeout(120)
            reply = self.receive().split()
            if len(reply) != 6 or reply[0] != "READY":
                raise RuntimeError("invalid ClamAV startup response")
            self.info = dict(engine=reply[1], signatures=int(reply[2]), database=int(reply[3]),
                             db_time=int(reply[4]), landlock=int(reply[5]))
            self.sock.settimeout(80)
        except BaseException:
            self.close()
            raise

    def receive(self):
        packet = self.sock.recv(1024)
        if not packet:
            raise RuntimeError("ClamAV worker stopped. Check the database and service log.")
        return packet.decode("utf-8", "replace")

    def scan(self, fd):
        try:
            socket.send_fds(self.sock, [b"S"], [fd])
            result = self.receive()
        except OSError as exc:
            raise RuntimeError(f"ClamAV communication failure ({exc})") from exc
        if result == "OK":
            return None
        kind, _, message = result.partition(" ")
        if kind == "ERR":
            return "error", "ClamAV could not finish scanning. " + message
        if kind not in ("HIT", "REVIEW"):
            raise RuntimeError("invalid ClamAV scan response")
        if message.startswith(("Heuristics.Encrypted", "Heuristics.Limits", "Heuristics.Max")):
            return "limit", "ClamAV could not fully inspect this file. " + message
        level = "review" if kind == "REVIEW" or message.startswith(("Heuristics.", "PUA.")) else "match"
        return level, "ClamAV · " + message

    def close(self):
        if self.sock:
            self.sock.close()
        if self.proc:
            try:
                self.proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        if self.tmp:
            self.tmp.cleanup()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


DOC = {".jpg", ".jpeg", ".png", ".pdf", ".doc", ".docx", ".txt", ".gif",
       ".xls", ".xlsx", ".mp3", ".mp4", ".odt", ".webp", ".csv"}
SCRIPT = {".sh", ".py", ".pyw", ".bash", ".zsh", ".pl", ".rb", ".js", ".vbs", ".ps1",
          ".desktop", ".service", ".pth", ".fish", ".command", ".mjs", ".cjs", ".php", ".timer"}
PIPE = re.compile(rb"\b(?:curl|wget)\b[^\n|]{0,2048}\|\s{0,24}(?:sudo\s{1,8})?(?:/[\w/.-]{1,128}/)?(?:ba|da|z)?sh\b")
DECODE = re.compile(rb"b64decode|frombase64string|base64\s{1,10}(?:-d|--decode)|\batob\(")
EXEC = re.compile(rb"\b(?:eval|exec|invoke-expression|iex|new function)\b|child_process|subprocess\.")
OUTBOUND = re.compile(rb"requests\.(?:post|put)\b|webhook|send_document|\.sendall\(|curl\b[^\n]{0,300}(?:--data|-f )")
SECRETS = re.compile(rb"\.npmrc|\.pypirc|\.docker/config\.json|\.kube/config|\.config/gh/hosts|\.git-credentials|\.azure/|\.config/gcloud|\.netrc|login data|\.ssh/id_|key4\.db|\.aws/credentials|wallet\.dat|logins\.json|cookies\.sqlite")
REMOTE = re.compile(rb"\b(?:curl|wget)\b|https?://|urlopen\(|requests\.get\(")
PERSIST = re.compile(rb"\.config/autostart|systemctl\s{1,24}--user|authorized_keys|\.bashrc|crontab\b")
TEMP = re.compile(rb"/(?:dev/shm|var/tmp|tmp)/")
LOADER = re.compile(rb"(?:\bld_preload\b|\bmemfd_create\b|\bfexecve\b|/proc/self/fd/)")


def rules(path, data, mode, *, command=False):
    """Explain combinations of indicators. Never interpret or run the contents."""
    suffix = path.suffix.lower()
    findings = []
    binary = data.startswith((b"\x7fELF", b"MZ"))
    script = data.startswith(b"#!")
    if not command:
        if suffix in DOC and (binary or script):
            findings.append("Executable content disguised as a document or picture")
        if (suffix in SCRIPT | {".exe", ".appimage", ".bin"} and
                path.with_suffix("").suffix.lower() in DOC):
            findings.append("Document name with a second, executable extension")
        if any(c in path.name for c in "\u202a\u202b\u202d\u202e\u2066\u2067\u2068"):
            findings.append("Filename contains a text-direction override")
    if binary:
        if b"memfd_create" in data and (b"fexecve" in data or b"/proc/self/fd/" in data):
            findings.append("Binary contains indicators of in-memory execution")
        return findings
    developer = path.name in ("package.json", "mcp.json", ".mcp.json", "settings.json", "pyproject.toml")
    launcher = data.lstrip().startswith(b"[Desktop Entry]")
    if not (command or developer or launcher or script or suffix in SCRIPT or mode & 0o111 or path in STARTUP):
        return findings
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        data = data.decode("utf-16", "ignore").encode()
    content = data.lower()
    if suffix in (".py", ".pyw") or (script and b"python" in content.partition(b"\n")[0]):
        # Standalone comments and doctest examples should not create cross-line matches.
        content = re.sub(rb"(?m)^[ \t]*(?:#|>>>[ \t])[^\n]*", b"", content)
    # Combinations only. Ordinary packaging hooks and local tool configs are common.
    hook = (suffix == ".pth" and re.search(rb"(?m)^import[ \t]",content)) or path.name in (
        "sitecustomize.py", "usercustomize.py")
    if hook and (REMOTE.search(content) or SECRETS.search(content) or DECODE.search(content)
                 or EXEC.search(content) or TEMP.search(content)):
        findings.append("Python startup hook with high-risk behavior")
    if path.name == "package.json" and re.search(rb'"(?:preinstall|install|postinstall)"\s*:\s*"[^"\n]{0,600}(?:curl\b|wget\b|base64\b|https?://|/tmp/)',content):
        findings.append("Package installation hook with download or decoding indicators")
    if developer and (b'"mcpservers"' in content or b'"hooks"' in content) and (
            b'"command"' in content and (TEMP.search(content) or DECODE.search(content) or PIPE.search(content))):
        findings.append("Agent configuration launches a temporary or encoded command")
    if (b"os.environ" in content or b"process.env" in content) and OUTBOUND.search(content) and (
            b"token" in content or b"api_key" in content) and (hook or DECODE.search(content) or SECRETS.search(content)):
        findings.append("Combines token discovery and outbound transfer indicators")
    if PIPE.search(content):
        findings.append("Contains a download-to-shell pattern, possibly in an example")
    if DECODE.search(content) and EXEC.search(content):
        findings.append("Combines decoding with dynamic code execution")
    if SECRETS.search(content) and OUTBOUND.search(content):
        findings.append("References private credential stores and outbound data transfer")
    if (b"os.walk(" in content or b".rglob(" in content) and (
            b".encrypt(" in content or b"encryptor(" in content) and (
            b".unlink(" in content or b"os.remove(" in content):
        findings.append("Combines recursive file search, encryption and deletion")
    if REMOTE.search(content) and PERSIST.search(content) and (
            re.search(rb"\bchmod[ \t]|\bsystemctl\b[^\n]{0,80}\benable\b|(?<!>)>>(?!>)[ \t]*[^ \t\d]", content)):
        findings.append("References remote access and changes to startup or login settings")
    if LOADER.search(content) and (TEMP.search(content) or REMOTE.search(content)):
        findings.append("Unusual code loading with temporary paths or remote content")
    if launcher or suffix in (".desktop", ".service"):
        for line in content.splitlines():
            if line.strip().startswith((b"exec=", b"execstart=", b"execstartpre=")):
                if TEMP.search(line) or DECODE.search(line) or re.search(rb"\b(?:curl|wget)\b", line):
                    findings.append("Launcher invokes a temporary path, downloader or decoder")
                    break
    return findings


def inspect_file(path, engine, observer=None, *, deep=True):
    """Return all findings, a hash for actionable files, and a stable metadata stamp."""
    with regular(path) as fd:
        initial = os.fstat(fd)
        findings = []
        data = os.pread(fd, SAMPLE, 0)
        for reason in rules(path, data, initial.st_mode):
            findings.append(("review", reason))
        if initial.st_size > LIMIT:
            findings.append(("limit", "Over 256 MiB. Only the initial heuristic sample was read."))
        elif initial.st_size:
            outcome = engine.scan(fd)
            if outcome:
                findings.append(outcome)
        if observer is not None and initial.st_size and initial.st_size <= LIMIT:
            if stamp(initial) == stamp(os.fstat(fd)) == stamp(path.lstat()):
                extra = observer(path, data, initial, not findings)
                if extra:
                    findings.append(("review", extra))
                    if initial.st_size > SAMPLE and deep:
                        # A second, bounded non-executing pass at the end of an outlier.
                        tail = os.pread(fd, SAMPLE, max(SAMPLE, initial.st_size-SAMPLE))
                        for reason in rules(path, tail, initial.st_mode):
                            if ("review",reason) not in findings:
                                findings.append(("review",reason))
        sha = ""
        if initial.st_size <= LIMIT and any(f[0] in ("review", "match") for f in findings):
            sha = digest(fd, initial.st_size)
        first = stamp(initial)
        if first != stamp(os.fstat(fd)) or first != stamp(path.lstat()):
            findings.append(("error", "File changed during inspection. Rescan required."))
            return findings, "", None
        return findings, sha, first


def test_engine():
    """Use the industry-standard, non-executable EICAR test string, built in memory."""
    import io
    import zipfile
    data = (b"X5O!P%@AP[4" + bytes([92]) + b"PZX54(P^)7CC)7}$" +
            b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("test.txt", data)
    with Engine() as engine:
        print(f"ClamAV {engine.info['engine']} · {engine.info['signatures']:,} signatures · "
              f"daily {engine.info['database']} · Landlock ABI {engine.info['landlock']}", flush=True)
        for name, content, hit in (("clean text", b"ordinary text\n", False),
                                   ("EICAR", data, True), ("ZIP with EICAR", archive.getvalue(), True)):
            with tempfile.TemporaryDirectory() as td:
                path = Path(td) / "test"
                path.write_bytes(content)
                results, _, _ = inspect_file(path, engine)
                if (not hit and results) or (hit and not any(
                        k == "match" and "eicar" in m.lower() for k, m in results)):
                    raise RuntimeError(f"{name} check failed {results}")
                print("PASS", name)
        if time.time() - engine.info["db_time"] > STALE:
            raise RuntimeError("ClamAV definitions are over 72 hours old")

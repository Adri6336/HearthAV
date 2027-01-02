# SPDX-License-Identifier: GPL-2.0-only
"""Observe browser code and bridge manifests, without opening user browsing stores."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time

import events
import preferences
from scanner import HOME, pinned, regular, stamp

BROAD = "Browser extension combines broad site access with sensitive capabilities"
BRIDGE = "Browser native messaging registration added or changed"
BRIDGE_REVIEW = "Browser native messaging target is user-writable, temporary, or an interpreter"
CODE = "Browser extension code added or changed"
POLICY = "Browser enterprise policy added or changed"
PARTIAL = "Browser extension coverage incomplete"
CHROMIUM = (
    ".config/chromium",
    ".config/google-chrome",
    ".config/BraveSoftware/Brave-Browser",
    ".config/microsoft-edge",
    ".config/vivaldi",
    ".config/opera",
    ".var/app/org.chromium.Chromium/config/chromium",
    ".var/app/com.google.Chrome/config/google-chrome",
    ".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser",
    ".var/app/com.microsoft.Edge/config/microsoft-edge",
    ".var/app/com.vivaldi.Vivaldi/config/vivaldi",
    ".var/app/com.opera.Opera/config/opera",
    "snap/chromium/common/chromium",
    "snap/brave/common/.config/BraveSoftware/Brave-Browser",
    "snap/vivaldi/common/.config/vivaldi",
    "snap/opera/common/.config/opera",
)
FIREFOX = (
    ".mozilla",
    ".var/app/org.mozilla.firefox/.mozilla",
    "snap/firefox/common/.mozilla",
)
FIREFOX_DIRECT = (
    ".librewolf",
    ".var/app/io.gitlab.librewolf-community/.librewolf",
    ".waterfox",
    ".floorp",
    ".var/app/one.ablaze.floorp/.floorp",
    ".zen",
    ".var/app/app.zen_browser.zen/.zen",
)
SYSTEM_POLICY_DIRS = (
    Path("/etc/opt/chrome/policies/managed"),
    Path("/etc/chromium/policies/managed"),
)
SYSTEM_BRIDGE_DIRS = (
    Path("/usr/lib/mozilla/native-messaging-hosts"),
    Path("/etc/opt/chrome/native-messaging-hosts"),
)
CODE_SUFFIXES = (".js", ".mjs", ".cjs", ".wasm", ".xpi")
CHROMIUM_PROFILES = ("Default", "Guest Profile", "System Profile")
CHROMIUM_PREFS = ("Preferences", "Secure Preferences")
BRIDGE_INTERPRETERS = frozenset({
    "sh", "bash", "dash", "zsh", "ksh", "fish", "python", "python3", "node",
    "nodejs", "perl", "ruby", "php", "lua", "deno", "bun", "pwsh", "env", "tclsh",
})
SENSITIVE = {
    "cookies", "nativeMessaging", "webRequest", "webRequestBlocking",
    "declarativeNetRequest", "declarativeNetRequestWithHostAccess",
    "debugger", "proxy", "clipboardRead", "clipboardWrite", "management",
    "downloads", "downloads.open", "history", "scripting", "tabCapture",
    "desktopCapture", "offscreen", "browsingData", "identity", "sessions",
}
WIDE = {"<all_urls>", "*://*/*", "https://*/*", "http://*/*"}
TARGETED_SENSITIVE_HOSTS = ("github.com", "gitlab.com", "aws.amazon.com", "mail.google.com", "accounts.google.com", "okta.com")
MAX_PREFERENCES = 2 * 1024 * 1024
CHECKPOINT = "browser-v1.json"
MAX_FILES, MAX_ENTRIES = 16384, 120000
MAX_MANIFEST = 256 * 1024
MAX_BRIDGE_MANIFEST = 64 * 1024


def _trusted_system_symlink(path):
    """Return True if symlink resolves cleanly to a root-owned non-writable system asset."""
    try:
        target = path.resolve(strict=True)
        if not str(target).startswith(("/usr/share/", "/usr/lib/", "/usr/lib64/", "/opt/")):
            return False
        st = target.lstat()
        return (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)) and st.st_uid == 0 and not (st.st_mode & 0o022)
    except OSError:
        return False


_EXT_ID_RE = re.compile(r"[A-Za-z0-9._@+-]{1,128}")


def _clean_extension_id(raw):
    if not isinstance(raw, str):
        return None
    candidate = raw.strip()
    if len(candidate) >= 2 and candidate.startswith("{") and candidate.endswith("}"):
        candidate = candidate[1:-1]
    return candidate if _EXT_ID_RE.fullmatch(candidate) else None


def _extract_extension_id(path, manifest_ext_id=None):
    cleaned = _clean_extension_id(manifest_ext_id)
    if cleaned:
        return cleaned
    parts = Path(path).parts
    for idx, part in enumerate(parts[:-1]):
        if part in ("Extensions", "extensions") and idx + 1 < len(parts) - 1:
            cleaned = _clean_extension_id(parts[idx + 1])
            if cleaned:
                return cleaned
    return None


def permission_details(data):
    """Extract (broad, complete, permissions_digest, manifest_ext_id) from manifest.json."""
    doc = json.loads(data)
    if not isinstance(doc, dict):
        raise ValueError("Invalid manifest")
    complete = True

    def strings(obj, name):
        nonlocal complete
        values = obj.get(name, [])
        result = set()
        if not isinstance(values, list):
            complete = False
            return result
        for value in values:
            if isinstance(value, str):
                result.add(value)
            else:
                complete = False
        return result

    permissions = strings(doc, "permissions") | strings(doc, "optional_permissions")
    host_permissions = strings(doc, "host_permissions") | strings(doc, "optional_host_permissions")
    content_matches = set()
    scripts = doc.get("content_scripts", [])
    if not isinstance(scripts, list):
        complete = False
    else:
        for entry in scripts:
            if isinstance(entry, dict):
                content_matches.update(strings(entry, "matches"))
            else:
                complete = False
    hosts = permissions | host_permissions | content_matches
    targeted_sensitive = any(h and any(t in h.lower() for t in TARGETED_SENSITIVE_HOSTS) for h in hosts)
    broad = bool((hosts & WIDE or (targeted_sensitive and "scripting" in permissions)) and permissions & SENSITIVE)
    canonical = json.dumps(
        [sorted(permissions), sorted(host_permissions), sorted(content_matches)],
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode("ascii")
    perm_digest = hashlib.sha256(canonical).hexdigest()

    manifest_ext_id = None
    for parent_key in ("browser_specific_settings", "applications"):
        section = doc.get(parent_key)
        if isinstance(section, dict):
            gecko = section.get("gecko")
            if isinstance(gecko, dict) and isinstance(gecko.get("id"), str):
                manifest_ext_id = gecko["id"]
                break
    return broad, complete, perm_digest, manifest_ext_id


def permission_report(data):
    """Keep valid grants separate from gaps in other manifest fields."""
    broad, complete, _, _ = permission_details(data)
    return broad, complete


def wide_permissions(data):
    broad, complete = permission_report(data)
    if not complete:
        raise ValueError("Invalid permission list")
    return broad


def _is_dnr_json(path):
    """Return True for MV3 declarativeNetRequest rule JSONs, excluding translation packs."""
    if path.suffix.lower() != ".json" or path.name == "manifest.json":
        return False
    if "_locales" in path.parts:
        return False
    name = path.name.lower()
    if "rule" in name or "dnr" in name:
        return True
    return any(part.lower() in ("rules", "rulesets", "dnr") for part in path.parts[:-1])


class Browser:
    """Incrementally sample selected files. Retain hashed identities, never a user profile."""
    def __init__(self, emit, submit, home=HOME, *, report_rule_ids=False,
                 system_policy_dirs=None, system_bridge_dirs=None):
        self.home = Path(home)
        self.emit, self.submit = emit, submit
        self._report_rule_ids = report_rule_ids
        is_default_home = self.home == HOME
        self.system_policy_dirs = tuple(
            Path(p) for p in (SYSTEM_POLICY_DIRS if system_policy_dirs is None and is_default_home
                              else (system_policy_dirs or ()))
        )
        self.system_bridge_dirs = tuple(
            Path(p) for p in (SYSTEM_BRIDGE_DIRS if system_bridge_dirs is None and is_default_home
                              else (system_bridge_dirs or ()))
        )
        self.checkpoint = None
        self.dirty = False
        self.retry = set()
        self.iterator = None
        self.next_at = 0
        self.normal_at = 0
        self.status = {"state": "pending", "files": 0, "gaps": 0}

        self.force_scan = True

    def reset(self):
        if self.iterator:
            self.iterator.close()
            self.iterator = None
        self.force_scan = True
        self.next_at = 0
        self.normal_at = 0
        # An explicit invalidation retires the previous completion stamp.
        # Do not clear known gaps until the new walk can resolve them.
        self.status = dict(state="pending", files=0, gaps=self.status["gaps"])

    def children(self, path, *, progress=False):
        """Optionally yield a progress point even when metadata is unavailable."""
        try:
            fd = pinned(path)
            try:
                if not stat.S_ISDIR(os.fstat(fd).st_mode):
                    self.gaps += 1
                    return
                with os.scandir(f"/proc/self/fd/{fd}") as items:
                    for item in items:
                        self.entries += 1
                        if self.entries > MAX_ENTRIES:
                            self.gaps += 1
                            raise OverflowError()
                        try:
                            mode = item.stat(follow_symlinks=False).st_mode
                        except FileNotFoundError:
                            # Another process can remove a temporary file mid-walk.
                            if progress:
                                yield None, None
                            continue
                        except OSError:
                            self.gaps += 1
                            if progress:
                                yield None, None
                            continue
                        yield path/item.name, mode
            finally:
                os.close(fd)
        except FileNotFoundError:
            return
        except OSError:
            self.gaps += 1

    def extension(self, path, depth=0):
        if depth > 10:
            self.gaps += 1
            return
        # One scheduling point per directory entry, including skipped files.
        for child, mode in self.children(path, progress=True):
            if child is None:
                yield None
                continue
            if stat.S_ISDIR(mode):
                yield None
                yield from self.extension(child, depth+1)
                continue
            suffix = child.suffix.lower()
            is_manifest = child.name == "manifest.json"
            eligible = is_manifest or suffix in CODE_SUFFIXES or _is_dnr_json(child)
            if eligible and stat.S_ISREG(mode):
                yield child, "manifest" if is_manifest else "code"
            else:
                if stat.S_ISLNK(mode) and _trusted_system_symlink(child):
                    yield None
                    continue
                if eligible or stat.S_ISLNK(mode):
                    self.gaps += 1
                yield None

    def _opt_regular(self, path, kind):
        try:
            mode = path.lstat().st_mode
            if stat.S_ISREG(mode):
                return (path, kind)
            if stat.S_ISLNK(mode):
                self.gaps += 1
        except FileNotFoundError:
            pass
        except OSError:
            self.gaps += 1
        return None

    def _walk_profile_dir(self, profile, mode, ext_name, aux_names, aux_kind):
        if stat.S_ISDIR(mode):
            yield from self.extension(profile / ext_name)
            names = (aux_names,) if isinstance(aux_names, str) else aux_names
            for aux_name in names:
                aux = self._opt_regular(profile / aux_name, aux_kind)
                if aux is not None:
                    yield aux
        elif stat.S_ISLNK(mode):
            self.gaps += 1

    def _walk_json_dir(self, folder, kind):
        for item, mode in self.children(folder, progress=True):
            if item is not None and item.suffix.lower() == ".json":
                if stat.S_ISREG(mode):
                    yield item, kind
                    continue
                if stat.S_ISLNK(mode) and _trusted_system_symlink(item):
                    yield None
                    continue
                self.gaps += 1
            yield None

    def targets(self):
        bridges = list(self.system_bridge_dirs)
        for base in CHROMIUM:
            root = self.home / base
            bridges.append(root / "NativeMessagingHosts")
            for profile, mode in self.children(root, progress=True):
                yield None
                if profile is not None and (profile.name in CHROMIUM_PROFILES or profile.name.startswith("Profile ")):
                    yield from self._walk_profile_dir(profile, mode, "Extensions", CHROMIUM_PREFS, "prefs")
        for base in FIREFOX:
            root = self.home / base
            bridges.append(root / "native-messaging-hosts")
            for profile, mode in self.children(root / "firefox", progress=True):
                yield None
                if profile is not None:
                    yield from self._walk_profile_dir(profile, mode, "extensions", "user.js", "userjs")
        for base in FIREFOX_DIRECT:
            root = self.home / base
            bridges.append(root / "native-messaging-hosts")
            for profile, mode in self.children(root, progress=True):
                yield None
                if profile is not None and profile.name != "native-messaging-hosts":
                    yield from self._walk_profile_dir(profile, mode, "extensions", "user.js", "userjs")
        for folder in bridges:
            yield from self._walk_json_dir(folder, "bridge")
        for folder in self.system_policy_dirs:
            yield from self._walk_json_dir(folder, "policy")

    def _emit_browser(self, level, subject, msg, *args, rule_id="browser.extension_change", context=None):
        kw = {}
        if context is not None:
            kw["context"] = context
        if self._report_rule_ids:
            kw["rule_id"] = rule_id
        if kw:
            try:
                self.emit(level, subject, msg, *args, **kw)
                return
            except TypeError:
                pass
        self.emit(level, subject, msg, *args)

    @staticmethod
    def _unpacked_or_external_prefs(data):
        """Inspect only extensions.settings for unpacked (loc 4) or external (loc 3/6/7) entries."""
        try:
            doc = json.loads(data)
            settings = doc.get("extensions", {}).get("settings", {}) if isinstance(doc, dict) else {}
        except (ValueError, RecursionError, AttributeError):
            return []
        if not isinstance(settings, dict):
            return []
        flagged = []
        for ext_id, meta in settings.items():
            if not isinstance(meta, dict):
                continue
            loc = meta.get("location")
            if loc in (3, 4, 6, 7) and _clean_extension_id(ext_id):
                flagged.append((ext_id, loc))
        return flagged

    def _inspect_prefs_file(self, fd, path, st, unchanged) -> bool:
        if unchanged:
            return True
        if st.st_size > MAX_PREFERENCES:
            self.gaps += 1
            return False
        data = os.pread(fd, st.st_size, 0)
        if len(data) != st.st_size:
            self.gaps += 1
            return False
        try:
            doc = json.loads(data)
            settings = doc.get("extensions", {}).get("settings", {}) if isinstance(doc, dict) else None
        except (ValueError, RecursionError, AttributeError):
            self.gaps += 1
            return False
        if not isinstance(settings, dict):
            self.gaps += 1
            return False
        for ext_id, meta in settings.items():
            if not isinstance(meta, dict):
                continue
            loc = meta.get("location")
            if loc in (3, 4, 6, 7) and _clean_extension_id(ext_id):
                msg = f"Browser extension loaded via {'unpacked' if loc == 4 else 'external'} source"
                self._emit_browser("review", path, msg, rule_id="browser.extension_change",
                                   context={"extension_id": ext_id, "location": loc})
        return True

    def _is_suspicious_bridge_target(self, target):
        if not isinstance(target, str) or not target.strip() or "\x00" in target:
            return True
        if not target.startswith("/") or ".." in Path(target).parts:
            return True
        norm = os.path.normpath(target)
        if norm in ("/tmp", "/var/tmp", "/dev/shm") or norm.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
            return True
        if "/Downloads/" in (norm + "/"):
            return True
        try:
            if Path(norm).is_relative_to(self.home / "Downloads"):
                return True
        except ValueError:
            pass
        base = os.path.basename(norm).lower()
        if base in BRIDGE_INTERPRETERS or base.startswith("python3."):
            return True
        try:
            tst = os.lstat(norm)
        except OSError:
            return False
        if stat.S_ISLNK(tst.st_mode):
            return not _trusted_system_symlink(Path(norm))
        if tst.st_mode & 0o022:
            return True
        return os.getuid() != 0 and tst.st_uid == os.getuid() and bool(tst.st_mode & 0o200)

    def _inspect_bridge_file(self, fd, path, st, unchanged):
        """Parse a native messaging host manifest (bounded read) and flag risky target paths."""
        if unchanged:
            return False
        if st.st_size > MAX_BRIDGE_MANIFEST:
            self.gaps += 1
            return False
        data = os.pread(fd, st.st_size, 0)
        if len(data) != st.st_size or stamp(os.fstat(fd)) != stamp(st):
            raise ValueError("Bridge manifest changed during inspection")
        try:
            doc = json.loads(data)
        except (ValueError, RecursionError):
            self.gaps += 1
            return False
        if not isinstance(doc, dict):
            self.gaps += 1
            return False
        if "path" in doc and self._is_suspicious_bridge_target(doc["path"]):
            sha = hashlib.sha256(data).hexdigest()
            self._emit_browser("review", path, BRIDGE_REVIEW, sha, rule_id="browser.native_messaging")
            return True
        return False

    def _handle_manifest_file(self, fd, path, st, cached, identity, unchanged):
        partial = hashlib.sha256(b"partial:" + identity.encode()).hexdigest()
        if cached == partial:
            self.gaps += 1
            return partial, True
        if st.st_size > MAX_MANIFEST:
            self.gaps += 1
            return identity, unchanged
        if unchanged and not self.force_scan:
            return identity, unchanged
        data = os.pread(fd, st.st_size, 0)
        if len(data) != st.st_size or stamp(os.fstat(fd)) != stamp(st):
            raise ValueError("Manifest changed during inspection")
        try:
            broad, complete, perm_digest, manifest_ext_id = permission_details(data)
        except (ValueError, RecursionError):
            broad = complete = False
            perm_digest = manifest_ext_id = None
        if not complete:
            identity = partial
            self.gaps += 1
        if broad and not unchanged:
            ext_id = _extract_extension_id(path, manifest_ext_id)
            sha = hashlib.sha256(data).hexdigest()
            ctx = {"extension_id": ext_id, "permissions_digest": perm_digest} if (ext_id and perm_digest) else None
            self._emit_browser("review", path, BROAD, sha, rule_id="browser.permissions", context=ctx)
        return identity, unchanged

    def _handle_regular_target(self, fd, path, st, kind, cached, identity, unchanged, changed_extensions):
        bridge_reviewed = False
        if kind == "manifest":
            identity, unchanged = self._handle_manifest_file(fd, path, st, cached, identity, unchanged)
        elif kind == "bridge":
            bridge_reviewed = self._inspect_bridge_file(fd, path, st, unchanged)
        elif kind in ("code", "policy") and path.suffix.lower() == ".json" and st.st_size > MAX_MANIFEST:
            self.gaps += 1
        if not unchanged and self.checkpoint is not None and not bridge_reviewed:
            if kind == "bridge":
                self._emit_browser("change", path, BRIDGE, rule_id="browser.native_messaging")
            elif kind == "policy":
                self._emit_browser("change", path, POLICY, rule_id="browser.extension_change")
            else:
                # Coalesce multi-file extension auto-updates to one notice per extension folder.
                ext_group = path.parent
                if ext_group not in changed_extensions:
                    changed_extensions.add(ext_group)
                    self._emit_browser("change", path, CODE, rule_id="browser.extension_change")
        return identity, unchanged

    def _handle_aux_target(self, fd, path, st, kind, unchanged, current, key, identity) -> None:
        ok = self._inspect_prefs_file(fd, path, st, unchanged) if kind == "prefs" else True
        if kind != "prefs" and not unchanged and self.checkpoint is not None:
            self._emit_browser("change", path, "Firefox user.js changed. Verify this was expected.",
                               rule_id="startup.change")
        if ok:
            current[key] = identity

    def save_inventory(self, current, *, incomplete):
        self.retry.clear()
        if incomplete:
            if self.checkpoint is None and not current:
                return
            # An incomplete walk cannot establish that an unseen file was
            # removed. Prioritize current observations within the existing cap.
            for key, previous in (self.checkpoint or {}).items():
                if len(current) >= MAX_FILES:
                    break
                if key not in current:
                    current[key] = previous
                    self.retry.add(key)
        # Keep the latest comparison in memory on storage failure and retry
        # writing it, without reporting each change again on the next pass.
        if self.dirty or self.checkpoint != current:
            self.checkpoint = current
            try:
                events.save(CHECKPOINT, current)
                self.dirty = False
            except OSError:
                self.dirty = True
                self.gaps += 1

    def check(self):
        self.entries = self.gaps = self.observed = 0
        read_error = False
        if self.checkpoint is None:
            try:
                previous = preferences.private_json(CHECKPOINT, 640000)
                if not isinstance(previous, dict) or len(previous) > MAX_FILES:
                    raise ValueError("Invalid browser reference")
                for index, pair in enumerate(previous.items()):
                    if index % 128 == 0:
                        # Return to the monitor after the read and between blocks.
                        yield
                    for value in pair:
                        if (not isinstance(value, str) or len(value) != 64
                                or bytes.fromhex(value).hex() != value):
                            raise ValueError("Invalid browser reference digest")
                self.checkpoint = previous
            except FileNotFoundError:
                pass
            except OSError:
                # Do not overwrite an existing reference we could not read.
                read_error = True
                self.gaps += 1
            except (ValueError, RecursionError):
                self.gaps += 1
        reference_gaps = self.gaps
        current = {}
        attempts = 0
        changed_extensions = set()
        try:
            for target in self.targets():
                self.observed = len(current)
                yield
                if not target:
                    continue
                if attempts >= MAX_FILES:
                    self.gaps += 1
                    break
                attempts += 1
                path, kind = target
                key = hashlib.sha256(os.fsencode(path)).hexdigest()
                try:
                    with regular(path) as fd:
                        st = os.fstat(fd)
                        identity = hashlib.sha256(repr(stamp(st)).encode()).hexdigest()
                        cached = self.checkpoint.get(key) if self.checkpoint is not None else None
                        unchanged = cached == identity
                        if kind in ("prefs", "userjs"):
                            self._handle_aux_target(fd, path, st, kind, unchanged, current, key, identity)
                            continue
                        identity, unchanged = self._handle_regular_target(
                            fd, path, st, kind, cached, identity, unchanged, changed_extensions,
                        )
                        if not unchanged or self.force_scan or key in self.retry:
                            self.submit(path, False, st.st_size)
                        current[key] = identity
                except (OSError, ValueError, RecursionError):
                    self.gaps += 1
        except OverflowError:
            pass
        self.force_scan = read_error
        observed = len(current)
        if not read_error:
            self.save_inventory(current, incomplete=self.gaps > reference_gaps)
        if self.gaps:
            self.emit("error", "Browser extensions", PARTIAL)
        self.status = dict(state="partial" if self.gaps else "observed", files=observed,
                           gaps=self.gaps, completed=int(time.time()))

    def step(self, enabled, now, economy):
        if not enabled:
            if self.status["state"] != "off":
                self.reset()
                self.status = dict(state="off", files=0, gaps=0)
            return
        if self.status["state"] == "off":
            self.reset()
        if not economy and self.next_at > self.normal_at:
            # Return to the normal interval after an economy pass.
            self.next_at = self.normal_at
        if now < self.next_at:
            return
        if self.iterator is None:
            self.iterator = self.check()
        until = time.monotonic()+.005
        for _ in range(32 if economy else 96):
            if next(self.iterator, False) is False:
                self.iterator = None
                self.normal_at = now + 60
                self.next_at = now + 300 if economy else self.normal_at
                break
            if time.monotonic() >= until:
                break
        if self.iterator is not None and self.gaps:
            self.status = dict(state="partial", files=self.observed, gaps=self.gaps)

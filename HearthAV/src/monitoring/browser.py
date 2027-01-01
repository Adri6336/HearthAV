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
CODE = "Browser extension code added or changed"
PARTIAL = "Browser extension coverage incomplete"
CHROMIUM = (".config/chromium", ".config/google-chrome", ".config/BraveSoftware/Brave-Browser",
            ".config/microsoft-edge", ".config/vivaldi", ".var/app/org.chromium.Chromium/config/chromium",
            ".var/app/com.google.Chrome/config/google-chrome", "snap/chromium/common/chromium")
FIREFOX = (".mozilla", ".var/app/org.mozilla.firefox/.mozilla", "snap/firefox/common/.mozilla")
SENSITIVE = {"cookies", "nativeMessaging", "webRequestBlocking", "debugger", "proxy",
             "clipboardRead", "management", "downloads.open", "history", "scripting"}
WIDE = {"<all_urls>", "*://*/*", "https://*/*", "http://*/*"}
TARGETED_SENSITIVE_HOSTS = ("github.com", "gitlab.com", "aws.amazon.com", "mail.google.com", "accounts.google.com", "okta.com")
MAX_PREFERENCES = 2 * 1024 * 1024
CHECKPOINT = "browser-v1.json"
MAX_FILES, MAX_ENTRIES = 16384, 120000
MAX_MANIFEST = 256 * 1024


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


class Browser:
    """Incrementally sample selected files. Retain hashed identities, never a user profile."""
    def __init__(self, emit, submit, home=HOME, *, report_rule_ids=False):
        self.home = Path(home)
        self.emit, self.submit = emit, submit
        self._report_rule_ids = report_rule_ids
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
            eligible = child.name == "manifest.json" or child.suffix.lower() in (".js", ".mjs", ".wasm", ".xpi")
            if eligible and stat.S_ISREG(mode):
                yield child, "manifest" if child.name == "manifest.json" else "code"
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

    def _walk_profile_dir(self, profile, mode, ext_name, aux_name, aux_kind):
        if stat.S_ISDIR(mode):
            yield from self.extension(profile / ext_name)
            aux = self._opt_regular(profile / aux_name, aux_kind)
            if aux is not None:
                yield aux
        elif stat.S_ISLNK(mode):
            self.gaps += 1

    def targets(self):
        bridges = []
        for base in CHROMIUM:
            root = self.home/base
            bridges.append(root/"NativeMessagingHosts")
            for profile, mode in self.children(root, progress=True):
                yield None
                if profile is not None and (profile.name in ("Default", "Guest Profile") or profile.name.startswith("Profile ")):
                    yield from self._walk_profile_dir(profile, mode, "Extensions", "Preferences", "prefs")
        for base in FIREFOX:
            root = self.home/base
            bridges.append(root/"native-messaging-hosts")
            for profile, mode in self.children(root/"firefox", progress=True):
                yield None
                if profile is not None:
                    yield from self._walk_profile_dir(profile, mode, "extensions", "user.js", "userjs")
        for folder in bridges:
            for item, mode in self.children(folder, progress=True):
                if item is not None and item.suffix == ".json":
                    if stat.S_ISREG(mode):
                        yield item, "bridge"
                        continue
                    self.gaps += 1
                yield None

    def _emit_browser(self, level, subject, msg, *args, rule_id="browser.extension", context=None):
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
                self._emit_browser("review", path, msg, rule_id="browser.extension",
                                   context={"extension_id": ext_id, "location": loc})
        return True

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
                        if kind == "manifest":
                            # The partial digest marks a previously failed permission
                            # check. Reassess ordinary legacy digests on forced scans.
                            partial = hashlib.sha256(b"partial:" + identity.encode()).hexdigest()
                            if cached == partial:
                                identity = partial
                                unchanged = True
                                self.gaps += 1
                            elif st.st_size > MAX_MANIFEST:
                                self.gaps += 1
                            elif not unchanged or self.force_scan:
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
                                    if ext_id and perm_digest:
                                        self._emit_browser(
                                            "review", path, BROAD, sha, rule_id="browser.extension",
                                            context={"extension_id": ext_id, "permissions_digest": perm_digest},
                                        )
                                    else:
                                        self._emit_browser("review", path, BROAD, sha, rule_id="browser.extension")
                        if not unchanged and self.checkpoint is not None:
                            if kind == "bridge":
                                self._emit_browser("change", path, BRIDGE, rule_id="browser.extension")
                            else:
                                # Coalesce multi-file extension auto-updates to one notice per extension folder.
                                ext_group = path.parent
                                if ext_group not in changed_extensions:
                                    changed_extensions.add(ext_group)
                                    self._emit_browser("change", path, CODE, rule_id="browser.extension")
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

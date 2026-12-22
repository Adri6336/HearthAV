# SPDX-License-Identifier: GPL-2.0-only
"""Local typed preferences. No paths, shell commands, callbacks or rule code."""
from contextlib import closing, suppress
import json
import os
from pathlib import Path
import tempfile
import time
import weakref
import guard
import ledger
import scanner
from scanner import STATE, regular, stamp

DEFAULTS = dict(
    energy="adaptive",
    sensitivity="balanced",
    learn=True,
    watch_processes=True,
    inspect_maps=True,
    developer_watch=True,
    browser_watch=True,
    bash_inspector=False,
    pause_process=False,
    auto_quarantine=False,
    immune_heal=False,
    sweep_minutes=15,
    process_seconds=3,
    batch_size=300,
    burst_count=30,
    deep_review=True,
)
# Only guided setup can preselect this profile. A missing or invalid
# preferences file must never authorize clipboard inspection or containment.
ENHANCED = dict(
    energy="performance", sensitivity="sensitive", learn=True, watch_processes=True,
    inspect_maps=True, developer_watch=True, browser_watch=True, deep_review=True,
    sweep_minutes=5, process_seconds=2, batch_size=600, burst_count=15,
)

CHOICES = dict(
    energy=("adaptive", "performance", "economy"),
    sensitivity=("cautious", "balanced", "sensitive"),
    sweep_minutes=(5, 15, 30, 60),
    process_seconds=(2, 3, 5, 10),
    batch_size=(50, 150, 300, 600),
    burst_count=(15, 30, 60, 120),
)
NAME = "preferences.json"
MISMATCH = "Settings could not be verified. Review the activity log before using hearthav settings reset."


def validate(data):
    if type(data) is not dict or set(data) - DEFAULTS.keys():
        raise ValueError("Unrecognized setting")
    for key, value in data.items():
        if type(value) is not type(DEFAULTS[key]) or (key in CHOICES and value not in CHOICES[key]):
            raise ValueError("Invalid setting for " + key)
    if data.get("pause_process") and data.get("watch_processes") is False:
        raise ValueError("Process monitoring is required to pause a running download")
    if data.get("immune_heal") and data.get("watch_processes") is False:
        raise ValueError("Process monitoring is required for active immune healing")
    return DEFAULTS | data


def private_json(name, limit=16384):
    with regular(STATE / name) as fd:
        st = os.fstat(fd)
        if (
            st.st_uid != os.getuid()
            or st.st_mode & 0o077
            or st.st_nlink != 1
            or not 0 < st.st_size <= limit
        ):
            raise ValueError("Expected a private, bounded data file")
        raw = os.pread(fd, limit + 1, 0)
        if len(raw) != st.st_size or stamp(st) != stamp((STATE / name).lstat()):
            raise ValueError("Data file changed during read")
        return json.loads(raw)


def _legacy_binding(db):
    """Reconstruct 4.0 changes from a verified, complete journal, never from the file."""
    # 4.0 ledger.add overwrote the preferences digest with its own policy digest.
    values = None
    for actor, body in db.execute(
        "SELECT actor,data FROM activity WHERE action='preferences_saved' ORDER BY seq LIMIT ?",
        (ledger.MAX_BACKLOG + 100,),
    ):
        if values is None:
            if db.execute("SELECT baseline FROM activity_meta WHERE id=1").fetchone()[0]:
                raise ValueError(MISMATCH)
            values = DEFAULTS
        changes = json.loads(body).get("changes")
        if actor != "user" or type(changes) is not dict or not changes:
            raise ValueError(MISMATCH)
        values = validate(values | changes)
    return ledger.digest(values) if values is not None else None


def _digest(values, root):
    if values["auto_quarantine"] or values["pause_process"]:
        if root is None:
            raise ValueError("Automatic response requires an eligible Downloads folder.")
        if root != scanner.HOME / "Downloads":
            return ledger.digest([values, str(root)])
    return ledger.digest(values)


def _current(db, root):
    """Called only after verifying the chain in this same writer transaction."""
    if not db.in_transaction:
        raise RuntimeError("Settings read outside transaction")
    row = ledger.preference_binding(db)
    expected = row[0] if row else _legacy_binding(db)
    try:
        stored = private_json(NAME)
        values = validate(stored)
    except FileNotFoundError:
        if expected is None:
            return DEFAULTS.copy()
        raise ValueError(MISMATCH) from None
    if _digest(values, root) != expected:
        # Older verified files may predate bash_inspector and/or immune_heal.
        # Accept only the original binding with the absent key(s) omitted, leaving them off.
        matched = False
        for omit in (("immune_heal",), ("bash_inspector",), ("bash_inspector", "immune_heal")):
            if any(k in stored for k in omit):
                continue
            previous = {k: v for k, v in values.items() if k not in omit}
            if _digest(previous, root) == expected:
                matched = True
                break
        if not matched:
            raise ValueError(MISMATCH)
    if not row:
        ledger.add(db, "preferences_migrated", "system", preferences=expected)
    return values


def allows_response(db, options, path):
    """Compare against the verified snapshot, including any intervening opt-out."""
    if not db.in_transaction or not ledger.verify(db)["valid"]:
        return False
    return verified_response(db, options, path)


def verified_response(db, options, path):
    """Use only inside the caller's verified writer transaction."""
    # Authorize this path and check the consent digest with the same root snapshot.
    root = scanner.response_root()
    if root is None or root not in path.parents:
        return False
    try:
        current = _current(db, root)
    except (OSError, ValueError, RecursionError):
        return False
    return current == options and (current["auto_quarantine"] or current["pause_process"])


PERIODIC_FULL_VERIFY_SECONDS = 60.0
_SNAPSHOT_CACHE: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()


def _pref_stamp():
    try:
        return stamp((STATE / NAME).lstat())
    except OSError:
        return None


def snapshot(log, *, periodic=False):
    """One audit pass per monitor tick. Serialize file reads against settings saves.

    When periodic=True and neither the database (PRAGMA data_version + head) nor
    preferences.json/response_root changed within PERIODIC_FULL_VERIFY_SECONDS,
    verify the guard checkpoint and history file under BEGIN DEFERRED without
    acquiring a writer lock or re-hashing the full chain.
    """
    with log.lock, log.db as db:
        if periodic:
            cached = _SNAPSHOT_CACHE.get(log)
            if cached is not None:
                c_ver, c_seq, c_head, c_stamp, c_root, c_at, c_check, c_values = cached
                now = time.monotonic()
                if (now - c_at) < PERIODIC_FULL_VERIFY_SECONDS:
                    db.execute("BEGIN DEFERRED")
                    try:
                        ver = db.execute("PRAGMA data_version").fetchone()[0]
                        meta = db.execute(
                            "SELECT sequence, head FROM activity_meta WHERE id=1"
                        ).fetchone()
                        cur_stamp = _pref_stamp()
                        cur_root = scanner.response_root()
                        if (
                            ver == c_ver
                            and meta is not None
                            and meta[0] == c_seq
                            and meta[1] == c_head
                            and cur_stamp == c_stamp
                            and cur_root == c_root
                        ):
                            if not log.history_current():
                                db.rollback()
                                _SNAPSHOT_CACHE.pop(log, None)
                                return {"valid": False, "issue": "history_replaced"}, None
                            try:
                                pin = guard.local_anchor()
                            except ValueError:
                                db.rollback()
                                _SNAPSHOT_CACHE.pop(log, None)
                                return {"valid": False, "issue": "checkpoint_unavailable"}, None
                            issue = ledger.checkpoint_issue(db, pin)
                            if issue:
                                db.rollback()
                                _SNAPSHOT_CACHE.pop(log, None)
                                return {"valid": False, "issue": issue}, None
                            check_copy = dict(
                                c_check,
                                verified_sequence=pin["sequence"] if pin else 0,
                                verified_head=pin["head"] if pin else ledger.ZERO,
                            )
                            db.commit()
                            return check_copy, c_values.copy()
                    except (OSError, ValueError, RecursionError):
                        _SNAPSHOT_CACHE.pop(log, None)
                    if db.in_transaction:
                        db.commit()

        check = log.begin_verified()
        if check["valid"]:
            try:
                root = scanner.response_root()
                before_stamp = _pref_stamp()
                try:
                    values = _current(db, root)
                except ValueError:
                    # A concurrent save commits SQLite before renaming preferences.json;
                    # retry once only if the file actually rotated during our read.
                    if _pref_stamp() != before_stamp:
                        values = _current(db, root)
                    else:
                        raise
            except (OSError, ValueError, RecursionError):
                _SNAPSHOT_CACHE.pop(log, None)
            else:
                if not log.history_current():
                    # The read can also migrate a previously verified legacy setting.
                    db.rollback()
                    _SNAPSHOT_CACHE.pop(log, None)
                    return {"valid": False, "issue": "history_replaced"}, None
                try:
                    ver = db.execute("PRAGMA data_version").fetchone()[0]
                    meta = db.execute(
                        "SELECT sequence, head FROM activity_meta WHERE id=1"
                    ).fetchone()
                    if meta is not None:
                        _SNAPSHOT_CACHE[log] = (
                            ver,
                            meta[0],
                            meta[1],
                            _pref_stamp(),
                            root,
                            time.monotonic(),
                            dict(check),
                            values.copy(),
                        )
                except (OSError, ValueError):
                    _SNAPSHOT_CACHE.pop(log, None)
                return check, values
        else:
            _SNAPSHOT_CACHE.pop(log, None)
        return check, None


def read(log=None):
    import events

    if log is None:
        with closing(events.Log()) as log:
            return read(log)
    _, values = snapshot(log)
    if values is None:
        raise ValueError(MISMATCH)
    return values


def _stage_preferences(updated, events):
    """Write and fsync preferences to a private temporary file before committing SQLite."""
    with tempfile.NamedTemporaryFile(mode="w", dir=STATE, delete=False) as tmp:
        tmp_path = tmp.name
        try:
            original = os.fstat(tmp.fileno())
            if not events._private_file(original):
                raise RuntimeError("unsafe state file")
            json.dump(updated, tmp, ensure_ascii=True)
            tmp.flush()
            os.fsync(tmp.fileno())
            return tmp_path, original
        except BaseException:
            with suppress(OSError):
                if os.path.samestat(os.fstat(tmp.fileno()), os.lstat(tmp_path)):
                    os.unlink(tmp_path)
            raise


def _discard_staged(tmp_path, original):
    with suppress(OSError):
        if os.path.samestat(original, os.lstat(tmp_path)):
            os.unlink(tmp_path)


def _publish_staged(tmp_path, original, events):
    """Atomically rename the staged file into place and fsync STATE after SQLite commits."""
    try:
        candidate = os.lstat(tmp_path)
        if not events._private_file(candidate) or not os.path.samestat(original, candidate):
            raise RuntimeError("state file changed before publication")
        os.replace(tmp_path, STATE / NAME)
    except BaseException:
        _discard_staged(tmp_path, original)
        raise
    folder = os.open(STATE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(folder)
        published = os.stat(NAME, dir_fd=folder, follow_symlinks=False)
        if not events._private_file(published) or not os.path.samestat(original, published):
            raise RuntimeError("state file changed during publication")
    finally:
        os.close(folder)


def save(changes, log, *, reset=False, expected=None, approved_root=None, initialize=False):
    import events

    with log.lock:
        staged = None
        try:
            with log.db as db:
                if not log.begin_verified()["valid"]:
                    raise ValueError("Activity verification failed. Check the log before changing settings.")
                root = scanner.response_root()
                if reset:
                    if changes:
                        raise ValueError("Reset cannot be combined with settings changes")
                    current = {}
                else:
                    try:
                        current = _current(db, root)
                    except (ValueError, OSError, RecursionError):
                        raise ValueError(MISMATCH) from None
                if expected is not None and current != expected:
                    raise ValueError("Settings changed elsewhere. Reopen HearthAV before saving.")
                if approved_root is not None and root != approved_root:
                    raise ValueError("Downloads folder changed. Review the folder before saving.")
                updated = validate(current | changes)
                # Whenever active immune healing is enabled (or lacks an initialized
                # baseline), require verified baseline capture before committing settings.
                if updated.get("immune_heal") and (
                    not current.get("immune_heal")
                    or not (STATE / "immune" / "baseline" / "baseline_manifest.json").is_file()
                ):
                    import hearth_immune

                    if not hearth_immune.available():
                        raise ValueError("Active immune healing helpers are unavailable")
                    try:
                        hearth_immune.initialize_baseline(
                            home=scanner.HOME,
                            state_dir=STATE / "immune",
                        )
                    except (OSError, ValueError, hearth_immune.HIError) as exc:
                        raise ValueError(
                            f"Active immune healing baseline could not be initialized: {exc}"
                        ) from exc
                # A user can explicitly decline every recommended option. Persist
                # that choice even when it equals the unconfigured fallback.
                initial = initialize and not os.path.lexists(STATE / NAME)
                if updated != current or initial:
                    binding = _digest(updated, root)
                    actions = {k: v for k, v in updated.items() if initial or current.get(k) != v}
                    ledger.add(db, "preferences_requested", "user", changes=actions)
                    # Stage and fsync the new file before committing SQLite so disk/write
                    # errors abort cleanly without mutating the ledger or preferences.json.
                    staged = _stage_preferences(updated, events)
                    ledger.add(db, "preferences_saved", "user", preferences=binding,
                               changes=actions, reset=reset)
                    log.require_current_history()
            # SQLite has now committed the ledger binding. Atomically rename preferences.json
            # into place so monitor.py never observes a newer file ahead of SQLite.
            if staged is not None:
                tmp_path, original = staged
                staged = None
                _publish_staged(tmp_path, original, events)
            return updated
        except BaseException:
            if staged is not None:
                _discard_staged(*staged)
            raise


def _power_value(path):
    try:
        with path.open("rb", buffering=0) as source:
            return source.read(64).strip()
    except FileNotFoundError:
        return None


def battery(root=Path("/sys/class/power_supply")):
    """Ignore peripheral batteries. Older system supplies may omit scope."""
    try:
        for item in root.iterdir():
            try:
                if (_power_value(item / "status") == b"Discharging"
                        and _power_value(item / "scope") != b"Device"):
                    return True
            except OSError:
                continue  # One unavailable supply must not hide another.
    except OSError:
        pass
    return False


def schedule(p, discharging):
    eco = p["energy"] == "economy" or (p["energy"] == "adaptive" and discharging)
    return dict(
        economy=eco,
        sweep=p["sweep_minutes"] * 60 * (2 if eco else 1),
        batch=min(p["batch_size"], 75) if eco else p["batch_size"],
        interval=p["process_seconds"] * (2 if eco else 1),
        mappings=6 if eco else 18,
        idle=0.025 if eco else 0,
    )


def apply_setup(expected, changes, root):
    """Called after a guided install has committed, in its own interpreter."""
    import bash_inspector
    import events
    import hearth_immune

    if not scanner.DESKTOP_INSTALL or scanner.HERE != Path.home() / ".local/share/hearthav-desktop":
        raise ValueError("Only the installed desktop can apply setup choices")
    selected = validate(expected | changes)
    if selected["bash_inspector"] and not bash_inspector.available():
        raise ValueError("Bash inspection helpers are unavailable")
    if selected["immune_heal"] and not hearth_immune.available():
        raise ValueError("Active immune healing helpers are unavailable")
    if (selected["auto_quarantine"] or selected["pause_process"]) and not root:
        raise ValueError("No approved Downloads folder")
    with closing(events.Log()) as log:
        saved = save(changes, log, expected=expected, approved_root=Path(root) if root else None,
                     initialize=True)
        if read(log) != saved:
            raise ValueError("Protection choices changed while saving")
    bash_inspector.preview_startup(scanner.HERE, saved["bash_inspector"])
    if saved["immune_heal"] and not (STATE / "immune" / "baseline" / "baseline_manifest.json").is_file():
        hearth_immune.initialize_baseline(home=scanner.HOME, state_dir=STATE / "immune")


def cli(changes):
    import events

    reset = changes == ["reset"]
    updates = {}
    for pair in ([] if reset else changes):
        key, sep, value = pair.partition("=")
        if not sep or key not in DEFAULTS:
            raise ValueError("Use a setting name followed by = and a value")
        updates[key] = value if type(DEFAULTS[key]) is str else json.loads(value)
    if updates or reset:
        log = events.Log()
        try:
            result = save(updates, log, reset=reset)
        finally:
            log.close()
        if reset or "bash_inspector" in updates:
            import bash_inspector
            enabled = result["bash_inspector"]
            if scanner.HERE == Path.home()/".local/share/hearthav-desktop":
                bash_inspector.preview_startup(scanner.HERE, enabled)
            if enabled and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")) and bash_inspector.session_watcher():
                bash_inspector.launch()
    else:
        result = read()
    print(json.dumps(result, sort_keys=True, indent=2))

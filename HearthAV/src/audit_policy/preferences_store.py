# SPDX-License-Identifier: GPL-2.0-only
"""Typed preferences schema, validation and verified read-only access."""
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import threading
import time
from urllib.parse import quote
import weakref

import guard
import ledger
import state_fs
from state_fs import regular, stamp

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
# Guided Quiet Shield default profile: calm balanced monitoring with
# HearthImmune graduated healing enabled, keeping DEFAULTS strictly fail-closed.
QUIET_SHIELD = dict(
    energy="adaptive",
    sensitivity="balanced",
    learn=True,
    watch_processes=True,
    inspect_maps=True,
    developer_watch=True,
    browser_watch=True,
    deep_review=True,
    immune_heal=True,
    sweep_minutes=15,
    process_seconds=3,
    batch_size=300,
    burst_count=30,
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
PERIODIC_FULL_VERIFY_SECONDS = 60.0
_SNAPSHOT_CACHE: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()
_state_provider = None
_home_provider = None
_response_root_provider = None
_log_factory = None


def register_scanner_hooks(*, state_provider=None, home_provider=None, response_root_provider=None):
    """Register optional upward-free callbacks from scanner.py for monkeypatch compatibility."""
    global _state_provider, _home_provider, _response_root_provider
    if state_provider is not None:
        _state_provider = state_provider
    if home_provider is not None:
        _home_provider = home_provider
    if response_root_provider is not None:
        _response_root_provider = response_root_provider


def bind_scanner(mod):
    """Bind scanner module globals lazily so scanner.py never imports preferences_store."""
    register_scanner_hooks(
        state_provider=lambda: mod.STATE,
        home_provider=lambda: mod.HOME,
        response_root_provider=lambda: mod.response_root(),
    )


def register_log_factory(factory):
    """Register an optional event-log constructor (supplied by events.py on import)."""
    global _log_factory
    _log_factory = factory


_FEATURE_HOOKS: dict[str, dict] = {}


def register_feature_hooks(name, **hooks):
    """Register optional feature callbacks without coupling S2 subsystems together."""
    _FEATURE_HOOKS[name] = dict(hooks)


def feature_hook(name):
    """Return the registered callback mapping for *name*, or an empty dict."""
    return _FEATURE_HOOKS.get(name) or {}


class _ReadOnlyLog:
    """Minimal read-only SQLite verifier used when events.py has not registered a factory."""

    read_only = True

    def __init__(self, state):
        folder = Path(state)
        if not state_fs.safe_state_path(folder, home_dir()):
            raise ValueError(MISMATCH)
        self._folder = folder
        self._folder_stat = folder.lstat()
        db_path = folder / "history.sqlite"
        fd = os.open(db_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            self._db_stat = os.fstat(fd)
            if not state_fs.is_private_file(self._db_stat):
                raise ValueError(MISMATCH)
        finally:
            os.close(fd)
        self.lock = threading.Lock()
        self.db = sqlite3.connect(
            f"file:{quote(str(db_path))}?mode=ro",
            uri=True,
            timeout=15,
            check_same_thread=False,
        )
        try:
            self.db.execute("PRAGMA busy_timeout=15000")
            self.db.execute("PRAGMA trusted_schema=OFF")
        except BaseException:
            self.db.close()
            raise

    def history_current(self):
        try:
            parent = self._folder.lstat()
            if (
                not os.path.samestat(parent, self._folder_stat)
                or parent.st_uid != os.getuid()
                or (parent.st_mode & 0o077)
            ):
                return False
            info = (self._folder / "history.sqlite").lstat()
            return os.path.samestat(info, self._db_stat) and state_fs.is_private_file(info)
        except OSError:
            return False

    def begin_verified(self):
        self.db.execute("BEGIN")
        check = ledger.verify(self.db)
        if not self.history_current():
            self.db.rollback()
            return {"valid": False, "issue": "history_replaced"}
        return check

    def close(self):
        self.db.close()


def state_dir(state=None) -> Path:
    if state is not None:
        return state
    return state_fs.STATE if _state_provider is None else _state_provider()


def home_dir() -> Path:
    return state_fs.HOME if _home_provider is None else _home_provider()


def _response_root():
    # Fail closed if scanner.py has not registered response_root verification.
    if _response_root_provider is None:
        return None
    return _response_root_provider()


def validate(data, *, defaults=None, choices=None):
    base = DEFAULTS if defaults is None else defaults
    allowed = CHOICES if choices is None else choices
    if type(data) is not dict or set(data) - base.keys():
        raise ValueError("Unrecognized setting")
    for key, value in data.items():
        if type(value) is not type(base[key]) or (key in allowed and value not in allowed[key]):
            raise ValueError("Invalid setting for " + key)
    if data.get("pause_process") and data.get("watch_processes") is False:
        raise ValueError("Process monitoring is required to pause a running download")
    if data.get("immune_heal") and data.get("watch_processes") is False:
        raise ValueError("Process monitoring is required for active immune healing")
    return base | data


def private_json(name, limit=16384, *, state=None):
    folder = state_dir(state)
    with regular(folder / name) as fd:
        st = os.fstat(fd)
        if (
            st.st_uid != os.getuid()
            or st.st_mode & 0o077
            or st.st_nlink != 1
            or not 0 < st.st_size <= limit
        ):
            raise ValueError("Expected a private, bounded data file")
        raw = os.pread(fd, limit + 1, 0)
        if len(raw) != st.st_size or stamp(st) != stamp((folder / name).lstat()):
            raise ValueError("Data file changed during read")
        return json.loads(raw)


def _legacy_binding(db, *, defaults=None, choices=None):
    """Reconstruct 4.0 changes from a verified, complete journal, never from the file."""
    # 4.0 ledger.add overwrote the preferences digest with its own policy digest.
    base = DEFAULTS if defaults is None else defaults
    values = None
    for actor, body in db.execute(
        "SELECT actor,data FROM activity WHERE action='preferences_saved' ORDER BY seq LIMIT ?",
        (ledger.MAX_BACKLOG + 100,),
    ):
        if values is None:
            if db.execute("SELECT baseline FROM activity_meta WHERE id=1").fetchone()[0]:
                raise ValueError(MISMATCH)
            values = base
        changes = json.loads(body).get("changes")
        if actor != "user" or type(changes) is not dict or not changes:
            raise ValueError(MISMATCH)
        values = validate(values | changes, defaults=base, choices=choices)
    return ledger.digest(values) if values is not None else None


def _digest(values, root):
    if values["auto_quarantine"] or values["pause_process"]:
        if root is None:
            raise ValueError("Automatic response requires an eligible Downloads folder.")
        if root != home_dir() / "Downloads":
            return ledger.digest([values, str(root)])
    return ledger.digest(values)


def _current(db, root, *, state=None, defaults=None, choices=None, reader=None, allow_migrate=True):
    """Called only after verifying the chain in this same writer transaction."""
    if not db.in_transaction:
        raise RuntimeError("Settings read outside transaction")
    base = DEFAULTS if defaults is None else defaults
    row = ledger.preference_binding(db)
    expected = row[0] if row else _legacy_binding(db, defaults=base, choices=choices)
    try:
        stored = reader(NAME) if reader is not None else private_json(NAME, state=state)
        values = validate(stored, defaults=base, choices=choices)
    except FileNotFoundError:
        if expected is None:
            return base.copy()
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
    if not row and allow_migrate:
        ledger.add(db, "preferences_migrated", "system", preferences=expected)
    return values


def allows_response(db, options, path, *, state=None, defaults=None, choices=None, reader=None):
    """Compare against the verified snapshot, including any intervening opt-out."""
    if not db.in_transaction or not ledger.verify(db)["valid"]:
        return False
    return verified_response(db, options, path, state=state, defaults=defaults, choices=choices, reader=reader)


def verified_response(db, options, path, *, state=None, defaults=None, choices=None, reader=None):
    """Use only inside the caller's verified writer transaction."""
    # Authorize this path and check the consent digest with the same root snapshot.
    root = _response_root()
    if root is None or root not in path.parents:
        return False
    try:
        current = _current(db, root, state=state, defaults=defaults, choices=choices, reader=reader)
    except (OSError, ValueError, RecursionError):
        return False
    return current == options and (current["auto_quarantine"] or current["pause_process"])


def _pref_stamp(*, state=None):
    try:
        return stamp((state_dir(state) / NAME).lstat())
    except OSError:
        return None


def snapshot(log, *, periodic=False, state=None, defaults=None, choices=None, reader=None):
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
                        cur_stamp = _pref_stamp(state=state)
                        cur_root = _response_root()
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
                root = _response_root()
                before_stamp = _pref_stamp(state=state)
                allow_migrate = not getattr(log, "read_only", False)
                try:
                    values = _current(
                        db, root, state=state, defaults=defaults, choices=choices,
                        reader=reader, allow_migrate=allow_migrate,
                    )
                except ValueError:
                    # A concurrent save commits SQLite before renaming preferences.json;
                    # retry once only if the file actually rotated during our read.
                    if _pref_stamp(state=state) != before_stamp:
                        values = _current(
                            db, root, state=state, defaults=defaults, choices=choices,
                            reader=reader, allow_migrate=allow_migrate,
                        )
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
                            _pref_stamp(state=state),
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


def read(log=None, *, state=None, defaults=None, choices=None, reader=None):
    if log is None:
        if _log_factory is not None:
            with closing(_log_factory()) as opened:
                return read(opened, state=state, defaults=defaults, choices=choices, reader=reader)
        folder = state_dir(state)
        base = DEFAULTS if defaults is None else defaults
        if not (folder / "history.sqlite").exists():
            if os.path.lexists(folder / NAME):
                raise ValueError(MISMATCH)
            return base.copy()
        with closing(_ReadOnlyLog(folder)) as opened:
            return read(opened, state=state, defaults=defaults, choices=choices, reader=reader)
    _, values = snapshot(log, state=state, defaults=defaults, choices=choices, reader=reader)
    if values is None:
        raise ValueError(MISMATCH)
    return values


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

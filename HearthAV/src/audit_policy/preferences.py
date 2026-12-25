# SPDX-License-Identifier: GPL-2.0-only
"""Preferences save, setup activation and CLI coordination over preferences_store."""
from contextlib import closing, suppress
import json
import os
from pathlib import Path
import tempfile

import ledger
import preferences_store as store
import scanner
from scanner import STATE

DEFAULTS = store.DEFAULTS
ENHANCED = store.ENHANCED
CHOICES = store.CHOICES
NAME = store.NAME
MISMATCH = store.MISMATCH
PERIODIC_FULL_VERIFY_SECONDS = store.PERIODIC_FULL_VERIFY_SECONDS
_SNAPSHOT_CACHE = store._SNAPSHOT_CACHE
_power_value = store._power_value
battery = store.battery
schedule = store.schedule


def validate(data):
    return store.validate(data, defaults=DEFAULTS, choices=CHOICES)


def private_json(name, limit=16384):
    return store.private_json(name, limit=limit, state=STATE)


def _legacy_binding(db):
    return store._legacy_binding(db, defaults=DEFAULTS, choices=CHOICES)


def _digest(values, root):
    return store._digest(values, root)


def _current(db, root):
    return store._current(db, root, state=STATE, defaults=DEFAULTS, choices=CHOICES, reader=private_json)


def allows_response(db, options, path):
    """Compare against the verified snapshot, including any intervening opt-out."""
    return store.allows_response(db, options, path, state=STATE, defaults=DEFAULTS, choices=CHOICES, reader=private_json)


def verified_response(db, options, path):
    """Use only inside the caller's verified writer transaction."""
    return store.verified_response(db, options, path, state=STATE, defaults=DEFAULTS, choices=CHOICES, reader=private_json)


def _pref_stamp():
    return store._pref_stamp(state=STATE)


def snapshot(log, *, periodic=False):
    return store.snapshot(log, periodic=periodic, state=STATE, defaults=DEFAULTS, choices=CHOICES, reader=private_json)


def read(log=None):
    return store.read(log, state=STATE, defaults=DEFAULTS, choices=CHOICES, reader=private_json)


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

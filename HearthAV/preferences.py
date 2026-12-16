# SPDX-License-Identifier: GPL-2.0-only
"""Local typed preferences. No paths, shell commands, callbacks or rule code."""
import json
import os
from pathlib import Path
from scanner import STATE, regular

DEFAULTS = dict(
    energy="adaptive",
    sensitivity="balanced",
    learn=True,
    watch_processes=True,
    inspect_maps=True,
    developer_watch=True,
    browser_watch=True,
    pause_process=False,
    auto_quarantine=False,
    sweep_minutes=15,
    process_seconds=3,
    batch_size=300,
    burst_count=30,
    deep_review=True,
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


def validate(data):
    if type(data) is not dict or set(data) - DEFAULTS.keys():
        raise ValueError("Unrecognized setting")
    for key, value in data.items():
        if type(value) is not type(DEFAULTS[key]) or (key in CHOICES and value not in CHOICES[key]):
            raise ValueError("Invalid setting for " + key)
    if data.get("pause_process") and data.get("watch_processes") is False:
        raise ValueError("Process monitoring is required to pause a running download")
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
        return json.loads(os.pread(fd, limit + 1, 0))


def read():
    try:
        return validate(private_json(NAME))
    except FileNotFoundError:
        return DEFAULTS.copy()


def save(changes, log):
    import events
    import ledger

    current = read()
    updated = validate(current | changes)
    if updated != current:
        actions = {k: v for k, v in updated.items() if current[k] != v}
        log.record("preferences_requested", "user", changes=actions)
        events.save(NAME, updated)
        log.record("preferences_saved", "user", policy=ledger.digest(updated), changes=actions)
    return updated


def battery(root=Path("/sys/class/power_supply")):
    try:
        return any(
            (item / "status").read_text().strip() == "Discharging"
            for item in root.iterdir()
            if (item / "status").is_file()
        )
    except OSError:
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


def cli(changes):
    import events

    updates = {}
    for pair in changes:
        key, sep, value = pair.partition("=")
        if not sep or key not in DEFAULTS:
            raise ValueError("Use a setting name followed by = and a value")
        updates[key] = value if type(DEFAULTS[key]) is str else json.loads(value)
    if updates:
        log = events.Log()
        try:
            result = save(updates, log)
        finally:
            log.close()
    else:
        result = read()
    print(json.dumps(result, sort_keys=True, indent=2))

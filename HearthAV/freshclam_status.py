# SPDX-License-Identifier: GPL-2.0-only
"""Read the distribution's three FreshClam units in one systemctl invocation."""
from dataclasses import dataclass
from pathlib import Path
import platform
import subprocess

SYSTEMCTL = "/usr/bin/systemctl"
UPDATER = "clamav-freshclam.service"
TIMER = "clamav-freshclam-once.timer"
ONCE = "clamav-freshclam-once.service"
UNITS = (UPDATER, TIMER, ONCE)
SUSE_UPDATER = "freshclam.service"
SUSE_TIMER = "freshclam.timer"
SUSE_UNITS = (SUSE_UPDATER, SUSE_TIMER)
ENABLED_FILE_STATES = frozenset(("enabled", "enabled-runtime"))
VALID_FILE_STATES = frozenset(("enabled", "enabled-runtime", "disabled", "static", "indirect", "alias", "generated"))
PROBLEM = "Couldn't confirm the FreshClam update schedule. Check systemd and try again."


@dataclass(frozen=True)
class Unit:
    enabled: bool
    active: bool
    available: bool = True
    activating: bool = False
    name: str = ""
    runtime: bool = False


def _query_units(unit_names, *, oneshot_names=()):
    result = subprocess.run(
        [SYSTEMCTL, "--system", "--no-pager", "show", "--all", "-p",
         "Id,LoadState,UnitFileState,ActiveState", *unit_names],
        cwd="/", timeout=15, stdin=subprocess.DEVNULL, capture_output=True, text=True,
    )
    if result.returncode:
        raise ValueError(PROBLEM)
    states = {}
    loads = {}
    for block in result.stdout.strip().split("\n\n"):
        values = {}
        for row in block.splitlines():
            key, sep, value = row.partition("=")
            if not sep or key in values:
                raise ValueError(PROBLEM)
            values[key] = value
        name = values.get("Id")
        load = values.get("LoadState")
        file = values.get("UnitFileState")
        active = values.get("ActiveState")
        if name not in unit_names or name in states:
            raise ValueError(PROBLEM)
        loads[name] = load
        if load in ("not-found", "masked") and active in ("inactive", "failed"):
            states[name] = Unit(False, False, available=False, name=name)
            continue
        if load != "loaded" or file not in VALID_FILE_STATES:
            raise ValueError(PROBLEM)
        # A running Type=oneshot update or a starting/updating FreshClam daemon
        # reports 'activating' transiently until startup/update completes.
        is_activating = active == "activating" and name in (*oneshot_names, UPDATER, SUSE_UPDATER)
        running = active in ("active", "reloading") or is_activating
        if not running and active not in ("inactive", "failed"):
            raise ValueError(PROBLEM)
        states[name] = Unit(file in ENABLED_FILE_STATES, running, activating=is_activating,
                            name=name, runtime=file == "enabled-runtime")
    if states.keys() != set(unit_names):
        raise ValueError(PROBLEM)
    return states, loads


def _has_suse_units():
    for folder in ("/usr/lib/systemd/system", "/lib/systemd/system", "/etc/systemd/system", "/run/systemd/system"):
        base = Path(folder)
        if any((base / unit).exists() for unit in SUSE_UNITS):
            return True
    try:
        info = platform.freedesktop_os_release()
        tags = f"{info.get('ID', '')} {info.get('ID_LIKE', '')}".lower()
        return "suse" in tags
    except OSError:
        return False


def read_units():
    # Unlike is-enabled, show distinguishes a missing unit from a failed
    # manager query and exposes temporary and transitional states.
    states, loads = _query_units(UNITS, oneshot_names=(ONCE,))
    # openSUSE ships freshclam.service and freshclam.timer instead of clamav-freshclam*.
    # Only probe them when all three Debian/Fedora units are absent (not-found)
    # and the host is openSUSE/SUSE or provides freshclam.{service,timer}.
    if all(loads.get(name) == "not-found" for name in UNITS) and _has_suse_units():
        try:
            suse_states, _ = _query_units(SUSE_UNITS)
        except (OSError, subprocess.SubprocessError, ValueError):
            return states
        if suse_states[SUSE_UPDATER].available or suse_states[SUSE_TIMER].available:
            states[UPDATER] = suse_states[SUSE_UPDATER]
            states[TIMER] = suse_states[SUSE_TIMER]
    return states

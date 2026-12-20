# SPDX-License-Identifier: GPL-2.0-only
"""Read the distribution's three FreshClam units in one systemctl invocation."""
from dataclasses import dataclass
import subprocess

SYSTEMCTL = "/usr/bin/systemctl"
UPDATER = "clamav-freshclam.service"
TIMER = "clamav-freshclam-once.timer"
ONCE = "clamav-freshclam-once.service"
UNITS = (UPDATER, TIMER, ONCE)
PROBLEM = "Couldn't confirm the FreshClam update schedule. Check systemd and try again."


@dataclass(frozen=True)
class Unit:
    enabled: bool
    active: bool
    available: bool = True


def read_units():
    # Unlike is-enabled, show distinguishes a missing unit from a failed
    # manager query and exposes temporary and transitional states.
    result = subprocess.run(
        [SYSTEMCTL, "--system", "--no-pager", "show", "--all", "-p",
         "Id,LoadState,UnitFileState,ActiveState", *UNITS],
        cwd="/", timeout=15, stdin=subprocess.DEVNULL, capture_output=True, text=True,
    )
    if result.returncode:
        raise ValueError(PROBLEM)
    states = {}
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
        if name not in UNITS or name in states:
            raise ValueError(PROBLEM)
        if load in ("not-found", "masked") and active in ("inactive", "failed"):
            states[name] = Unit(False, False, available=False)
            continue
        if load != "loaded" or file not in ("enabled", "disabled", "static"):
            raise ValueError(PROBLEM)
        # A running Type=oneshot update is still 'activating' until it exits.
        running = active in ("active", "reloading") or (name == ONCE and active == "activating")
        if not running and active not in ("inactive", "failed"):
            raise ValueError(PROBLEM)
        states[name] = Unit(file == "enabled", running)
    if states.keys() != set(UNITS):
        raise ValueError(PROBLEM)
    return states

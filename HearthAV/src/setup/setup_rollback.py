# SPDX-License-Identifier: GPL-2.0-only
"""Compensating actions for the source and desktop installers. Run as the desktop user."""
import json
import os
from pathlib import Path
import subprocess
import sys

if __name__ == "__main__":
    _here = Path(__file__).resolve().parent
    sys.path.insert(0, str(_here))
    if _here.parent.name == "src" and (_here.parents[1] / "hearthav").is_file():
        for _sub in sorted((_here.parents[1] / "src").iterdir()):
            if _sub.is_dir():
                sys.path.insert(0, str(_sub))

import freshclam_status as fresh

_DOCKER = ("docker.service", "docker.socket")
_COMPANIONS = ("hearthav-rescue", "hearthav-offline")


def services(docker=False, *, warn=None):
    """Keep runtime state separate from start-at-boot policy."""
    readers = [("FreshClam", fresh.read_units)]
    if docker:
        readers.append(("Docker", lambda: fresh._query_units(_DOCKER)[0]))
    units = {}
    for name, read in readers:
        try:
            units.update(read())
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            if warn is None:
                raise
            warn(f"Could not check {name} services during rollback ({exc}).")
    return {unit.name or name: [unit.enabled, unit.active, unit.runtime]
            for name, unit in units.items()}


def _undo(authorization, command, warn):
    # Rollback must still run after the interactive guide has been cancelled.
    try:
        subprocess.run([*authorization, *command], cwd="/", stdin=subprocess.DEVNULL,
                       env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
                       timeout=90, check=True)
    except (OSError, subprocess.SubprocessError) as exc:
        warn(f"Rollback failed for {' '.join(command)} ({exc}).")


def restore_services(before, authorization, warn):
    """Undo changes independently. Never restart a completed one-shot update."""
    current = services(any(name in before for name in _DOCKER), warn=warn)
    for name, (enabled, active, runtime) in current.items():
        if name not in before:
            continue
        was_enabled, was_active, was_runtime = before[name]
        if active and not was_active and name != fresh.ONCE:
            _undo(authorization, [fresh.SYSTEMCTL, "stop", name], warn)
        if enabled and (not was_enabled or runtime != was_runtime):
            _undo(authorization, [fresh.SYSTEMCTL, "disable", *(["--runtime"] if runtime else []), name], warn)
        if was_enabled and (not enabled or runtime != was_runtime):
            _undo(authorization, [fresh.SYSTEMCTL, "enable", *(["--runtime"] if was_runtime else []), name], warn)
        if was_active and not active and name != fresh.ONCE:
            _undo(authorization, [fresh.SYSTEMCTL, "start", name], warn)


def _query(args):
    try:
        return subprocess.run(args, cwd="/", env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError, UnicodeError) as exc:
        raise ValueError("Could not inspect the HearthAV package versions.") from exc


def _installed(name):
    result = _query(["/usr/bin/dpkg-query", "-W", r"-f=${db:Status-Status}\t${Version}\t${Architecture}", name])
    if result.returncode == 1 and result.stderr.strip() == f"dpkg-query: no packages found matching {name}":
        return None
    fields = result.stdout.split("\t")
    if result.returncode or len(fields) != 3 or not fields[1] or fields[2] != "amd64":
        raise ValueError(f"Could not determine whether {name} was installed.")
    return fields[0], fields[1]


class Companions:
    """Track only the two verified script-free packages, including a partial APT run."""

    def __init__(self):
        self.before = {}
        self.versions = {}

    def prepare(self, debs):
        for deb in debs:
            result = _query(["/usr/bin/dpkg-deb", "--showformat=${Package}\t${Version}", "--show", "--", str(deb)])
            name, _, version = result.stdout.partition("\t")
            if result.returncode or name not in _COMPANIONS or not version:
                raise ValueError(f"Could not determine the companion package version in {deb}.")
            if name not in self.before:
                self.before[name] = _installed(name)
            self.versions.setdefault(name, set()).add(version)

    def restore(self, authorization, warn):
        for name in _COMPANIONS:  # Rescue depends on Offline.
            if name not in self.before:
                continue
            try:
                now = _installed(name)
            except ValueError as exc:
                warn(str(exc))
                continue
            if now is None:
                continue
            if self.before[name] is not None:
                warn(f"Kept the existing {name} package. It may have been updated.")
            elif now[0] not in ("unpacked", "installed", "half-configured", "triggers-awaited",
                                "triggers-pending") or now[1] not in self.versions[name]:
                warn(f"Check {name} manually. Its state or version changed during setup.")
            else:
                # dpkg refuses removals that would break another package. Never
                # use apt autoremove, purge shared state, or remove an upgrade.
                _undo(authorization, ["/usr/bin/dpkg", "--remove", name], warn)


def _select_priv_cmd():
    for path, args in (
        ("/usr/bin/sudo", ["/usr/bin/sudo", "-n", "--"]),
        ("/usr/bin/doas", ["/usr/bin/doas", "-n", "--"]),
        ("/usr/bin/pkexec", ["/usr/bin/pkexec", "--"]),
    ):
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return args
    return ["/usr/bin/sudo", "-n", "--"]


if __name__ == "__main__":
    if os.geteuid() == 0:
        sys.exit("Run the installer as your regular user.")
    try:
        if sys.argv[1:] in (["snapshot"], ["snapshot", "--docker"]):
            print(json.dumps(services("--docker" in sys.argv)))
        elif sys.argv[1:] == ["restore"]:
            warnings = []
            restore_services(json.load(sys.stdin), _select_priv_cmd(), warnings.append)
            if warnings:
                sys.exit("\n".join(warnings))
        else:
            sys.exit("Expected snapshot or restore.")
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(str(exc))

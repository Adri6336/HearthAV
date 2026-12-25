# SPDX-License-Identifier: GPL-2.0-only
"""Import-safe ordinary-user HearthGate ~/Downloads directory eligibility checks.

Shared between install-hearthav.sh and setup_desktop.py. Privileged validation in
setup_core.py and kernel pinning in hearthd/src/gate/scope.rs remain independent;
a preview decision here never grants authority for a later privileged operation.
"""
from dataclasses import dataclass
import os
from pathlib import Path
import stat

import guard


@dataclass(frozen=True)
class DirObservation:
    """Metadata observed for one literal path without following symbolic links."""

    exists: bool
    readable: bool
    is_dir: bool = False
    uid: int | None = None
    mode: int | None = None
    gid: int | None = None
    personal_group: bool | None = None


@dataclass(frozen=True)
class GateDirEvidence:
    """Unprivileged observations for literal $HOME and $HOME/Downloads."""

    uid: int
    home: DirObservation
    downloads: DirObservation


def _observe_dir(path: Path, *, personal_group_fn=None) -> DirObservation:
    if not os.path.lexists(path):
        return DirObservation(exists=False, readable=True)
    try:
        info = path.lstat()
    except OSError:
        return DirObservation(exists=True, readable=False)
    is_dir = stat.S_ISDIR(info.st_mode)
    pg: bool | None = None
    if is_dir and (info.st_mode & 0o020):
        checker = guard.personal_group if personal_group_fn is None else personal_group_fn
        try:
            pg = bool(checker(info.st_gid))
        except OSError:
            pg = False
    return DirObservation(
        exists=True,
        readable=True,
        is_dir=is_dir,
        uid=info.st_uid,
        mode=info.st_mode,
        gid=info.st_gid,
        personal_group=pg,
    )


def observe_gate_dirs(home=None, *, personal_group_fn=None) -> GateDirEvidence:
    """Inspect literal home and ~/Downloads without following symlinks."""
    base = Path.home() if home is None else Path(home)
    return GateDirEvidence(
        uid=os.getuid(),
        home=_observe_dir(base, personal_group_fn=personal_group_fn),
        downloads=_observe_dir(base / "Downloads", personal_group_fn=personal_group_fn),
    )


def _dir_ok(obs: DirObservation, uid: int) -> bool:
    if not obs.exists or not obs.readable or not obs.is_dir:
        return False
    if obs.uid != uid or obs.mode is None:
        return False
    if obs.mode & 0o002:
        return False
    if (obs.mode & 0o020) and obs.personal_group is not True:
        return False
    return True


def evaluate_gate_dir(evidence: GateDirEvidence, *, allow_missing_downloads: bool = False) -> bool:
    """Evaluate observed directory metadata for preview or strict gate eligibility."""
    if not _dir_ok(evidence.home, evidence.uid):
        return False
    if allow_missing_downloads and not evidence.downloads.exists and evidence.downloads.readable:
        return True
    return _dir_ok(evidence.downloads, evidence.uid)


def gate_dir_eligible(home=None, *, allow_missing_downloads: bool = False, personal_group_fn=None) -> bool:
    """Match gate/scope.rs and guard.check_folder: real dirs owned by user, no shared write."""
    evidence = observe_gate_dirs(home, personal_group_fn=personal_group_fn)
    return evaluate_gate_dir(evidence, allow_missing_downloads=allow_missing_downloads)

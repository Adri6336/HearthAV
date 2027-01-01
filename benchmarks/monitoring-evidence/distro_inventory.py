#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Check enrollment and a disposable profile edit against read-only guest OS trees."""
from collections import Counter
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "HearthAV/tests"))
import _paths  # noqa: F401
from hearth_immune_persist import PersistenceHealer


def inventory(system):
    """Keep all profile writes in scratch storage. Never start or import the inspected OS."""
    required = os.ST_RDONLY | os.ST_NOEXEC | os.ST_NODEV | os.ST_NOSUID
    if (not system.is_mount() or os.statvfs(system).f_flag & required != required
            or not (system / "etc/pam.d").is_dir()):
        raise RuntimeError("expected a separate read-only, noexec, nodev, nosuid guest OS tree")
    with TemporaryDirectory(prefix="hav-os-tree-") as tmp:
        root = Path(tmp)
        home = root / "home"
        home.mkdir()
        profile = home / ".profile"
        profile.write_bytes(b"# first version\n")
        opts = dict(home_root=home, sys_root=system, baseline_dir=root / "baseline",
                    vault_dir=root / "vault", sign_key=b"t" * 32)
        first = PersistenceHealer(**opts).capture_baseline()
        reader = PersistenceHealer(**opts)
        if not reader.load_baseline():
            raise RuntimeError("enrollment could not be reopened")
        result = {"image": system.name, "tracked": len(first["files"])}
        for name, data in (("initial", None), ("edited", b"# other version\n"), ("original", b"# first version\n")):
            if data is not None:
                profile.write_bytes(data)
            changes = reader.scan_diffs(full_verify=True)
            result[name] = dict(Counter(change["kind"] for change in changes))
            if name == "edited":
                result["profile_reported"] = any(str(change.get("path")) == str(profile) for change in changes)
        return result


if __name__ == "__main__":
    for tree in sys.argv[1:]:
        print(json.dumps(inventory(Path(tree)), sort_keys=True), flush=True)

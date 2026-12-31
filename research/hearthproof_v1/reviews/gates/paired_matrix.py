"""Collect paired GTK measurements in separate processes on a private test display."""
from __future__ import annotations

import hashlib
import itertools
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
INPUTS = "bae98a7cf72785f2555d8c9059d0701d3ad528bee86e8a7b9348bd72816deab5"
TREES = {"base": "348e85aacd722b87afede42291871197049ac437bac52b551e7586090dbff783",
         "candidate": "5aecc19fb69929d1ba0be4c682bd8af5bf223aeeed9bb3f9f831f61cd3eb0c34"}


def verify(root):
    data = (HERE / "paired_controls.json").read_bytes()
    if hashlib.sha256(data).hexdigest() != INPUTS:
        raise ValueError("control manifest changed")
    plan = json.loads(data)
    for side, expected in TREES.items():
        folder = root / plan[side]
        h = hashlib.sha256()
        for f in sorted(folder.glob("HearthAV/**/*")):
            if f.is_file() and f.suffix in (".py", ".c", ".h", ".json"):
                h.update(str(f.relative_to(folder)).encode() + b"\0" + hashlib.sha256(f.read_bytes()).digest())
        if h.hexdigest() != expected:
            raise ValueError(f"source mismatch {side}")
    return plan


def matrix(root):
    plan = verify(root)
    rows = {}
    for scale, percent in itertools.product(plan["pixel_scales"], plan["dpi_percent"]):
        for side in TREES:
            key = f"{side}/{scale}/{percent}"
            print(f"Checking {key}", file=sys.stderr, flush=True)
            env = dict(os.environ, GDK_SCALE=str(scale), GDK_DPI_SCALE=str(percent / 100),
                       GTK_THEME="Adwaita", GTK_IM_MODULE="simple", GDK_BACKEND="x11",
                       GSETTINGS_BACKEND="memory", NO_AT_BRIDGE="1", TZ="UTC",
                       DBUS_SYSTEM_BUS_ADDRESS="disabled:", DBUS_SESSION_BUS_ADDRESS="disabled:")
            out = subprocess.check_output(
                [sys.executable, "-IB", str(HERE / "paired_activity.py")],
                cwd=root / plan[side], env=env, timeout=240)
            rows[key] = json.loads(out)
    print(json.dumps(rows, sort_keys=True))


if __name__ == "__main__":
    matrix(Path.cwd())

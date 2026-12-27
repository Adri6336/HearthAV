#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the production GTK controls on a private Wayland display, without a desktop session."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

LAB = Path(__file__).resolve().parents[1]
REVIEW = LAB.parents[1] / "HearthAV/tests/desktop_ui/appearance_review.py"
LAYOUTS = ("--size 800 600", "--size 980 680", "--scale 1.25",
           "--scale 1.5 --size 1280 800", "--size 1440 900")


def review(inspector):
    # Weston gets a virtual keyboard from Xvfb. The clients see only Wayland.
    os.environ.pop("DISPLAY", None)
    os.environ.update(GDK_BACKEND="wayland", G_DEBUG="fatal-criticals", GTK_THEME="Adwaita",
                      XDG_SESSION_TYPE="wayland", WAYLAND_DISPLAY="wayland-hearthav")
    import gi
    gi.require_version("Gtk", "3.0")
    gi.require_version("Gdk", "3.0")
    from gi.repository import Gtk, Gdk
    display = Gdk.Display.get_default()
    if display is None or display.__gtype__.name != "GdkWaylandDisplay":
        raise RuntimeError("GTK did not connect to the private Wayland display")
    version = (Gtk.get_major_version(), Gtk.get_minor_version(), Gtk.get_micro_version())
    print(display.__gtype__.name, display.get_name(), "GTK %d.%d.%d" % version, flush=True)
    if inspector:
        subprocess.run([sys.executable, "-IB", REVIEW.with_name("inspector_review.py"), "--contrast"],
                       check=True, timeout=120)
        return
    for name in ("xp", "neon"):
        subprocess.run([sys.executable, "-IB", LAB / "gui/preview.py", "--theme", name, "--check"],
                       check=True, timeout=45)
    for args in LAYOUTS:
        print(args, flush=True)
        subprocess.run([sys.executable, "-IB", REVIEW, "--contrast", *args.split()],
                       check=True, timeout=120)


def nested(inspector):
    with tempfile.TemporaryDirectory(prefix="hearth-wayland-") as folder:
        os.environ.update(HOME=folder, XDG_RUNTIME_DIR=folder, XDG_CONFIG_HOME=folder + "/.config",
                          XDG_CACHE_HOME=folder + "/.cache", XDG_DATA_HOME=folder + "/.local/share",
                          NO_AT_BRIDGE="1", DBUS_SESSION_BUS_ADDRESS="unix:path=/nonexistent")
        # Some xvfb-run versions merge stderr into the measurement stream.
        compositor_log = Path(folder) / "weston.log"
        with subprocess.Popen(["weston", f"--log={compositor_log}", "--no-config",
                               "--backend=x11-backend.so", "--use-pixman",
                               "--width=1600", "--height=1000", "--idle-time=0",
                               "--socket=wayland-hearthav"]) as weston:
            try:
                for _ in range(100):
                    if weston.poll() is not None:
                        if compositor_log.exists():
                            sys.stderr.write(compositor_log.read_text(errors="replace"))
                        raise RuntimeError("Weston exited during startup")
                    if (Path(folder) / "wayland-hearthav").is_socket():
                        review(inspector)
                        return
                    time.sleep(.1)
                raise TimeoutError("No Wayland socket after ten seconds")
            finally:
                weston.terminate()


if __name__ == "__main__":
    if sys.argv[1:] in (["--nested"], ["--nested", "--inspector"]):
        nested("--inspector" in sys.argv)
    elif sys.argv[1:] in ([], ["--inspector"]):
        for key in ("WAYLAND_DISPLAY", "WAYLAND_SOCKET", "DISPLAY", "XAUTHORITY"):
            os.environ.pop(key, None)
        os.execvp("xvfb-run", ["xvfb-run", "-a", "-s", "-screen 0 1824x1120x24 -nolisten tcp -extension GLX",
                               sys.executable, "-IB", __file__, "--nested", *sys.argv[1:]])
    else:
        raise SystemExit(__doc__)

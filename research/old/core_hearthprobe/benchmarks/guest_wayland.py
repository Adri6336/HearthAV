#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the real regular Wayland clipboard only in a fresh headless guest display."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def stop(child):
    if child.poll() is None:
        child.terminate()
    try:
        child.wait(timeout=4)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()


def exercise(source, home, stack, legacy):
    # Do not use the login display, D-Bus or any user settings. The compositor
    # gets neither a physical backend nor a nested/X11 connection.
    os.environ.clear()
    os.environ.update(HOME=str(home), XDG_RUNTIME_DIR=str(home), LANG="C.UTF-8",
                      PATH="/usr/bin:/bin", WLR_BACKENDS="headless", WLR_HEADLESS_OUTPUTS="1",
                      WLR_RENDERER="pixman", WLR_LIBINPUT_NO_DEVICES="1", GDK_BACKEND="wayland",
                      GSETTINGS_BACKEND="memory", NO_AT_BRIDGE="1", DBUS_SESSION_BUS_ADDRESS="disabled:")
    config = home / "config"
    config.write_text("xwayland disable\noutput * mode 1280x720\n")
    sink = subprocess.DEVNULL
    sway = subprocess.Popen(["sway", "-c", config], stdin=sink, stdout=sink, stderr=sink, cwd=home)
    stack.callback(stop, sway)
    end = time.monotonic() + 10
    while time.monotonic() < end and sway.poll() is None:
        sockets = [p for p in home.glob("wayland-*") if p.is_socket()]
        if len(sockets) == 1:
            break
        time.sleep(.02)
    else:
        raise RuntimeError("No private Wayland display")
    os.environ["WAYLAND_DISPLAY"] = sockets[0].name
    sys.path.insert(0, str(source))
    import bash_drawer
    import bash_inspector
    import bash_wayland
    from gi.repository import GLib
    context = GLib.MainContext.default()
    lost, analyses, native = [], [], []
    if legacy:
        # Pretend only the fallback was advertised. The compositor must
        # actually support it. No fake data objects or protocol responses.
        bash_wayland.MANAGERS = ("zwlr_data_control_manager_v1",)

    def wait(predicate, step, seconds=5):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            require(sway.poll() is None and not lost, f"Lost display at {step}")
            if predicate():
                return
            if not context.iteration(False):
                time.sleep(.002)
        raise RuntimeError(f"Timed out at {step}")

    def settle(seconds=.15):
        target = time.monotonic() + seconds
        wait(lambda: time.monotonic() >= target, "settle")

    def copy(text, primary=False):
        with tempfile.TemporaryFile() as f:
            f.write(text.encode())
            f.seek(0)
            args = ["wl-copy", "--foreground", "--type", "text/plain;charset=utf-8"]
            child = subprocess.Popen(args + (["--primary"] if primary else []), stdin=f, stdout=sink, stderr=sink)
        stack.callback(stop, child)
        settle()
        require(child.poll() in (None, 0), "Test copy failed")

    def paste(primary=False):
        with tempfile.TemporaryFile() as out:
            args = ["wl-paste", "--no-newline"] + (["--primary"] if primary else [])
            child = subprocess.Popen(args, stdout=out, stderr=sink, stdin=sink)
            try:
                wait(lambda: child.poll() is not None, "independent paste")
                require(child.returncode == 0, "Test reader failed")
                out.seek(0)
                return out.read().decode()
            finally:
                stop(child)

    def analyze(text):
        analyses.append(len(text.encode()))
        if text == "ls -la":
            tier, steps = bash_inspector.inspect(text)
            native.append(tier)
            return tier, steps
        return "T0", ["Synthetic clipboard transport control"]

    initial = "echo initial test label"
    primary = "separate selection"
    copy(initial)
    copy(primary, primary=True)
    require(paste() == initial and paste(True) == primary, "Initial owner mismatch")
    clipboard = bash_wayland.Clipboard()
    drawer = bash_drawer.Drawer(wayland=True)
    stack.callback(drawer.window.destroy)
    inspector = bash_inspector.Inspector(clipboard, drawer, GLib.idle_add, analyze=analyze, loop=GLib)
    inspector.enable(lambda: lost.append(True))
    stack.callback(inspector.disable)
    wait(lambda: not clipboard.initial, "initial offer")
    settle()
    require(paste() == initial and not analyses and inspector.pending is None, "Read old selection")

    def reviewed(text):
        before = len(analyses)
        copy(text)
        wait(lambda: len(analyses) > before and not inspector.working, "analyzed")
        require(inspector.pending == text and not drawer.busy and paste() == "", "Clear or verdict")

    small = "  echo 'holiday café'  \n"
    reviewed(small)
    drawer.copy.clicked()
    wait(lambda: inspector.pending is None, "restore")
    require(paste() == small, "Whitespace or non-ASCII text changed")
    reviewed("echo discard")
    drawer.discard.clicked()
    settle()
    require(paste() == "" and inspector.pending is None, "Discard")
    reviewed("echo replaced")
    copy("newer ordinary note")
    wait(lambda: inspector.pending is None and inspector.manual_request is None, "newer selection")
    inspector.finish(True)
    require(paste() == "newer ordinary note" and len(analyses) == 3, "Stale restore")
    inspector.request(manual=True)
    wait(lambda: len(analyses) == 4 and not inspector.working, "manual")
    drawer.copy.clicked()
    wait(lambda: inspector.pending is None, "manual restore")
    require(paste() == "newer ordinary note", "Manual restore")
    limit = bash_wayland.MAX_PASTE_BYTES
    large = "echo " + "x" * (limit - 5)
    reviewed(large)
    drawer.copy.clicked()
    wait(lambda: inspector.pending is None, "large restore")
    require(paste() == large, "Large transfer")
    copy(large + "y")
    wait(lambda: inspector.manual_request is None and not clipboard.transfers, "large skip")
    require(paste() == large + "y" and inspector.pending is None, "Oversize changed")
    require(analyses[-1] == limit and len(analyses) == 5 and paste(True) == primary, "Unexpected review")
    reviewed("ls -la")
    require(native == ["T0"], "Missing native analyzer result")
    drawer.discard.clicked()
    settle()
    protocol = clipboard.manager()
    inspector.disable()
    copy("echo after disable")
    require(paste() == "echo after disable" and len(analyses) == 6, "Inspection after disabling")
    return dict(protocol=protocol, effective_limit=limit, reviews=len(analyses),
                gtk=".".join(str(f()) for f in (bash_drawer.Gtk.get_major_version,
                                               bash_drawer.Gtk.get_minor_version,
                                               bash_drawer.Gtk.get_micro_version)),
                passed=True, simulated=5, native=native)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("--legacy", action="store_true", help="Exercise only the wlr-data-control backend.")
    parser.add_argument("source", type=Path)
    args = parser.parse_args()
    if (not os.getuid() or os.getuid() != os.geteuid() or not sys.flags.isolated or
            subprocess.check_output(["systemd-detect-virt", "--vm"], text=True).strip() not in ("kvm", "qemu")):
        parser.error("Run with python3 -IB as an ordinary user in a disposable test guest.")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="hearthav-wayland-") as directory, ExitStack() as stack:
        sample = exercise(args.source.resolve(strict=True), Path(directory), stack, args.legacy)
    print(json.dumps(sample, sort_keys=True))


if __name__ == "__main__":
    main()

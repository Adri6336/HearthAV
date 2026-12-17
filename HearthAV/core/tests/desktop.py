#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Offline GTK checks. Requires GTK 3, pycairo and a private X display."""
import os
from pathlib import Path
import sys
import tempfile
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))


def check(window, tmp, capture):
    from desktop import Gtk, GLib
    window.show_all()
    window.show_page("Network")
    window.network_tool = tmp/"missing"
    window.network_status({"active": False})
    assert not window.network_controls.get_visible()
    assert not window.network_advanced.get_visible()
    window.network_tool = tmp/"fixture"
    window.network_tool.touch()

    def status(**values):
        row = dict(mode="lsm", control=True, profile="balanced")
        row.update(values)
        window.network_status(dict(active=True, unified=row))

    status()
    assert window.network_controls.get_visible() and window.network_try.get_sensitive()
    assert not window.network_advanced.get_expanded()
    assert window.network_choice.get_active_id() == "balanced"
    if capture:
        import cairo
        start = time.monotonic()
        while time.monotonic()-start < .5:
            while Gtk.events_pending():
                Gtk.main_iteration_do(False)
            time.sleep(.01)
        surface = cairo.ImageSurface(cairo.FORMAT_ARGB32, window.get_allocated_width(), window.get_allocated_height())
        window.draw(cairo.Context(surface))
        with open(capture, "xb") as out:
            surface.write_to_png(out)

    def respond(answer):
        for dialog in Gtk.Window.list_toplevels():
            if isinstance(dialog, Gtk.MessageDialog) and dialog.get_transient_for() == window:
                dialog.response(answer)
        return False

    # Drive the real dialogs but intercept every request before authorization.
    with patch.object(window, "network_command") as request:
        GLib.idle_add(respond, Gtk.ResponseType.CANCEL)
        window.network_change()
        request.assert_not_called()
        GLib.idle_add(respond, Gtk.ResponseType.OK)
        window.network_change()
        request.assert_called_once_with(["profile", "balanced", "--confirm", "30s"])
        for action, answer in [("rollback", Gtk.ResponseType.CANCEL), ("confirm", Gtk.ResponseType.OK)]:
            request.reset_mock()
            GLib.idle_add(respond, answer)
            window.network_reply("pending "+"a"*64)
            request.assert_called_once_with([action, "a"*64])
        request.reset_mock()
        window.network_reply("pending bad reply")
        request.assert_not_called()
        window.network_feedback = False

    status(pending=True)
    assert not window.network_try.get_sensitive()
    assert "Temporary" in window.network_title.get_text()
    status(profile="shadow", preview_count=1242)
    assert window.network_end.get_visible() and "1,242" in window.network_detail.get_text()
    status(mode="cgroup", partial=True)
    window.network_choice.set_active_id("shadow")
    window.network_change()
    assert "unchanged" in window.network_note.get_text()
    assert "incomplete" in window.network_detail.get_text()
    status(factors=["target", "network", "transition"])
    assert window.evidence.get_visible()
    status(factors=["target", "network", "bad"])
    assert not window.evidence.get_visible()
    status(control=False)
    assert not window.network_try.get_sensitive()
    window.policy_text.get_buffer().set_text("a"*60001)
    window.network_preview()
    assert "too large" in window.policy_result.get_text()
    window.refresh_failed("Fixture for a disconnected service")
    assert not window.network_controls.get_visible() and not window.network_try.get_sensitive()
    assert "unavailable" in window.network_title.get_text()
    window.show_page("Overview")
    assert "Network changes" not in window.result.get_text()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as home:
        os.environ.update(HOME=home, XDG_STATE_HOME=home, XDG_CONFIG_HOME=home, XDG_DATA_HOME=home,
                          XDG_CACHE_HOME=home, DBUS_SESSION_BUS_ADDRESS="disabled:", NO_AT_BRIDGE="1")
        import desktop
        with patch.object(desktop.Window, "refresh", return_value=True), patch.object(
                desktop.Window, "network_command", side_effect=AssertionError("Unexpected admin request")):
            win = desktop.Window()
            try:
                check(win, Path(home), sys.argv[1] if len(sys.argv) > 1 else None)
            finally:
                win.destroy()
    print("PASS offline GTK Network page")

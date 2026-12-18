#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Offline GTK checks. Requires GTK 3, pycairo and a private X display."""
import json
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
    def screenshot(suffix, widget=window):
        if not capture:
            return
        import cairo
        start = time.monotonic()
        while time.monotonic()-start < .5:
            while Gtk.events_pending():
                Gtk.main_iteration_do(False)
            time.sleep(.01)
        surface = cairo.ImageSurface(cairo.FORMAT_ARGB32, widget.get_allocated_width(), widget.get_allocated_height())
        widget.draw(cairo.Context(surface))
        path = Path(capture)
        with path.with_name(path.stem+suffix+path.suffix).open("xb") as out:
            surface.write_to_png(out)

    screenshot("")
    status(zones_unavailable=True)
    assert window.zone_warning.get_visible() and window.network_try.get_sensitive()
    screenshot("-task")
    status(zones_unavailable=False)
    assert not window.zone_warning.get_visible()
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
        # A laptop can resume just as an old Keep button is clicked.
        with patch("desktop.time.clock_gettime", side_effect=[100, 101, 1000]):
            GLib.idle_add(respond, Gtk.ResponseType.OK)
            window.network_reply("pending "+"b"*64)
            request.assert_not_called()
        window.network_reply("pending bad reply")
        request.assert_not_called()
        window.network_feedback = False

    # Treat policy and app replies as untrusted. Never replace a draft
    # during an asynchronous query or elevate without another confirmation.
    with patch.object(window, "network_command") as request, patch.object(window, "network_question", return_value=True), \
            patch.object(window, "network_read") as read:
        token = "f"*64
        doc = 'profile = "balanced"\n'
        window.policy_load()
        read.call_args.args[1](token+"\n"+doc)
        assert window.policy_revision == token and window.policy_draft() == doc
        assert window.vpn_button.get_sensitive()
        def vpn_dialog():
            window.vpn_button.clicked()
            modal, = [d for d in Gtk.Window.list_toplevels()
                      if isinstance(d, Gtk.Dialog) and d.get_title() == "Add VPN rule" and d.get_visible()]
            def fields(parent):
                for child in parent.get_children():
                    if isinstance(child, (Gtk.ComboBoxText, Gtk.Entry)):
                        yield child.get_accessible().get_name(), child
                    elif isinstance(child, Gtk.Container):
                        yield from fields(child)
            form = dict(fields(modal))
            return modal, form["Service"], form["Server IP address"], form["Port"]
        modal, service, ip, port = vpn_dialog()
        assert service.get_active_id() == "wireguard"
        read.reset_mock()
        ip.set_text("10.0.0.0/8")
        port.set_text("51820")
        modal.response(Gtk.ResponseType.OK)
        read.assert_not_called()
        ip.set_text("2001:db8::11")
        port.set_text("65536")
        modal.response(Gtk.ResponseType.OK)
        read.assert_not_called()
        port.set_text("51820")
        screenshot("-vpn", modal)
        modal.response(Gtk.ResponseType.OK)
        assert read.call_args.args[0] == ["vpn-draft"] and not read.call_args.kwargs
        assert json.loads(read.call_args.args[2]) == [doc, "wireguard", "2001:db8::11", 51820]
        modal.response(Gtk.ResponseType.CANCEL)
        read.call_args.args[1]("late response")
        assert window.policy_draft() == doc
        modal, service, ip, port = vpn_dialog()
        ip.set_text("10.0.0.1")
        service.set_active_id("dns")
        assert not port.get_sensitive() and port.get_text() == "53"
        modal.response(Gtk.ResponseType.OK)
        assert json.loads(read.call_args.args[2]) == [doc, "dns", "10.0.0.1", 53]
        read.call_args.args[1](None)
        assert modal.get_visible() and ip.is_sensitive()
        modal.response(Gtk.ResponseType.OK)
        window.policy_text.get_buffer().set_text(doc+"# Changed\n")
        read.call_args.args[1]("stale")
        assert "Changed" in window.policy_draft() and not modal.get_visible()
        modal, service, ip, port = vpn_dialog()
        ip.set_text("10.0.0.1")
        service.set_active_id("openvpn-tcp")
        port.set_text("443")
        modal.response(Gtk.ResponseType.OK)
        read.call_args.args[1](doc)
        assert not modal.get_visible() and not window.policy_try.get_sensitive()
        request.assert_not_called()
        window.network_preview()
        read.call_args.args[1]("preview")
        assert window.policy_try.get_sensitive()
        window.policy_apply()
        request.assert_called_once_with(["edit",token,"--confirm","30s"],doc)
        window.policy_load()
        window.policy_text.get_buffer().set_text('profile = "public"\n')
        read.call_args.args[1](token+"\n"+doc)
        assert "public" in window.policy_draft() and not window.policy_try.get_sensitive()
        window.network_apps_ready('[["bad","editor",443,false,false,false,false,false,false]]')
        assert "Could not" in window.network_note.get_text()
        window.network_apps_ready("[]")
        assert "No managed" in window.network_note.get_text()
        status(profile="strict")
        def choose():
            def visit(widget):
                if isinstance(widget,Gtk.Button) and widget.get_label()=="Allow once":
                    widget.clicked()
                    return True
                return isinstance(widget,Gtk.Container) and any(visit(w) for w in widget.get_children())
            for dialog in Gtk.Window.list_toplevels():
                if isinstance(dialog,Gtk.Dialog) and dialog.get_transient_for() == window:
                    if not visit(dialog):
                        dialog.response(Gtk.ResponseType.CANCEL)
            return False
        GLib.idle_add(choose)
        window.network_apps_ready('[["'+token+'","editor",443,false,false,false,false,false,false]]')
        request.assert_called_with(["app","once",token])
        def edit():
            for dialog in Gtk.Window.list_toplevels():
                if isinstance(dialog,Gtk.Dialog) and dialog.get_transient_for() == window:
                    dialog.response(Gtk.ResponseType.CANCEL)
            return False
        GLib.idle_add(edit)
        window.policy_table()
        read.call_args.args[1]('[{"direction":"out","action":"deny","protocol":"tcp","port":443,"cidr":null}]')
        request.reset_mock()
        GLib.idle_add(choose)
        window.network_apps_ready('[["'+token+'","editor",443,false,false,false,false,true,false]]')
        request.assert_not_called()
    status(control=False)
    assert window.manage_apps.get_sensitive() and not window.network_try.get_sensitive()
    status(pending=True)
    assert not window.manage_apps.get_sensitive()
    assert not window.network_try.get_sensitive()
    assert "Temporary" in window.network_title.get_text()
    status(profile="shadow", preview_count=1242)
    assert window.network_end.get_visible() and "1,242" in window.network_detail.get_text()
    assert not window.network_try.get_visible() and not window.network_choice.get_visible()
    assert "estimate" in window.network_help.get_text()
    screenshot("-preview")
    status(profile="shadow", preview_count=1)
    assert "1 connection alert for" in window.network_detail.get_text()
    status(profile="shadow", preview_count=0)
    assert "0 connection alerts" in window.network_detail.get_text()
    status(profile="strict")
    assert window.network_choice.get_active_id() == "strict" and window.network_try.get_visible()
    assert not window.network_end.get_visible()
    status(mode="safe", control=False, profile="off")
    assert "Basic firewall" in window.network_detail.get_text()
    assert not window.network_controls.get_visible() and not window.manage_apps.get_visible()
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
    flags = (window.safe_list.get_active(), window.limits.get_active())
    summary = dict(active=True, pending=0, enumerating=False, engine="fixture",
                   signatures=100, db_time=time.time(), unified=dict(mode="lsm", profile="shadow", control=True))
    window.apply_status(flags, [], [], summary, "verified", False)
    assert window.network_shortcut.get_visible() and "preview" in window.title_line.get_text()
    summary["unified"].update(profile="balanced", zones_unavailable=True)
    window.apply_status(flags, [], [], summary, "verified", False)
    assert "on hold" in window.title_line.get_text()
    window.network_shortcut.clicked()
    assert window.stack.get_visible_child_name() == "Network" and window.zone_warning.get_visible()
    window.apply_status(flags, [], [], summary, "alert", False)
    assert "Critical" in window.title_line.get_text() and not window.network_shortcut.get_visible()
    summary["unified"]["zones_unavailable"] = False
    window.apply_status(flags, [], [], summary, "verified", False)
    assert not window.zone_warning.get_visible() and not window.network_shortcut.get_visible()
    assert "Unconfirmed" in window.kernel_summary.get_text()
    summary["unified"].update(partial=False, file_policy=False, pending=False)
    window.apply_status(flags, [], [], summary, "verified", False)
    assert "Off" in window.kernel_summary.get_text() and "Balanced" in window.kernel_summary.get_text()
    summary["unified"].update(file_policy=True)
    window.apply_status(flags, [], [], summary, "verified", False)
    assert "Active for this account" in window.kernel_summary.get_text()
    window.apply_status(flags, [], [], dict(summary, active=False), "verified", False)
    assert "Active" not in window.kernel_summary.get_text()
    window.apply_status(flags, [], [], dict(summary, managed="unavailable", web_summary="Local list offline",
                        learning_paused=True, counts={"unknown": 2}), "verified", False)
    assert "Managed protection unavailable" in window.title_line.get_text()
    assert not window.network_controls.get_visible() and not window.network_advanced.get_visible()
    assert not window.manage_apps.get_visible() and not window.network_ready
    for message in ("Local list offline", "Learning paused", "2 incomplete inspections"):
        assert message in window.scope.get_text()
    summary["unified"] = {"mode": "unavailable"}
    window.apply_status(flags, [], [], summary, "pending", True)
    assert "signature match" in window.title_line.get_text()
    window.apply_status(flags, [], [], dict(summary, audit={"valid": False}), "pending", True)
    assert "Critical" in window.title_line.get_text()
    window.refresh_failed("Lost connection")
    assert "No current report" in window.kernel_summary.get_text()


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

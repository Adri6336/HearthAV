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

_HEARTH = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_HEARTH / "tests"))
import _paths  # noqa: F401


def descendants(widget):
    from desktop import Gtk
    yield widget
    if isinstance(widget, Gtk.Container):
        for child in widget.get_children():
            yield from descendants(child)


def check_brand(window):
    from desktop import Gtk
    labels = [w.get_text() for w in descendants(window) if isinstance(w, Gtk.Label)]
    assert "Ar Lorg Dóchais" in labels
    assert not any("alloy hearth" in value.lower() for value in labels)


def check_companions():
    """Render the wizard and live session without an installer or controller."""
    from setup_desktop import Options, Protection
    from desktop import Gtk
    from boot_rescue.rescue import app
    import notify
    import setup_ui

    def review(dialog):
        words = " ".join(w.get_text() for w in descendants(dialog) if isinstance(w, Gtk.Label))
        assert "Disconnect Wi-Fi" in words and "offline scan" in words and "View activity" in words
        return Gtk.ResponseType.CLOSE

    with patch.object(Gtk.Dialog, "run", review):
        assert not notify.recovery_guide("Major intrusion alert")

    wizard = setup_ui.Wizard()
    try:
        check_brand(wizard.window)
        progress = wizard.progress
        profile = Protection(expected={}, root=Path.home() / "Downloads", enhanced=True, inspector=True,
                             quarantine=True, pause=True, can_inspect=True, saved=False,
                             immune_heal=True, can_immune=True)
        options = Options(unified=True, desktop=True, watch=True, protection=profile)
        with patch.object(wizard, "ask", side_effect=lambda draw: draw()):
            wizard.configure("Test Linux", False, True, options, True, False, False)
        wizard.show_page()
        assert not progress._pulse_id
        full, simple = (w for w in descendants(wizard.body) if isinstance(w, Gtk.RadioButton))
        assert full.get_active()
        checks = [w for w in descendants(wizard.body) if isinstance(w, Gtk.CheckButton)
                  and not isinstance(w, Gtk.RadioButton)]
        watch, enhanced, inspector, quarantine, pause, immune, pin = checks
        assert all(w.get_active() and w.get_sensitive() for w in checks)
        pause.clicked()
        watch.clicked()
        assert all(not w.get_sensitive() and not w.get_active() for w in (enhanced, quarantine, pause, immune))
        assert inspector.get_active() and pin.get_active()
        watch.clicked()
        assert enhanced.get_active() and quarantine.get_active() and not pause.get_active()
        simple.clicked()
        assert not any(w.get_active() for w in checks[:-1])
        full.clicked()
        assert all(w.get_active() for w in (watch, enhanced, inspector, quarantine, immune, pin))
        assert not pause.get_active()
        simple.clicked()
        assert simple.get_active() and simple.get_style_context().has_class("selected")
        assert not full.get_active() and not full.get_style_context().has_class("selected")
        section, = (w for w in descendants(wizard.body) if isinstance(w, Gtk.Expander))
        assert not section.get_sensitive()
        full.clicked()
        assert section.get_sensitive() and not section.get_expanded()
    finally:
        wizard.window.destroy()
    with patch.object(app.Rescue, "listen"), patch.object(Gtk.Window, "fullscreen"), \
            patch.object(app, "send", side_effect=AssertionError("Unexpected Rescue request")):
        rescue = app.Rescue()
        try:
            check_brand(rescue.win)
            assert rescue.stack.get_transition_type() == Gtk.StackTransitionType.NONE
            rescue.event(dict(event="drives", desktop=False, disks=[
                ("/dev/test1", "ext4", 24), ("/dev/test2", "crypto_LUKS", 9), ("/dev/test3", "LVM2_member", 12)]))
            assert not rescue.lvm.get_expanded() and not rescue.lv.get_sensitive()
            rescue.combo.set_active(1)
            assert rescue.lvm.get_expanded() and rescue.lv.get_sensitive()
            rescue.lvm.set_expanded(False)
            rescue.controls()
            assert not rescue.lvm.get_expanded()
            rescue.combo.set_active(2)
            assert rescue.lvm.get_expanded() and rescue.lv.get_sensitive()
            rescue.lv.set_text("invalid")
            rescue.lvm.set_expanded(False)
            rescue.begin()
            assert rescue.lvm.get_expanded() and "group/volume" in rescue.footer.get_text()
            rescue.combo.set_active(0)
            assert not rescue.lvm.get_expanded() and not rescue.lv.get_sensitive()
            report = dict.fromkeys(app.reports.COUNTS, 0)
            report.update(status="complete", device="demo", submitted=1, regular=1, reference=1,
                          first_reference=[dict(path="root/test", reason="Example")],
                          message="", finished_utc="2026-01-01")
            rescue.event(dict(event="result", doc=report))
            assert rescue.groups.get_active_id() == "reference"
            assert rescue.bar.get_fraction() == 1
            for data, tone in ((report, "safe"), (dict(report, submitted=0), "caution"),
                               (dict(report, gaps=2), "caution"), (dict(report, matches=1), "danger")):
                rescue.event(dict(event="result", doc=data))
                assert rescue.title.get_style_context().has_class(tone)
        finally:
            rescue.win.destroy()


def check_drawer():
    """Use a real GTK viewport without observing or modifying a desktop clipboard."""
    import bash_drawer
    from desktop import Gtk, Gdk
    from types import SimpleNamespace

    def wait_for(condition):
        deadline = time.monotonic() + 3
        while not condition():
            assert time.monotonic() < deadline
            Gtk.main_iteration_do(False)
            time.sleep(.004)

    def exercise(drawer, height):
        closed = []
        drawer.on_close = closed.append
        drawer.loading("example\r\n\u200b\u202e" + "x" * 580)
        assert "Skip" in drawer.copy.get_label()
        assert drawer.key(None, SimpleNamespace(keyval=Gdk.KEY_Escape))
        assert closed == [False]
        drawer.cleared(True)
        steps = ["First item"] + ["A line in a long review."] * 64 + ["Last item"]
        drawer.result("T4", steps, {"First item": ("ADMIN EXEC", "danger")})
        bar = drawer.view.get_vscrollbar()
        adjustment = drawer.view.get_vadjustment()
        wait_for(lambda: bar.get_mapped() and drawer.frame.get_allocated_height() == height
                 and adjustment.get_upper() > adjustment.get_page_size() > 0)
        assert drawer.view.get_overlay_scrolling() is False
        assert "Critical risk" in drawer.exact.get_accessible().get_description()
        assert drawer.discard.get_style_context().has_class("safe")
        assert drawer.steps.get_children()[0].get_style_context().has_class("danger")
        adjustment.set_value(adjustment.get_upper())
        assert adjustment.get_value() > 0 and drawer.copy.get_mapped() and drawer.discard.get_mapped()
        drawer.exact.set_expanded(True)
        assert "[CR][LF]" in drawer.raw.get_text() and "[BIDI" in drawer.raw.get_text()
        assert "[CR] at 8" in drawer.raw.get_accessible().get_description()
        assert not drawer.raw.get_selectable() and not drawer.previous.get_sensitive()
        drawer.next.clicked()
        assert not drawer.next.get_sensitive() and drawer.page == 1
        drawer.copy.clicked()
        assert closed == [False] and drawer.verify.get_visible() and not drawer.copy.get_sensitive()
        drawer.verify.set_active(True)
        drawer.copy.clicked()
        assert closed == [False, True]
        drawer.hide()
        assert not drawer.original and not drawer.raw.get_text() and not drawer.steps.get_children()
        assert not drawer.raw.get_accessible().get_description()
        drawer.loading("pwd")
        drawer.cleared(True)
        drawer.result("T0", ["Shows the current folder."])
        wait_for(lambda: drawer.view.get_mapped() and not bar.get_mapped())
        assert drawer.copy.get_style_context().has_class("primary") and not drawer.verify.get_active()
        assert "Low risk" in drawer.view.get_accessible().get_description()
        assert adjustment.get_value() == 0
        drawer.hide()
        for tier in ("T1", "T2", "T3", "unknown"):
            drawer.loading("example")
            drawer.result(tier, ["Example review."])
            assert drawer.copy.get_style_context().has_class("primary") == (tier == "T1")
            assert drawer.discard.get_style_context().has_class("safe") == (tier != "T1")
            drawer.key(None, SimpleNamespace(keyval=Gdk.KEY_Escape))
            assert closed[-1] is False
            drawer.hide()

    with patch.object(bash_drawer.alloy, "motion_enabled", return_value=False):
        drawer = bash_drawer.Drawer()
        try:
            display = drawer.window.get_display()
            _, x, y = display.get_default_seat().get_pointer().get_position()
            area = display.get_monitor_at_point(x, y).get_workarea()
            exercise(drawer, area.height)
            assert drawer.top == area.y and drawer.right == area.x + area.width
        finally:
            drawer.destroy()
        # GDK on GNOME Wayland can report a full monitor while Mutter
        # reserves the panel. Model its smaller configure event on Xvfb.
        with patch.object(bash_drawer, "anchor", return_value=False):
            drawer = bash_drawer.Drawer(wayland=True)
        try:
            drawer.loading("pwd")
            drawer.result("T0", ["Example step."] * 64)
            wait_for(lambda: drawer.window.get_mapped() and drawer.frame.get_allocated_height() == area.height)
            assert drawer.window.get_resizable()
            drawer.window.resize(drawer.window.get_allocated_width(), area.height - 32)
            wait_for(lambda: drawer.frame.get_allocated_height() == area.height - 32)
            assert drawer.view.get_vscrollbar().get_mapped()
            assert drawer.discard.get_mapped() and drawer.copy.get_mapped()
        finally:
            drawer.destroy()
        host = Gtk.Window()
        host.set_name("hearth")
        host.set_default_size(800, 510)
        overlay = Gtk.Overlay()
        overlay.add(Gtk.Label(label="Host"))
        host.add(overlay)
        host.show_all()
        drawer = bash_drawer.Drawer(overlay)
        try:
            exercise(drawer, host.get_allocated_height())
        finally:
            drawer.destroy()
            host.destroy()


def check_settings():
    """Persist a real two-page draft in the disposable test account."""
    import desktop
    from desktop import Gtk, preferences

    def settle_save():
        deadline = time.monotonic() + 5
        while win.saving_settings or win.busy:
            assert time.monotonic() < deadline
            Gtk.main_iteration_do(False)
            time.sleep(.004)

    with patch.object(desktop, "SYSTEM_APP", True):
        win = desktop.Window()
        try:
            win.show_all()
            win.show_page("Protection")
            win.options["pause_process"].set_active(True)
            win.options["watch_processes"].set_active(False)
            for key in ("inspect_maps", "pause_process"):
                assert not win.options[key].get_active() and not win.options[key].get_sensitive()
            win.options["watch_processes"].set_active(True)
            assert win.options["pause_process"].get_active()
            win.discard_settings()
            win.options["learn"].set_active(False)
            win.show_page("Advanced")
            win.options["sensitivity"].set_active(0)
            assert win.dirty == 2
            win.dirty_bars["Advanced"][-1].clicked()
            settle_save()
            assert not win.dirty, win.result.get_text()
            saved = preferences.read(win.log)
            assert not saved["learn"] and saved["sensitivity"] == preferences.CHOICES["sensitivity"][0]
            win.use_defaults()
            assert win.dirty == 2
            with patch.object(preferences, "save", side_effect=OSError("simulated write failure")):
                win.save_settings()
                settle_save()
            assert win.dirty == 2 and "simulated write failure" in win.result.get_text()
            win.discard_settings()
            assert not win.dirty and not win.options["learn"].get_active()
            assert win.options["sensitivity"].get_active() == 0
        finally:
            win.destroy()


def check_motion(window):
    """Exercise real controls with a disposable sound preference and simulated player."""
    from desktop import Gtk, alloy, voices

    def labels():
        return [w.get_text() for w in descendants(window) if isinstance(w, Gtk.Label)]

    def wait_for(condition):
        deadline = time.monotonic() + 3
        while not condition():
            assert time.monotonic() < deadline, labels()
            Gtk.main_iteration_do(False)
            time.sleep(.005)

    check_brand(window)
    assert window.stack.get_transition_type() == Gtk.StackTransitionType.NONE
    window.show_page("Protection")
    wait_for(lambda: "■  READY" in labels())
    fields = {widget.get_accessible().get_name(): widget for widget in descendants(window)
              if isinstance(widget, Gtk.Button)}
    play = fields["Play sound preview"]
    choices = {widget.get_accessible().get_name(): widget for widget in descendants(window)
               if isinstance(widget, Gtk.ComboBoxText)}
    banks, cues = choices["Notification sounds"], choices["Event to preview"]
    for cue in voices.CUES:
        cues.set_active_id(cue)
        assert voices.family(cue)[0] in labels()
    cues.set_active(0)
    settings = window.get_settings()
    animations = alloy.motion_enabled(window)

    def player(*args, **kwargs):
        handle = voices.Preview()
        handle.started = time.monotonic()
        calls.append((handle, kwargs["callback"]))
        return handle

    calls = []
    try:
        settings.set_property("gtk-enable-animations", True)
        alloy.activity(window.spinner, True)
        assert window.spinner.props.active
        with patch.object(voices, "play", side_effect=player):
            play.clicked()
            wait_for(lambda: any(" / 1.37 s" in t and not t.startswith("0.00") for t in labels()))
            old, complete = calls[-1]
            cues.set_active_id("review")
            assert old.cancelled
            play.clicked()
            complete(False)
            wait_for(lambda: any(t.endswith("/ 0.92 s") for t in labels()))
            assert "■  PLAYING" in labels()
            play.clicked()
            assert calls[-1][0].cancelled and "Preview stopped." in labels()
            settings.set_property("gtk-enable-animations", False)
            assert not window.spinner.props.active
            play.clicked()
            assert "■  PLAYING" in labels()
            banks.set_active_id("off")
            assert calls[-1][0].cancelled and "■  MUTED" in labels()
            assert not play.is_sensitive() and not cues.is_sensitive()
            banks.set_active_id("alloy")
            wait_for(lambda: "■  READY" in labels())
            assert play.is_sensitive() and "POLISHED ALLOY" in labels()
            play.clicked()
            window.show_page("Overview")
            assert calls[-1][0].cancelled
    finally:
        alloy.activity(window.spinner, False)
        settings.set_property("gtk-enable-animations", animations)


def check(window, tmp, capture):
    from desktop import Gtk, GLib
    import desktop, setup_ui, offline_ui
    from gi.repository import Pango
    with patch.object(desktop, "Window", return_value=window), patch.object(Gtk, "main"):
        desktop.run(activity=True)
        assert window.stack.get_visible_child_name() == "Activity"
        assert window.get_focus() == window.table
    window.update_alert_count(1, 0, False, False)
    assert window.nav["Activity"].get_accessible().get_name() == "Activity · 1 alert"
    window.show_page("Overview")
    assert window.get_title() == "HearthAV"
    check_motion(window)
    system = "Ask an administrator to review service history."
    assert "someone you trust" in desktop.review_guidance(system, False)
    assert desktop.review_guidance(system, True) == system
    assert desktop.table_time(desktop.local_time("invalid")) == "Unknown"
    assert desktop.local_time("2026-12-20T01:02:03Z") == desktop.events.format_time(1797728523)
    for item in (desktop.label("", wrap=True, role="heading"),
                 setup_ui.label("", "title"), offline_ui.label(""), desktop.label("", wrap=True)):
        for name in ("HearthAV", "HEARTHAV"):
            text = "État · " + name + " setup"
            item.set_text(text)
            assert item.get_text() == text
            start = text.encode().index(name.encode())
            layout = item.create_pango_layout(text)
            layout.set_attributes(item.get_attributes())
            layout.set_wrap(item.get_line_wrap_mode())
            for pixels in range(28, 164, 4):
                layout.set_width(pixels * Pango.SCALE)
                assert not any(start < line.start_index < start + len(name)
                               for line in layout.get_lines_readonly()), (text, pixels)
    # First run of the desktop preview, without a monitor or optional firewall.
    window.network_tool = tmp/"missing"
    window.apply_status((False, True), [], [], dict(active=False), "portable", False)
    assert window.watch.get_visible() and "Manual scans" in window.title_line.get_text()
    assert not window.metrics.get_visible() and not window.nav["Network"].get_visible()
    assert not {"auto_quarantine", "pause_process"}.intersection(window.options)
    with patch("desktop.subprocess.Popen") as spawn, patch.object(GLib, "timeout_add"):
        child = spawn.return_value
        child.poll.return_value = None
        window.watch.clicked()
        assert spawn.call_args.args[0][-1] == "monitor"
        assert "HEARTHAV_BOOT" not in spawn.call_args.kwargs["env"]
        assert window.check_watcher()
        with patch.object(window, "confirm", return_value=False):
            assert window.before_close()
        window.watch.clicked()
        child.terminate.assert_called_once()
        child.poll.return_value = 0
        assert not window.check_watcher() and window.watcher is None
    # No boot operations or desktop notifications during these exercises.
    window.show_page("Offline scan")
    offline = window.offline
    assert offline_ui.detail(dict(path="root/root/test", reason="Hit")) == "/root/test\nHit"
    assert offline_ui.detail(dict(path="definitions", reason="Old")) == "definitions\nOld"
    offline.display("", "", None, None, "")
    assert offline.primary.get_sensitive() and not offline.cancel.get_visible()
    with patch.object(window, "confirm", return_value=False), patch.object(offline, "run") as run:
        offline.primary.clicked()
        offline.display("", "a" * 32, None, None, "")
        assert offline.cancel.get_visible()
        offline.primary.clicked()
        offline.cancel.clicked()
        run.assert_not_called()
    with patch.object(window, "confirm", return_value=True), patch.object(offline, "run") as run:
        offline.primary.clicked()
        run.assert_called_once_with("restart")
    offline.display("Missing support", "", None, None, "Report unreadable")
    assert not offline.primary.get_sensitive()
    with patch.object(Path, "read_bytes", return_value=b"ro hearthav.scan=abc quiet"):
        assert offline_ui.from_offline_boot()
    with patch.object(Path, "read_bytes", return_value=b"ro quiet splash"):
        assert not offline_ui.from_offline_boot()
    offline.display(offline_ui.NORMAL_BOOT, "", None, None, "")
    assert not offline.primary.get_sensitive() and "restart" in offline.status.get_text()
    report = dict(status="complete", finished_utc="2026-01-01", started_utc="2026-01-01",
                  device="demo", bytes=5, submitted=1, regular=1, matches=0, reviews=0,
                  gaps=0, empty=0, symlinks=0, special=0, reference=1,
                  first_reference=[dict(path="root/usr/example", reason="Example")],
                  scanner=dict(engine="1.5", database=1, signatures=123, db_time=1))
    offline.display("", "", report, b"{}", "")
    sections = [item for item in offline.body.get_children() if isinstance(item, Gtk.Expander)]
    assert len(sections) == 1 and "Pop!_OS" in sections[0].get_label()
    sections[0].set_expanded(True)
    assert "Pop!_OS" in window.offline_link.get_label()
    report.update(sources=1, first_sources=[dict(path="root/usr/lib/example", reason="Sample")])
    offline.display("", "", report, b"{}", "")
    sections = [item for item in offline.body.get_children() if isinstance(item, Gtk.Expander)]
    assert len(sections) == 2 and "HearthAV build files" in sections[1].get_label()
    target = tmp/"offline-copy.json"
    offline.raw = b'{"status":"cancelled"}\n'
    with patch.object(Gtk, "FileChooserDialog") as chooser:
        dialog = chooser.return_value
        dialog.run.return_value = Gtk.ResponseType.ACCEPT
        dialog.get_filename.return_value = str(target)
        offline.export()
        assert target.read_bytes() == offline.raw
        assert target.stat().st_mode & 0o777 == 0o600
        offline.raw = b"changed"
        offline.export()
        assert target.read_bytes() != offline.raw and "new filename" in window.result.get_text()
        dialog.run.return_value = Gtk.ResponseType.CANCEL
        dialog.get_filename.return_value = str(tmp/"cancelled.json")
        offline.export()
        assert not (tmp/"cancelled.json").exists()
    window.offline_busy = True
    assert window.before_close()
    window.offline_busy = False
    assert not window.dirty
    parent, child = (window.options[key] for key in ("watch_processes", "inspect_maps"))
    assert parent.get_active()
    original = child.get_active()
    parent.set_active(False)
    assert not child.get_sensitive() and not child.get_active() and window.process_hint.get_visible()
    parent.set_active(True)
    assert child.get_sensitive() and child.get_active() == original and not window.dirty
    window.options["learn"].set_active(False)
    window.options["deep_review"].set_active(not window.options["deep_review"].get_active())
    assert window.dirty == 2
    for name, (bar, note, _, discard, save) in window.dirty_bars.items():
        assert bar.get_visible() and "2 unsaved" in note.get_text() and "1 on " + name in note.get_text()
        assert window.unsaved_marks[name].get_visible()
    with patch.object(window, "confirm", return_value=False):
        assert window.before_close()
    discard.clicked()
    assert not window.dirty and not any(bar[0].get_visible() for bar in window.dirty_bars.values())
    assert not window.process_hint.get_visible()
    window.options["energy"].set_active(2)
    window.options["learn"].set_active(False)
    window.use_defaults()
    assert window.options["energy"].get_active_text() == "Automatic"
    assert window.options["learn"].get_active()
    window.testing = False
    for code, last, message, review in (
        (0, "Checked 1 file · 0 signature hits", "Checked 1 file. No new warnings", False),
        (1, "Checked 2 files", "Keep flagged files closed", True),
        (2, "Checked 2 files", "Scan incomplete", True),
        (2, "Checked 2 files · 1 signature hits · 1 errors", "Warnings found and scan incomplete", True),
        (2, "No regular files inspected.", "No files checked", False),
        (-15, "", "Scan stopped", False),
    ):
        window.done(code, last)
        assert message in window.result.get_text() and window.review_scan.get_visible() == review
    window.done(2, "Checked 1,238 files · 1 signature hits · 2 heuristic flags · 1 limits · 1 errors"
                   " · 3 partially checked · 1 not checked")
    assert window.scan_report.get_visible() and window.scan_badge.get_style_context().has_class("danger")
    for detail in ("1,238 files", "1 match", "2 for review", "3 partially checked", "1 not checked"):
        assert detail in window.scan_count.get_text()
    assert "Keep flagged files closed" in window.scan_hint.get_text()
    window.safe_list.set_active(True)
    window.limits.set_active(False)
    window.show_results()
    assert window.limits.get_active() and not window.safe_list.get_active()
    assert window.stack.get_visible_child_name() == "Activity"
    window.log.emit("review", tmp/"sample", "Example finding", "b"*64)
    rows = window.log.recent(with_ids=True)
    window.apply_status((False, True), rows, window.log.recent(), dict(active=False), "portable", False)
    assert "keep the file closed" in window.advice.get_text()
    assert "SHA-256" in window.technical.get_text() and not window.more.get_expanded()
    assert window.copy_path.get_visible() and "download" in window.question.get_text().lower()
    with patch.object(Gtk, "Clipboard") as clipboard:
        window.copy_path.clicked()
        clipboard.get.return_value.set_text.assert_called_once_with(str(tmp/"sample"), -1)

    def dismiss(dialog):
        fields = [w.get_text() for w in descendants(dialog) if isinstance(w, Gtk.Label)]
        assert all(name in fields for name in ("File", "Reason", "Effect", "Example finding"))
        details, = [w for w in descendants(dialog) if isinstance(w, Gtk.Expander)]
        assert not details.get_expanded() and details.get_label() == "SHA-256"
        details.set_expanded(True)
        assert details.get_child().get_text() == "b"*64
        assert dialog.get_default_widget() == dialog.get_widget_for_response(Gtk.ResponseType.CANCEL)
        return Gtk.ResponseType.CANCEL

    with patch.object(Gtk.Dialog, "run", dismiss), patch.object(window, "background") as action:
        window.quarantine()
        window.decide()
        action.assert_not_called()
    window.log.emit("match", tmp/"sample", "ClamAV · Example", "a"*64)
    window.log.emit("review", "File trap", "Monitored file", rule_id="deception.credential_read")
    window.log.emit("match", "File trap", "Major alert", rule_id="deception.major")
    window.log.emit("match", "Unmapped", "Other warning")
    rows = window.log.recent(with_ids=True)
    window.apply_status((False, True), rows, rows, dict(active=False), "portable", False)
    assert "Urgent alert" in window.attention.get_text()
    for index, title in enumerate(("Urgent alert", "Major intrusion alert", "Intrusion trap", "Signature match")):
        window.table.get_selection().select_path(index)
        assert window.rows[index][1] == title
        if index in (1, 2):
            assert not window.isolate.get_sensitive()
            assert "offline scan" in window.advice.get_text()
            assert "quarantine" not in window.advice.get_text().lower()
        with patch.object(window, "confirm", return_value=False) as confirm:
            window.decide()
            confirm.assert_called_once()
            effect = confirm.call_args.args[1]
            assert ("ClamAV matched a signature" in effect) == (index == 3)
            if index == 1:
                assert "verify" in effect.lower() and "trap" in effect.lower()
    window.apply_status((False, True), rows, rows[1:], dict(active=False), "portable", False)
    assert "Major intrusion alert" in window.attention.get_text()
    assert "can trigger" in window.summary.get_text()
    window.show_attention()
    counts = window.log.attention_counts()
    window.log.emit("error", tmp/"other", "Not readable")
    pending = window.log.recent(with_ids=True, attention_only=True)
    assert len(pending) == sum(counts.values()) == 5
    window.apply_status((False, True), pending, rows, dict(active=False, attention_counts=counts),
                        "portable", False, attention_only=True)
    assert window.alert_count.get_text() == "5" and window.needs_attention.get_active()
    assert len(window.rows) == 5 and not window.limits.get_visible()
    window.done(2, "Checked 2 files · 1 limits")
    window.apply_status((False, True), pending, rows, dict(active=False), "portable", False, attention_only=True)
    assert window.scan_attention and window.review_scan.get_visible()
    window.all_activity.set_active(True)
    window.apply_status((False, True), rows, rows, dict(active=False), "portable", False)
    assert not window.scan_attention and not window.review_scan.get_visible()
    window.show_results()
    window.home_scan = True
    window.done(0, "Checked 6 files · 0 signature hits")
    assert window.review_scan.get_visible() and "trap" in window.result.get_text()
    assert window.review_scan.get_label() == "Review Activity"
    window.home_scan = False
    window.show_page("Quick guide")
    assert window.stack.get_visible_child_name() == "Quick guide"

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
    wall = dict(configured=True, active=True, healthy=True, mode="shadow",
                reviews=1234, throttled=0, blocked=0, isolated=0)
    status(wall=wall)
    assert "HearthWall · Observe only" in window.network_detail.get_text()
    assert "1,234 reviews" in window.network_detail.get_text()
    status()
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
    window.apply_status(flags, [], [], dict(active=False), "portable", False)
    assert "MANUAL MODE" in window.signal.get_text() and window.lamp.get_text() == "○"
    healthy = dict(active=True, phase="Monitoring", engine="fixture", db_time=time.time(),
                   signatures=200, audit={"valid": True}, folders=["Downloads"])
    window.apply_status(flags, [], [], healthy, "ready", False)
    assert "PROTECTION ACTIVE" in window.signal.get_text() and window.lamp.get_text() == "●"
    assert "Verified" in window.posture["Integrity"][1].get_text()
    gate = dict(configured=True, active=True, healthy=True, mode="enforce",
                scopes=2, checked=27, denied=1, reviews=2, incomplete=0, timeouts=0)
    net = dict(mode="lsm", profile="balanced", wall=wall, gate=gate)
    window.apply_status(flags, [], [], dict(healthy, unified=net), "ready", False)
    assert "PROTECTION ACTIVE" in window.signal.get_text()
    assert "HearthGate · Check and block" in window.kernel_summary.get_text()
    assert "Checked 27" in window.defense_details["gate"].get_text()
    assert "Reviewed 1,234" in window.defense_details["wall"].get_text()
    for key in ("wall", "gate"):
        missing = net | {key: dict(net[key], active=False, healthy=False)}
        window.apply_status(flags, [], [], dict(healthy, unified=missing), "ready", False)
        assert "NEEDS ATTENTION" in window.signal.get_text()
        assert "Check coverage" in window.coverage_tags[key].get_text()
        assert "since service start" not in window.defense_details[key].get_text()
    window.apply_status(flags, [], [], healthy, "ready", False)
    assert all("No current report" in item.get_text() for item in window.defense_details.values())
    window.apply_status(flags, [], [], dict(healthy, folders=[], volume_policy="ready"), "ready", False)
    assert "NEEDS ATTENTION" in window.signal.get_text() and "No report" in window.posture["Files"][1].get_text()
    assert "Noexec mount" in window.coverage_tags["kernel"].get_text()
    for report, expected in ((dict(profile="off"), "No profile"), (dict(profile="shadow"), "Preview"),
                             (dict(profile="strict", pending=True), "Temporary"),
                             (dict(profile="balanced", partial=True), "Check"), (dict(profile="strict"), "Strict")):
        window.apply_status(flags, [], [], dict(healthy, unified=dict(mode="lsm", **report)), "ready", False)
        assert expected in window.coverage_tags["network"].get_text()
        assert expected in window.posture["Network"][1].get_text()
    window.apply_status(flags, [], [], dict(healthy, db_time=1), "ready", False)
    assert "NEEDS ATTENTION" in window.signal.get_text() and window.lamp.get_text() == "◆"
    window.posture["Threat list"][0].clicked()
    assert window.stack.get_visible_child_name() == "Advanced" and window.coverage.get_expanded()
    window.posture["Bash"][0].clicked()
    assert window.stack.get_visible_child_name() == "Protection"
    window.show_page("Overview")
    summary = dict(active=True, pending=0, enumerating=False, engine="fixture", folders=["Downloads"],
                   signatures=100, db_time=time.time(), unified=dict(mode="lsm", profile="shadow", control=True))
    # A firewall preview should never mask scanner startup, failure or stale definitions.
    for report, expected in (
        (summary, "Getting ready to scan…"),
        (dict(summary, phase="Scanner stopped"), "Background checks have stopped"),
        (dict(summary, phase="Monitoring", db_time=1), "Threat list needs an update"),
    ):
        window.apply_status(flags, [], [], report, "verified", False)
        assert window.title_line.get_text() == expected and not window.network_shortcut.get_visible()
    summary["phase"] = "Monitoring"
    window.apply_status(flags, [], [], summary, "verified", False)
    assert window.network_shortcut.get_visible() and "preview" in window.title_line.get_text()
    summary["unified"].update(profile="balanced", zones_unavailable=True)
    window.apply_status(flags, [], [], summary, "verified", False)
    assert "on hold" in window.title_line.get_text()
    window.network_shortcut.clicked()
    assert window.stack.get_visible_child_name() == "Network" and window.zone_warning.get_visible()
    window.apply_status(flags, [], [], summary, "alert", False)
    assert "Critical" in window.title_line.get_text() and not window.network_shortcut.get_visible()
    assert window.checklist.get_visible() and window.lamp.get_text() == "▲"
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
    window.apply_status(flags, [], [], summary, "pending", "clamav.match")
    assert "signature match" in window.title_line.get_text()
    window.apply_status(flags, [], [], summary, "pending", "other.match")
    assert "urgent alert" in window.title_line.get_text()
    window.apply_status(flags, [], [], summary, "pending", "deception.major")
    assert "Intrusion traps" in window.title_line.get_text()
    assert window.checklist.get_visible() and "Disconnect" in window.first_step.get_text()
    assert "ACTION REQUIRED" in window.signal.get_text()
    assert len(window.posture) == 5 and all(w.get_tooltip_text() for w, _ in window.posture.values())
    assert set(window.coverage_tags) == {
        "engine", "integrity", "folders", "kernel", "traps", "learning", "apps", "network", "wall", "gate"
    }
    window.apply_status(flags, [], [], dict(summary, audit={"valid": False}), "pending", True)
    assert "Critical" in window.title_line.get_text()
    window.refresh_failed("Lost connection")
    assert "No current report" in window.kernel_summary.get_text()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as home:
        os.environ.update(HOME=home, XDG_STATE_HOME=home, XDG_CONFIG_HOME=home, XDG_DATA_HOME=home,
                          XDG_CACHE_HOME=home, DBUS_SESSION_BUS_ADDRESS="disabled:", NO_AT_BRIDGE="1")
        import desktop
        with patch.object(desktop.voices, "play"), patch.object(desktop.offline_ui.Offline, "refresh"), \
                patch.object(desktop.Window, "refresh", return_value=True), patch.object(
                desktop.Window, "network_command", side_effect=AssertionError("Unexpected admin request")):
            win = desktop.Window()
            try:
                check(win, Path(home), sys.argv[1] if len(sys.argv) > 1 else None)
            finally:
                win.destroy()
            check_companions()
            check_drawer()
            check_settings()
    print("PASS offline GTK desktop, motion, Setup and Rescue")

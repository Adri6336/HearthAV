# SPDX-License-Identifier: GPL-2.0-only
"""Network firewall, VPN, HearthWall, and per-app permission controls for desktop."""
import ipaddress
import json
import re
import subprocess
import threading
import time
from pathlib import Path

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, GLib, Pango
import core_alerts
from desktop_widgets import (
    _clean_env, box, button, card, label, put, scroll, style, themed_dialog,
)


class NetworkPageMixin:
    """Unified core network status, firewall policy drafting, and app permission UI."""

    def network_page(self):
        page = box(True, 14)
        self.stack.add_named(scroll(page), "Network")
        put(page, label("Network", role="heading"))
        panel, body = card(True, 8, 20, "hero")
        self.network_title = label("Checking firewall status…", role="heading", wrap=True)
        self.network_detail = label(wrap=True, role="muted")
        put(body, self.network_title, self.network_detail)
        put(page, panel)
        self.zone_warning, warning = card(True, 5, 14, "review")
        style(self.zone_warning, "caution")
        self.zone_instructions = label(wrap=True)
        put(warning, label("An online task needs attention", role="smallhead"), self.zone_instructions)
        self.zone_warning.set_no_show_all(True)
        warning.show_all()
        put(page, self.zone_warning)
        self.network_busy = self.network_ready = False
        self.network_feedback = False
        self.network_profile = None
        self.network_mode = None
        self.network_choices = {
            "balanced": ("Balanced", "Block unexpected incoming connections. Apps can go online unless a rule blocks them."),
            "public": ("Public Wi-Fi", "Use tighter limits on repeated remote login attempts when you travel."),
            "shadow": ("Preview for 24 hours", "HearthAV’s firewall stops blocking during the preview. "
                       "Other firewalls keep their settings. Some connections may be missing from the count."),
            "server": ("Server", "Allow more remote login attempts. Set up rules for the services you want to share."),
            "strict": ("Strict", "Block outgoing connections unless a rule allows them. Some apps may go offline."),
            "lockdown": ("Lockdown", "Restrict both incoming and outgoing connections. Check your access rules first."),
        }
        panel, body = card(True, 10)
        self.network_choice = Gtk.ComboBoxText()
        for key, (title, _) in self.network_choices.items():
            self.network_choice.append(key, title)
        self.network_choice.get_accessible().set_name("Firewall profile")
        self.network_explain = label(wrap=True, role="muted")
        self.network_choice.connect("changed", lambda w: self.network_explain.set_text(
            self.network_choices[w.get_active_id()][1]))
        self.network_choice.set_active_id("balanced")
        self.network_try = button("Try for 30 seconds", self.network_change, True)
        self.network_end = button("End preview", lambda *_: self.network_command(["end-preview"]), True)
        self.network_end.set_no_show_all(True)
        row = box()
        row.pack_start(self.network_choice, True, True, 0)
        put(row, self.network_try)
        self.profile_row = row
        self.network_note = label(wrap=True, role="muted")
        header = box()
        self.network_heading = label("Choose a firewall profile", role="smallhead")
        header.pack_start(self.network_heading, True, True, 0)
        put(header, self.network_end)
        put(body, header, row, self.network_explain, self.network_note)
        self.network_controls = panel
        panel.set_no_show_all(True)
        body.show_all()
        put(page, panel)
        panel, body = card(True, 8)
        head = box()
        self.network_activity = label("Blocked connections", role="smallhead")
        head.pack_start(self.network_activity, True, True, 0)
        self.manage_apps = button("Manage apps", self.network_apps)
        self.manage_apps.set_no_show_all(True)
        put(head, self.manage_apps, button("View activity", lambda *_: self.show_page("Activity")))
        self.network_help = label(role="muted", wrap=True)
        put(body, head, self.network_help)
        put(page, panel)
        advanced = Gtk.Expander(label="Advanced · Firewall rules")
        editor = box(True, 8, pad=10)
        self.policy_text = Gtk.TextView(monospace=True)
        self.policy_text.get_accessible().set_name("Draft firewall policy in TOML")
        self.policy_text.get_buffer().set_text('profile = "balanced"\n')
        self.policy_text.set_size_request(-1, 130)
        self.policy_result = label(wrap=True, role="muted")
        self.policy_result.set_selectable(True)
        self.policy_checked = self.policy_revision = None
        self.policy_try = button("Try rules", self.policy_apply)
        self.policy_load_button = button("Load current rules", self.policy_load)
        self.policy_try.set_sensitive(False)
        self.policy_text.get_buffer().connect("changed", self.policy_changed)
        self.policy_text.set_wrap_mode(Gtk.WrapMode.CHAR)
        self.policy_result.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
        actions = box(gap=6)
        put(actions, self.policy_load_button, button("Edit table", self.policy_table),
            button("Check rules", self.network_preview), self.policy_try)
        vpn = box(gap=10)
        self.vpn_button = button("Add VPN rule…", self.policy_vpn)
        put(vpn, self.vpn_button, label("Allow a VPN server or its DNS in Strict or Lockdown.", role="muted", wrap=True))
        put(editor, label("Load current rules before making live changes. Checking a draft keeps your connections unchanged.", wrap=True),
            actions, vpn, self.policy_text, self.policy_result)
        advanced.add(editor)
        put(page, advanced)
        self.network_advanced = advanced
        editor.show_all()
        self.network_tool = Path("/usr/bin/hearth-ctl")

    def network_status(self, data):
        net = data.get("unified") if data.get("active") else {}
        if not isinstance(net, dict):
            net = {}
        mode, profile = net.get("mode"), net.get("profile")
        installed = self.network_tool.is_file()
        preview = profile == "shadow"
        self.zone_warning.set_visible(mode == "lsm" and net.get("zones_unavailable") is True)
        self.nav["Network"].set_visible(installed or bool(net) or data.get("managed") is not None)
        self.network_activity.set_text("Preview results" if preview else "Connection activity")
        self.network_help.set_text(
            "The count is an estimate. Some connections, including UDP traffic, may be missed. "
            "Check that your usual apps work when you try a blocking profile."
            if preview else "Check which program was running before allowing a connection. If you’re unsure, keep it blocked.")
        title = "Network protection is optional"
        detail = "The HearthAV firewall tools aren’t installed. You can still scan files and review activity."
        managed = data.get("managed") is not None
        self.zone_instructions.set_text("Leave the task on hold. " + (
            "Ask your administrator to check it before starting it again." if managed else
            "Check it in Activity or ask someone you trust before restarting it.") + " Other apps can keep running.")
        if mode == "unavailable" or (not mode and (installed or data.get("unified"))):
            title = "Firewall status unavailable"
            detail = "Previously applied rules may still be active. " + (
                "Ask your administrator to check the protection service." if managed else
                "Check Advanced or ask someone you trust to help verify the service.")
        elif mode == "safe":
            title, detail = "Safe mode", "Kernel monitoring is off for recovery. Basic firewall rules may still apply."
        elif profile == "off":
            title = "No active profile reported"
            detail = ("Choose a profile below to try network protection." if net.get("control")
                      else "Firewall management is disabled. Previously applied rules may still be active.")
        elif isinstance(profile, str) and profile in self.network_choices:
            title = "Firewall · " + self.network_choices[profile][0]
            detail = ("HearthAV’s firewall is observing connections without blocking them."
                      if preview else "Network rules are active for everyone using this computer.")
            if net.get("pending"):
                title = "Temporary settings"
                detail = (detail + " " if preview else "") + "These changes will be undone unless an administrator confirms them."
        count = net.get("preview_count")
        if type(count) is int and 0 <= count < 1 << 64 and (preview or count):
            noun = "alert" if count == 1 else "alerts"
            detail += f" Preview recorded {count:,} connection {noun} for this account."
        if mode == "cgroup":
            detail += " Kernel file blocking and some checks on existing connections are unavailable."
        elif mode == "firewall":
            detail += " Kernel monitoring is off. File scans work independently."
        if "wall" in net:
            detail += " HearthWall · " + core_alerts.defense_summary(net, "wall") + "."
            wall = net["wall"]
            if isinstance(wall, dict) and wall.get("active") is True:
                counts = [wall.get(k) for k in ("reviews", "throttled", "blocked", "isolated")]
                if all(type(n) is int and 0 <= n < 1 << 64 for n in counts):
                    reviews, throttled, blocked, isolated = counts
                    detail += (f" Since service start for this account, {reviews:,} reviews, "
                               f"{throttled:,} traffic limits, {blocked:,} blocks and {isolated:,} task isolations.")
        if net.get("partial") is True:
            detail += " Home folder monitoring is incomplete."
        factors = net.get("factors")
        if isinstance(factors, list) and len(factors) == 3 and all(type(k) is str and k in core_alerts.FACTORS for k in factors):
            self.evidence.set_text("What stood out in the latest high-priority alert  ·  "
                                   + ", ".join(core_alerts.FACTORS[k] for k in factors))
            self.evidence.show()
        else:
            self.evidence.hide()
        if managed:
            detail += " Your administrator manages these rules. Changes need a separate policy review."
        self.network_title.set_text(title)
        self.network_detail.set_text(detail)
        if mode in ("lsm", "cgroup", "firewall") and profile != self.network_profile:
            self.network_choice.set_active_id(profile if isinstance(profile, str) and profile in self.network_choices else "balanced")
            self.network_feedback = False
        self.network_mode = mode
        self.network_profile = profile
        self.manage_apps.set_visible(installed and not managed and mode == "lsm")
        self.network_controls.set_visible(installed and not managed and mode in ("lsm", "cgroup", "firewall"))
        self.network_advanced.set_visible(installed and not managed)
        self.network_ready = not managed and net.get("control") is True and not net.get("pending")
        editable = self.network_ready and not self.network_busy and profile != "shadow"
        self.network_choice.set_sensitive(editable)
        self.network_heading.set_text("Return to previous settings" if preview else "Choose a firewall profile")
        self.profile_row.set_visible(not preview)
        self.network_try.set_visible(not preview)
        self.network_choice.set_visible(not preview)
        self.network_explain.set_visible(not preview)
        self.network_try.set_sensitive(editable)
        self.apps_ready = installed and not managed and mode == "lsm" and not net.get("pending")
        self.manage_apps.set_sensitive(self.apps_ready and not self.network_busy)
        self.policy_load_button.set_sensitive(editable)
        self.vpn_button.set_sensitive(editable and bool(self.policy_revision))
        self.policy_try.set_sensitive(editable and bool(self.policy_revision) and self.policy_checked is not None)
        self.network_end.set_visible(profile == "shadow")
        self.network_end.set_sensitive(self.network_ready and not self.network_busy)
        if not self.network_busy and not self.network_feedback:
            if net.get("pending"):
                note = "Waiting for confirmation."
            elif preview:
                note = "End the preview to restore your previous settings. Administrator approval is required."
            elif self.network_ready:
                note = "Administrator approval is required. Test your connection before keeping any change."
            else:
                note = "Firewall changes require administrator setup."
            self.network_note.set_text(note)

    def network_read(self, args, finished, text=None, admin=False):
        """Read-only queries and local policy parsing, always off the GTK thread."""
        program = self.network_tool
        def worker():
            command = [program, *args]
            if admin:
                command = ["/usr/bin/pkexec", "--disable-internal-agent", *command]
            try:
                result = subprocess.check_output(command, input=text, text=True, timeout=60 if admin else 5,
                                                 stderr=subprocess.DEVNULL, cwd="/", env=_clean_env())
            except (OSError, subprocess.SubprocessError, UnicodeError):
                result = None
            GLib.idle_add(lambda: False if self.closed else finished(result))
        try:
            threading.Thread(target=worker, daemon=True).start()
        except (OSError, RuntimeError):
            GLib.idle_add(lambda: False if self.closed else finished(None))

    def network_question(self, title, explanation, action):
        dialog = themed_dialog(Gtk.MessageDialog(transient_for=self, modal=True, message_type=Gtk.MessageType.QUESTION,
                                   text=title))
        dialog.format_secondary_text(explanation)
        dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
        dialog.add_button(action, Gtk.ResponseType.OK)
        dialog.set_default_response(Gtk.ResponseType.CANCEL)
        accepted = dialog.run() == Gtk.ResponseType.OK
        dialog.destroy()
        return accepted

    def network_apps(self, *_):
        self.network_note.set_text("Checking managed apps…")
        self.network_read(["apps"], self.network_apps_ready)

    def network_apps_ready(self, raw):
        try:
            apps = json.loads(raw or "null")
            if type(apps) is not list or len(apps) > 32:
                raise ValueError()
            for row in apps:
                if (type(row) is not list or len(row) != 9 or type(row[0]) is not str
                        or not re.fullmatch("[0-9a-f]{64}", row[0]) or type(row[1]) is not str
                        or not re.fullmatch("[a-z0-9-]{1,32}", row[1]) or type(row[2]) is not int
                        or not 1 <= row[2] <= 65535 or not all(type(flag) is bool for flag in row[3:])):
                    raise ValueError()
        except (ValueError, TypeError, RecursionError):
            self.network_note.set_text("Could not check app permissions. Try again when monitoring is available.")
            return
        if not apps:
            self.network_note.set_text("No managed apps. An administrator can assign a separate group and destination to an app.")
            return
        self.network_note.set_text("Each permission applies only to the assigned destination.")
        dialog = themed_dialog(Gtk.Dialog(title="Managed apps", transient_for=self, modal=True))
        dialog.set_default_size(575, 310)
        dialog.add_button("Close", Gtk.ResponseType.CLOSE)
        pane = box(True, 12, pad=18)
        put(pane, label("A permission covers the app and its helpers in the same group. "
                        "It applies only in Strict mode. Block rules still take priority.", wrap=True, role="muted"))
        choice = []
        def choose(button, name, action, token, detail):
            choice.append((name, action, token, button.get_label(), detail))
            dialog.response(Gtk.ResponseType.OK)
        for token, name, port, auto, paused, permanent, retry, governed, unavailable in apps:
            card_box, body = card(True, 8)
            state = ("Paused" if paused else "Saved permission" if permanent else
                     "One retry available" if retry else "No exception")
            if governed:
                state += " · A firewall rule takes priority for this destination"
            elif unavailable:
                state += " · Permissions are unavailable for now"
            if auto:
                state += " · Pauses on a major alert"
            put(body, label(f"{name}  ·  TCP {port}", role="smallhead"), label(state, role="muted", wrap=True))
            row = box(gap=6)
            actions = []
            if self.network_profile == "strict" and not (paused or permanent or governed or unavailable):
                actions.extend([("Allow once", "once", "Allow one connection attempt in the next minute. Retry in the app."),
                                ("Always allow", "always", "Save this permission until you remove it or the app registration changes.")])
            if permanent or retry:
                actions.append(("Remove permission", "block", "Future requests will follow the usual firewall rules."))
            actions.append(("Resume", "resume", "Let this group run and use its current network permissions.") if paused
                           else ("Pause", "pause", "Pause this group and close its network connections. Unsaved transfers may be lost."))
            for title, action, detail in actions:
                item = Gtk.Button.new_with_label(title)
                item.connect("clicked", choose, name, action, token, detail)
                put(row, item)
            put(body, row)
            put(pane, card_box)
        dialog.get_content_area().pack_start(scroll(pane), True, True, 0)
        dialog.show_all()
        dialog.run()
        dialog.destroy()
        if choice:
            name, action, token, title, detail = choice[0]
            if self.network_question(f"{title} for {name}?", detail+" Administrator approval is required.", title):
                self.network_command(["app", action, token])

    def policy_draft(self):
        buf = self.policy_text.get_buffer()
        return buf.get_text(*buf.get_bounds(), False)

    def policy_changed(self, *_):
        self.policy_checked = None
        self.policy_try.set_sensitive(False)
        self.policy_result.set_text("Check the draft before trying it.")

    def policy_load(self, *_):
        before = self.policy_draft()
        if not self.network_question("Load the current rules?", "This replaces your draft with the shared firewall settings. "
                                     "The rules may contain private network addresses.", "Load rules"):
            return
        self.policy_result.set_text("Waiting for administrator approval…")
        def done(reply):
            revision, _, doc = (reply or "").partition("\n")
            if self.policy_draft() != before:
                self.policy_result.set_text("Your draft changed while loading. It has been kept.")
            elif not re.fullmatch("[0-9a-f]{64}", revision) or not doc or len(doc.encode()) > 60000:
                self.policy_result.set_text("Rules could not be loaded. Your draft is unchanged.")
            else:
                self.policy_revision = revision
                self.vpn_button.set_sensitive(self.network_ready and not self.network_busy)
                self.policy_text.get_buffer().set_text(doc)
                self.policy_result.set_text("Current rules loaded. Signed feeds are kept separately.")
        self.network_read(["settings"], done, admin=True)

    def policy_vpn(self, *_):
        """Build an exact, local draft. Applying still needs a separate review and approval."""
        before, revision = self.policy_draft(), self.policy_revision
        if not revision or not self.network_ready or self.network_busy or self.network_profile == "shadow":
            return
        if len(before.encode()) > 60000:
            self.policy_result.set_text("This draft is too large. Keep it under 60 KB.")
            return
        dialog = themed_dialog(Gtk.Dialog(title="Add VPN rule", transient_for=self, modal=True, destroy_with_parent=True))
        dialog.set_default_size(470, -1)
        dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
        dialog.add_button("Add to draft", Gtk.ResponseType.OK)
        dialog.set_default_response(Gtk.ResponseType.CANCEL)
        body = box(True, 10, pad=16)
        put(body, label("Use the server details from your VPN provider. Never enter a password or key.", wrap=True))
        service = Gtk.ComboBoxText()
        for key, title in (("wireguard", "WireGuard"), ("openvpn-udp", "OpenVPN · UDP"),
                           ("openvpn-tcp", "OpenVPN · TCP"), ("dns", "VPN DNS · TCP and UDP")):
            service.append(key, title)
        address, port = Gtk.Entry(), Gtk.Entry()
        address.set_placeholder_text("IPv4 or IPv6 address")
        address.set_max_length(128)
        port.set_input_purpose(Gtk.InputPurpose.DIGITS)
        port.set_width_chars(7)
        port.set_max_width_chars(8)
        note = label(wrap=True, role="muted")
        for field in (address, port, service):
            field.connect("changed", lambda *_: note.set_text(""))
        fields = Gtk.Grid(column_spacing=14, row_spacing=6)
        for index, (title, field) in enumerate((("Service", service), ("Server IP address", address), ("Port", port))):
            caption = label(title)
            caption.set_mnemonic_widget(field)
            field.get_accessible().set_name(title)
            fields.attach(caption, 0, index, 1, 1)
            fields.attach(field, 1, index, 1, 1)
        address.set_hexpand(True)
        port.set_halign(Gtk.Align.START)
        def change(widget):
            kind = widget.get_active_id()
            port.set_sensitive(kind != "dns")
            port.set_text("53" if kind == "dns" else "")
            port.set_placeholder_text("Port")
        service.connect("changed", change)
        service.set_active_id("wireguard")
        put(body, fields, label("If applied, all apps on this computer can use the selected address and port. "
            "This rule can take priority over a threat list. Only add a server you trust.", wrap=True), note)
        dialog.get_content_area().pack_start(body, True, True, 0)

        def done(doc):
            if not dialog.get_visible():
                return
            if self.policy_revision != revision or self.policy_draft() != before:
                self.policy_result.set_text("Your draft changed. The VPN rule was not added.")
            elif not doc or len(doc.encode()) > 60000:
                note.set_text("Check the draft for a conflicting block or a rule limit. Nothing was changed.")
                fields.set_sensitive(True)
                dialog.set_response_sensitive(Gtk.ResponseType.OK, True)
                return
            else:
                self.policy_text.get_buffer().set_text(doc)
                self.policy_result.set_text("VPN settings are in the draft. Connect your VPN, then check and try the rules.")
            dialog.destroy()

        def submit(widget, response):
            if response != Gtk.ResponseType.OK:
                dialog.destroy()
                return
            if not fields.get_sensitive():
                return
            try:
                ip = ipaddress.ip_address(address.get_text().strip())
                if (ip.is_multicast or ip.is_loopback or ip.is_unspecified or "%" in str(ip)
                        or getattr(ip, "ipv4_mapped", None) or str(ip) == "255.255.255.255"):
                    raise ValueError()
            except ValueError:
                note.set_text("Enter one server IP address, without a name, port or network range.")
                address.grab_focus()
                return
            value = port.get_text().strip()
            if not re.fullmatch("[0-9]{1,5}", value) or not 1 <= int(value) <= 65535:
                note.set_text("Enter the port from your VPN settings, from 1 to 65535.")
                port.grab_focus()
                return
            fields.set_sensitive(False)
            dialog.set_response_sensitive(Gtk.ResponseType.OK, False)
            note.set_text("Checking your draft…")
            self.network_read(["vpn-draft"], done, json.dumps([before, service.get_active_id(), str(ip), int(value)]))

        dialog.connect("response", submit)
        dialog.show_all()
        address.grab_focus()

    def policy_table(self, *_):
        before = self.policy_draft()
        if len(before.encode()) > 60000:
            self.policy_result.set_text("This draft is too large. Keep it under 60 KB.")
            return
        def ready(raw):
            if self.policy_draft() != before:
                return
            try:
                rows = json.loads(raw or "null")
                if type(rows) is not list or len(rows) > 512:
                    raise ValueError()
                model = Gtk.ListStore(str, str, str, str, str)
                keys = ("direction", "action", "protocol", "port", "cidr")
                for rule in rows:
                    if type(rule) is not dict or set(rule) != set(keys):
                        raise ValueError()
                    model.append([str(rule[k] or "") for k in keys])
            except (ValueError, TypeError, RecursionError):
                self.policy_result.set_text("Check the draft syntax before opening the rule table.")
                return
            dialog = themed_dialog(Gtk.Dialog(title="Edit service rules", transient_for=self, modal=True))
            dialog.set_default_size(680, 390)
            dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
            dialog.add_button("Update draft", Gtk.ResponseType.OK)
            dialog.set_default_response(Gtk.ResponseType.CANCEL)
            body = box(True, 10, pad=14)
            put(body, label("The first matching rule wins. Double-click a cell to edit. Leave the port or network blank to match any.", wrap=True))
            grid = Gtk.TreeView(model=model)
            grid.set_reorderable(True)
            for index, (title, options) in enumerate([("Direction", ("in","out")), ("Action", ("allow","deny")),
                    ("Protocol", ("tcp","udp")), ("Port", ()), ("Network", ())]):
                if options:
                    values = Gtk.ListStore(str)
                    for value in options:
                        values.append([value])
                    cell = Gtk.CellRendererCombo(model=values, text_column=0, has_entry=False, editable=True)
                else:
                    cell = Gtk.CellRendererText(editable=True)
                cell.connect("edited", lambda _, path, text, i=index: model.set_value(model.get_iter(path), i, text.strip()))
                column = Gtk.TreeViewColumn(title, cell, text=index)
                column.set_expand(True)
                grid.append_column(column)
            view = Gtk.ScrolledWindow()
            view.add(grid)
            body.pack_start(view, True, True, 0)
            def add(*_):
                if len(model) < 512:
                    it = model.append(["out","deny","tcp","",""])
                    grid.set_cursor(model.get_path(it), grid.get_column(3), True)
            def remove(*_):
                _, it = grid.get_selection().get_selected()
                if it is not None:
                    model.remove(it)
            actions = box()
            put(actions, button("Add rule", add), button("Remove selected", remove),
                label("Drag to reorder", role="muted"))
            put(body, actions)
            error = label(wrap=True)
            put(body, error)
            dialog.get_content_area().pack_start(body, True, True, 0)
            dialog.show_all()
            def checked(value):
                if not dialog.get_visible():
                    return
                dialog.set_response_sensitive(Gtk.ResponseType.OK, True)
                if not value or len(value.encode()) > 60000:
                    error.set_text("Check the port numbers and networks. Every rule needs at least one of them.")
                else:
                    if self.policy_draft() == before:
                        self.policy_text.get_buffer().set_text(value)
                    dialog.response(Gtk.ResponseType.CLOSE)
            while dialog.run() == Gtk.ResponseType.OK:
                result = []
                try:
                    for row in model:
                        if row[3] and not re.fullmatch("[0-9]{1,5}", row[3]):
                            raise ValueError()
                        result.append(dict(zip(keys, (row[0], row[1], row[2], int(row[3]) if row[3] else None, row[4] or None))))
                except ValueError:
                    error.set_text("Enter a port from 1 to 65535, or leave it blank.")
                    continue
                dialog.set_response_sensitive(Gtk.ResponseType.OK, False)
                self.network_read(["render-rules"], checked, json.dumps([before, result]))
            dialog.destroy()
        self.network_read(["rules"], ready, before)

    def policy_apply(self, *_):
        doc = self.policy_draft()
        if not self.network_ready or not self.policy_revision or self.policy_checked != doc:
            return
        if self.network_question("Try these rules for 30 seconds?", "This replaces the shared manual rules for everyone. "
                                 "Some apps may lose network access. Keep a local console available.", "Try rules"):
            self.network_command(["edit", self.policy_revision, "--confirm", "30s"], doc)

    def network_preview(self, *_):
        text = self.policy_draft()
        if len(text.encode()) > 60000:
            self.policy_result.set_text("This draft is too large. Keep it under 60 KB.")
            return
        def checked(reply):
            if self.policy_draft() != text:
                return
            self.policy_checked = text if reply else None
            self.policy_try.set_sensitive(bool(reply and self.policy_revision and self.network_ready and not self.network_busy))
            self.policy_result.set_text(reply or "Check the profile, network addresses and port numbers, then try again.")
        self.network_read(["diff", "-"], checked, text)

    def network_change(self, *_):
        profile = self.network_choice.get_active_id()
        if profile == "shadow" and self.network_mode != "lsm":
            self.network_note.set_text("Preview needs full kernel monitoring. Your current settings are unchanged.")
            return
        title, detail = self.network_choices[profile]
        prompt = themed_dialog(Gtk.MessageDialog(transient_for=self, modal=True, message_type=Gtk.MessageType.QUESTION,
                                   text=f"Try {title} on this computer?"))
        advice = ("If you use a VPN, connect it and check its server and DNS rules first."
                  if profile in ("strict", "lockdown") else "Test your connection before keeping the change.")
        prompt.format_secondary_text(detail + "\n\nThis affects everyone using the computer. " + advice)
        prompt.add_button("Cancel", Gtk.ResponseType.CANCEL)
        prompt.add_button("Try settings", Gtk.ResponseType.OK)
        prompt.set_default_response(Gtk.ResponseType.CANCEL)
        accept = prompt.run() == Gtk.ResponseType.OK
        prompt.destroy()
        if accept:
            self.network_command(["profile", profile, "--confirm", "30s"])

    def network_command(self, args, text=None):
        ready = self.apps_ready if args[0] == "app" else self.network_ready
        if self.network_busy or not ready:
            return
        self.network_busy = True
        self.vpn_button.set_sensitive(False)
        self.network_action = args[1] if args[0] == "app" else ""
        self.policy_try.set_sensitive(False)
        self.manage_apps.set_sensitive(False)
        self.network_try.set_sensitive(False)
        self.network_end.set_sensitive(False)
        self.network_note.set_text("Waiting for administrator approval…")
        def worker():
            try:
                out = subprocess.check_output(["/usr/bin/pkexec", "--disable-internal-agent", self.network_tool, *args],
                                              input=text, text=True, stderr=subprocess.DEVNULL, timeout=60,
                                              cwd="/", env=_clean_env()).strip()
            except (OSError, subprocess.SubprocessError):
                out = ""
            GLib.idle_add(self.network_reply, out)
        try:
            threading.Thread(target=worker, daemon=True).start()
        except (OSError, RuntimeError):
            self.network_busy = False
            self.network_note.set_text("Couldn’t start the network change. Try again in a moment.")
            self.refresh()

    def network_reply(self, reply):
        if self.closed:
            return False
        self.network_busy = False
        prefix, _, token = reply.partition(" ")
        if prefix == "pending" and len(token) == 64 and all(c in "0123456789abcdef" for c in token):
            dialog = themed_dialog(Gtk.MessageDialog(transient_for=self, modal=True, message_type=Gtk.MessageType.QUESTION,
                                       text="Can you still connect?"))
            dialog.add_button("Undo changes", Gtk.ResponseType.CANCEL)
            dialog.add_button("Keep settings", Gtk.ResponseType.OK)
            dialog.set_default_response(Gtk.ResponseType.CANCEL)
            # Match the daemon's suspend-aware clock. The daemon owns the deadline.
            deadline = time.clock_gettime(time.CLOCK_BOOTTIME) + 29
            def countdown():
                seconds = max(0, int(deadline-time.clock_gettime(time.CLOCK_BOOTTIME)))
                dialog.format_secondary_text(f"Try a site or app you use. If you use a VPN, check a private site too. "
                    f"Settings revert in about {seconds} seconds unless you confirm.")
                if not seconds:
                    dialog.response(Gtk.ResponseType.CLOSE)
                return True
            countdown()
            timer = GLib.timeout_add(500, countdown)
            response = dialog.run()
            GLib.source_remove(timer)
            dialog.destroy()
            if response in (Gtk.ResponseType.OK, Gtk.ResponseType.CANCEL) and time.clock_gettime(time.CLOCK_BOOTTIME) < deadline:
                self.network_ready = True
                self.network_command(["confirm" if response == Gtk.ResponseType.OK else "rollback", token])
                return False
        self.network_feedback = True
        if reply == "confirmed":
            self.policy_revision = None
        app_result = {"once": "You have one minute to retry the connection in the app.",
                      "always": "Permission saved. You can remove it under Manage apps.",
                      "block": "Permission removed. Existing connections may stay open.",
                      "pause": "App paused. Use Manage apps to resume it.",
                      "resume": "App resumed."}.get(getattr(self, "network_action", ""))
        if app_result and reply != "updated":
            self.network_note.set_text("The change wasn’t confirmed. Reopen Manage apps to check its current permissions.")
            self.refresh()
            return False
        self.network_note.set_text({"updated": app_result or "Permission updated.",
            "confirmed": "Settings saved.", "restored": "Previous settings restored."}.get(
            reply, "Change not confirmed. Check the firewall status. Temporary changes expire after 30 seconds."))
        self.refresh()
        return False

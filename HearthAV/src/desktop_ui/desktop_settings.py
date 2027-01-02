# SPDX-License-Identifier: GPL-2.0-only
"""Protection settings and Bash inspector controls for the desktop."""
import os
import sqlite3
from pathlib import Path

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, GLib, Gio
import bash_inspector
import events
import hearth_immune
import preferences
from scanner import HERE, response_root, safe
from desktop_widgets import (
    BASH_INSPECTOR, CHOICE_LABELS, GUIDED_APP, HOME_ONLY, SYSTEM_APP,
    box, button, card, label, put, scroll, style,
)


class SettingsPageMixin:
    """Bash inspector extension controls and protection preferences UI."""

    def open_sounds(self, *_):
        self.show_page("Appearance")
        self.appearance.show_sounds()

    def settings_page(self, name, settings):
        page = box(True, 12)
        holder = box(True, 10)
        self.stack.add_named(holder, name)
        top = box()
        top.pack_start(label(name, role="heading"), True, True, 0)
        put(holder, top)
        editable = not (HOME_ONLY and name == "Advanced")
        if editable:
            defaults = button("Use defaults", self.use_defaults)
            defaults.set_sensitive(self.saved_settings is not None)
            defaults.set_tooltip_text("Preview defaults for this page." if HOME_ONLY else
                                      "Preview defaults for Protection and Advanced. Keep your theme and sounds.")
            put(top, defaults)
            banner = box(gap=8, role="pending")
            note = label(wrap=True, role="smallhead")
            banner.pack_start(note, True, True, 0)
            discard = button("Discard", self.discard_settings)
            save = button("Save settings", self.save_settings, True)
            put(banner, discard, save)
            banner.show_all()
            banner.set_no_show_all(True)
            self.dirty_bars[name] = banner, note, defaults, discard, save
            put(holder, banner)
        self.settings_views[name] = scroll(page)
        holder.pack_start(self.settings_views[name], True, True, 0)
        values = self.saved_settings or preferences.DEFAULTS
        if self.saved_settings is None:
            put(page, label(preferences.MISMATCH, wrap=True))
        if not HOME_ONLY:
            put(page, label("Protection and Advanced share Save, Discard and Use defaults. Appearance saves separately.",
                            role="muted", wrap=True))
        if name == "Advanced":
            grid = Gtk.Grid(column_homogeneous=True, column_spacing=9, row_spacing=9, margin_top=9)
            self.coverage_tags = {}

            def tile(key, heading, extra=None):
                i = len(self.coverage_tags)
                panel, body = card(True, 5, 11)
                tag = label("No report", role="tag")
                tag.set_halign(Gtk.Align.START)
                self.coverage_tags[key] = tag
                text = label(wrap=True, role="muted")
                text.set_selectable(True)
                put(body, label(heading, role="smallhead", wrap=True), tag, text)
                if extra is not None:
                    put(body, extra)
                grid.attach(panel, i % 2, i // 2, 1, 1)
                return text

            self.engine_info = tile("engine", "Engine and threat list")
            self.audit_info = tile("integrity", "Activity integrity")
            self.scope = tile("folders", "Monitored locations")
            self.shield_info = tile("kernel", "Kernel and Downloads barrier")
            self.traps_info = tile("traps", "Intrusion traps")
            self.model_info = tile("learning", "Behavioral baseline")
            self.probes = tile("apps", "App monitoring")
            self.evidence = label(wrap=True, role="muted")
            self.kernel_summary = tile("network", "Network and policy", self.evidence)
            self.defense_details = {"wall": tile("wall", "HearthWall connections"),
                                    "gate": tile("gate", "HearthGate launches")}
            status = self.coverage = Gtk.Expander(label="Technical details and coverage")
            status.add(grid)
            put(page, status)
            try:
                import desktop_authority
                put(page, desktop_authority.build_authority_card(self))
            except Exception:
                pass
        if not editable:
            return
        for key, title, desc in settings:
            if not (SYSTEM_APP or GUIDED_APP) and key in ("auto_quarantine", "pause_process"):
                continue
            if key == "auto_quarantine":
                put(
                    page,
                    label("Automatic response", role="smallhead"),
                    label(
                        "The monitor starts a second scanner for eligible downloads. If memory is low or the scans "
                        "disagree, the file stays in place. Check Activity for the result." if GUIDED_APP else
                        "Optional for confirmed signatures in Downloads. Automatic quarantine keeps a second scanner ready when memory permits. It can use about 1 GiB of extra RAM. Check Advanced for its status.",
                        wrap=True,
                        role="muted",
                    ),
                )
            tile, row = card(False, 14, 14)
            if key in ("inspect_maps", "pause_process"):
                tile.set_margin_start(30)
            copy = box(True, 3)
            put(copy, label(title, role="smallhead"), label(desc, role="muted", wrap=True))
            if key == "watch_processes":
                self.process_hint = label("Turn on Watch running apps to enable the options below.",
                                          role="caution", wrap=True)
                self.process_hint.set_no_show_all(True)
                put(copy, self.process_hint)
            row.pack_start(copy, True, True, 0)
            if key in preferences.CHOICES:
                w = Gtk.ComboBoxText()
                for value in CHOICE_LABELS.get(key, preferences.CHOICES[key]):
                    w.append_text(str(value))
                w.set_active(preferences.CHOICES[key].index(values[key]))
            else:
                w = Gtk.Switch(active=values[key])
            w.set_valign(Gtk.Align.CENTER)
            w.get_accessible().set_name(title)
            w.get_accessible().set_description(desc)
            w.set_sensitive(self.saved_settings is not None)
            if key == "bash_inspector":
                if not bash_inspector.available():
                    info = ("Build the HearthShell helpers to enable inspection."
                            if os.uname().machine in ("x86_64", "aarch64", "riscv64", "ppc64le")
                            else "Requires 64-bit Linux (x86_64, ARM64, RISC-V, or PPC64LE).")
                    w.set_sensitive(bool(self.saved_settings and values[key]))
                else:
                    if bash_inspector.wayland():
                        import bash_wayland
                        self.data_control = bash_wayland.available()
                        desktops = os.environ.get("XDG_CURRENT_DESKTOP", "").lower().split(":")
                        self.gnome_setup = (not self.data_control and "gnome" in desktops
                                            and bash_inspector.session_watcher())
                    info = self.inspector_info()
                self.inspector_status = label(info, role="muted", wrap=True)
                put(copy, self.inspector_status)
                w.get_accessible().set_description(desc + " " + info)
                if self.gnome_setup:
                    import bash_gnome
                    self.gnome_active = None  # Wait for the initial presence check.
                    self.gnome_install = button("Install GNOME extension", self.install_extension)
                    self.gnome_install.set_halign(Gtk.Align.START)
                    self.gnome_install.set_no_show_all(True)
                    if bash_gnome.installed():
                        self.gnome_install.set_label("Update GNOME extension")
                    self.gnome_install.set_visible(True)
                    put(copy, self.gnome_install)
                    self.gnome_watch = Gio.bus_watch_name(
                        Gio.BusType.SESSION, bash_gnome.BUS, Gio.BusNameWatcherFlags.NONE,
                        lambda *_: self.gnome_changed(True), lambda *_: self.gnome_changed(False))
            self.options[key] = w
            self.setting_pages[key] = name
            put(row, w)
            put(page, tile)
            if key == "bash_inspector":
                sounds = button("Customize notification sounds…", self.open_sounds)
                sounds.set_halign(Gtk.Align.START)
                put(page, sounds)
                if not HOME_ONLY:
                    put(page, label("Run setup again to change whether file checks start at sign-in."
                                    if not SYSTEM_APP else "File check settings apply within about ten seconds.",
                                    wrap=True))

    def inspector_info(self):
        if self.gnome_active:
            return "GNOME background checks are active. You can close this window."
        if bash_inspector.wayland() and not self.data_control:
            fallback = "For now, return here after copying or press Ctrl+K."
            if self.gnome_setup:
                import bash_gnome
                if bash_gnome.installed():
                    return ("Sign out and back in after an update. Check that HearthAV Bash inspector is on "
                            "in GNOME Extensions. Use Update GNOME extension to reinstall the current version. "
                            + fallback)
                return ("For background checks, install the extension, sign out and back in, "
                        "then enable HearthAV Bash inspector in GNOME Extensions. " + fallback)
            return "This Wayland session doesn’t offer background clipboard access. " + fallback
        if bash_inspector.session_watcher():
            return "Checks copies across apps from sign-in, even with this window closed."
        return "Checks copies across apps while HearthAV is open. Press Ctrl+K for a manual check."

    def install_extension(self, *_):
        import bash_gnome

        def install():
            result = bash_gnome.install()
            GLib.idle_add(self.update_extension)
            return result

        self.background(install)

    def update_extension(self):
        import bash_gnome
        if not self.closed:
            self.gnome_install.set_label("Update GNOME extension" if bash_gnome.installed() else "Install GNOME extension")
            self.gnome_install.set_visible(not self.gnome_active)
            info = self.inspector_info()
            self.inspector_status.set_text(info)
            self.options["bash_inspector"].get_accessible().set_description(BASH_INSPECTOR[2] + " " + info)
        return False

    def gnome_changed(self, active):
        if self.closed or active == self.gnome_active:
            return
        self.gnome_active = active
        self.update_extension()
        if active and self.inspector:
            self.inspector.disable()
            self.inspector.drawer.destroy()
            self.inspector = None
        self.sync_inspector()

    def sync_inspector(self):
        if self.closed:
            return False
        enabled = self.saved_settings and self.saved_settings["bash_inspector"] and bash_inspector.available()
        if enabled and not self.inspector and self.gnome_active is False:
            if bash_inspector.session_watcher() and (not bash_inspector.wayland() or self.data_control):
                try:
                    bash_inspector.launch()
                except GLib.Error:
                    self.result.set_text("Couldn’t start the Bash inspector. Reopen HearthAV to retry.")
            else:
                if self.data_control:
                    import bash_wayland
                    try:
                        self.inspector = bash_inspector.create(background=bash_wayland.Clipboard(),
                                                               lost=self.background_lost)
                    except OSError:
                        self.background_lost()
                        return False
                else:
                    self.inspector = bash_inspector.create(self.overlay if bash_inspector.wayland() else None)
                bash_inspector.watch_consent(self.inspector, self.inspector_stopped, self.log)
        elif not enabled and self.inspector:
            self.inspector.disable()
            self.inspector_stopped()
        return False

    def background_lost(self):
        if self.inspector:
            self.inspector.disable()
            self.inspector.drawer.destroy()
            self.inspector = None
        self.data_control = False
        self.inspector_status.set_text(self.inspector_info())
        self.sync_inspector()

    def inspector_stopped(self):
        self.inspector.drawer.destroy()
        self.inspector = None
        self.options["bash_inspector"].set_active(False)

    def draft(self):
        return {key: preferences.CHOICES[key][control.get_active()] if key in preferences.CHOICES
                else control.get_active() for key, control in self.options.items()}

    def settings_changed(self, source=None, *_):
        if self.updating_settings:
            return
        parent = self.options.get("watch_processes")
        if parent is not None:
            enabled = parent.get_active()
            self.process_hint.set_visible(not enabled)
            for key in ("inspect_maps", "pause_process", "immune_heal"):
                child = self.options.get(key)
                if child is None:
                    continue
                avail = hearth_immune.available() if key == "immune_heal" else True
                child.set_sensitive(enabled and avail and self.saved_settings is not None)
                child.set_tooltip_text(None if enabled else self.process_hint.get_text())
                if source is parent:
                    # A round trip before Save should leave the original choices intact.
                    if not enabled:
                        self.process_draft[key] = child.get_active()
                        child.set_active(False)
                    elif key in self.process_draft:
                        child.set_active(self.process_draft.pop(key))
        draft = self.draft()
        changes = [key for key, value in draft.items() if self.saved_settings and self.saved_settings[key] != value]
        self.dirty = len(changes)
        counts = {name: sum(self.setting_pages[k] == name for k in changes) for name in self.dirty_bars}
        status = f"{self.dirty} unsaved change" + ("s" if self.dirty != 1 else "")
        if len(counts) > 1:
            status += "  ·  " + "  ·  ".join(f"{n} on {name}" for name, n in counts.items())
        for name, (bar, note, defaults, discard, save) in self.dirty_bars.items():
            bar.set_visible(bool(changes) or self.saving_settings)
            note.set_text("Saving settings…" if self.saving_settings else status)
            for action in (defaults, discard, save):
                action.set_sensitive(self.saved_settings is not None and not self.saving_settings)
            self.unsaved_marks[name].set_visible(bool(counts[name]))
            self.nav[name].get_accessible().set_name(name + (" · unsaved changes" if counts[name] else ""))

    def set_draft(self, values):
        self.updating_settings = True
        self.process_draft.clear()
        try:
            for key, w in self.options.items():
                value = values[key]
                w.set_active(preferences.CHOICES[key].index(value) if key in preferences.CHOICES else value)
        finally:
            self.updating_settings = False
        self.settings_changed()

    def use_defaults(self, *_):
        values = preferences.DEFAULTS
        if GUIDED_APP:
            eligible = response_root() is not None
            values = values | preferences.ENHANCED | dict(bash_inspector=bash_inspector.available(),
                                                         auto_quarantine=eligible, pause_process=eligible,
                                                         immune_heal=hearth_immune.available())
        self.set_draft(values)
        self.result.set_text("Review the defaults before saving. Your theme and sounds are unchanged." if self.dirty else
                             "These settings already use the defaults.")

    def discard_settings(self, *_):
        if self.saved_settings is not None:
            self.set_draft(self.saved_settings)
            self.result.set_text("Unsaved settings discarded. Your theme and sounds are unchanged.")

    def settings_saved(self, values):
        self.saving_settings = False
        if self.closed:
            return False
        if values is not None:
            self.saved_settings = values
            self.process_draft.clear()
            self.sync_inspector()
        self.settings_changed()
        return False

    def save_settings(self, *_):
        if self.saved_settings is None:
            self.result.set_text(preferences.MISMATCH)
            return
        if self.busy or self.saving_settings:
            self.result.set_text("Wait for the current task to finish before saving.")
            return
        changes = self.draft()
        folder = None
        if changes.get("pause_process") and not changes["watch_processes"]:
            self.result.set_text("Turn on Watch running apps before you allow HearthAV to pause them.")
            return
        if changes.get("immune_heal") and not changes["watch_processes"]:
            self.result.set_text("Turn on Watch running apps before enabling active immune healing.")
            return
        if changes.get("pause_process") or changes.get("auto_quarantine"):
            folder = response_root()
            if folder is None:
                self.result.set_text("Automatic response requires an eligible Downloads folder.")
                return
            if not self.confirm(
                "Allow automatic responses?",
                ("Move matching downloads to quarantine. Restore them from Activity. "
                 if changes.get("auto_quarantine") else "") +
                ("Briefly pause up to 16 matching processes." if changes.get("pause_process") else ""),
                "Save settings", path=folder, subject="Folder",
                reason="Two scans must confirm the same signature. A match can still be a false positive.",
            ):
                return

        enabling_immune = bool(changes.get("immune_heal")) and not bool(self.saved_settings.get("immune_heal"))

        def save():
            values = None
            try:
                immune_note = ""
                if enabling_immune:
                    if not hearth_immune.available():
                        return "HearthImmune native core is unavailable. Settings were not saved."
                    try:
                        hearth_immune.initialize_baseline(state_dir=events.STATE / "immune")
                    except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
                        return "Couldn’t initialize HearthImmune baseline. Settings were not saved. " + safe(exc)
                    immune_note = " HearthImmune baseline initialized."
                values = preferences.save(changes, self.log, expected=self.saved_settings, approved_root=folder)
                if HERE == Path.home()/".local/share/hearthav-desktop":
                    try:
                        bash_inspector.preview_startup(HERE, values["bash_inspector"])
                    except (ValueError, OSError):
                        return ("Settings saved." + immune_note
                                + " Couldn’t update Bash inspector startup at sign-in.")
                return ("Settings saved." + immune_note
                        + " Bash inspector " + ("on." if values["bash_inspector"] else "off."))
            finally:
                GLib.idle_add(self.settings_saved, values)

        self.saving_settings = True
        self.settings_changed()
        self.background(save)

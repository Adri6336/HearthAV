# SPDX-License-Identifier: GPL-2.0-only
"""Command review in a screen-edge window or a Wayland overlay."""
import unicodedata

import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, Gdk, GLib, Pango

import alloy
import desktop_choices
from desktop_themes import THEMES, inspector_stylesheet

OPEN_MS, CLOSE_MS = 225, 150

VERDICTS = {
    "T0": ("Low risk", "No suspicious actions found in the steps checked.", "safe", "emblem-ok-symbolic"),
    "T1": ("Review changes", "Check that you intended these actions.", "info", "dialog-information-symbolic"),
    "T2": ("Use caution", "Check the targets and permissions first.", "caution", "dialog-warning-symbolic"),
    "T3": ("Dangerous", "Discard this unless you can verify every step.", "danger", "dialog-warning-symbolic"),
    "T4": ("Critical risk", "Don’t run this command. Discard it.", "danger", "dialog-error-symbolic"),
    "unknown": ("Check incomplete", "HearthAV couldn’t verify the whole command.", "caution", "dialog-question-symbolic"),
}
STYLE = b"""
#hearth .drawer {border:1px solid #100d16;}
#hearth .drawer .chrome {padding:7px 12px;}
#hearth .drawer .brand {font-size:14.5pt;}
#hearth .drawer .status {border-left:4px solid #655871; border-radius:8px 0 0 0; padding:12px;}
#hearth .drawer .status .heading {font-size:16pt;}
#hearth .drawer .status image, #hearth .drawer spinner {color:#524856;}
#hearth .drawer .status.safe {background:@hearth_verified; border-color:#306748;}
#hearth .drawer .safe image, #hearth .drawer .safe .heading {color:@hearth_sage;}
#hearth .drawer .status.caution, #hearth .drawer .step.caution {background:@hearth_attention; border-left:4px solid #af6317;}
#hearth .drawer .caution image, #hearth .drawer .caution .heading {color:@hearth_ochre;}
#hearth .drawer .status.danger, #hearth .drawer .step.danger {background:@hearth_hazard; border-left:4px solid @hearth_crimson;}
#hearth .drawer .danger image, #hearth .drawer .danger .heading {color:#92251c;}
#hearth .drawer .actions {padding:12px;}
#hearth .drawer button.quiet {background:none; border-color:transparent; box-shadow:none;}
#hearth .drawer button.quiet label {font-weight:normal; color:#544a54; text-decoration:underline;}
#hearth .drawer button.quiet:hover {background:#eee8e5;}
#hearth .drawer button.quiet:disabled label {color:#665e67; text-decoration:none;}
#hearth .drawer .note {background:#f0ebe7; padding:8px 12px; border-top:1px solid #cfc3c3;
                      font-size:10pt; color:#544a54;}
#hearth .drawer .note.caution {font-weight:bold; color:@hearth_ochre; background:@hearth_attention;}
#hearth .drawer .cert {padding:8px 12px; border-top:1px solid #d7ccc8; border-left:4px solid #655871;
                      background:#f7f2ee; font-size:9.5pt;}
#hearth .drawer .cert.safe {background:@hearth_verified; border-left-color:#306748;}
#hearth .drawer .cert.caution {background:@hearth_attention; border-left-color:#af6317;}
#hearth .drawer .cert.danger {background:@hearth_hazard; border-left-color:@hearth_crimson;}
#hearth .drawer .cert .cert-title {font-weight:bold; font-size:10pt;}
#hearth .drawer .blast {padding:7px 12px; border-top:1px solid #d7ccc8; border-left:4px solid #655871;
                        background:#f7f2ee; font-size:9.5pt;}
#hearth .drawer .blast.caution {background:@hearth_attention; border-left-color:#af6317;}
#hearth .drawer .blast.danger {background:@hearth_hazard; border-left-color:@hearth_crimson;}
#hearth .drawer .blast .blast-title {font-weight:bold; font-size:9.5pt;}
#hearth .drawer .step {border-bottom:1px solid #e9e1dd; padding:10px 13px; background:#fffaf4;}
#hearth .drawer .note {border-radius:0 0 8px 0; border-bottom:0;}
#hearth .drawer .index {color:#665962; font:9pt "Liberation Mono", Monospace;}
#hearth .drawer .exact {padding:10px 12px; border-bottom:1px solid #dfd9d6; background:#f4efeb;}
#hearth .drawer .exact .mono {padding:8px; color:#fffaf4; background:#302b38;}
#hearth .drawer scrollbar.vertical slider {min-width:9px; min-height:30px; background:#756b7c;}
#hearth .drawer scrollbar.vertical slider:hover {background:#3b3545;}
#hearth .drawer.compact .chrome {padding:3px 10px; min-height:40px;}
#hearth .drawer.compact .status, #hearth .drawer.compact .actions {padding:6px 10px;}
#hearth .drawer.compact .note {padding:4px 10px;}
#hearth .drawer.compact .heading {font-size:13pt;}
"""

PAGE_CHARS = 512


def safe_view(text):
    """Expose layout controls and lookalikes. Return literal text and UTF-8 token ranges."""
    aliases = {"\r": "CR", "\n": "LF", "\t": "TAB", "\x1b": "ESC", "\xa0": "NBSP"}
    pieces, spans = [], []
    offset = 0
    for char in text:
        if " " <= char <= "~":
            pieces.append(char)
            offset += 1
            continue
        name = aliases.get(char)
        if not name:
            point = f"U+{ord(char):04X}"
            if unicodedata.bidirectional(char) in ("RLE", "LRE", "RLO", "LRO", "PDF", "RLI", "LRI", "FSI", "PDI") or char in "\u061c\u200e\u200f":
                name = "BIDI " + point
            elif char in "\u200b\u200c\u200d\u2060\ufeff":
                name = "ZERO-WIDTH " + point
            else:
                name = point
        token = "[" + name + "]"
        spans.append((offset, offset + len(token)))
        pieces.append(token)
        offset += len(token)
        if char == "\n":
            pieces.append("\n")
            offset += 1
    return "".join(pieces), spans


def label(text="", role=None):
    w = Gtk.Label(label=text, xalign=0)
    w.set_line_wrap(True)
    w.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
    w.set_max_width_chars(36)
    return alloy.style(w, role) if role else w


def literal_wrap(text):
    """Keep ordinary names together without repeated word-wrap retries on long tokens."""
    if any(len(token) > 48 for token in text.split()):
        return Pango.WrapMode.CHAR
    return Pango.WrapMode.WORD_CHAR


def step_label(text):
    """Keep paths literal under wrapping."""
    widget = label(text)
    attrs = Pango.AttrList()
    attrs.insert(Pango.attr_insert_hyphens_new(False))
    widget.set_attributes(attrs)
    widget.set_line_wrap_mode(literal_wrap(text))
    return widget


def column(gap=0):
    return Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=gap)


def anchor(window):
    """Use a non-interactive keyboard layer where the desktop supports it."""
    try:
        gi.require_version("GtkLayerShell", "0.1")
        from gi.repository import GtkLayerShell as layer
        # Older typelibs can load without the keyboard API. Check the full
        # interface before converting the window to a layer surface.
        if not layer.is_supported() or not all(callable(getattr(layer, name, None)) for name in
                ("init_for_window", "set_layer", "set_keyboard_mode", "set_anchor", "set_margin")):
            return
        overlay, keyboard = layer.Layer.OVERLAY, layer.KeyboardMode.NONE
        edges = (layer.Edge.TOP, layer.Edge.RIGHT, layer.Edge.BOTTOM)
    except (ImportError, ValueError, AttributeError):
        return
    layer.init_for_window(window)
    layer.set_layer(window, overlay)
    layer.set_keyboard_mode(window, keyboard)
    for edge in edges:
        layer.set_anchor(window, edge, True)
        layer.set_margin(window, edge, 0)
    return True


class Drawer:
    """Do not focus or grab keys from the application where the user copied."""
    def __init__(self, overlay=None, wayland=False):
        self.overlay = overlay
        self.wayland = wayland
        self.frame = alloy.style(column(), "drawer")
        self.frame.set_size_request(418, -1)
        self.frame.set_direction(Gtk.TextDirection.LTR)
        self.animation = None
        self.position = 0
        self.on_close = None
        self.on_expand_remote = None
        self._remote_urls = []
        self.busy = False
        self.original = ""
        self.tier = None
        self.anchored = False
        self.css = Gtk.CssProvider()
        base = b"" if overlay else alloy.STYLE
        self.css.load_from_data(base + STYLE + inspector_stylesheet())
        Gtk.StyleContext.add_provider_for_screen(self.frame.get_screen(), self.css,
                                                 Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        if overlay or wayland:
            self.revealer = Gtk.Revealer(transition_type=Gtk.RevealerTransitionType.SLIDE_LEFT,
                                         halign=Gtk.Align.END,
                                         valign=Gtk.Align.FILL)
            self.revealer.add(self.frame)
            self.revealer.show()
        if overlay:
            overlay.add_overlay(self.revealer)
            self.resize_handler = overlay.connect("size-allocate", self.size_changed)
        else:
            self.window = Gtk.Window(title="HearthAV · Bash inspector", decorated=False,
                                     resizable=False, skip_taskbar_hint=True, skip_pager_hint=True,
                                     focus_on_map=False)
            self.window.set_name("hearth")
            self.window.set_keep_above(True)
            self.window.set_type_hint(Gdk.WindowTypeHint.UTILITY)
            try:
                self.window.set_icon_from_file(str(alloy.ICON))
            except GLib.Error:
                pass
            if wayland:
                self.anchored = anchor(self.window)
                # Mutter can give us less height than GDK reports when a
                # panel reserves space. Let it resize a regular toplevel.
                self.window.set_resizable(not self.anchored)
                self.window.connect("size-allocate", self.size_changed)
                self.window.add(self.revealer)
                self.revealer.connect("notify::child-revealed", self.revealed)
            else:
                self.window.add(self.frame)
            self.window.connect("delete-event", self.close_window)
            self.window.connect("key-press-event", self.key)
        self.rail = alloy.rail()
        self.frame.add(alloy.header("Bash inspector"))
        self.frame.add(self.rail)
        body = self.body = column(12)
        body.set_border_width(12)
        self.frame.pack_start(body, True, True, 0)
        review = alloy.style(column(), "panel")
        body.add(review)
        self.status = alloy.style(Gtk.Box(spacing=12), "status")
        indicator = Gtk.Overlay()
        self.spinner = Gtk.Spinner(width_request=30, height_request=30, valign=Gtk.Align.CENTER)
        self.icon = Gtk.Image(pixel_size=30)
        self.spinner.connect("notify::active", lambda item, *_: self.icon.set_visible(not item.props.active))
        indicator.add(self.spinner)
        indicator.add_overlay(self.icon)
        self.status.add(indicator)
        words = column(4)
        self.heading = label(role="heading")
        self.detail = label(role="muted")
        words.add(self.heading)
        words.add(self.detail)
        self.status.pack_start(words, True, True, 0)
        review.add(self.status)
        self.cert_box = alloy.style(column(2), "cert")
        self.cert_title = label(role="cert-title")
        self.cert_detail = label(role="muted")
        self.cert_box.add(self.cert_title)
        self.cert_box.add(self.cert_detail)
        self.cert_box.set_no_show_all(True)
        self.cert_box.hide()
        review.add(self.cert_box)
        self.blast_box = alloy.style(column(2), "blast")
        self.blast_title = label(role="blast-title")
        self.blast_detail = label(role="muted")
        self.blast_box.add(self.blast_title)
        self.blast_box.add(self.blast_detail)
        self.blast_box.set_no_show_all(True)
        self.blast_box.hide()
        review.add(self.blast_box)
        self.note = label(role="note")
        review.add(self.note)
        self.report = alloy.style(column(), "panel")
        self.report.add(alloy.caption("WHAT IT WOULD DO"))
        self.view = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER,
                                       vscrollbar_policy=Gtk.PolicyType.AUTOMATIC,
                                       overlay_scrolling=False, can_focus=True)
        self.view.get_accessible().set_name("What the command would do")
        content = column()
        self.view.add(content)
        self.exact = alloy.style(Gtk.Expander(label="Show exact command (safe view)"), "exact")
        preview = column(6)
        self.raw_hint = label(role="muted")
        preview.add(self.raw_hint)
        self.raw = label(role="mono")
        self.pager = Gtk.Box(spacing=8)
        self.page_info = label(role="muted")
        self.previous = Gtk.Button(label="Previous")
        self.next = Gtk.Button(label="Next")
        self.previous.connect("clicked", lambda *_: self.show_raw(self.page - 1))
        self.next.connect("clicked", lambda *_: self.show_raw(self.page + 1))
        self.pager.add(self.previous)
        self.pager.pack_start(self.page_info, True, True, 0)
        self.pager.add(self.next)
        preview.add(self.pager)
        preview.add(self.raw)
        self.exact.add(preview)
        self.exact.connect("notify::expanded", lambda *_: self.show_raw(0))
        content.add(self.exact)
        self.steps = column()
        content.add(self.steps)
        self.report.pack_start(self.view, True, True, 0)
        body.pack_start(self.report, True, True, 0)
        actions = alloy.style(alloy.style(column(8), "panel"), "actions")
        self.expand_btn = Gtk.Button(label="Inspect remote chain & cert…")
        self.expand_btn.set_tooltip_text(
            "Opt-in: inspect TLS certificates and expand remote scripts inside the sandbox without running them."
        )
        self.expand_btn.connect("clicked", self.request_expand_remote)
        self.expand_btn.set_no_show_all(True)
        self.expand_btn.hide()
        actions.add(self.expand_btn)
        self.verify = Gtk.CheckButton(label="I verified every step and the original text.")
        self.verify.get_child().set_line_wrap(True)
        self.verify.connect("toggled", lambda w: self.copy.set_sensitive(w.get_active()))
        actions.add(self.verify)
        buttons = Gtk.Box(spacing=8)
        self.copy = Gtk.Button()
        self.copy.connect("clicked", self.request_copy)
        self.discard = Gtk.Button()
        self.discard.connect("clicked", self.close_window)
        buttons.pack_start(self.discard, True, True, 0)
        buttons.pack_end(self.copy, False, True, 0)
        actions.add(buttons)
        body.pack_end(actions, False, False, 0)
        self.frame.show_all()

    def size_changed(self, _, allocation):
        self.compact(allocation.height)

    def compact(self, height):
        # On short displays, trade ornamental chrome for room to read the steps.
        compact = height < 660
        context = self.frame.get_style_context()
        if context.has_class("compact") == compact:
            return
        (context.add_class if compact else context.remove_class)("compact")
        self.rail.set_visible(not compact)
        self.body.set_border_width(6 if compact else 12)
        self.body.set_spacing(6 if compact else 12)

    def show_raw(self, page):
        self.page = page
        self.raw.set_text("")
        self.raw.set_attributes(None)
        self.raw.get_accessible().set_description("")
        self.raw_hint.set_text("")
        if not self.exact.get_expanded() or not self.original:
            return
        # One bounded layout at a time, even for a 256 KiB unbroken selection.
        start = page * PAGE_CHARS
        part = self.original[start:start + PAGE_CHARS]
        text, spans = safe_view(part)
        attrs = Pango.AttrList()
        attrs.insert(Pango.attr_insert_hyphens_new(False))
        for left, right in spans:
            for attr in (Pango.attr_underline_new(Pango.Underline.SINGLE),
                         Pango.attr_background_new(65535, 48128, 30208),
                         Pango.attr_foreground_new(12079, 11051, 14135)):
                attr.start_index, attr.end_index = left, right
                attrs.insert(attr)
        self.raw_hint.set_visible(bool(spans))
        if spans:
            self.raw_hint.set_text("Underlined tokens mark controls and non-ASCII characters.")
            positions = [i for i, ch in enumerate(part, start + 1) if not " " <= ch <= "~"]
            tokens = ", ".join(f"{text[left:right]} at {i}" for i, (left, right) in zip(positions, spans))
            self.raw.get_accessible().set_description("Encoded characters and positions. " + tokens)
        self.raw.set_text(text)
        self.raw.set_line_wrap_mode(literal_wrap(text))
        self.raw.set_attributes(attrs)
        pages = (len(self.original) + PAGE_CHARS - 1) // PAGE_CHARS
        self.pager.set_visible(pages > 1)
        self.previous.set_sensitive(page > 0)
        self.next.set_sensitive(page + 1 < pages)
        self.page_info.set_text(f"Page {page+1} of {pages}")
        self.view.get_vadjustment().set_value(0)

    def actions(self, tier):
        self.tier = tier
        low = tier in ("T0", "T1")
        dangerous = tier in ("T3", "T4")
        self.verify.set_active(False)
        self.verify.hide()
        self.discard.set_label("Discard" if low else "Discard command")
        self.discard.set_tooltip_text("Dismiss without restoring. A failed clear may leave the command in place.")
        alloy.tone(self.discard, None if low else "safe")
        context = self.discard.get_style_context()
        (context.add_class if low else context.remove_class)("quiet")
        self.copy.show()
        self.copy.set_sensitive(True)
        self.copy.set_label("Skip check & copy" if self.busy else "Copy command" if low else
                            "Copy anyway…" if dangerous else "Copy anyway")
        self.copy.set_tooltip_text("Restore the exact text, including hidden characters and line breaks.")
        alloy.tone(self.copy, "primary" if low else None)
        context = self.copy.get_style_context()
        (context.add_class if dangerous or self.busy else context.remove_class)("quiet")
        self.copy.get_parent().child_set_property(self.copy, "expand", low)

    def request_copy(self, *_):
        if self.tier in ("T3", "T4") and not self.verify.get_active():
            self.verify.show()
            self.copy.set_label("Copy exact text")
            self.copy.set_sensitive(False)
            self.verify.grab_focus()
            return
        self.on_close(True)

    def close_window(self, *_):
        self.on_close(False)
        return True

    def revealed(self, widget, *_):
        if not widget.get_reveal_child() and not widget.get_child_revealed():
            self.window.hide()

    def reveal(self, opening):
        duration = OPEN_MS if opening else CLOSE_MS
        self.revealer.set_transition_duration(duration if alloy.motion_enabled(self.frame) else 0)
        self.revealer.set_reveal_child(opening)

    def key(self, _, event):
        return event.keyval == Gdk.KEY_Escape and self.close_window()

    def _hide_remote_controls(self):
        self._remote_urls = []
        expand_btn = getattr(self, "expand_btn", None)
        if expand_btn is not None:
            expand_btn.hide()
            expand_btn.set_sensitive(True)
            expand_btn.set_label("Inspect remote chain & cert…")
        cert_box = getattr(self, "cert_box", None)
        if cert_box is not None:
            cert_box.hide()
        blast_box = getattr(self, "blast_box", None)
        if blast_box is not None:
            blast_box.hide()

    def _render_blast_box(self, blast_radius, safe_alternatives):
        blast_box = getattr(self, "blast_box", None)
        if blast_box is None:
            return
        if not isinstance(blast_radius, dict) or not blast_radius.get("reversibility"):
            blast_box.hide()
            return
        rev = str(blast_radius.get("reversibility", "reversible"))
        priv = str(blast_radius.get("privilege_scope", "user"))
        pers = str(blast_radius.get("persistence_scope", "none"))
        data = str(blast_radius.get("data_exposure", "none"))
        alts = [a for a in (safe_alternatives or ()) if isinstance(a, dict) and a.get("command")]
        if rev == "reversible" and priv == "user" and pers == "none" and data == "none" and not alts:
            blast_box.hide()
            return
        role = "danger" if (rev == "irreversible" or priv == "kernel_or_host" or data == "credentials_or_secrets") else "caution"
        context = blast_box.get_style_context()
        for name in ("caution", "danger"):
            context.remove_class(name)
        context.add_class(role)
        title_lbl = getattr(self, "blast_title", None)
        detail_lbl = getattr(self, "blast_detail", None)
        if title_lbl is not None:
            title_lbl.set_text(f"Blast radius: {rev.replace('_', ' ')} · {priv.replace('_', '/')} scope")
            title_lbl.show()
        if detail_lbl is not None:
            summary = str(blast_radius.get("summary") or "").strip()
            # Drop the leading "rev · priv scope · " prefix already shown in blast_title.
            prefix = f"{rev.replace('_', ' ').capitalize()} · {priv.replace('_', '/')} scope"
            if summary.lower().startswith(prefix.lower()):
                summary = summary[len(prefix):].lstrip(" ·—-")
            lines = [summary] if summary else []
            if alts:
                alt_cmd = str(alts[0].get("command", "")).strip()
                if len(alt_cmd) > 160:
                    alt_cmd = alt_cmd[:157].rsplit(" ", 1)[0] + "…"
                lines.append(f"Safer alternative: {alt_cmd}")
            detail_text = "\n".join(lines)
            if len(detail_text) > 360:
                detail_text = detail_text[:357].rsplit(" ", 1)[0] + "…"
            detail_lbl.set_text(detail_text)
            detail_lbl.show()
        blast_box.show()

    def _render_cert_box(self, cert_summary):
        cert_box = getattr(self, "cert_box", None)
        if cert_box is None:
            return
        certs = [c for c in (cert_summary if isinstance(cert_summary, list) else ([cert_summary] if isinstance(cert_summary, dict) else [])) if isinstance(c, dict)]
        if not certs:
            cert_box.hide()
            return
        primary = certs[0]
        status = str(primary.get("status", "unknown"))
        grade = str(primary.get("cert_grade", "F"))
        verified = bool(primary.get("verified", False))
        subj = primary.get("subject") if isinstance(primary.get("subject"), dict) else {}
        iss = primary.get("issuer") if isinstance(primary.get("issuer"), dict) else {}
        org = subj.get("O") or subj.get("CN") or primary.get("host") or "unknown"
        issuer = iss.get("O") or iss.get("CN") or "untrusted"
        tls_ver = primary.get("tls_version") or "no TLS"
        days = primary.get("days_remaining")
        validity = (
            f"Valid ({days} days left)" if isinstance(days, int) and days >= 0
            else ("EXPIRED" if primary.get("is_expired") else (primary.get("not_after") or "unverified"))
        )
        role = "safe" if (verified and status == "valid") else ("caution" if status == "cross_org_redirect" else "danger")
        context = cert_box.get_style_context()
        for name in ("safe", "caution", "danger"):
            context.remove_class(name)
        context.add_class(role)
        title_lbl = getattr(self, "cert_title", None)
        detail_lbl = getattr(self, "cert_detail", None)
        if title_lbl is not None:
            title_lbl.set_text(f"TLS Certificate: Grade {grade} ({status.upper()})")
        if detail_lbl is not None:
            warnings = "; ".join(str(f) for f in (primary.get("findings") or [])[:2])
            detail = f"Org: {org} · Issuer: {issuer} · {tls_ver} · {validity}"
            if warnings:
                detail = f"{detail} — {warnings}"
            detail_lbl.set_text(detail[:260])
        cert_box.show()
        if title_lbl is not None:
            title_lbl.show()
        if detail_lbl is not None:
            detail_lbl.show()

    def expanding_remote(self):
        self.busy = True
        self._expanding_remote_active = True
        self.set_status(
            "Inspecting remote chain…",
            "Inspecting remote certificate & expanding command chain…",
            "info",
            "dialog-information-symbolic",
        )
        expand_btn = getattr(self, "expand_btn", None)
        if expand_btn is not None:
            expand_btn.set_sensitive(False)
            expand_btn.set_label("Inspecting remote chain…")

    def cancel_expanding_remote(self):
        if not getattr(self, "_expanding_remote_active", False):
            return
        self._expanding_remote_active = False
        self.busy = False
        expand_btn = getattr(self, "expand_btn", None)
        if expand_btn is not None:
            expand_btn.set_sensitive(True)
            expand_btn.set_label("Inspect remote chain")

    def request_expand_remote(self, *_):
        if self.busy:
            return
        cb = getattr(self, "on_expand_remote", None)
        if not callable(cb):
            return
        self.expanding_remote()
        if cb() is False:
            self.cancel_expanding_remote()

    def loading(self, text=""):
        self.original = text
        self.busy = True
        self._expanding_remote_active = False
        self._hide_remote_controls()
        self.set_status("Inspecting command…", "Checking without running it. Escape dismisses without copying.",
                        "info", "dialog-information-symbolic")
        self.note.set_text("Clearing the clipboard…")
        self.note.get_style_context().remove_class("caution")
        self.actions(None)
        self.copy.set_tooltip_text("Stop reviewing and restore the original command.")
        self.present_review()

    def unavailable(self):
        self.busy = False
        self._expanding_remote_active = False
        self._hide_remote_controls()
        self.set_status("No review available", "Copy up to 256 KiB of plain text and try again. "
                        "Private clipboard formats are skipped.", "caution", "dialog-information-symbolic")
        self.note.set_text("HearthAV didn’t change the clipboard. Escape closes this message.")
        self.note.get_style_context().remove_class("caution")
        self.verify.hide()
        self.copy.hide()
        self.discard.set_label("Close")
        self.discard.get_style_context().remove_class("quiet")
        alloy.tone(self.discard, "primary")
        self.discard.set_tooltip_text("Dismiss this message.")
        self.present_review()

    def present_review(self):
        # A separate watcher may outlive the settings window. Recheck on each
        # opening, leaving the current verdict stable while the user reads it.
        selected = "skin-" + desktop_choices.selected_theme(THEMES)
        context = self.frame.get_style_context()
        if not context.has_class(selected):
            for key in THEMES:
                context.remove_class("skin-" + key)
            context.add_class(selected)
        self.report.set_visible(bool(self.original))
        self.view.get_vadjustment().set_value(0)
        self.discard.show()
        if self.overlay:
            self.reveal(True)
            # A hide and reopen in the same frame can leave GtkRevealer at
            # its previous allocation, including the old scroll range.
            self.overlay.queue_allocate()
            return
        display = self.window.get_display()
        if self.wayland:
            # Layer-shell stretches the surface between its vertical anchors.
            # A default size lets GNOME adjust for panels on the actual
            # monitor. A minimum height here would push actions off screen.
            monitor = (display.get_primary_monitor() or display.get_monitor(0)) if display else None
            height = monitor.get_workarea().height if monitor is not None else 720
            self.compact(height)
            if not self.anchored:
                self.window.set_default_size(-1, height)
            self.window.show()
            self.reveal(True)
            return
        seat = display.get_default_seat() if display else None
        pointer = seat.get_pointer() if seat else None
        if pointer is not None:
            _, x, y = pointer.get_position()
            monitor = display.get_monitor_at_point(x, y)
        else:
            monitor = (display.get_primary_monitor() or display.get_monitor(0)) if display else None
        if monitor is not None:
            area = monitor.get_workarea()
            self.right = area.x + area.width
            self.top = area.y
            height = area.height
        else:
            self.right = 1024
            self.top = 0
            height = 720
        self.compact(height)
        self.frame.set_size_request(418, height)
        self.window.show()
        self.slide(True)

    def cleared(self, ok):
        if ok:
            self.note.set_text("Clipboard cleared. Nothing was run.")
        else:
            self.warning("Couldn’t confirm the clipboard was cleared. Don’t paste yet.")

    def warning(self, text):
        alloy.style(self.note, "caution").set_text(text)

    def copy_failed(self):
        self.busy = False
        self._expanding_remote_active = False
        self.actions(self.tier or "unknown")
        self.discard.show()
        self.copy.set_tooltip_text("Try to restore the original command again.")
        self.set_status("Copy unconfirmed", "Try again or press Escape to dismiss this review.", "caution",
                        "dialog-warning-symbolic")
        self.warning("HearthAV couldn’t confirm the clipboard contents. Check before pasting.")

    def set_status(self, title, description, role, symbol):
        context = self.status.get_style_context()
        for name in ("safe", "info", "caution", "danger"):
            context.remove_class(name)
        context.add_class(role)
        self.heading.set_text(title)
        self.detail.set_text(description)
        # The expander is the first tab stop. Include the verdict there so
        # keyboard users hear the warning before they reach either action.
        self.exact.get_accessible().set_description(f"{title}. {description}")
        self.view.get_accessible().set_description(f"{title}. {description}")
        self.icon.set_from_icon_name(symbol, Gtk.IconSize.DIALOG)
        alloy.activity(self.spinner, self.busy)

    def result(
        self,
        tier,
        steps,
        badges=None,
        *,
        tldr=None,
        rating=None,
        remote_urls=None,
        cert_summary=None,
        blast_radius=None,
        safe_alternatives=None,
    ):
        self.busy = False
        self._expanding_remote_active = False
        self.actions(tier)
        existing_note = str(self.note.get_text() or "")
        if "Escape dismisses without copying." in existing_note:
            note_text = existing_note
        else:
            note_text = f"{existing_note} Escape dismisses without copying."
        if isinstance(rating, dict) and rating.get("grade"):
            pill_bits = [
                f"{p['axis']} {p['code']}"
                for p in (rating.get("pills") or ())[:5]
                if isinstance(p, dict) and p.get("axis") and p.get("code")
            ]
            if pill_bits:
                base_tail = "Escape dismisses without copying." if existing_note.startswith("Grade ") else note_text
                note_text = f"Grade {rating['grade']} · {' · '.join(pill_bits)} — {base_tail}"
        self.note.set_text(note_text)
        title, desc, role, symbol = VERDICTS.get(tier, VERDICTS["unknown"])
        if isinstance(tldr, str) and tldr.strip():
            cleaned = tldr.strip()
            # Convert inline markdown `code` spans to readable quotes in GTK labels.
            out_parts = cleaned.split("`")
            if len(out_parts) >= 3 and len(out_parts) % 2 == 1:
                rebuilt = []
                for idx, chunk in enumerate(out_parts):
                    rebuilt.append(f"“{chunk}”" if idx % 2 == 1 else chunk)
                cleaned = "".join(rebuilt)
            desc = cleaned[:240]
        self.set_status(title, desc, role, symbol)
        self._render_cert_box(cert_summary)
        self._render_blast_box(blast_radius, safe_alternatives)
        urls = [str(u) for u in (remote_urls or ()) if u]
        self._remote_urls = urls
        expand_btn = getattr(self, "expand_btn", None)
        if expand_btn is not None:
            if urls:
                expand_btn.set_label("Inspect remote chain & cert…")
                expand_btn.set_sensitive(True)
                expand_btn.show()
            else:
                expand_btn.hide()
        children = self.steps.get_children()
        if isinstance(children, (list, tuple)):
            for child in children:
                child.destroy()
        for i, step in enumerate(steps, 1):
            row = alloy.style(Gtk.Box(spacing=12), "step")
            number = label(f"{i:02d}", "index")
            number.set_valign(Gtk.Align.START)
            row.add(number)
            words = column(4)
            if badges and step in badges:
                caption, role = badges[step]
                alloy.style(row, role)
                tag = alloy.style(label(caption, "tag"), role)
                tag.set_halign(Gtk.Align.START)
                words.add(tag)
            words.add(step_label(step))
            row.pack_start(words, True, True, 0)
            self.steps.add(row)
        self.steps.show_all()
        self.report.show()
        self.view.get_vadjustment().set_value(0)

    def slide(self, opening):
        """Start from the last visible frame when a fresh copy reverses a slide."""
        if self.animation is not None:
            self.window.remove_tick_callback(self.animation)
            self.animation = None
        width = self.frame.get_preferred_width().natural_width
        initial, target = self.position, int(opening)
        start = GLib.get_monotonic_time()
        duration = 1000 * (OPEN_MS if opening else CLOSE_MS)

        def move(widget, clock):
            t = 1
            if initial != target and alloy.motion_enabled(widget):
                elapsed = clock.get_frame_time() - start if clock else 0
                t = min(1, max(0, elapsed / duration))
            progress = 1 - (1 - t)**3 if opening else t**3
            self.position = initial + (target - initial) * progress
            if t >= 1 and not opening:
                widget.hide()
            else:
                widget.move(self.right - max(1, round(width * self.position)), self.top)
            if t >= 1:
                self.animation = None
            return t < 1

        if move(self.window, None):
            self.animation = self.window.add_tick_callback(move)

    def hide(self):
        alloy.activity(self.spinner, False)
        self.original = ""
        self._hide_remote_controls()
        self.exact.set_expanded(False)
        self.verify.set_active(False)
        self.verify.hide()
        if self.overlay or self.wayland:
            self.reveal(False)
            if self.wayland and not self.revealer.get_child_revealed():
                self.window.hide()
        elif self.window.get_visible():
            self.slide(False)
        for child in self.steps.get_children():
            child.destroy()

    def destroy(self):
        Gtk.StyleContext.remove_provider_for_screen(self.frame.get_screen(), self.css)
        if self.overlay:
            self.overlay.disconnect(self.resize_handler)
            self.revealer.destroy()
        else:
            self.window.destroy()

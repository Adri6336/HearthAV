# SPDX-License-Identifier: GPL-2.0-only
"""Thin GTK 3 Hardware Authority & SSH-SK Readiness card for the Advanced settings page."""
from __future__ import annotations

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk

import authority_gate
import events
import ssh_sk_migrate
from desktop_widgets import box, button, card, label, put


def summarize_authority_snapshot(auth: dict, ssh_info: dict) -> tuple[str, str]:
    """Build concise, human-readable (status_line, detail_line) without GTK side effects."""
    mode = auth.get("mode", "polkit_fallback")
    devices = auth.get("fido2_devices") or []
    inv = ssh_info.get("inventory") or {}
    sk_count = len(inv.get("sk_keys") or [])
    legacy_count = len(inv.get("legacy_keys") or [])
    if mode == "fido2":
        sha_short = str(auth.get("pubkey_sha256") or "")[:12]
        status = f"Hardware FIDO2 key enrolled ({sha_short}…)"
    elif mode == "fail_closed":
        status = "Authority config error (fail-closed — run hearthav authority status)"
    else:
        status = "Local-console Polkit fallback active (no FIDO2 key enrolled)"
    detail = (
        f"Detected FIDO2 tokens: {len(devices)} · "
        f"SSH keys: {sk_count} hardware-backed, {legacy_count} legacy · "
        f"Run `hearthav authority migrate-ssh` for guided ed25519-sk setup."
    )
    return status, detail


def build_authority_card(window) -> Gtk.Widget:
    """Construct an on-demand (0 Hz idle) Hardware Authority & SSH-SK card."""
    panel, row = card(False, 12, 14)
    copy = box(True, 4)
    title = label("Physical-Touch Authority & SSH-SK", role="smallhead")
    status_lbl = label(
        "Click Check status to probe FIDO2 keys and SSH-SK readiness on demand.",
        role="muted",
        wrap=True,
    )
    detail_lbl = label(
        "Protects MCP safe-decision changes, HearthImmune containment resets, and core unlock.",
        role="muted",
        wrap=True,
    )
    put(copy, title, status_lbl, detail_lbl)
    row.pack_start(copy, True, True, 0)

    def _apply(status_text: str, detail_text: str) -> bool:
        if not getattr(window, "closed", False):
            status_lbl.set_text(status_text)
            detail_lbl.set_text(detail_text)
        return False

    def _refresh(*_):
        def _probe():
            gate = authority_gate.AuthorityGate(events.STATE)
            auth = gate.status(probe_hardware=True)
            ssh_info = ssh_sk_migrate.preflight()
            st_txt, dt_txt = summarize_authority_snapshot(auth, ssh_info)
            GLib.idle_add(_apply, st_txt, dt_txt)
            return st_txt

        if hasattr(window, "background"):
            window.background(_probe)
        else:
            _probe()

    check_btn = button("Check status", _refresh)
    check_btn.set_valign(Gtk.Align.CENTER)
    put(row, check_btn)
    return panel

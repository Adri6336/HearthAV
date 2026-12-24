# SPDX-License-Identifier: GPL-2.0-only
"""Shared trap messages and stable journal IDs for the monitor and its readers."""

# ---------------------------------------------------------------------------
# Fixed alert vocabulary (registered in alert_rules.py; excluded from MCP
# mark-safe so an AI/MCP agent cannot suppress its own trap alerts).
# ---------------------------------------------------------------------------
MAJOR_ALERT = (
    "Major intrusion trap alert. Disconnect from the network immediately, "
    "run a full scan, and run an offline scan from trusted recovery media."
)
CANARY_MUTATION = "A monitored file was opened for writing, changed, moved, or deleted."
CREDENTIAL_READ = "Activity involved a monitored credential file or multiple credential stores."
COLD_SWEEP = "A monitored dormant file was accessed."
ACTIVE_TRAP = "A process connected to an internal decoy endpoint."
META_RECON = "Activity involving monitoring data or inspection tools needs review."
WATCH_GAP = "Some intrusion trap files are no longer monitored. Check the monitor and restart it."
EVENT_LOSS = "The intrusion trap event queue overflowed. File activity may have been missed."

SIGNALS = {
    # Register historical messages first so the current descriptions below
    # remain canonical in alert_rules while earlier journal records still resolve.
    "High-confidence intrusion trap threshold reached. Disconnect from the network immediately, "
    "run a full scan, and run an offline scan from trusted recovery media.": "deception.major",
    "A protected decoy file was modified, renamed, or deleted.": "deception.canary_mutation",
    "A decoy credential or retired key was read.": "deception.credential_read",
    "Multiple dormant files were accessed outside normal interactive activity.": "deception.cold_sweep",
    "Anti-monitoring or trap-discovery reconnaissance was detected.": "deception.meta_recon",
    MAJOR_ALERT: "deception.major",
    CANARY_MUTATION: "deception.canary_mutation",
    CREDENTIAL_READ: "deception.credential_read",
    COLD_SWEEP: "deception.cold_sweep",
    ACTIVE_TRAP: "deception.active_trap",
    META_RECON: "deception.meta_recon",
    WATCH_GAP: "coverage.trap_watches",
    EVENT_LOSS: "coverage.trap_events",
}

HOME_SCAN_NOTICE = (
    "A home scan can trigger file traps. Review separate monitor alerts in Activity "
    "even if the scan finds no signatures."
)
MAJOR_NOTICE = (
    "Disconnect from the network immediately. Keep flagged files closed. "
    "Traps reached the major alert threshold. Review Activity. Run a full scan and an offline "
    "scan from trusted recovery media. Backups, scans and indexing can trigger file traps."
)
MAJOR_GUIDANCE = (
    "Disconnect from the network immediately. Review all warnings in Activity and keep flagged "
    "files closed. Run a full scan (hearthav scan ~), then an offline scan from trusted recovery "
    "media before reconnecting. Use a clean device for any password changes. Home scans, backups "
    "and indexing can trigger file traps. A file access event alone cannot identify the reader "
    "or confirm compromise."
)

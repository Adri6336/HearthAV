# SPDX-License-Identifier: GPL-2.0-only
"""Fixed alert vocabulary shared by event writers and redacted history readers."""
import re

import core_alerts
import trap_alerts
import decisions
import inspection

# Stable IDs for present and historical messages. Unknown messages stay generic
# in the default view because errors can contain attacker-controlled paths.
SIGNALS = {
    "Desktop folder locations changed. Check monitor coverage.": "coverage.folders",
    "Preferences could not be verified. Using alert-only defaults.": "coverage.preferences",
    "Credential-related descriptor followed by a non-loopback TCP connection within 30 seconds": "process.credential_then_tcp",
    "Unusual executable mapping followed by a non-loopback TCP connection within 30 seconds": "process.mapping_then_tcp",
    "Browser extension combines broad site access with sensitive capabilities": "browser.permissions",
    "Browser native messaging registration added or changed": "browser.native_messaging",
    "Browser extension code added or changed": "browser.extension_change",
    "Browser enterprise policy added or changed": "browser.policy_change",
    "Browser extension loaded via unpacked source": "browser.extension_review",
    "Browser extension loaded via external source": "browser.extension_review",
    "Browser or Electron started with remote debugging enabled": "browser.debug_flag",
    "Browser or Electron started with a sideloaded extension flag": "browser.load_extension_flag",
    "Browser or Electron started with web security disabled": "browser.disable_web_security",
    "Browser or Electron started with a profile in a temporary or Downloads directory": "browser.temp_profile",
    "System Electron app.asar has unexpected ownership or permissions": "browser.electron_asar_tamper",
    "Browser extension coverage incomplete": "coverage.browser",
    "Kernel protection coverage incomplete": "coverage.shield",
    "Python startup hook with high-risk behavior": "developer.python_startup",
    "Package installation hook with download or decoding indicators": "developer.install_hook",
    "Agent configuration launches a temporary or encoded command": "developer.agent_command",
    "Combines token discovery and outbound transfer indicators": "developer.token_transfer",
    "Unusual combination of file properties for this device": "adaptive.file",
    "Unusual process activity for this device": "adaptive.process",
    "New writable executable mapping and unusual executable origin": "process.mapping_origin",
    "Executable content disguised as a document or picture": "file.disguised_executable",
    "Document name with a second, executable extension": "file.double_extension",
    "Filename contains a text-direction override": "file.direction_override",
    "Binary contains indicators of in-memory execution": "file.memory_execution",
    "Contains a download-to-shell pattern, possibly in an example": "script.download_shell",
    "Combines decoding with dynamic code execution": "script.decode_execute",
    "References private credential stores and outbound data transfer": "script.credentials_transfer",
    "Combines recursive file search, encryption and deletion": "script.recursive_encryption",
    "References remote access and changes to startup or login settings": "script.remote_startup",
    "Unusual code loading with temporary paths or remote content": "script.loader",
    "Launcher invokes a temporary path, downloader or decoder": "file.launcher",
    "Executable file mapping from a temporary directory": "process.temporary_mapping",
    "Executable mapping from a deleted file under the home directory": "process.deleted_mapping",
    "Program running from a temporary directory": "process.temp",
    "Program running from an anonymous memory file": "process.anonymous",
    "Program still running after its executable was removed from your home folder": "process.removed",
    "Program running directly from Downloads": "process.downloads",
    "Interpreter started with a script in a temporary directory": "process.temp_script",
    "At least 30 documents changed, moved or disappeared in 10 seconds. "
    "Check for unexpected bulk changes.": "activity.bulk_changes",
    "Over 256 MiB. Only the initial heuristic sample was read.": "coverage.size",
    "File changed during inspection. Rescan required.": "coverage.changed",
    "Definitions are over 72 hours old. Check clamav-freshclam.": "coverage.stale",
    "Definitions are over 72 hours old.": "coverage.stale",
    # Early development builds used these summaries.
    "A package or download-related process tree attempted to open a credential store, "
    "then attempted non-loopback network access within 30 seconds.": "sensor.credential_egress",
    "A process or related tools requested write access to five distinct files in Documents "
    "within two seconds. Check for unexpected bulk changes.": "sensor.document_burst",
    "A process with download or other risk signals attempted to open a startup or "
    "persistence file for writing.": "sensor.persistence_write",
    "A process with additional risk signals attempted to change a startup or persistence file.": "sensor.persistence_write",
    "A process requested descriptor execution after a memory file request, "
    "or writable executable memory after a download signal.": "sensor.memory_execution",
    "Kernel events were lost. Behavior correlation restarted.": "coverage.telemetry_loss",
    "HearthImmune escalated incident to offline recovery (M5).": "immune.escalated_m5",
    "HearthImmune contained and healed a verified threat.": "immune.healed",
    "HearthImmune rolled back a containment or healing action.": "immune.rollback",
    "HearthImmune detected unexpected persistence configuration drift.": "immune.persist_drift",
    "HearthImmune throttled a suspicious process (M1).": "immune.ml_throttled",
    "HearthImmune paused a high-risk process in reversible stasis (M2).": "immune.ml_frozen",
    "Home directory is read-only under service confinement; active immune healing is limited to process containment.": "immune.readonly_home",
    "HearthImmune baseline could not be verified; persistence healing will fail closed.": "immune.baseline_error",
    "HearthImmune initialization failed.": "immune.error",
    "HearthImmune active response failed.": "immune.response_error",
    "HearthImmune could not confirm termination.": "immune.eviction_unconfirmed",
}
SIGNALS.update({earlier: inspection.SIGNALS[current]
                for current, earlier in inspection.EARLIER_PROBE_LABELS.items()})
SIGNALS.update(inspection.SIGNALS)
SIGNALS.update(trap_alerts.SIGNALS)
# Preserve the original identifiers when reading earlier dev4 messages.
SIGNALS.update({
    core_alerts.EARLIER_FAST_REVIEW: "fusion.yara",
    "A connection was blocked because the app has no matching permission.": "fw.uncategorized",
    "An unfamiliar program requested kernel monitoring access.": "protect.rogue_bpf",
})
for messages in (core_alerts.UNIFIED, core_alerts.SHIELD):
    SIGNALS.update({text: rule for rule, text in messages.items()})
for prefix, messages in (("sensor.", core_alerts.SUMMARIES), ("protect.", core_alerts.DENIALS),
                         ("coverage.", core_alerts.NOTICES)):
    SIGNALS.update({message: prefix + code for code, message in messages.items()})
LEGACY = decisions.LEGACY
for change in ("Added", "Removed", "Changed"):
    SIGNALS[change + " a startup or login entry. Verify this was expected."] = "startup." + change.lower()

DESCRIPTIONS = {rule: text for text, rule in SIGNALS.items()}
DESCRIPTIONS.update(core_alerts.UNIFIED)
BULK = re.compile(r"At least (?:15|60|120) documents changed, moved or disappeared in 10 seconds\. "
                  r"Check for unexpected bulk changes\.")


def classify(level, reason, *, details=False, rule_id=None):
    """Prefer the recorded rule. Never relay arbitrary IDs or descriptions from the journal."""
    pid = None
    tail = re.search(r" \(PID ([0-9]{1,10})\)$", reason) if level == "review" else None
    if tail:
        pid = int(tail.group(1))
        reason = reason[:tail.start()]
    if rule_id in (None, "activity.bulk") and BULK.fullmatch(reason):
        return "bulk_activity", "activity.bulk", reason, pid
    if rule_id == "activity.bulk":
        return "bulk_activity", rule_id, "Many documents changed in ten seconds", pid
    reason = LEGACY.get(reason, reason)
    rule = SIGNALS.get(reason) if rule_id is None else rule_id
    if rule in DESCRIPTIONS:
        if SIGNALS.get(reason) != rule or rule == "fusion.yara" or rule.startswith("probe."):
            reason = DESCRIPTIONS[rule]
        kind = ("immune" if rule.startswith("immune.") else
                "coverage" if level in ("limit", "error") or rule.startswith("coverage.") else
                "browser" if rule.startswith("browser.") else
                "kernel_policy" if (rule.startswith(("shield.", "protect.", "fw.", "agent.", "app.", "deception.",
                                                     "wall.", "gate."))
                                    or rule in ("mesh.r3_corroborated_stasis", "mesh.r4_corroborated_heal",
                                                "mesh.r5_crossview_offline")) else
                "file_heuristic" if rule == "fusion.yara" else
                "process" if rule.startswith(("sensor.", "fusion.", "journal.", "mesh.")) else
                "process" if pid is not None else "startup" if level == "change" else
                "bulk_activity" if rule.startswith("activity.") else "file_heuristic")
        return kind, rule, reason, pid
    prefix = next((p for p in ("ClamAV · ", "ClamAV could not fully inspect this file. ")
                   if reason.startswith(p)), "")
    if rule_id in ("clamav.match", "clamav.pua", "clamav.review", "clamav.limit", "clamav.error") or (
            rule_id is None and prefix):
        name = reason[len(prefix):].partition(" / incomplete: ")[0] if prefix else ""
        kind = {"match": "signature", "review": "clamav_heuristic"}.get(level, "coverage")
        if details and re.fullmatch(r"[a-zA-Z0-9_.:-]{1,180}", name):
            return kind, "clamav."+name, prefix+name, None
        if level == "match":
            return kind, "clamav.match", "ClamAV · strong signature match", None
        if level == "review":
            if rule_id == "clamav.pua" or (rule_id is None and name.startswith("PUA.")):
                return kind, "clamav.pua", "ClamAV · potentially unwanted", None
            return kind, "clamav.review", "ClamAV · heuristic review", None
        return kind, "clamav."+level, "ClamAV reported a " + level, None
    if rule_id == "coverage.worker" or (rule_id is None and reason.startswith("Scan incomplete. Reloading worker.")):
        return "coverage", "coverage.worker", "Scanner interrupted. Worker reload requested.", None
    if rule_id == "coverage.startup" or (rule_id is None and reason.startswith("Startup check incomplete.")):
        return "coverage", "coverage.startup", "Startup check incomplete.", None
    if rule_id == "coverage.engine" or (rule_id is None and reason.startswith("ClamAV could not finish scanning.")):
        return "coverage", "coverage.engine", "ClamAV could not finish the scan.", None
    return ("coverage" if level in ("error", "limit") else "other", "other."+level,
            "Unmapped event. Review the original message locally.", pid)

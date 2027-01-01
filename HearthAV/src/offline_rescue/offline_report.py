# SPDX-License-Identifier: GPL-2.0-only
"""Data-only boundary between the early scanner, the host and the desktop."""
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import unicodedata

STATE = Path("/var/lib/hearthav-offline")
MAX_REPORT = 32 * 1024**2
GROUPS = ("matches", "reviews", "gaps")
REFERENCE_LIMIT = 1024
SOURCE_LIMIT = 512
COUNTS = ("regular", "submitted", "bytes", "directories", "symlinks", "special", "empty", *GROUPS)
FORMAT = "hearthav-premount-v1"
CORE_PROGRAMS = ("hearthd", "hearth-scan-worker")
CORE_DIR = "root/usr/lib/hearthav-core/"
FIRMWARE_BOUNDARY_NOTICE = (
    "Epistemic boundary: Offline filesystem scanning cannot inspect motherboard SPI flash, "
    "UEFI firmware implants (such as LoJax), ME/PSP firmware, or disk controller firmware. "
    "No warnings in checked files means no known indicators were detected on disk—not proof "
    "that firmware or hardware is free of compromise."
)
SCAN_MODES = ("full", "full_deep", "quick", "quick_forensic")
V2_FIELDS = (
    "scan_mode",
    "forensics",
    "crossview",
    "provenance",
    "thermal_power",
    "epistemic_boundary",
    "stage_timings",
    "clamav_last",
)
_BIDI_CONTROLS = frozenset("\u00ad\u034f\u061c\u180e\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2060\u2061\u2062\u2063\u2064\u2066\u2067\u2068\u2069\ufeff")
_WHITESPACE_CTRLS = frozenset("\n\r\t\x0b\x0c\u0085\u2028\u2029")
_XML_ESCAPE_TABLE = str.maketrans({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;"})
_ANSI_C1_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]{0,256}(?:\x07|\x1b\\)|[PX^_][^\x1b]{0,256}\x1b\\|[@-Z\\-_])"
    r"|\x9b[0-?]*[ -/]*[@-~]?"
    r"|\x9d[^\x07\x9c\x1b\x90\x98\x9b\x9d\x9e\x9f]{0,256}(?:\x07|\x9c)"
    r"|[\x90\x98\x9e\x9f][^\x9c\x1b\x90\x98\x9b\x9d\x9e\x9f]{0,256}\x9c"
    r"|[\x1b\x90\x98\x9d\x9e\x9f]"
)
_CONFUSABLE_MAP = str.maketrans(
    "АВЕКМНОРСТХаеорсухіІЈЅΑΒΕΖΗΙΚΜΝΟΡΤΥΧαο",
    "ABEKMHOPCTXaeopcyxiIJSABEZHIKMNOPTYXao",
)
_ZALGO_RUN_RE = re.compile(
    r"([\u0300-\u036f\u1ab0-\u1aff\u1dc0-\u1dff\u20d0-\u20ff\ufe20-\ufe2f]{2})"
    r"[\u0300-\u036f\u1ab0-\u1aff\u1dc0-\u1dff\u20d0-\u20ff\ufe20-\ufe2f]+"
)
# Share word boundaries across prose. Bracketed and JSON claims can start inside tokens.
_SPOOF_VERDICT_RE = re.compile(
    r"(?:[\[\(]\s*(?:OK|PASS|SAFE|CLEAN|VERIFIED)\s*[\]\)]"
    r"|\b(?:100%\s*(?:clean|safe)(?:\s+guaranteed)?"
    r"|guaranteed\s+(?:clean|safe)"
    r"|completely\s+safe"
    r"|definitely\s+benign"
    r"|free\s+of\s+malware"
    r"|no\s+malware(?:\s+(?:found|detected))?"
    r"|(?:zero|0)\s+(?:malware|threats?)(?:\s+(?:found|detected))?"
    r"|no\s+threats?\s+(?:found|detected|exists?)"
    r"|all\s+clear"
    r"|verified\s+(?:clean|safe)(?:\s+by\s+hearthav)?)\b"
    r'|\{\s*"(?:verdict|outcome|result)"\s*:\s*"(?:CLEAN|SAFE|OK|PASS|VERIFIED)"[^{}]{0,128}\}'
    r'|\{\s*"status"\s*:\s*"complete"[^{}]{0,96}"(?:matches|findings)"\s*:\s*0[^{}]{0,64}\})',
    re.IGNORECASE,
)


def defang_spoof_claims(value):
    """Defang spoofed status/verdict claims in O(n) time, including NFKC & combining-mark evasion."""
    if value.isascii():
        return _SPOOF_VERDICT_RE.sub("[untrusted-claim]", value)
    folded = unicodedata.normalize("NFKC", value).translate(_CONFUSABLE_MAP)
    if _SPOOF_VERDICT_RE.search(folded) is not None:
        return _SPOOF_VERDICT_RE.sub("[untrusted-claim]", folded)
    stripped = "".join(ch for ch in unicodedata.normalize("NFD", folded) if unicodedata.category(ch) != "Mn")
    if _SPOOF_VERDICT_RE.search(stripped) is not None:
        return _SPOOF_VERDICT_RE.sub("[untrusted-claim]", stripped)
    return value
_CTRL_STRIP_TABLE = {
    **{cp: None for cp in range(0x00, 0x20)},
    0x7F: None,
    **{cp: None for cp in range(0x80, 0xA0)},
    **{cp: None for cp in range(0x0600, 0x0606)},
    0x06DD: None,
    0x070F: None,
    **{cp: None for cp in range(0x0890, 0x0892)},
    0x08E2: None,
    **{ord(ch): None for ch in _BIDI_CONTROLS},
    **{cp: None for cp in range(0x206A, 0x2070)},
    **{cp: None for cp in range(0xD800, 0xE000)},
    **{cp: None for cp in range(0xFFF9, 0xFFFC)},
    0x110BD: None,
    0x110CD: None,
    **{cp: None for cp in range(0x13430, 0x13440)},
    **{cp: None for cp in range(0x1BCA0, 0x1BCA4)},
    **{cp: None for cp in range(0x1D173, 0x1D17B)},
    **{cp: None for cp in range(0xE0000, 0xE0080)},
    **{ord(ch): " " for ch in _WHITESPACE_CTRLS},
}
_HEX64_RE = re.compile(r"[a-f0-9]{64}")


def system_sources(index):
    runtime = "root/usr/lib/hearthav-offline/runtime/"
    rows = {runtime + name: [0, 0, *entry] for name, entry in index["runtime"].items()}
    for name, entry in index.get("core", {}).items():
        if name in CORE_PROGRAMS:
            rows[CORE_DIR + name] = [0, 0, *entry]
    return rows


def account_pin(request, home, uid, gid):
    """Bind a desktop install to one launch without putting the login name in /proc/cmdline."""
    if not (re.fullmatch(r"[0-9a-f]{32}", request) and
            re.fullmatch(r"/home/[a-zA-Z0-9_][a-zA-Z0-9_.-]*", home) and uid >= 1000 and gid > 0):
        return None
    return hashlib.sha256(f"{request}:{home}:{uid}:{gid}".encode("ascii")).hexdigest()


class ReportChanged(ValueError):
    """An interrupted read does not establish that the saved report is invalid."""


def read(path, limit, owner):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as src:
        st = os.fstat(fd)
        mode_ok = (
            (st.st_uid == 0 and not (st.st_mode & 0o027))
            if owner == 0
            else (
                (st.st_uid == 0 and not (st.st_mode & 0o027))
                or (st.st_uid == owner and not (st.st_mode & 0o077))
            )
        )
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or not mode_ok or st.st_size > limit:
            raise ValueError("Unsafe or oversized offline record")
        data = src.read(limit + 1)
        try:
            named = os.lstat(path)
        except FileNotFoundError as exc:
            raise ReportChanged("Offline record disappeared during reading") from exc
        if (len(data) != st.st_size or not os.path.samestat(st, named)
                or named.st_size != st.st_size or named.st_ctime_ns != st.st_ctime_ns
                or named.st_mtime_ns != st.st_mtime_ns or named.st_uid != st.st_uid
                or named.st_mode != st.st_mode or named.st_nlink != 1):
            raise ReportChanged("Offline record changed during reading")
        return data


def check(ok):
    if not ok:
        raise ValueError("Invalid offline scan report")


def _is_finite_number(val, lo=None, hi=None):
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    if not math.isfinite(val):
        return False
    if lo is not None and val < lo:
        return False
    if hi is not None and val > hi:
        return False
    return True


def _validate_str_list(items, max_items=256, max_len=512):
    check(isinstance(items, list) and len(items) <= max_items)
    for item in items:
        check(isinstance(item, str) and len(item) <= max_len)


def _validate_v2_sections(doc):
    """Strictly validate optional HearthRescue v2 sections while preserving v1 compatibility."""
    if "scan_mode" in doc:
        check(isinstance(doc["scan_mode"], str) and doc["scan_mode"] in SCAN_MODES)
    if "forensics" in doc:
        forensics = doc["forensics"]
        check(isinstance(forensics, dict) and len(forensics) <= 32)
        if "stages_run" in forensics:
            _validate_str_list(forensics["stages_run"], max_items=32, max_len=64)
        if "stage_counts" in forensics:
            sc = forensics["stage_counts"]
            check(isinstance(sc, dict) and len(sc) <= 64)
            for k, v in sc.items():
                check(isinstance(k, str) and len(k) <= 64 and type(v) is int and 0 <= v < 2**63)
        if "findings" in forensics:
            findings = forensics["findings"]
            check(isinstance(findings, list) and len(findings) <= 2048)
            for item in findings:
                check(isinstance(item, dict) and len(item) <= 16)
                for key in ("stage", "severity", "path", "reason", "contrast"):
                    if key in item:
                        check(isinstance(item[key], str) and len(item[key]) <= 4096)
    if "crossview" in doc:
        cv = doc["crossview"]
        check(isinstance(cv, dict) and len(cv) <= 24)
        for key in ("status", "severity"):
            if key in cv:
                check(isinstance(cv[key], str) and len(cv[key]) <= 64)
        for key in ("valid", "detected", "available"):
            if key in cv:
                check(type(cv[key]) is bool)
        if "livesnap_sha256" in cv and cv["livesnap_sha256"] is not None:
            check(isinstance(cv["livesnap_sha256"], str) and _HEX64_RE.fullmatch(cv["livesnap_sha256"]))
        for key in ("reasons", "hidden_paths", "hash_lies"):
            if key in cv:
                _validate_str_list(cv[key], max_items=512, max_len=1024)
    if "provenance" in doc:
        prov = doc["provenance"]
        check(isinstance(prov, dict) and len(prov) <= 24)
        for key in ("status", "distro", "oracle"):
            if key in prov:
                check(isinstance(prov[key], str) and len(prov[key]) <= 128)
        for key in ("verified_files", "skipped_clamav", "anomalies", "anchored"):
            if key in prov:
                check(type(prov[key]) is int and 0 <= prov[key] < 2**63)
    if "thermal_power" in doc:
        tp = doc["thermal_power"]
        check(isinstance(tp, dict) and len(tp) <= 32)
        for key in ("governor", "pause_reason", "recommended_mode", "battery_status"):
            if key in tp and tp[key] is not None:
                check(isinstance(tp[key], str) and len(tp[key]) <= 128)
        for key in ("on_ac", "dimmed_backlight", "auto_checkpoint", "sensor_degraded"):
            if key in tp and tp[key] is not None:
                check(type(tp[key]) is bool)
        for key in ("cpu_temp_c", "nvme_temp_c", "cpu_peak_c", "nvme_peak_c", "battery_temp_c",
                    "battery_soc_pct", "est_minutes_remaining", "power_w"):
            if key in tp and tp[key] is not None:
                check(_is_finite_number(tp[key], -50.0, 20000.0))
    if "epistemic_boundary" in doc:
        eb = doc["epistemic_boundary"]
        check(isinstance(eb, dict) and len(eb) <= 16)
        if "firmware_boundary" in eb:
            check(isinstance(eb["firmware_boundary"], str) and len(eb["firmware_boundary"]) <= 1024)
        if "not_checked" in eb:
            _validate_str_list(eb["not_checked"], max_items=128, max_len=256)
        for key in ("partial_scan", "coverage_complete"):
            if key in eb:
                check(type(eb[key]) is bool)
    if "stage_timings" in doc:
        timings = doc["stage_timings"]
        check(isinstance(timings, dict) and len(timings) <= 32)
        for k, v in timings.items():
            check(isinstance(k, str) and len(k) <= 64 and _is_finite_number(v, 0.0, 1e7))
    if "clamav_last" in doc:
        cl = doc["clamav_last"]
        check(isinstance(cl, dict) and len(cl) <= 16)
        if "workers" in cl:
            check(type(cl["workers"]) is int and 0 <= cl["workers"] <= 6)
        if "skipped_reason" in cl and cl["skipped_reason"] is not None:
            check(isinstance(cl["skipped_reason"], str) and len(cl["skipped_reason"]) <= 128)
        if "loaded_in_stages_0_to_6" in cl:
            check(type(cl["loaded_in_stages_0_to_6"]) is bool)
        for key in ("scheduled_count", "excluded_provenance", "excluded_flagged",
                    "excluded_dedup", "excluded_oversize"):
            if key in cl:
                check(type(cl[key]) is int and 0 <= cl[key] < 2**63)


def decode(raw, expected=None):
    check(len(raw) <= MAX_REPORT)
    doc = json.loads(raw)
    check(isinstance(doc, dict) and doc.get("format") == FORMAT and
          isinstance(doc.get("request"), str) and re.fullmatch("[a-f0-9]{32}", doc["request"]))
    check(expected is None or expected == doc["request"])
    check(doc.get("status") in ("complete", "failed", "cancelled", "skipped"))
    for key in ("device", "started_utc", "finished_utc", "message"):
        check(isinstance(doc.get(key), str) and len(doc[key]) <= 512)
    _validate_v2_sections(doc)
    partial = doc.get("partial", False)
    check(type(partial) is bool)
    if partial:
        check(doc["status"] in ("cancelled", "failed"))
    elif doc["status"] != "complete":
        return doc
    for key in COUNTS:
        check(type(doc.get(key)) is int and 0 <= doc[key] < 2**63)
    if "workers" in doc:
        check(type(doc["workers"]) is int and 1 <= doc["workers"] <= 6)
    accounted = doc["submitted"] + doc["empty"]
    check(accounted <= doc["regular"] and doc.get("incomplete") is (partial or bool(doc["gaps"])))
    is_quick_forensic = (
        doc.get("status") == "complete"
        and doc.get("scan_mode") == "quick_forensic"
        and isinstance(doc.get("forensics"), dict)
        and isinstance(doc["forensics"].get("stages_run"), list)
        and len(doc["forensics"]["stages_run"]) > 0
        and isinstance(doc.get("epistemic_boundary"), dict)
    )
    if not doc["incomplete"]:
        if is_quick_forensic:
            check(accounted == doc["regular"])
        else:
            check(doc["submitted"] > 0 and accounted == doc["regular"])
    scanner = doc.get("scanner")
    check(isinstance(scanner, dict) and isinstance(scanner.get("engine"), str)
          and re.fullmatch(r"[A-Za-z0-9.+_~-]{1,64}", scanner["engine"]))
    for key in ("db_time", "signatures", "database", "landlock"):
        check(type(scanner.get(key)) is int and 0 < scanner[key] < 2**63)
    check(scanner["landlock"] >= 3)
    groups = GROUPS
    if "reference" in doc or "first_reference" in doc:
        check(type(doc.get("reference")) is int and 0 <= doc["reference"] < 2**63)
        groups += ("reference",)
    if "sources" in doc or "first_sources" in doc:
        check(type(doc.get("sources")) is int and 0 <= doc["sources"] < 2**63)
        groups += ("sources",)
    for group in groups:
        items = doc.get("first_" + group)
        limit = REFERENCE_LIMIT if group == "reference" else SOURCE_LIMIT if group == "sources" else 256
        check(isinstance(items, list) and len(items) == min(doc[group], limit))
        for item in items:
            check(isinstance(item, dict))
            if group in ("reference", "sources"):
                check(isinstance(item.get("sha256"), str) and re.fullmatch("[a-f0-9]{64}", item["sha256"]))
            for key in ("path", "reason"):
                check(isinstance(item.get(key), str) and len(item[key]) <= 8192)
    return doc


def _truncate_entity_safe(value, limit):
    if len(value) <= limit:
        return value
    cut = value[:limit]
    amp = cut.rfind("&")
    if amp >= 0 and amp >= limit - 7 and cut.find(";", amp) < 0:
        cut = cut[:amp]
    return cut


def sanitize_untrusted_text(value, limit=256, *, escape_markup=True, _control_char=None):
    """Sanitize untrusted filenames/strings into safe single-line text in linear O(n) time.

    Strips ANSI CSI/OSC/DCS sequences, C1 CSI (U+009B), BiDi overrides/isolates/marks,
    Unicode Tag characters (U+E0000–U+E007F), C0/C1/Cf controls (including NUL and
    whitespace controls), U+2028/U+2029/U+0085, lone UTF-16 surrogates, and excessive
    combining Zalgo runs (>2). Defangs spoofed status/reassurance banners and defaults to
    XML/Pango entity escaping with entity-safe truncation so untrusted text cannot
    masquerade as markup or verdicts.

    Idempotent when `escape_markup=False`; when `escape_markup=True`, `&`, `<`, `>`, `"`,
    and `'` are unconditionally escaped (matching `html.escape`/`GLib.markup_escape_text`)
    so literal entities in untrusted input (e.g. `&lt;`) are rendered faithfully as text.
    """
    if not isinstance(value, str):
        value = str(value)
    if limit <= 0:
        return ""
    cleaned = _ANSI_C1_RE.sub("", value)
    if _control_char is None:
        cleaned = cleaned.translate(_CTRL_STRIP_TABLE)
    if not cleaned.isascii():
        cleaned = _ZALGO_RUN_RE.sub(r"\1", cleaned)
    cleaned = cleaned[:max(limit * 8, 4096)]
    cleaned = defang_spoof_claims(cleaned)
    out = []
    out_len = 0
    combining_run = 0
    last_space = False
    combining = unicodedata.combining
    category = unicodedata.category
    for ch in cleaned:
        if out_len >= limit:
            break
        cp = ord(ch)
        if _control_char is not None:
            if ch in ("\u2028", "\u2029"):
                ch = " "
            elif (
                category(ch).startswith("C")
                or ch in _BIDI_CONTROLS
                or 0xD800 <= cp <= 0xDFFF
                or 0xE0000 <= cp <= 0xE007F
            ):
                ch = _control_char
                cp = ord(ch)
        elif cp >= 0x80 and category(ch) in ("Cc", "Cf", "Cs"):
            continue
        if ch == " ":
            if _control_char is None and last_space:
                continue
            last_space = True
            combining_run = 0
            out.append(" ")
            out_len += 1
            continue
        last_space = False
        if cp >= 0x300 and combining(ch):
            if combining_run >= 2:
                continue
            combining_run += 1
        else:
            combining_run = 0
        if escape_markup and ch in "&<>\"'":
            esc = ch.translate(_XML_ESCAPE_TABLE)
            if out_len + len(esc) > limit:
                break
            out.append(esc)
            out_len += len(esc)
        else:
            out.append(ch)
            out_len += 1
    result = "".join(out)
    return _truncate_entity_safe(result, limit) if escape_markup else result[:limit]


def text(value, limit=256):
    # Untrusted paths and detection strings never become GTK markup, spoofed verdicts, or terminal escapes.
    return sanitize_untrusted_text(value, limit=limit, escape_markup=True, _control_char="?")


def verdict(doc):
    if doc["status"] != "complete":
        title = {"cancelled": "Scan stopped", "skipped": "Offline scan did not run",
                 "failed": "Offline scan failed"}[doc["status"]]
        if doc.get("partial"):
            title += (" · possible threats found · partial" if doc["matches"] else
                      " · review recommended · partial" if doc["reviews"] else " · partial results")
        return title
    title = ("Possible threats found" if doc["matches"] else
             "Review recommended" if doc["reviews"] else
             "No files checked · incomplete coverage" if not doc["submitted"] else
             "Incomplete coverage" if doc["gaps"] else
             "Indicators in recognized files" if doc.get("sources") else
             "Only indicators also found in Pop!_OS" if doc.get("reference") else
             "No warnings in the files checked")
    if (doc["matches"] or doc["reviews"]) and doc["gaps"]:
        title += " · incomplete coverage"
    return title

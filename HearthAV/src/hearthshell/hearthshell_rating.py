# SPDX-License-Identifier: GPL-2.0-only
"""HearthShell v2 5-Axis Non-Compensatory Holistic Rating & Trust Fusion Engine.

Evaluates five orthogonal dimensions — Command Intent (I0-I4), Provider
Certification (P0-P5/Local), Payload/Binary Analysis (B0-B4), Deception/TOCTOU
Integrity (D0-D4), and Inspection Coverage (HIGH/PARTIAL/LIMITED) — enforcing
strict non-compensatory dominance rules so high provenance never masks
destructive intent, malware hits, canary theft, or incomplete checks.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

INTENT_LABELS = {
    0: ("I0", "Read-only", "safe"),
    1: ("I1", "Local workspace change", "info"),
    2: ("I2", "System / package / admin change", "caution"),
    3: ("I3", "Sensitive / destructive / elevated", "danger"),
    4: ("I4", "Critical blast radius / persistence / exfil", "danger"),
}

PROVENANCE_LABELS = {
    "P0": ("P0", "Hostile / disqualified source", "danger"),
    "P1": ("P1", "Unverified origin", "caution"),
    "P2": ("P2", "Official origin (TLS)", "info"),
    "P3": ("P3", "Publisher-signed (key verified)", "safe"),
    "P4": ("P4", "Sigstore / registry attested", "safe"),
    "P5": ("P5", "SLSA / distro verified", "safe"),
    "LOCAL_VERIFIED": ("LOCAL", "Verified OS package", "safe"),
    "LOCAL_UNOWNED": ("LOCAL", "Unowned local file", "caution"),
    "LOCAL_HIJACKED": ("HIJACK", "PATH/alias hijack detected", "danger"),
    "N/A": ("LOCAL", "Built-in / local only", "info"),
}

PAYLOAD_LABELS = {
    -1: ("N/A", "No external payload", "info"),
    0: ("B0", "Clean & expected capabilities", "safe"),
    1: ("B1", "Expected installer/network capabilities", "info"),
    2: ("B2", "Hardening / advisory notes", "caution"),
    3: ("B3", "Suspicious / packed / obfuscated", "danger"),
    4: ("B4", "Confirmed threat / canary theft", "danger"),
}

INTEGRITY_LABELS = {
    0: ("D0", "Clean & hash-pinned", "safe"),
    1: ("D1", "Clean (minor encoding)", "info"),
    2: ("D2", "Unpinned remote fetch (TOCTOU risk)", "caution"),
    3: ("D3", "Obfuscated / opaque execution", "danger"),
    4: ("D4", "Spoofed / pastejacking / cloaked", "danger"),
}

COVERAGE_LABELS = {
    "HIGH": ("HIGH", "Full coverage", "safe"),
    "PARTIAL": ("PARTIAL", "Static / partial coverage", "info"),
    "LIMITED": ("LIMITED", "Incomplete coverage", "caution"),
}

_TIER_META = {
    0: ("T0", "SAFE", "A"),
    1: ("T1", "INFO", "A-"),
    2: ("T2", "CAUTION", "B"),
    3: ("T3", "DANGEROUS", "D"),
    4: ("T4", "CRITICAL", "F"),
}

_CERT_CRITICAL_STATUSES = frozenset({
    "self_signed",
    "expired",
    "not_yet_valid",
    "hostname_mismatch",
    "untrusted_ca",
    "https_to_http_downgrade",
    "plaintext_http",
    "cloaking_detected",
})
_CERT_DANGER_STATUSES = frozenset({
    "weak_key",
    "weak_signature",
    "cross_org_redirect",
})


@dataclass
class RatingInputs:
    base_tier_num: int = 0            # Pillar C/D tier 0..4
    intent_level: int = 0             # 0..4
    provenance_tier: str = "N/A"      # P0..P5, LOCAL_VERIFIED, LOCAL_UNOWNED, LOCAL_HIJACKED, N/A
    payload_level: int = -1           # -1 (N/A) or 0..4
    integrity_level: int = 0          # 0..4
    coverage: str = "HIGH"            # HIGH, PARTIAL, LIMITED
    has_remote_exec: bool = False
    is_hash_pinned: bool = False
    cert_status: str = ""             # valid, self_signed, expired, hostname_mismatch, weak_key, ...
    cert_grade: str = ""              # A, A-, B, C, D, F
    tls_weakened: bool = False
    cross_org_redirect: bool = False
    downgrade_detected: bool = False
    reasons: list[str] = field(default_factory=list)


def compute_holistic_rating(inp: RatingInputs) -> dict[str, Any]:
    """Compute a non-compensatory composite verdict, trust grade, and 5-axis scorecard."""
    intent = max(0, min(4, int(inp.intent_level)))
    prov = inp.provenance_tier if inp.provenance_tier in PROVENANCE_LABELS else "N/A"
    payload = max(-1, min(4, int(inp.payload_level)))
    integrity = max(0, min(4, int(inp.integrity_level)))
    cov = inp.coverage if inp.coverage in COVERAGE_LABELS else "LIMITED"
    reasons = [r for r in inp.reasons if r]

    # Start from Pillar C/D baseline
    tier_num = max(0, min(4, int(inp.base_tier_num)))

    # ---- Special Calibration: Verified & Hash-Pinned Certified Installer ----
    # If the ONLY reason base_tier_num was T4 was an uninspected `curl | sh` remote pipe,
    # AND we have now cryptographically verified the provider (P3-P5 or P2),
    # deeply inspected the downloaded script/binary (B0 or B1), AND hash-pinned it (D0/D1),
    # calibrate from unverified-RCE panic down to T2 CAUTION (system/installer review).
    if (
        inp.has_remote_exec
        and inp.is_hash_pinned
        and prov in ("P2", "P3", "P4", "P5")
        and payload in (0, 1)
        and integrity <= 1
        and intent <= 2
        and cov in ("HIGH", "PARTIAL")
    ):
        tier_num = 2
        reasons.append(
            f"Remote installer verified at {prov}, inspected cleanly ({PAYLOAD_LABELS[payload][0]}), "
            "and hash-pinned against TOCTOU; still modifies system/user files (review before running)."
        )

    # ---- Strict Non-Compensatory Dominance Rules (Provenance NEVER overrides threats!) ----
    cert_status = str(inp.cert_status or "").strip().lower()
    if inp.downgrade_detected or cert_status == "https_to_http_downgrade":
        tier_num = 4
        reasons.append("HTTPS redirected to unencrypted plaintext HTTP (TLS downgrade attack / MITM risk).")
    elif cert_status in _CERT_CRITICAL_STATUSES:
        tier_num = 4
        reasons.append(f"TLS certificate verification failed ({cert_status}); transport origin cannot be trusted.")
    elif inp.cross_org_redirect or cert_status == "cross_org_redirect":
        tier_num = max(tier_num, 3)
        reasons.append("Redirected across distinct TLS certificate organizations; verify the final publisher.")
    elif cert_status in _CERT_DANGER_STATUSES:
        tier_num = max(tier_num, 3)
        reasons.append(f"TLS certificate uses weak cryptography ({cert_status}).")
    if inp.tls_weakened:
        tier_num = max(tier_num, 2)
        reasons.append("Command weakens or disables TLS certificate verification or forces a deprecated protocol.")

    if prov == "P0":
        tier_num = 4
        reasons.append("Source is hostile, typosquatted, plaintext HTTP, or exhibited server-side cloaking (P0).")
    if prov == "LOCAL_HIJACKED":
        tier_num = 4
        reasons.append("Local PATH or alias shadowing hijack detected for a core system command.")
    if payload == 4:
        tier_num = 4
        reasons.append("Isolated binary/payload inspection detected confirmed threat or canary credential theft (B4).")
    if integrity == 4:
        tier_num = 4
        reasons.append("Visual spoofing, pastejacking, or server cloaking detected (D4).")
    if intent == 4:
        tier_num = max(tier_num, 4)

    if payload == 3:
        tier_num = max(tier_num, 3)
        reasons.append("Downloaded or local binary exhibits suspicious, packed, or high-risk capabilities (B3).")
    if integrity == 3:
        tier_num = max(tier_num, 3)
        reasons.append("Obfuscated or opaque dynamic execution detected (D3).")
    if intent == 3:
        tier_num = max(tier_num, 3)
    if inp.has_remote_exec and prov == "P1" and not inp.is_hash_pinned:
        tier_num = max(tier_num, 3)
        reasons.append("Executes code from an unverified origin (P1) without hash-pinning.")

    if payload == 2 or integrity == 2 or intent == 2:
        tier_num = max(tier_num, 2)
    elif intent == 1 or prov == "LOCAL_UNOWNED":
        tier_num = max(tier_num, 1)

    # ---- Fail-Closed Coverage Gate ----
    # Limited coverage can NEVER produce a green T0 verdict.
    tier_label, verdict, grade = _TIER_META[tier_num]
    if cov == "LIMITED" and tier_num < 2:
        tier_label = "unknown"
        verdict = "INCOMPLETE"
        grade = "C?"
        reasons.append("Inspection coverage was limited; do not treat this command as verified clean.")
    elif tier_num == 2:
        if prov in ("P4", "P5") and payload in (0, 1) and integrity <= 1:
            grade = "B+"
        elif prov in ("P2", "P3") and payload in (0, 1):
            grade = "B"
        else:
            grade = "C"
    elif tier_num == 1 and prov in ("P4", "P5", "LOCAL_VERIFIED") and payload in (-1, 0):
        grade = "A-"

    il_code, il_desc, il_role = INTENT_LABELS[intent]
    pr_code, pr_desc, pr_role = PROVENANCE_LABELS[prov]
    pl_code, pl_desc, pl_role = PAYLOAD_LABELS[payload]
    ig_code, ig_desc, ig_role = INTEGRITY_LABELS[integrity]
    cv_code, cv_desc, cv_role = COVERAGE_LABELS[cov]

    pills = [
        {"axis": "Intent", "code": il_code, "label": il_desc, "role": il_role},
        {"axis": "Source", "code": pr_code, "label": pr_desc, "role": pr_role},
        {"axis": "Payload", "code": pl_code, "label": pl_desc, "role": pl_role},
        {"axis": "Integrity", "code": ig_code, "label": ig_desc, "role": ig_role},
        {"axis": "Coverage", "code": cv_code, "label": cv_desc, "role": cv_role},
    ]

    axes: dict[str, Any] = {
        "intent": {"level": intent, "code": il_code, "label": il_desc},
        "provenance": {"tier": prov, "code": pr_code, "label": pr_desc},
        "payload": {"level": payload, "code": pl_code, "label": pl_desc},
        "integrity": {"level": integrity, "code": ig_code, "label": ig_desc},
        "coverage": {"level": cov, "code": cv_code, "label": cv_desc},
    }
    if cert_status:
        axes["certificate"] = {
            "status": cert_status,
            "grade": str(inp.cert_grade or ("A" if cert_status == "valid" else "F")),
        }

    return {
        "schema_version": "hearthshell.rating.v2",
        "tier": tier_label,
        "tier_num": tier_num,
        "verdict": verdict,
        "grade": grade,
        "non_compensatory": True,
        "axes": axes,
        "pills": pills,
        "reasons": reasons[:8],
    }

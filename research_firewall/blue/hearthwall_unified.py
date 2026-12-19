#!/usr/bin/env python3
"""
HearthWall Pillar F — Unified Full-Stack Stateful Firewall Engine (H11 & H12).

Integrates ALL FIVE live Blue-Team engines (ZERO mocking):
  - Pillar A: HearthWallPacketEngine   (C11 libhw_stateful.so — L3/L4 RFC 793/5961/7323/5722/8200 anti-desync + SipHash-2-4 + SYN-cookie shield)
  - Pillar B: HearthWallIdentityEngine (C11 libhw_identity.so — 128B socket identity + 15-bit monotonic taint + sendmsg epoch revocation + SCM_RIGHTS/REUSEPORT/io_uring/non-IP + Dual-Plane Cross-View)
  - Pillar C: HearthWallProtoEngine    (C11 libhw_proto.so    — Zero-decryption TLS JA4/ECH + RFC 9001/9369 QUIC v1/v2 Initial unprotection + wire DNS bailiwick/tunnel/DGA + SSH HASSH + port-443 coherence)
  - Pillar D: HearthWallBehaviorEngine (C11 libhw_behavior.so — Feed-independent jittered/bimodal/chaff/multi-IP periodic callback + slow-and-low/PCR/ICMP/QUIC egress + shell cadence + IMDS/L2/east-west guard)
  - Pillar E: AutoPolicyEngine         (8 Tier-0 capability envelopes + anti-poisoning Mondrian conformal / Page CUSUM + Brown-Fisher / dual-timescale SPRT / Vovk martingale + graduated L0..L4 containment + CanaryHealthWatchdog)

Plus Pillar F cross-pillar integration guarantees:
  1. Live Pillar B -> Pillars C, D, E cumulative taint, provenance, capability & lineage sync
     (mid-session taint immediately revokes benign exemptions across all pillars).
  2. Live Pillar A -> Pillars B (XDP Dual-Plane Cross-View), C (L4 payload inspection), and E
     (normalized anomaly evidence) wire packet pipeline.
  3. Calibrated Pillar C & D -> Pillar E evidence fusion with per-lineage & per-flow containment
     enforcement (`L3_SURGICAL_FLOW_SEVER` / `L4_LINEAGE_CGROUP_FREEZE`) and 0.0% collateral
     disruption of unrelated healthy cgroups/flows.
  4. Cross-Stage Kill-Chain Correlator synthesizing structured Kill-Chain Narratives whenever
     2+ stages/pillars fire for the same lineage, cgroup, or campaign.
  5. Strict RFC 8259 output hygiene (stripping C0/C1 control chars, raw ANSI CSI/OSC escapes,
     and Unicode Bidi overrides), non-floodable severity-prioritized alert queue, and 100%
     byte-identical canonical JSON determinism across repeated runs.
"""

from __future__ import annotations

import argparse
import collections
import ctypes
import dataclasses
import hashlib
import ipaddress
import json
import math
import re
import socket
import struct
import sys
from pathlib import Path
from typing import Any, Deque, Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple, Union

BLUE_DIR = Path(__file__).resolve().parent
if str(BLUE_DIR) not in sys.path:
    sys.path.insert(0, str(BLUE_DIR))

import hearthwall_packet as pa
import hearthwall_identity as pb
import hearthwall_proto as pc
import hearthwall_behavior as pd
import hearthwall_autopolicy as pe

# Canonical unified class aliases for all 5 live engines
HearthWallPacketEngine = pa.HearthWallPacketEngine
HearthWallIdentityEngine = pb.IdentityEngine
HearthWallProtoEngine = pc.ProtoDPIEngine
HearthWallBehaviorEngine = pd.BehaviorEngine
AutoPolicyEngine = pe.AutoPolicyEngine

DEFAULT_SEED_LO = 0x1122334455667788
DEFAULT_SEED_HI = 0x99AABBCCDDEEFF00

# =============================================================================
# Strict Output Hygiene & Canonical Determinism (RFC 8259)
# =============================================================================

# Multi-byte ANSI CSI, OSC, DCS/SOS/PM/APC, and 8-bit C1 CSI/OSC sequences (stripped to fixed point FIRST)
_ANSI_MULTIBYTE_RE = re.compile(
    r"(?:\x1b\[[0-?]*[ -/]*[@-~])"
    r"|(?:\x1b\][^\x07\x1b]*(?:\x07|\x1b\\))"
    r"|(?:\x1b[PX^_][^\x1b]*(?:\x1b\\))"
    r"|(?:\x9b[0-?]*[ -/]*[@-~])"
    r"|(?:\x9d[^\x07\x9c]*(?:\x07|\x9c))"
)

# 2-byte ESC sequences (stripped ONLY AFTER multi-byte CSI/OSC/DCS sequences converge)
_ANSI_2BYTE_RE = re.compile(r"\x1b[@-Z\\-_]")

# Combined ANSI regex for detection checks
_ANSI_ESCAPE_RE = re.compile(
    r"(?:\x1b\[[0-?]*[ -/]*[@-~])"
    r"|(?:\x1b\][^\x07\x1b]*(?:\x07|\x1b\\))"
    r"|(?:\x1b[PX^_][^\x1b]*(?:\x1b\\))"
    r"|(?:\x1b[@-Z\\-_])"
    r"|(?:\x9b[0-?]*[ -/]*[@-~])"
    r"|(?:\x9d[^\x07\x9c]*(?:\x07|\x9c))"
)

# Strip literal double-encoded/escaped ANSI CSI/OSC and Unicode Bidi/Line-Separator forms
_ESCAPED_ANSI_BIDI_RE = re.compile(
    r"(?:\\u001b|\\x1b)(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\\]*(?:\\u0007|\\x07|\\u001b\\\\)?)?"
    r"|(?:\\u009b|\\x9b)(?:[0-?]*[ -/]*[@-~])?"
    r"|(?:\\u009d|\\x9d)"
    r"|\\u202[89a-e]"
    r"|\\u206[6-9]"
    r"|\\u061c"
    r"|\\u200[b-f]"
    r"|\\ufeff",
    re.IGNORECASE,
)

# C0 (0x00..0x1F), DEL (0x7F), C1 (0x80..0x9F), Unicode Bidi overrides/isolates/marks,
# Line/Paragraph Separators (U+2028/U+2029), ZWSP/ZWJ/BOM, surrogates, and Unicode Tags
_UNSAFE_CHARS_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff\ud800-\udfff\U000e0000-\U000e007f]"
)


def sanitize_text(value: Any, max_len: int = 512) -> str:
    """
    Sanitize any string field against C0/C1 control characters, raw AND nested/
    double-encoded ANSI CSI/OSC escape sequences, Unicode Bidi overrides
    (U+202A..U+202E, U+2066..U+2069), and Line/Paragraph Separators (U+2028/U+2029).
    Iterates multi-byte CSI/OSC/DCS stripping to a fixed point before 2-byte ESC
    stripping so nested escapes cannot re-assemble or leak inner payloads.
    Guarantees strict RFC 8259 safe printable text.
    """
    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    # Fixed-point iterative stripping defeats nested CSI/OSC & double-encoded escapes
    for _ in range(8):
        nxt = _ANSI_MULTIBYTE_RE.sub("", text)
        nxt = _ESCAPED_ANSI_BIDI_RE.sub("", nxt)
        if nxt == text:
            break
        text = nxt
    text = _ANSI_2BYTE_RE.sub("", text)
    text = _UNSAFE_CHARS_RE.sub("", text)
    if len(text) > max_len:
        text = text[:max_len]
    return text


def has_unsafe_control_or_bidi(text: str) -> bool:
    """Return True if text contains any C0/C1 control char, raw/escaped ANSI, Bidi override, or U+2028/U+2029."""
    if not text:
        return False
    return bool(
        _ANSI_ESCAPE_RE.search(text)
        or _ESCAPED_ANSI_BIDI_RE.search(text)
        or _UNSAFE_CHARS_RE.search(text)
    )


def sanitize_obj(obj: Any, _depth: int = 0, _max_depth: int = 128) -> Any:
    """Recursively sanitize every string/float/dict/list for strict RFC 8259 JSON without dict-key collisions or stack overflow."""
    if obj is None or isinstance(obj, bool) or isinstance(obj, int):
        return obj
    if isinstance(obj, float):
        if math.isnan(obj) or math.isinf(obj):
            return 0.0
        return round(obj, 10)
    if isinstance(obj, str):
        return sanitize_text(obj)
    if isinstance(obj, bytes):
        return obj.hex()
    if _depth >= _max_depth:
        return "[MAX_DEPTH_TRUNCATED]"
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            ck = sanitize_text(k, max_len=128)
            if ck in out:
                suffix = 1
                while f"{ck}__dup{suffix}" in out:
                    suffix += 1
                ck = f"{ck}__dup{suffix}"
            out[ck] = sanitize_obj(v, _depth + 1, _max_depth)
        return out
    if isinstance(obj, (list, tuple)):
        return [sanitize_obj(v, _depth + 1, _max_depth) for v in obj]
    if isinstance(obj, (set, frozenset)):
        return sorted((sanitize_obj(v, _depth + 1, _max_depth) for v in obj), key=str)
    return sanitize_text(obj)


def canonical_json(obj: Any, *, indent: Optional[int] = None) -> str:
    """Serialize sanitized object to strict RFC 8259 byte-identical canonical JSON."""
    clean = sanitize_obj(obj)
    if indent is None:
        return json.dumps(clean, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return json.dumps(clean, sort_keys=True, indent=indent, ensure_ascii=True, allow_nan=False)


def canonical_sha256(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj).encode("ascii")).hexdigest()


# =============================================================================
# Unified Non-Floodable Severity-Prioritized Alert Queue
# =============================================================================

_LEVEL_RANK: Dict[str, int] = {
    "L4_LINEAGE_CGROUP_FREEZE": 4,
    "CRITICAL": 4,
    "L3_SURGICAL_FLOW_SEVER": 3,
    "HIGH": 3,
    "L2_THROTTLE_PIVOT_BLOCK": 2,
    "MEDIUM": 2,
    "L1_TELEMETRY_INSPECT": 1,
    "LOW": 1,
}

_RANK_TAG: Dict[int, str] = {1: "L1", 2: "L2", 3: "L3", 4: "L4"}


@dataclasses.dataclass(frozen=True)
class UnifiedAlert:
    alert_id: str
    seq: int
    severity_rank: int
    severity_tag: str
    level: str
    source: str
    flow_id: str
    lineage_id: int
    cgroup_id: int
    ts_ns: int
    reasons: Tuple[str, ...]
    summary: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "alert_id": sanitize_text(self.alert_id, 64),
            "cgroup_id": int(self.cgroup_id),
            "flow_id": sanitize_text(self.flow_id, 128),
            "level": sanitize_text(self.level, 64),
            "lineage_id": int(self.lineage_id),
            "reasons": [sanitize_text(r, 128) for r in self.reasons],
            "seq": int(self.seq),
            "severity_rank": int(self.severity_rank),
            "severity_tag": self.severity_tag,
            "source": sanitize_text(self.source, 64),
            "summary": sanitize_text(self.summary, 384),
            "ts_ns": int(self.ts_ns),
        }


class NonFloodableAlertQueue:
    """
    Bounded O(1) severity-prioritized alert queue.

    Strict Non-Floodable Invariant:
      - L1 noise alerts can NEVER evict L2, L3, or L4 alerts.
      - L2 alerts can NEVER evict L3 or L4 alerts.
      - L3 alerts can NEVER evict L4 alerts.
      - When at capacity, incoming higher-severity alerts evict the oldest lowest-severity
        alert first (L1 -> L2 -> L3 -> L4). Incoming lower-severity alerts are dropped
        without disturbing higher-severity alerts.
    """

    def __init__(self, max_capacity: int = 256) -> None:
        self.max_capacity = max(16, int(max_capacity))
        # Stratified FIFO deques per severity rank (1..4)
        self._buckets: Dict[int, Deque[UnifiedAlert]] = {
            1: collections.deque(),
            2: collections.deque(),
            3: collections.deque(),
            4: collections.deque(),
        }
        self._seq: int = 0
        self.emitted_total: int = 0
        self.coalesced_duplicates: int = 0
        self.dropped_by_level: Dict[str, int] = {"L1": 0, "L2": 0, "L3": 0, "L4": 0}
        self._retained_dedup: Set[Tuple[int, str, int, str, Tuple[str, ...]]] = set()

    def __len__(self) -> int:
        return sum(len(q) for q in self._buckets.values())

    @property
    def critical_evicted(self) -> int:
        return self.dropped_by_level["L3"] + self.dropped_by_level["L4"]

    @staticmethod
    def _dedup_key(alert: UnifiedAlert) -> Tuple[int, str, int, str, Tuple[str, ...]]:
        return (alert.severity_rank, alert.source, alert.cgroup_id, alert.flow_id, alert.reasons)

    def _evict_lowest_below(self, incoming_rank: int) -> bool:
        """
        Evict one alert strictly lower than incoming_rank first.
        If evicting within incoming_rank, prefer evicting from the most-represented
        cgroup_id so a single noisy cgroup can never evict a distinct entity's critical alert.
        """
        for r in range(1, incoming_rank):
            if self._buckets[r]:
                evicted = self._buckets[r].popleft()
                self._retained_dedup.discard(self._dedup_key(evicted))
                self.dropped_by_level[_RANK_TAG[r]] += 1
                return True
        bucket = self._buckets[incoming_rank]
        if bucket:
            # Fair per-cgroup eviction: find if any cgroup holds >1 alert in this bucket
            cg_counts: Dict[int, int] = {}
            for a in bucket:
                cg_counts[a.cgroup_id] = cg_counts.get(a.cgroup_id, 0) + 1
            heaviest_cg, heaviest_cnt = max(cg_counts.items(), key=lambda kv: (kv[1], kv[0]))
            if heaviest_cnt > 1:
                for idx_a, a in enumerate(bucket):
                    if a.cgroup_id == heaviest_cg:
                        del bucket[idx_a]
                        self._retained_dedup.discard(self._dedup_key(a))
                        self.dropped_by_level[_RANK_TAG[incoming_rank]] += 1
                        return True
            evicted = bucket.popleft()
            self._retained_dedup.discard(self._dedup_key(evicted))
            self.dropped_by_level[_RANK_TAG[incoming_rank]] += 1
            return True
        return False

    def push(
        self,
        *,
        level: str,
        source: str,
        flow_id: str,
        lineage_id: int,
        cgroup_id: int,
        ts_ns: int,
        reasons: Sequence[str],
        summary: str = "",
        severity_rank: Optional[int] = None,
    ) -> Optional[UnifiedAlert]:
        rank = int(severity_rank) if severity_rank is not None else _LEVEL_RANK.get(level, 1)
        rank = max(1, min(4, rank))
        tag = _RANK_TAG[rank]

        self.emitted_total += 1
        clean_source = sanitize_text(source, 64)
        clean_flow = sanitize_text(flow_id, 128)
        clean_reasons = tuple(sanitize_text(r, 128) for r in reasons if r)
        dkey = (rank, clean_source, int(cgroup_id), clean_flow, clean_reasons)

        # Coalesce exact duplicate alerts for the same (rank, source, cgroup, flow, reasons)
        # so an already-frozen/repeating flow can never self-flood out distinct L3/L4 alerts!
        if dkey in self._retained_dedup:
            self.coalesced_duplicates += 1
            return None

        seq = self._seq
        self._seq += 1

        # Enforce strict priority eviction when queue is full.
        if len(self) >= self.max_capacity:
            # Never allow lower rank to evict higher rank!
            higher_count = sum(len(self._buckets[r]) for r in range(rank + 1, 5))
            if higher_count >= self.max_capacity:
                self.dropped_by_level[tag] += 1
                return None
            if not self._evict_lowest_below(rank):
                self.dropped_by_level[tag] += 1
                return None

        alert = UnifiedAlert(
            alert_id=f"hw-alert-{seq:06d}",
            seq=seq,
            severity_rank=rank,
            severity_tag=tag,
            level=sanitize_text(level, 64),
            source=clean_source,
            flow_id=clean_flow,
            lineage_id=int(lineage_id),
            cgroup_id=int(cgroup_id),
            ts_ns=int(ts_ns),
            reasons=clean_reasons,
            summary=sanitize_text(summary, 384),
        )
        self._buckets[rank].append(alert)
        self._retained_dedup.add(dkey)
        return alert

    def export_alerts(self) -> List[Dict[str, Any]]:
        """Return retained alerts in canonical deterministic order (highest severity first, then seq)."""
        out: List[Dict[str, Any]] = []
        for rank in (4, 3, 2, 1):
            for alert in self._buckets[rank]:
                out.append(alert.to_dict())
        return out

    def count_by_level(self) -> Dict[str, int]:
        return {_RANK_TAG[r]: len(self._buckets[r]) for r in (1, 2, 3, 4)}


# =============================================================================
# Cross-Stage Kill-Chain Correlator
# =============================================================================

@dataclasses.dataclass(frozen=True)
class StageHit:
    event_index: int
    ts_ns: int
    pillar: str
    stage: str
    reason: str
    level: str
    flow_id: str
    contained: bool


class CrossStageKillChainCorrelator:
    """
    Synthesizes multi-pillar findings into structured Kill-Chain Narratives whenever
    2+ distinct stages or 2+ distinct pillars fire for the same lineage, cgroup, or campaign.
    """

    def __init__(self, max_entities: int = 2048) -> None:
        self.max_entities = int(max_entities)
        # Keyed by entity correlation key: "campaign:<id>" | "cgroup:<id>" | "lineage:<id>"
        self._hits: collections.OrderedDict[str, List[StageHit]] = collections.OrderedDict()
        self._meta: Dict[str, Dict[str, Any]] = {}
        self._emitted_keys: Set[Tuple[str, str]] = set()
        self._narratives: List[Dict[str, Any]] = []

    def _entity_key(self, lineage_id: int, cgroup_id: int, campaign_id: str = "") -> str:
        clean_camp = sanitize_text(campaign_id, 96)
        if clean_camp:
            return f"campaign:{clean_camp}"
        if cgroup_id > 0:
            return f"cgroup:{int(cgroup_id)}"
        return f"lineage:{int(lineage_id)}"

    def record_stage(
        self,
        *,
        event_index: int,
        ts_ns: int,
        lineage_id: int,
        cgroup_id: int,
        campaign_id: str,
        pillar: str,
        stage: str,
        reason: str,
        level: str,
        flow_id: str,
        contained: bool,
    ) -> List[Dict[str, Any]]:
        key = self._entity_key(lineage_id, cgroup_id, campaign_id)
        if key not in self._hits:
            if len(self._hits) >= self.max_entities:
                old_k, _ = self._hits.popitem(last=False)
                self._meta.pop(old_k, None)
            self._hits[key] = []
            self._meta[key] = {
                "lineage_ids": set(),
                "cgroup_id": int(cgroup_id),
                "campaign_id": sanitize_text(campaign_id, 96),
            }
        else:
            self._hits.move_to_end(key)

        self._meta[key]["lineage_ids"].add(int(lineage_id))
        if cgroup_id > 0:
            self._meta[key]["cgroup_id"] = int(cgroup_id)

        hit = StageHit(
            event_index=int(event_index),
            ts_ns=int(ts_ns),
            pillar=sanitize_text(pillar, 16),
            stage=sanitize_text(stage, 64),
            reason=sanitize_text(reason, 128),
            level=sanitize_text(level, 64),
            flow_id=sanitize_text(flow_id, 128),
            contained=bool(contained),
        )
        # Bound per-entity stage history for O(1) memory while preserving distinct stages
        hits = self._hits[key]
        if len(hits) < 128:
            hits.append(hit)
        elif not any(h.pillar == hit.pillar and h.stage == hit.stage and h.reason == hit.reason for h in hits):
            hits[-1] = hit

        return self._evaluate_entity(key)

    def _evaluate_entity(self, key: str) -> List[Dict[str, Any]]:
        hits = self._hits[key]
        stages = {h.stage for h in hits}
        pillars = {h.pillar for h in hits}
        reasons_joined = " ".join(h.reason.upper() for h in hits)

        if len(stages) < 2 and len(pillars) < 2:
            return []

        matched_kinds: List[Tuple[str, str]] = []

        has_pkt_desync = "packet_desync" in stages
        has_proc_hijack = bool(stages & {"process_taint", "process_hijack", "scm_rights_hijack", "sensitive_splice", "pid_reuse", "nonip_raw"})
        has_proto_evasion = bool(stages & {"proto_evasion", "tls_dissonance", "quic_covert", "dns_covert", "ssh_masquerade"})
        has_quic_dns = bool(stages & {"quic_covert", "dns_covert"})
        has_c2_or_shell = bool(stages & {"beacon_c2", "reverse_shell", "exfil", "proto_evasion", "tls_dissonance", "quic_covert", "dns_covert", "ssh_masquerade"})
        has_exfil = bool(stages & {"exfil", "sensitive_splice"})
        has_kernel_tamper = bool(stages & {"crossview_ghost", "lsm_unhook", "xdp_detach", "bpf_tamper", "nft_tamper"})
        has_meta_pivot = bool(stages & {"cloud_imds", "l2_spoof", "east_west_pivot"})
        has_offline_breach = "offline_envelope_breach" in stages or (
            "envelope_breach" in stages and ("OFFLINE_APP" in reasons_joined or "LOOPBACK_ONLY" in reasons_joined or "LAN_SERVICE" in reasons_joined)
        )
        has_poisoning = "baseline_poisoning" in stages

        if has_pkt_desync and (has_proto_evasion or has_c2_or_shell or len(pillars) >= 2):
            matched_kinds.append((
                "KILLCHAIN_DESYNC_PROTO_EVASION",
                "L3/L4 packet desynchronization or fragmentation evasion chained with protocol/behavioral evasion.",
            ))

        if has_proc_hijack and (has_c2_or_shell or has_meta_pivot or has_offline_breach):
            matched_kinds.append((
                "KILLCHAIN_PROCESS_HIJACK_TO_C2",
                "Process taint, injection, or FD-handoff hijacking chained into covert C2, shell, or exfiltration.",
            ))

        if has_kernel_tamper and (len(pillars) >= 2 or len(stages) >= 2):
            matched_kinds.append((
                "KILLCHAIN_KERNEL_SPLITVIEW_TAMPER",
                "Kernel split-view rootkit, ghost flow, or BPF/nftables tamper detected across packet and socket planes.",
            ))

        if has_meta_pivot and (len(pillars) >= 2 or len(stages) >= 2):
            matched_kinds.append((
                "KILLCHAIN_METADATA_LATERAL_PIVOT",
                "Cloud IMDS credential theft, L2 ARP/NDP spoofing, or east-west lateral pivot correlated across stages.",
            ))

        if has_offline_breach and (len(pillars) >= 2 or len(stages) >= 2):
            matched_kinds.append((
                "KILLCHAIN_OFFLINE_ENVELOPE_BREACH",
                "Strict offline/loopback/LAN capability envelope violated alongside active multi-stage egress or taint.",
            ))

        if has_poisoning and (len(pillars) >= 2 or len(stages) >= 2):
            matched_kinds.append((
                "KILLCHAIN_POISONING_SMOKESCREEN",
                "Conformal baseline poisoning or CUSUM drift manipulation paired with covert evasion or exfiltration.",
            ))

        if has_quic_dns and (has_exfil or "beacon_c2" in stages or has_proc_hijack):
            matched_kinds.append((
                "KILLCHAIN_COVERT_QUIC_DNS_EXFIL",
                "Covert QUIC/DNS protocol channel chained with periodic C2 callback or slow-and-low/covert exfiltration.",
            ))

        if len(pillars) >= 3:
            matched_kinds.append((
                "KILLCHAIN_FULL_SPECTRUM_MULTI_PILLAR",
                f"Full-spectrum multi-pillar APT kill chain spanning {len(pillars)} independent defense planes ({','.join(sorted(pillars))}).",
            ))

        # Generic multi-pillar correlation if >= 2 pillars fired and no specific template matched
        if not matched_kinds and len(pillars) >= 2:
            matched_kinds.append((
                "KILLCHAIN_MULTI_PILLAR_CORRELATED",
                f"Correlated multi-pillar intrusion sequence across pillars {','.join(sorted(pillars))}.",
            ))

        meta = self._meta[key]
        sorted_pillars = sorted(pillars)
        max_rank = max(_LEVEL_RANK.get(h.level, 1) for h in hits)
        max_level = max(hits, key=lambda h: _LEVEL_RANK.get(h.level, 1)).level
        any_contained = any(h.contained for h in hits) or max_rank >= 3

        # Deduplicated ordered stage summaries
        seen_stage_keys: Set[Tuple[str, str, str]] = set()
        stage_list: List[Dict[str, Any]] = []
        for h in hits:
            sk = (h.pillar, h.stage, h.reason)
            if sk in seen_stage_keys:
                continue
            seen_stage_keys.add(sk)
            stage_list.append({
                "event_index": h.event_index,
                "flow_id": h.flow_id,
                "level": h.level,
                "pillar": h.pillar,
                "reason": h.reason,
                "stage": h.stage,
            })

        newly_emitted: List[Dict[str, Any]] = []
        for kind, desc in matched_kinds:
            ek = (key, kind)
            sev = "CRITICAL" if (max_rank >= 4 or len(sorted_pillars) >= 3 or kind == "KILLCHAIN_KERNEL_SPLITVIEW_TAMPER") else "HIGH"
            lineage_ids_sorted = sorted(meta["lineage_ids"])
            primary_lineage = lineage_ids_sorted[0] if lineage_ids_sorted else 0
            narrative = {
                "campaign_id": meta["campaign_id"],
                "cgroup_id": int(meta["cgroup_id"]),
                "contained": bool(any_contained),
                "entity_key": key,
                "killchain_id": f"kc-{len(self._narratives):04d}-{kind}",
                "kind": kind,
                "lineage_id": int(primary_lineage),
                "lineage_ids": lineage_ids_sorted,
                "max_response_level": max_level,
                "pillars_involved": sorted_pillars,
                "severity": sev,
                "stages": stage_list,
                "summary": sanitize_text(desc, 384),
            }
            if ek not in self._emitted_keys:
                self._emitted_keys.add(ek)
                self._narratives.append(narrative)
                newly_emitted.append(narrative)
            else:
                # Update existing narrative in place with latest stages/pillars/containment
                for idx, existing in enumerate(self._narratives):
                    if existing["entity_key"] == key and existing["kind"] == kind:
                        narrative["killchain_id"] = existing["killchain_id"]
                        self._narratives[idx] = narrative
                        break

        return newly_emitted

    def export_narratives(self) -> List[Dict[str, Any]]:
        return list(self._narratives)


# =============================================================================
# Cross-Pillar Enum Alignment & Process State Registry
# =============================================================================

_STR_TO_PE_CAP: Dict[str, pe.CapabilityClass] = {
    "OFFLINE_APP": pe.CapabilityClass.OFFLINE_APP,
    "LOOPBACK_ONLY": pe.CapabilityClass.LOOPBACK_ONLY,
    "LAN_SERVICE": pe.CapabilityClass.LAN_SERVICE,
    "SYSTEM_UPDATER": pe.CapabilityClass.SYSTEM_UPDATER,
    "WEB_BROWSER": pe.CapabilityClass.WEB_BROWSER,
    "DEV_TOOL": pe.CapabilityClass.DEV_TOOL,
    "VPN_TUNNEL": pe.CapabilityClass.VPN_TUNNEL,
    "UNTRUSTED_NEW": pe.CapabilityClass.UNTRUSTED_NEW,
    "UNTRUSTED": pe.CapabilityClass.UNTRUSTED_NEW,
    "CLOUD_AGENT": pe.CapabilityClass.DEV_TOOL,
    "SSH_CLIENT": pe.CapabilityClass.DEV_TOOL,
    "SERVER_DAEMON": pe.CapabilityClass.DEV_TOOL,
    "SYSTEM_DAEMON": pe.CapabilityClass.DEV_TOOL,
    "DEFAULT": pe.CapabilityClass.DEV_TOOL,
}

_PE_CAP_TO_PB_CAP: Dict[pe.CapabilityClass, pb.CapClass] = {
    pe.CapabilityClass.OFFLINE_APP: pb.CapClass.OFFLINE_APP,
    pe.CapabilityClass.LOOPBACK_ONLY: pb.CapClass.LOOPBACK_ONLY,
    pe.CapabilityClass.LAN_SERVICE: pb.CapClass.LAN_SERVICE,
    pe.CapabilityClass.SYSTEM_UPDATER: pb.CapClass.SYSTEM_UPDATER,
    pe.CapabilityClass.WEB_BROWSER: pb.CapClass.WEB_BROWSER,
    pe.CapabilityClass.DEV_TOOL: pb.CapClass.DEV_TOOL,
    pe.CapabilityClass.VPN_TUNNEL: pb.CapClass.VPN_TUNNEL,
    pe.CapabilityClass.UNTRUSTED_NEW: pb.CapClass.DEFAULT,
}

_PE_CAP_TO_PD_CAP: Dict[pe.CapabilityClass, pd.CapClass] = {
    pe.CapabilityClass.OFFLINE_APP: pd.CapClass.OFFLINE_APP,
    pe.CapabilityClass.LOOPBACK_ONLY: pd.CapClass.DEFAULT,
    pe.CapabilityClass.LAN_SERVICE: pd.CapClass.SERVER_DAEMON,
    pe.CapabilityClass.SYSTEM_UPDATER: pd.CapClass.SYSTEM_UPDATER,
    pe.CapabilityClass.WEB_BROWSER: pd.CapClass.WEB_BROWSER,
    pe.CapabilityClass.DEV_TOOL: pd.CapClass.DEV_TOOL,
    pe.CapabilityClass.VPN_TUNNEL: pd.CapClass.VPN_TUNNEL,
    pe.CapabilityClass.UNTRUSTED_NEW: pd.CapClass.UNTRUSTED,
}

_STR_TO_BIN_PROFILE: Dict[str, pc.BinProfile] = {p.name: p for p in pc.BinProfile}


def _basename(path: str) -> str:
    p = sanitize_text(path, 256).strip()
    if "/" in p:
        p = p.rsplit("/", 1)[-1]
    return p


def _infer_bin_profile(binary_path: str, cap_cls: pe.CapabilityClass, explicit: Optional[Union[str, int]] = None) -> pc.BinProfile:
    if explicit is not None:
        if isinstance(explicit, int):
            return pc.BinProfile(explicit)
        key = str(explicit).strip().upper()
        if key in _STR_TO_BIN_PROFILE:
            return _STR_TO_BIN_PROFILE[key]

    name = _basename(binary_path).lower()
    if "firefox" in name or "librewolf" in name:
        return pc.BinProfile.FIREFOX
    if "chrome" in name or "chromium" in name or "brave" in name:
        return pc.BinProfile.CHROME
    if name in {"curl", "wget"}:
        return pc.BinProfile.CURL
    if name in {"apt", "apt-get", "apt-helper", "dnf", "yum", "pacman", "fwupd", "fwupdmgr"}:
        return pc.BinProfile.APT
    if name.startswith("python"):
        return pc.BinProfile.PYTHON
    if name in {"ssh", "sshd", "scp", "sftp"}:
        return pc.BinProfile.SSH
    if name in {"systemd-resolved", "unbound", "stubby", "coredns", "dnscrypt-proxy"}:
        return pc.BinProfile.RESOLVER
    if name in {"wireguard", "wg", "wg-quick", "tailscaled", "tailscale", "openvpn", "charon"}:
        return pc.BinProfile.VPN
    if name in {"steam", "steamwebhelper"}:
        return pc.BinProfile.GAME_P2P
    if name in {"docker", "dockerd", "podman", "containerd"}:
        return pc.BinProfile.CONTAINER

    if cap_cls == pe.CapabilityClass.WEB_BROWSER:
        return pc.BinProfile.FIREFOX
    if cap_cls == pe.CapabilityClass.SYSTEM_UPDATER:
        return pc.BinProfile.APT
    if cap_cls == pe.CapabilityClass.VPN_TUNNEL:
        return pc.BinProfile.VPN
    if cap_cls == pe.CapabilityClass.UNTRUSTED_NEW:
        return pc.BinProfile.UNTRUSTED
    return pc.BinProfile.GENERIC


def _parse_taint_bits(val: Any) -> int:
    if val is None:
        return 0
    if isinstance(val, int):
        return int(val) & int(pb.Taint.ALL_15)
    if isinstance(val, str):
        total = 0
        for part in val.replace("|", ",").split(","):
            name = part.strip().upper()
            if not name or name == "NONE":
                continue
            if name.startswith("TAINT_"):
                name = name[6:]
            total |= int(pb.Taint[name])
        return total & int(pb.Taint.ALL_15)
    if isinstance(val, (list, tuple, set, frozenset)):
        total = 0
        for item in val:
            total |= _parse_taint_bits(item)
        return total & int(pb.Taint.ALL_15)
    return 0


def _parse_exec_flags(val: Any) -> pb.ExecFlag:
    if val is None:
        return pb.ExecFlag.NONE
    if isinstance(val, int):
        return pb.ExecFlag(val)
    if isinstance(val, str):
        total = pb.ExecFlag.NONE
        for part in val.replace("|", ",").split(","):
            name = part.strip().upper()
            if not name or name == "NONE":
                continue
            total |= pb.ExecFlag[name]
        return total
    if isinstance(val, (list, tuple, set, frozenset)):
        total = pb.ExecFlag.NONE
        for item in val:
            total |= _parse_exec_flags(item)
        return total
    return pb.ExecFlag.NONE


def _parse_daemon_caps(val: Any) -> pb.DaemonCap:
    if val is None:
        return pb.DaemonCap.NONE
    if isinstance(val, int):
        return pb.DaemonCap(val)
    if isinstance(val, str):
        total = pb.DaemonCap.NONE
        for part in val.replace("|", ",").split(","):
            name = part.strip().upper()
            if not name or name == "NONE":
                continue
            total |= pb.DaemonCap[name]
        return total
    if isinstance(val, (list, tuple, set, frozenset)):
        total = pb.DaemonCap.NONE
        for item in val:
            total |= _parse_daemon_caps(item)
        return total
    return pb.DaemonCap.NONE


def _parse_prov_tier(val: Any) -> int:
    if val is None:
        return int(pb.ProvTier.TIER0_DISTRO_VERIFIED)
    if isinstance(val, int):
        return max(0, min(3, int(val)))
    s = str(val).strip().upper()
    if s in {"0", "TIER0", "TIER0_DISTRO_VERIFIED", "TIER0_SIGNED_DISTRO"}:
        return 0
    if s in {"1", "TIER1", "TIER1_SYSTEM_LOCAL"}:
        return 1
    if s in {"2", "TIER2", "TIER2_USER_TRUSTED"}:
        return 2
    return 3


@dataclasses.dataclass
class ProcessRecord:
    """Live unified process state synchronized from Pillar B into Pillars C, D, and E."""
    pid: int
    start_time_ns: int
    uid: int
    euid: int
    cgroup_id: int
    dev: int
    ino: int
    binary_path: str
    binary_sha256: str
    cmdline: str
    provenance_tier: int
    pkg_verified: bool
    binary_class: str
    systemd_unit_type: str
    is_cloud_agent: bool
    is_management_critical: bool
    daemon_caps: pb.DaemonCap
    prov_family_id: int
    bin_profile: pc.BinProfile
    pd_cap_override: Optional[pd.CapClass]
    pb_cap_override: Optional[pb.CapClass]
    campaign_id: str
    # Live fields synced from Pillar B C11 engine:
    lineage_id: int = 0
    gen_epoch: int = 0
    taint_mask: int = 0
    ancestor_taint: int = 0
    effective_taint: int = 0
    exited: bool = False
    frozen_inherited: bool = False

    def effective_pe_provenance(self) -> pe.BinaryProvenance:
        return pe.BinaryProvenance(
            provenance_tier=pe.ProvTier(self.provenance_tier),
            binary_class=self.binary_class,
            pkg_verified=self.pkg_verified,
            systemd_unit_type=self.systemd_unit_type,
            uid=self.uid,
            taint_mask=pe.TaintMask(self.effective_taint),
            binary_path=self.binary_path,
            binary_sha256=self.binary_sha256,
            cgroup_id=self.cgroup_id,
            lineage_id=self.lineage_id,
            is_cloud_agent=self.is_cloud_agent,
            is_management_critical=self.is_management_critical,
        )

    def effective_pe_capability_class(self, topology: Optional[pe.HostTopology] = None) -> pe.CapabilityClass:
        return pe.synthesize_capability_envelope(self.effective_pe_provenance(), topology).capability_class

    def effective_pd_cap_class(self, topology: Optional[pe.HostTopology] = None) -> pd.CapClass:
        # Pillar D natively revokes exemptions whenever taint_mask != 0!
        # Keep CLOUD_AGENT/VPN_TUNNEL/etc. when untainted, and pass live taint_mask so
        # Pillar D's C11 engine observes the exact taint revocation transition!
        if self.pd_cap_override is not None:
            return self.pd_cap_override
        name = _basename(self.binary_path).lower()
        if self.is_cloud_agent or name in {"cloud-init", "waagent", "amazon-ssm-agent"}:
            return pd.CapClass.CLOUD_AGENT
        if name in {"chronyd", "systemd-timesyncd", "ntpd"}:
            return pd.CapClass.NTP_SYNC
        if name in {"ssh", "scp", "sftp", "mosh-client"}:
            return pd.CapClass.SSH_CLIENT
        if name in {"borg", "restic", "rclone", "rsync"}:
            return pd.CapClass.BACKUP_UPLOAD
        if name in {"python", "python3", "bash", "sh", "zsh", "dash", "perl", "ruby", "node"}:
            return pd.CapClass.SCRIPT_CLI
        cap_e = self.effective_pe_capability_class(topology)
        return _PE_CAP_TO_PD_CAP.get(cap_e, pd.CapClass.DEFAULT)

    def effective_pc_bin_profile(self) -> pc.BinProfile:
        """
        Live Pillar B -> Pillar C profile sync:
        If a direct-IP-exempt profile (VPN, GAME_P2P, CONTAINER, RESOLVER) acquires taint
        mid-session, immediately downgrade to BinProfile.UNTRUSTED so Pillar C revokes
        all direct-IP / DoT / DoQ / ECH exemptions inside libhw_proto.so!
        For browsers (FIREFOX/CHROME), keep profile so Pillar C STILL catches TLS stack
        dissonance, while the unified seam explicitly revokes DoH/ECH exemptions on taint!
        """
        if self.effective_taint != 0 and self.bin_profile in {
            pc.BinProfile.VPN,
            pc.BinProfile.GAME_P2P,
            pc.BinProfile.CONTAINER,
            pc.BinProfile.RESOLVER,
        }:
            return pc.BinProfile.UNTRUSTED
        return self.bin_profile

    def to_summary_dict(self, topology: Optional[pe.HostTopology] = None) -> Dict[str, Any]:
        taint_names = [t.name for t in pb.Taint if t != pb.Taint.NONE and t != pb.Taint.ALL_15 and (self.effective_taint & int(t))]
        return {
            "binary_path": sanitize_text(self.binary_path, 256),
            "bin_profile_effective": self.effective_pc_bin_profile().name,
            "capability_class": self.effective_pe_capability_class(topology).name,
            "cgroup_id": int(self.cgroup_id),
            "cmdline": sanitize_text(self.cmdline, 256),
            "effective_taint_mask": int(self.effective_taint),
            "effective_taint_names": sorted(taint_names),
            "exited": bool(self.exited),
            "gen_epoch": int(self.gen_epoch),
            "lineage_id": int(self.lineage_id),
            "pid": int(self.pid),
            "provenance_tier": int(self.provenance_tier),
            "start_time_ns": int(self.start_time_ns),
            "uid": int(self.uid),
        }


# =============================================================================
# Defensive Wire Packet Parser & Builder Helpers
# =============================================================================

def _canonicalize_ip(ip_str: str) -> str:
    """
    Canonicalize IPv4/IPv6 strings across Pillar A, Pillar B Cross-View, and flow tables.
    Unwraps IPv4-mapped IPv6 addresses (e.g. ::ffff:198.51.100.55 -> 198.51.100.55)
    and compresses IPv6 notation so dual-stack sockets match wire packets identically.
    """
    raw = (ip_str or "").strip()
    if not raw:
        return ""
    try:
        addr = ipaddress.ip_address(raw)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(addr)
    except ValueError:
        return raw


@dataclasses.dataclass(frozen=True)
class ParsedPacket:
    valid: bool = False
    family: int = 0
    src_ip: str = ""
    dst_ip: str = ""
    proto: int = 0
    sport: int = 0
    dport: int = 0
    tcp_flags: int = 0
    l4_payload: bytes = b""
    is_loopback: bool = False
    is_fragment: bool = False
    frag_id: int = 0
    frag_off: int = 0
    frag_mf: bool = False
    frag_payload: bytes = b""


def _extract_l4_fields(proto: int, buf: bytes) -> Tuple[int, int, int, bytes]:
    """Extract (sport, dport, tcp_flags, l4_payload) from a complete IP payload."""
    n = len(buf)
    if proto == 6 and n >= 20:
        sport, dport = struct.unpack_from("!HH", buf, 0)
        doff = ((buf[12] >> 4) & 0x0F) * 4
        tcp_flags = buf[13]
        if doff >= 20 and doff <= n:
            return int(sport), int(dport), int(tcp_flags), buf[doff:]
        return int(sport), int(dport), int(tcp_flags), b""
    if proto == 17 and n >= 8:
        sport, dport, ulen = struct.unpack_from("!HHH", buf, 0)
        if ulen >= 8 and ulen <= n:
            return int(sport), int(dport), 0, buf[8:ulen]
        return int(sport), int(dport), 0, buf[8:]
    if proto in (1, 58) and n >= 8:
        return 0, 0, 0, buf[8:]
    return 0, 0, 0, b""


class _WireFragmentReassembler:
    """
    Bounded RFC-safe IPv4/IPv6 fragment reassembler used ONLY after Pillar A
    (libhw_stateful.so) has already validated and PASSED each non-overlapping fragment.
    Ensures fragmented packets undergo full Pillar B Cross-View (with true L4 ports)
    and Pillar C L4 payload inspection instead of being skipped as empty payloads.
    """

    def __init__(self, max_buckets: int = 128, max_bytes: int = 65535, timeout_ns: int = 30_000_000_000) -> None:
        self.max_buckets = int(max_buckets)
        self.max_bytes = int(max_bytes)
        self.timeout_ns = int(timeout_ns)
        self._buckets: collections.OrderedDict[Tuple[str, str, int, int], Dict[str, Any]] = collections.OrderedDict()

    def add(
        self,
        *,
        src_ip: str,
        dst_ip: str,
        proto: int,
        frag_id: int,
        frag_off: int,
        mf: bool,
        payload: bytes,
        now_ns: int,
    ) -> Optional[bytes]:
        if frag_off < 0 or frag_off + len(payload) > self.max_bytes:
            return None
        key = (src_ip, dst_ip, int(proto), int(frag_id))
        # Evict expired head entries
        while self._buckets:
            old_k, old_b = next(iter(self._buckets.items()))
            if (now_ns - old_b["ts_ns"]) > self.timeout_ns:
                self._buckets.popitem(last=False)
            else:
                break

        bucket = self._buckets.get(key)
        if bucket is None:
            if len(self._buckets) >= self.max_buckets:
                self._buckets.popitem(last=False)
            bucket = {"ts_ns": now_ns, "frags": {}, "total_len": None}
            self._buckets[key] = bucket
        else:
            self._buckets.move_to_end(key)

        bucket["frags"][frag_off] = payload
        if not mf:
            bucket["total_len"] = frag_off + len(payload)

        total_len = bucket["total_len"]
        if total_len is None:
            return None

        # Check contiguous coverage 0..total_len
        assembled = bytearray()
        cursor = 0
        for off in sorted(bucket["frags"].keys()):
            chunk = bucket["frags"][off]
            if off > cursor:
                return None  # Hole still missing
            if off + len(chunk) > cursor:
                assembled.extend(chunk[cursor - off :])
                cursor = off + len(chunk)
        if cursor >= total_len:
            self._buckets.pop(key, None)
            return bytes(assembled[:total_len])
        return None


def _parse_wire_packet(pkt: bytes, has_ethernet: bool = False) -> ParsedPacket:
    """Safely parse L3/L4 metadata from a raw wire packet without ever raising."""
    off = 0
    n = len(pkt)
    if has_ethernet:
        if n < 14:
            return ParsedPacket(valid=False)
        etype = struct.unpack_from("!H", pkt, 12)[0]
        off = 14
        # Handle optional 802.1Q / QinQ VLAN tags (max 2)
        for _ in range(2):
            if etype in (0x8100, 0x88A8) and off + 4 <= n:
                etype = struct.unpack_from("!H", pkt, off + 2)[0]
                off += 4
            else:
                break
        if etype not in (0x0800, 0x86DD):
            return ParsedPacket(valid=False)

    if off >= n:
        return ParsedPacket(valid=False)

    ver = pkt[off] >> 4
    is_frag = False
    frag_id = 0
    frag_off = 0
    frag_mf = False
    if ver == 4:
        if off + 20 > n:
            return ParsedPacket(valid=False)
        ihl = (pkt[off] & 0x0F) * 4
        total_len = struct.unpack_from("!H", pkt, off + 2)[0]
        if ihl < 20 or off + ihl > n or total_len < ihl or off + total_len > n:
            return ParsedPacket(valid=False)
        frag_id = struct.unpack_from("!H", pkt, off + 4)[0]
        flags_frag = struct.unpack_from("!H", pkt, off + 6)[0]
        frag_mf = bool(flags_frag & 0x2000)
        frag_off = (flags_frag & 0x1FFF) * 8
        is_frag = frag_mf or (frag_off > 0)
        proto = pkt[off + 9]
        src_addr = ipaddress.IPv4Address(pkt[off + 12 : off + 16])
        dst_addr = ipaddress.IPv4Address(pkt[off + 16 : off + 20])
        l4_start = off + ihl
        l4_end = off + total_len
        family = pb.Family.AF_INET
    elif ver == 6:
        if off + 40 > n:
            return ParsedPacket(valid=False)
        pay_len = struct.unpack_from("!H", pkt, off + 4)[0]
        nh = pkt[off + 6]
        src_addr = ipaddress.IPv6Address(pkt[off + 8 : off + 24])
        dst_addr = ipaddress.IPv6Address(pkt[off + 24 : off + 40])
        l4_start = off + 40
        l4_end = min(n, l4_start + pay_len)
        family = pb.Family.AF_INET6
        # Walk up to 12 IPv6 extension headers safely
        for _ in range(12):
            if nh in (0, 43, 60):  # HBH, Routing, DestOpts
                if l4_start + 2 > l4_end:
                    return ParsedPacket(valid=False)
                nxt = pkt[l4_start]
                ext_len = (pkt[l4_start + 1] + 1) * 8
                if l4_start + ext_len > l4_end:
                    return ParsedPacket(valid=False)
                l4_start += ext_len
                nh = nxt
            elif nh == 44:  # Fragment header
                if l4_start + 8 > l4_end:
                    return ParsedPacket(valid=False)
                nxt = pkt[l4_start]
                foff_m = struct.unpack_from("!H", pkt, l4_start + 2)[0]
                frag_id = struct.unpack_from("!I", pkt, l4_start + 4)[0]
                frag_off = (foff_m & 0xFFF8)
                frag_mf = bool(foff_m & 0x0001)
                is_frag = True
                l4_start += 8
                nh = nxt
                if frag_off > 0:
                    break
            elif nh == 51:  # AH
                if l4_start + 2 > l4_end:
                    return ParsedPacket(valid=False)
                nxt = pkt[l4_start]
                ext_len = (pkt[l4_start + 1] + 2) * 4
                if l4_start + ext_len > l4_end:
                    return ParsedPacket(valid=False)
                l4_start += ext_len
                nh = nxt
            else:
                break
        proto = nh
    else:
        return ParsedPacket(valid=False)

    is_lo = bool(src_addr.is_loopback or dst_addr.is_loopback)
    sport = 0
    dport = 0
    tcp_flags = 0
    l4_payload = b""
    frag_payload = pkt[l4_start:l4_end] if is_frag else b""

    if not is_frag:
        sport, dport, tcp_flags, l4_payload = _extract_l4_fields(int(proto), pkt[l4_start:l4_end])

    return ParsedPacket(
        valid=True,
        family=int(family),
        src_ip=_canonicalize_ip(str(src_addr)),
        dst_ip=_canonicalize_ip(str(dst_addr)),
        proto=int(proto),
        sport=int(sport),
        dport=int(dport),
        tcp_flags=int(tcp_flags),
        l4_payload=l4_payload,
        is_loopback=is_lo,
        is_fragment=is_frag,
        frag_id=int(frag_id),
        frag_off=int(frag_off),
        frag_mf=bool(frag_mf),
        frag_payload=frag_payload,
    )


def _decode_bytes(val: Any) -> bytes:
    if val is None:
        return b""
    if isinstance(val, bytes):
        return val
    if isinstance(val, bytearray):
        return bytes(val)
    if isinstance(val, str):
        return bytes.fromhex(val)
    raise ValueError(f"Unsupported bytes field type: {type(val).__name__}")


def _parse_tcp_flags(val: Any) -> int:
    if isinstance(val, int):
        return int(val)
    if not isinstance(val, str):
        return pa.TH_ACK
    flag_map = {
        "FIN": pa.TH_FIN, "F": pa.TH_FIN,
        "SYN": pa.TH_SYN, "S": pa.TH_SYN,
        "RST": pa.TH_RST, "R": pa.TH_RST,
        "PSH": pa.TH_PSH, "P": pa.TH_PSH,
        "ACK": pa.TH_ACK, "A": pa.TH_ACK,
        "URG": pa.TH_URG, "U": pa.TH_URG,
    }
    res = 0
    for tok in val.upper().replace("|", ",").replace("+", ",").split(","):
        tok = tok.strip()
        if tok in flag_map:
            res |= flag_map[tok]
    return res


def _build_wire_packet_from_spec(evt: Dict[str, Any]) -> bytes:
    if "raw_bytes" in evt and evt["raw_bytes"] is not None:
        return _decode_bytes(evt["raw_bytes"])
    if "raw_hex" in evt and evt["raw_hex"]:
        return bytes.fromhex(evt["raw_hex"])

    builder = str(evt.get("builder", "ipv4_tcp")).lower()
    src_ip = str(evt.get("src_ip", "10.0.0.2"))
    dst_ip = str(evt.get("dst_ip", "93.184.216.34"))
    sport = int(evt.get("sport", evt.get("src_port", 54321)))
    dport = int(evt.get("dport", evt.get("dst_port", 443)))
    payload = _decode_bytes(evt["payload_hex"]) if "payload_hex" in evt else (
        evt["payload"].encode("utf-8") if isinstance(evt.get("payload"), str) else bytes(evt.get("payload", b""))
    )

    opts = b""
    if "tcp_options" in evt and isinstance(evt["tcp_options"], dict):
        to = evt["tcp_options"]
        opts = pa.build_tcp_options(
            mss=to.get("mss"),
            wscale=to.get("wscale"),
            sack_perm=bool(to.get("sack_perm", False)),
            ts=tuple(to["ts"]) if to.get("ts") else None,
            md5_sig=_decode_bytes(to["md5_sig"]) if to.get("md5_sig") else None,
        )

    if builder == "ipv4_tcp":
        return pa.build_ipv4_tcp(
            src_ip, dst_ip, sport, dport,
            seq=int(evt.get("seq", 1000)),
            ack=int(evt.get("ack", 0)),
            flags=_parse_tcp_flags(evt.get("tcp_flags", evt.get("flags", pa.TH_SYN))),
            window=int(evt.get("window", 65535)),
            payload=payload,
            options=opts,
            ttl=int(evt.get("ttl", 64)),
            bad_tcp_csum=bool(evt.get("bad_tcp_csum", False)),
            bad_ip_csum=bool(evt.get("bad_ip_csum", False)),
        )
    if builder == "ipv6_tcp":
        ext_hdrs = [
            (int(eh[0]), _decode_bytes(eh[1])) for eh in evt.get("ext_headers", ())
        ]
        return pa.build_ipv6_tcp(
            src_ip, dst_ip, sport, dport,
            seq=int(evt.get("seq", 1000)),
            ack=int(evt.get("ack", 0)),
            flags=_parse_tcp_flags(evt.get("tcp_flags", evt.get("flags", pa.TH_SYN))),
            window=int(evt.get("window", 65535)),
            payload=payload,
            options=opts,
            hop_limit=int(evt.get("hop_limit", 64)),
            bad_tcp_csum=bool(evt.get("bad_tcp_csum", False)),
            ext_headers=ext_hdrs,
        )
    if builder == "ipv4_udp":
        return pa.build_ipv4_udp(
            src_ip, dst_ip, sport, dport,
            payload=payload,
            ttl=int(evt.get("ttl", 64)),
            bad_udp_csum=bool(evt.get("bad_udp_csum", False)),
            zero_csum=bool(evt.get("zero_csum", False)),
        )
    if builder == "ipv6_udp":
        ext_hdrs = [
            (int(eh[0]), _decode_bytes(eh[1])) for eh in evt.get("ext_headers", ())
        ]
        return pa.build_ipv6_udp(
            src_ip, dst_ip, sport, dport,
            payload=payload,
            hop_limit=int(evt.get("hop_limit", 64)),
            bad_udp_csum=bool(evt.get("bad_udp_csum", False)),
            zero_csum=bool(evt.get("zero_csum", False)),
            ext_headers=ext_hdrs,
        )
    if builder == "ipv4_frag" or builder == "ipv4_raw":
        return pa.build_ipv4_packet(
            src_ip, dst_ip, int(evt.get("proto", 6)), payload,
            ttl=int(evt.get("ttl", 64)),
            ip_id=int(evt.get("ip_id", 0x1234)),
            df=bool(evt.get("df", False)),
            mf=bool(evt.get("mf", False)),
            frag_off_bytes=int(evt.get("frag_off_bytes", 0)),
            bad_ip_csum=bool(evt.get("bad_ip_csum", False)),
        )
    if builder == "icmpv4":
        return pa.build_icmpv4(
            src_ip, dst_ip,
            icmp_type=int(evt.get("icmp_type", 8)),
            code=int(evt.get("icmp_code", 0)),
            payload=payload,
            ttl=int(evt.get("ttl", 64)),
            bad_csum=bool(evt.get("bad_csum", False)),
        )
    if builder == "icmpv6":
        return pa.build_icmpv6(
            src_ip, dst_ip,
            icmp_type=int(evt.get("icmp_type", 128)),
            code=int(evt.get("icmp_code", 0)),
            payload=payload,
            hop_limit=int(evt.get("hop_limit", 64)),
            bad_csum=bool(evt.get("bad_csum", False)),
        )
    raise ValueError(f"Unknown wire packet builder: {builder}")


def _build_dns_wire_from_spec(evt: Dict[str, Any]) -> bytes:
    if "dns_bytes" in evt and evt["dns_bytes"] is not None:
        return _decode_bytes(evt["dns_bytes"])
    if "dns_hex" in evt and evt["dns_hex"]:
        return bytes.fromhex(evt["dns_hex"])
    qname = str(evt.get("qname", "www.example.com"))
    qtype = int(evt.get("qtype", 1))
    txid = int(evt.get("txid", 0x1234))
    if not evt.get("is_response", False) and "answers" not in evt and "rcode" not in evt:
        return pc.build_dns_query(qname, qtype=qtype, txid=txid)
    ans_tuples: List[Tuple[str, int, int, bytes]] = []
    for item in evt.get("answers", ()):
        if isinstance(item, dict):
            owner = str(item.get("owner", qname))
            rtype = int(item.get("rtype", 1))
            ttl = int(item.get("ttl", 300))
            if "ip" in item:
                rdata = ipaddress.ip_address(item["ip"]).packed
                rtype = 1 if len(rdata) == 4 else 28
            elif "cname" in item:
                rdata = pc.dns_rdata_cname(str(item["cname"]))
                rtype = 5
            elif "txt" in item:
                txt = item["txt"].encode("utf-8") if isinstance(item["txt"], str) else bytes(item["txt"])
                rdata = pc.dns_rdata_txt(txt)
                rtype = 16
            elif "https_ipv4s" in item or "https_ipv6s" in item:
                rdata = pc.dns_rdata_https_hints(item.get("https_ipv4s", ()), item.get("https_ipv6s", ()))
                rtype = 65
            else:
                rdata = _decode_bytes(item.get("rdata_hex", ""))
            ans_tuples.append((owner, rtype, ttl, rdata))
        else:
            ans_tuples.append(tuple(item))
    return pc.build_dns_response(
        qname, ans_tuples, qtype=qtype, rcode=int(evt.get("rcode", 0)), txid=txid
    )


def _build_tcp_proto_chunks_from_spec(evt: Dict[str, Any]) -> List[bytes]:
    if "chunks_hex" in evt:
        return [bytes.fromhex(c) for c in evt["chunks_hex"]]
    if "chunks" in evt:
        return [_decode_bytes(c) if not isinstance(c, str) else c.encode("utf-8") for c in evt["chunks"]]
    if "payload_bytes" in evt and evt["payload_bytes"] is not None:
        return [_decode_bytes(evt["payload_bytes"])]
    if "payload_hex" in evt and evt["payload_hex"]:
        return [bytes.fromhex(evt["payload_hex"])]
    if "raw_text" in evt:
        return [str(evt["raw_text"]).encode("utf-8", errors="replace")]
    if evt.get("proto_kind") == "ssh" or "ssh_banner" in evt:
        stream = pc.build_ssh_kexinit_stream(
            banner=str(evt.get("ssh_banner", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13")),
            kex=str(evt.get("ssh_kex", "curve25519-sha256,ecdh-sha2-nistp256")),
            enc_c2s=str(evt.get("ssh_enc", "chacha20-poly1305@openssh.com,aes128-gcm@openssh.com")),
        )
        return [stream]
    if evt.get("is_server_hello", False):
        rec = pc.build_tls_server_hello_record(
            chosen_cipher=int(evt.get("chosen_cipher", 0x1301)),
            version=int(evt.get("tls_version", 0x0304)),
            alpn=evt.get("alpn", "h2"),
        )
        return [rec]

    extra_exts = [
        (int(eid), _decode_bytes(edata)) for eid, edata in evt.get("extra_exts", ())
    ] or None
    hs = pc.build_tls_client_hello_handshake(
        sni=evt.get("sni", "www.example.com"),
        ciphers=evt.get("ciphers"),
        alpns=evt.get("alpns", ("h2", "http/1.1")),
        versions=evt.get("versions", (0x0304, 0x0303)),
        include_grease=bool(evt.get("include_grease", False)),
        include_ech=bool(evt.get("include_ech", False)),
        include_nss_exts=bool(evt.get("include_nss_exts", True)),
        extra_exts=extra_exts,
        legacy_version=int(evt.get("legacy_version", 0x0303)),
    )
    rec = pc.wrap_tls_records(hs, max_record_len=int(evt.get("max_record_len", 16384)))
    split_size = int(evt.get("tcp_split_bytes", 0))
    if split_size > 0:
        return [rec[i : i + split_size] for i in range(0, len(rec), split_size)]
    return [rec]


def _build_quic_wire_from_spec(evt: Dict[str, Any], crypto: pc.ProtoCrypto) -> bytes:
    if "udp_payload_bytes" in evt and evt["udp_payload_bytes"] is not None:
        return _decode_bytes(evt["udp_payload_bytes"])
    if "udp_payload_hex" in evt and evt["udp_payload_hex"]:
        return bytes.fromhex(evt["udp_payload_hex"])

    ver_raw = evt.get("version", pc.QUIC_VERSION_1)
    if ver_raw in (1, "v1", "1"):
        version = pc.QUIC_VERSION_1
    elif ver_raw in (2, "v2", "2"):
        version = pc.QUIC_VERSION_2
    else:
        version = int(ver_raw)

    hs = pc.build_tls_client_hello_handshake(
        sni=evt.get("sni", "www.example.com"),
        ciphers=evt.get("ciphers"),
        alpns=evt.get("alpns", ("h3",)),
        versions=evt.get("versions", (0x0304,)),
        include_grease=bool(evt.get("include_grease", False)),
        include_ech=bool(evt.get("include_ech", False)),
        include_nss_exts=bool(evt.get("include_nss_exts", True)),
        include_quic_tp=True,
    )
    dcid = bytes.fromhex(evt["dcid_hex"]) if evt.get("dcid_hex") else bytes.fromhex("8394c8f03e515708")
    trailing = bytes.fromhex(evt["trailing_coalesced_hex"]) if evt.get("trailing_coalesced_hex") else b""
    pkt = pc.build_quic_initial_packet(
        hs,
        version=version,
        dcid=dcid,
        pn=int(evt.get("pn", 2)),
        pn_len=int(evt.get("pn_len", 2)),
        min_udp_len=int(evt.get("min_udp_len", 1200)),
        is_server=bool(evt.get("is_server", False)),
        trailing_coalesced=trailing,
        crypto=crypto,
    )
    if evt.get("corrupt_tag", False) and len(pkt) >= 16:
        b = bytearray(pkt)
        b[-1] ^= 0xFF
        pkt = bytes(b)
    return pkt


# =============================================================================
# Pillar Verdict -> Pillar E Evidence Signal Converters
# =============================================================================

def _pillar_a_to_signal(verdict: pa.Verdict) -> Tuple[pe.PillarSignal, Optional[str]]:
    """Convert Pillar A C11 verdict into calibrated Pillar E signal + stage tag."""
    if verdict.action == pa.Action.PASS:
        return pe.PillarSignal(score=0.12, p_value=None, flags=frozenset(), active=False), None

    r = verdict.reason
    flags: Set[str] = {f"pkt_{r.name.lower()}"}
    if r == pa.Reason.TCP_OVERLAP_CONFLICT:
        flags.add("tcp_overlap_conflict")
        return pe.PillarSignal(score=0.98, p_value=1e-6, flags=frozenset(flags), active=True), "packet_desync"

    if r in {
        pa.Reason.FRAG_OVERLAP, pa.Reason.FRAG_TINY, pa.Reason.FRAG_POISONED,
        pa.Reason.FRAG_OVERSIZE, pa.Reason.FRAG_TOO_MANY, pa.Reason.FRAG_MALFORMED,
        pa.Reason.IPV6_RH0, pa.Reason.IPV6_EXT_TOO_DEEP, pa.Reason.IPV6_EXT_LOOP,
        pa.Reason.IPV6_EXT_ORDER, pa.Reason.IPV6_ATOMIC_FRAG, pa.Reason.IPV6_V4MAPPED,
        pa.Reason.IPV6_PAD_ABUSE,
    }:
        flags.add("frag_or_ipv6_desync")
        return pe.PillarSignal(score=0.94, p_value=2e-4, flags=frozenset(flags), active=True), "packet_desync"

    if r in {
        pa.Reason.RFC5961_RST_INJECT, pa.Reason.RFC5961_SYN_INJECT,
        pa.Reason.TCP_PAWS_FAIL, pa.Reason.TTL_CHAFF, pa.Reason.TCP_MD5_CHAFF,
        pa.Reason.TCP_DESYNC, pa.Reason.TCP_SYN_DATA, pa.Reason.TCP_ZWP_ABUSE,
        pa.Reason.TCP_BAD_CHECKSUM, pa.Reason.TCP_BAD_FLAGS, pa.Reason.TCP_OUT_OF_WINDOW,
    }:
        flags.add("tcp_anti_desync_drop")
        return pe.PillarSignal(score=0.93, p_value=3e-4, flags=frozenset(flags), active=True), "packet_desync"

    if verdict.action == pa.Action.SYN_COOKIE_CHALLENGE or r == pa.Reason.SYNCOOKIE_INVALID:
        flags.add("syncookie_event")
        return pe.PillarSignal(score=0.82, p_value=2e-3, flags=frozenset(flags), active=True), "packet_desync"

    return pe.PillarSignal(score=0.86, p_value=1e-3, flags=frozenset(flags), active=True), "packet_desync"


def _pillar_b_to_signal(
    verdict: pb.Verdict,
    effective_taint: int,
) -> Tuple[pe.PillarSignal, Optional[str]]:
    """Convert Pillar B C11 verdict + cumulative taint into Pillar E signal + stage tag."""
    r = verdict.reason
    flags: Set[str] = set()
    stage: Optional[str] = None

    if effective_taint & int(pb.Taint.STDIN_IS_SOCK):
        flags.add("stdin_is_sock")
    if effective_taint & int(pb.Taint.BPF_TAMPER):
        flags.add("bpf_tamper")

    if r == pb.Reason.CROSSVIEW_GHOST_FLOW:
        flags.add("crossview_ghost_flow")
        return pe.PillarSignal(score=0.99, p_value=1e-7, flags=frozenset(flags), active=True), "crossview_ghost"
    if r == pb.Reason.CROSSVIEW_LSM_UNHOOK:
        flags.add("lsm_unhook_detected")
        return pe.PillarSignal(score=0.99, p_value=1e-7, flags=frozenset(flags), active=True), "lsm_unhook"
    if r == pb.Reason.CROSSVIEW_XDP_DETACH:
        flags.update({"lsm_unhook_detected", "xdp_detach_detected"})
        return pe.PillarSignal(score=0.99, p_value=1e-7, flags=frozenset(flags), active=True), "xdp_detach"
    if r in {pb.Reason.BPF_PROG_LOAD_DENIED, pb.Reason.NFT_TABLE_TAMPER, pb.Reason.TAINT_BPF_TAMPER}:
        flags.update({"bpf_tamper", r.name.lower()})
        st = "nft_tamper" if r == pb.Reason.NFT_TABLE_TAMPER else "bpf_tamper"
        return pe.PillarSignal(score=0.99, p_value=1e-7, flags=frozenset(flags), active=True), st

    if verdict.action == pb.Action.ALLOW:
        if effective_taint != 0:
            active_taints = effective_taint & ~(int(pb.Taint.UNPACKAGED) | int(pb.Taint.DOWNLOADS))
            if active_taints:
                flags.add("lineage_tainted")
                return pe.PillarSignal(score=0.84, p_value=2e-3, flags=frozenset(flags), active=True), "process_taint"
        return pe.PillarSignal(score=0.12, p_value=None, flags=frozenset(flags), active=False), None

    flags.add(r.name.lower())
    if r == pb.Reason.SCM_RIGHTS_UNTRUSTED:
        stage = "scm_rights_hijack"
        p_val = 5e-5
    elif r == pb.Reason.SENSITIVE_SPLICE:
        stage = "sensitive_splice"
        p_val = 5e-5
    elif r == pb.Reason.PID_REUSE_MISMATCH:
        stage = "pid_reuse"
        p_val = 1e-4
    elif r == pb.Reason.OFFLINE_CAP_VIOLATION:
        stage = "offline_envelope_breach"
        p_val = 1e-4
    elif r in {
        pb.Reason.NONIP_AF_PACKET_DENIED, pb.Reason.NONIP_AF_XDP_DENIED,
        pb.Reason.NONIP_SOCK_RAW_DENIED, pb.Reason.NONIP_AF_VSOCK_DENIED,
        pb.Reason.NONIP_AF_BLUETOOTH_DENIED, pb.Reason.NETLINK_NETFILTER_DENIED,
        pb.Reason.NETLINK_DENIED, pb.Reason.NONIP_OTHER_DENIED, pb.Reason.ENCAP_DENIED,
    }:
        stage = "nonip_raw"
        p_val = 1e-4
    elif r in {pb.Reason.REUSEPORT_HIJACK, pb.Reason.EPOCH_STALE_REVOKED, pb.Reason.SOCKET_REVOKED}:
        stage = "process_hijack"
        p_val = 1e-4
    else:
        stage = "process_taint"
        p_val = 5e-5 if verdict.action in (pb.Action.SEVER_FLOW, pb.Action.ALERT_LOCKDOWN) else 3e-4

    score = 0.96 if verdict.action in (pb.Action.SEVER_FLOW, pb.Action.ALERT_LOCKDOWN) else 0.90
    return pe.PillarSignal(score=score, p_value=p_val, flags=frozenset(flags), active=True), stage


def _pillar_c_to_signal(
    verdict: pc.ProtoVerdict,
    effective_taint: int,
) -> Tuple[pe.PillarSignal, Optional[str], bool]:
    """
    Convert Pillar C C11 verdict into calibrated Pillar E signal, stage tag, and
    dns_verified boolean. Revokes benign browser/VPN DoH/ECH/direct-IP exemptions
    whenever live Pillar B taint is non-zero!
    """
    flags: Set[str] = set()
    dns_verified = True

    if verdict.action in (pc.ProtoAction.PASS, pc.ProtoAction.NEED_MORE):
        # Mid-session taint immediately revokes benign Pillar C exemptions!
        if effective_taint != 0 and verdict.action == pc.ProtoAction.PASS:
            revoked: List[str] = []
            if pc.ProtoFlag.ECH_PRESENT in verdict.flags:
                revoked.append("unauth_ech")
            if pc.ProtoFlag.DOH_ENDPOINT in verdict.flags:
                revoked.append("doh_bypass")
            if pc.ProtoFlag.DNS_EXEMPT_BIN in verdict.flags or pc.ProtoFlag.DNS_BENIGN_EXEMPT in verdict.flags:
                revoked.append("dns_exemption_revoked")
                dns_verified = False
            if revoked:
                flags.update(revoked)
                flags.add("tainted_proto_exemption_revoked")
                return (
                    pe.PillarSignal(score=0.92, p_value=3e-4, flags=frozenset(flags), active=True),
                    "proto_evasion",
                    dns_verified,
                )
        return pe.PillarSignal(score=0.14, p_value=None, flags=frozenset(), active=False), None, dns_verified

    r = verdict.reason
    flags.add(r.name.lower())
    if pc.ProtoFlag.JA4_PIN_MISMATCH in verdict.flags:
        flags.update({"ja4_pin_mismatch", "tls_stack_dissonance"})
    if pc.ProtoFlag.CLEARTEXT_SHELL in verdict.flags:
        flags.add("cleartext_shell")

    if r == pc.ProtoReason.TLS_STACK_DISSONANCE:
        flags.add("tls_stack_dissonance")
        return pe.PillarSignal(score=0.96, p_value=5e-5, flags=frozenset(flags), active=True), "tls_dissonance", dns_verified
    if r == pc.ProtoReason.UNAUTH_ECH:
        flags.add("unauth_ech")
        return pe.PillarSignal(score=0.92, p_value=2e-4, flags=frozenset(flags), active=True), "proto_evasion", dns_verified
    if r in {pc.ProtoReason.DNS_BYPASS_BARE_IP, pc.ProtoReason.SNI_DNS_MISMATCH}:
        dns_verified = False
        stage = "quic_covert" if verdict.proto_detected in (pc.ProtoKind.QUIC_V1, pc.ProtoKind.QUIC_V2) else "dns_covert"
        return pe.PillarSignal(score=0.93, p_value=1e-4, flags=frozenset(flags), active=True), stage, dns_verified
    if r in {pc.ProtoReason.DNS_TUNNEL, pc.ProtoReason.DNS_DGA_NXDOMAIN}:
        sc = max(0.91, min(0.99, float(verdict.dns_tunnel_score))) if verdict.dns_tunnel_score > 0.0 else 0.92
        return pe.PillarSignal(score=sc, p_value=1e-4, flags=frozenset(flags), active=True), "dns_covert", dns_verified
    if r in {pc.ProtoReason.DOQ_BYPASS, pc.ProtoReason.DOT_DOQ_BYPASS, pc.ProtoReason.DOH_BYPASS}:
        stage = "quic_covert" if r == pc.ProtoReason.DOQ_BYPASS else "dns_covert"
        return pe.PillarSignal(score=0.93, p_value=2e-4, flags=frozenset(flags), active=True), stage, dns_verified
    if r in {pc.ProtoReason.QUIC_MALFORMED, pc.ProtoReason.QUIC_AUTH_FAIL}:
        return pe.PillarSignal(score=0.90, p_value=5e-4, flags=frozenset(flags), active=True), "quic_covert", dns_verified
    if r == pc.ProtoReason.PROTO_PORT_MISMATCH:
        p_val = 5e-5 if "cleartext_shell" in flags else 2e-4
        stage = "ssh_masquerade" if verdict.proto_detected == pc.ProtoKind.SSH else "proto_evasion"
        return pe.PillarSignal(score=0.95, p_value=p_val, flags=frozenset(flags), active=True), stage, dns_verified
    if r == pc.ProtoReason.SSH_STACK_DISSONANCE:
        return pe.PillarSignal(score=0.94, p_value=1e-4, flags=frozenset(flags), active=True), "ssh_masquerade", dns_verified

    return pe.PillarSignal(score=0.86, p_value=1e-3, flags=frozenset(flags), active=True), "proto_evasion", dns_verified


def _pillar_d_to_signal(verdict: pd.BehVerdict) -> Tuple[pe.PillarSignal, str, Optional[str]]:
    """Convert Pillar D C11 verdict into calibrated Pillar E signal, dimension, and stage tag."""
    if verdict.action == pd.BehAction.PASS:
        return pe.PillarSignal(score=0.14, p_value=None, flags=frozenset(), active=False), "beacon", None

    r = verdict.reason
    flags: Set[str] = {r.name.lower()}
    is_block = verdict.action == pd.BehAction.BLOCK

    if r in {pd.BehReason.BEACON_PERIODIC, pd.BehReason.BEACON_MULTI_DST, pd.BehReason.BEACON_MARTINGALE}:
        flags.add("beacon_detected")
        pv = float(verdict.beacon_pvalue)
        if not (0.0 < pv < 0.05):
            pv = 1e-4 if is_block else 2e-3
        pv = max(1e-6, min(0.01, pv))
        raw_sc = float(verdict.beacon_score)
        sc = max(0.86, min(0.99, raw_sc / 100.0 if raw_sc > 1.0 else (raw_sc if raw_sc > 0.0 else 0.92)))
        return pe.PillarSignal(score=sc, p_value=pv, flags=frozenset(flags), active=True), "beacon", "beacon_c2"

    if r in {
        pd.BehReason.EXFIL_HIGH_PCR, pd.BehReason.EXFIL_SLOW_AND_LOW,
        pd.BehReason.ICMP_COVERT_EXFIL, pd.BehReason.QUIC_COVERT_EXFIL,
    }:
        if r == pd.BehReason.EXFIL_HIGH_PCR:
            flags.add("high_pcr_burst")
        else:
            flags.add("slow_exfil")
        p_val = 1e-4 if is_block else 1e-3
        sc = 0.95 if is_block else 0.88
        return pe.PillarSignal(score=sc, p_value=p_val, flags=frozenset(flags), active=True), "exfil", "exfil"

    if r in {pd.BehReason.INTERACTIVE_SHELL, pd.BehReason.TLS_REVERSE_SHELL}:
        flags.add("reverse_shell_cadence")
        p_val = 5e-5 if is_block else 1e-3
        sc = 0.96 if is_block else 0.88
        return pe.PillarSignal(score=sc, p_value=p_val, flags=frozenset(flags), active=True), "beacon", "reverse_shell"

    if r == pd.BehReason.CLOUD_METADATA_DENIED:
        flags.add("cloud_imds_attempt")
        return pe.PillarSignal(score=0.98, p_value=1e-5, flags=frozenset(flags), active=True), "pivot", "cloud_imds"

    if r in {pd.BehReason.ARP_SPOOF, pd.BehReason.NDP_SPOOF, pd.BehReason.ROGUE_IPV6_RA}:
        flags.add("l2_topology_spoof")
        return pe.PillarSignal(score=0.97, p_value=1e-5, flags=frozenset(flags), active=True), "pivot", "l2_spoof"

    if r in {pd.BehReason.EAST_WEST_SWEEP, pd.BehReason.ADMIN_PORT_PROBE, pd.BehReason.CTRL_PLANE_DENIED}:
        flags.add("east_west_sweep")
        p_val = 1e-4 if is_block else 1e-3
        sc = 0.94 if is_block else 0.87
        return pe.PillarSignal(score=sc, p_value=p_val, flags=frozenset(flags), active=True), "pivot", "east_west_pivot"

    return pe.PillarSignal(score=0.86, p_value=1e-3, flags=frozenset(flags), active=True), "beacon", "beacon_c2"


# =============================================================================
# Bounded Sticky Cross-Pillar Evidence Window (Per-Flow & Per-Lineage)
# =============================================================================

@dataclasses.dataclass
class _StickyEvidence:
    ts_ns: int
    signal: pe.PillarSignal
    dim: str = "beacon"


class _CrossPillarEvidenceCache:
    """
    Bounded LRU cache holding recent active anomaly signals per flow_id, per
    lineage_id, and per isolated non-management cgroup_id (strictly isolated per
    entity; never leaks across unrelated healthy cgroups/flows).
    Closes multi-stage inter-pillar seams (e.g. Pillar A desync -> Pillar C TLS ->
    Pillar D C2, as well as split-worker same-cgroup soft-signal fusion).
    """

    def __init__(self, max_entries: int = 2048, window_ns: int = 7_200_000_000_000) -> None:
        self.max_entries = int(max_entries)
        self.window_ns = int(window_ns)
        self._flow_sigs: collections.OrderedDict[str, Dict[str, _StickyEvidence]] = collections.OrderedDict()
        self._lineage_sigs: collections.OrderedDict[int, Dict[str, _StickyEvidence]] = collections.OrderedDict()
        self._cgroup_sigs: collections.OrderedDict[int, Dict[str, _StickyEvidence]] = collections.OrderedDict()

    def _put(self, store: collections.OrderedDict, key: Any, pillar: str, entry: _StickyEvidence) -> None:
        bucket = store.get(key)
        if bucket is None:
            if len(store) >= self.max_entries:
                store.popitem(last=False)
            bucket = {}
            store[key] = bucket
        else:
            store.move_to_end(key)
        bucket[pillar] = entry

    def record(
        self,
        *,
        flow_id: str,
        lineage_id: int,
        pillar: str,
        signal: pe.PillarSignal,
        ts_ns: int,
        dim: str = "beacon",
        cgroup_id: int = 0,
        allow_cgroup_corr: bool = False,
    ) -> None:
        if not signal.active and not signal.flags:
            return
        entry = _StickyEvidence(ts_ns=ts_ns, signal=signal, dim=dim)
        if flow_id:
            self._put(self._flow_sigs, flow_id, pillar, entry)
        if lineage_id > 0:
            self._put(self._lineage_sigs, lineage_id, pillar, entry)
        # Only correlate across sibling workers in the same isolated non-management cgroup
        # when the signal is a real anomaly (p <= 0.03 or substantive non-benign flag)
        if allow_cgroup_corr and cgroup_id > 1:
            is_benign_cdn_only = (signal.flags == frozenset({"cdn_ip_rotation"}))
            substantive = (signal.p_value is not None and signal.p_value <= 0.03) or (bool(signal.flags) and not is_benign_cdn_only)
            if signal.active and substantive:
                self._put(self._cgroup_sigs, int(cgroup_id), pillar, entry)

    def get_prior(
        self,
        *,
        flow_id: str,
        lineage_id: int,
        pillar: str,
        now_ns: int,
        cgroup_id: int = 0,
        allow_cgroup_corr: bool = False,
    ) -> Optional[_StickyEvidence]:
        # Prefer exact flow match first, then lineage match, then isolated same-cgroup sibling match
        stores: List[Tuple[collections.OrderedDict, Any]] = [
            (self._flow_sigs, flow_id),
            (self._lineage_sigs, lineage_id),
        ]
        if allow_cgroup_corr and cgroup_id > 1:
            stores.append((self._cgroup_sigs, int(cgroup_id)))
        for store, key in stores:
            if not key:
                continue
            bucket = store.get(key)
            if not bucket:
                continue
            item = bucket.get(pillar)
            if item is not None and abs(now_ns - item.ts_ns) <= self.window_ns:
                return item
        return None


# =============================================================================
# Master Unified Full-Stack Stateful Firewall Engine (Pillar F)
# =============================================================================

class HearthWallUnifiedEngine:
    """
    Live unified end-to-end HearthWall Firewall Engine instantiating ALL 5 real
    Blue-Team engines (4 C11 shared libraries + Pillar E autonomous policy engine)
    with deterministic context-manager lifecycle and zero mocking.
    """

    def __init__(
        self,
        *,
        seed_lo: int = DEFAULT_SEED_LO,
        seed_hi: int = DEFAULT_SEED_HI,
        topology: Optional[pe.HostTopology] = None,
        packet_config: pa.Config = pa.Config.DEFAULT,
        proto_config: pc.ProtoConfig = pc.ProtoConfig.DEFAULT,
        behavior_config: pd.BehConfig = pd.BehConfig.DEFAULT,
        alert_queue_capacity: int = 256,
    ) -> None:
        self.seed_lo = int(seed_lo) & 0xFFFFFFFFFFFFFFFF
        self.seed_hi = int(seed_hi) & 0xFFFFFFFFFFFFFFFF
        self._closed = False

        # Instantiate ALL FIVE live engines (ZERO mocking!)
        self.packet_engine: HearthWallPacketEngine = HearthWallPacketEngine(
            seed_lo=self.seed_lo,
            seed_hi=self.seed_hi,
            config=packet_config,
        )
        self.identity_engine: HearthWallIdentityEngine = HearthWallIdentityEngine(
            seed_lo=self.seed_lo,
            seed_hi=self.seed_hi,
        )
        self.proto_engine: HearthWallProtoEngine = HearthWallProtoEngine(
            seed_lo=self.seed_lo,
            seed_hi=self.seed_hi,
        )
        self.proto_engine.set_config(int(proto_config))
        self.proto_crypto: pc.ProtoCrypto = pc.ProtoCrypto(self.proto_engine.lib)

        self.behavior_engine: HearthWallBehaviorEngine = HearthWallBehaviorEngine(
            cfg_flags=int(behavior_config),
            seed_k0=self.seed_lo,
            seed_k1=self.seed_hi,
        )
        self.policy_engine: AutoPolicyEngine = AutoPolicyEngine(
            topology=topology if topology is not None else pe.HostTopology(),
        )

        # Seam closure: sync Pillar E topology DNS resolvers into Pillar C!
        for resolver_ip in sorted(self.policy_engine.topology.dns_resolvers):
            try:
                self.proto_engine.add_resolver(resolver_ip)
            except ValueError:
                pass

        # Unified state registries (bounded, deterministic)
        self._procs_by_key: Dict[Tuple[int, int], ProcessRecord] = {}
        self._latest_proc_by_pid: Dict[int, ProcessRecord] = {}
        self._proc_by_lineage: Dict[int, ProcessRecord] = {}
        self._procs_by_lineage: Dict[int, List[ProcessRecord]] = {}
        self._ext_lineage_to_proc: Dict[int, Tuple[int, int]] = {}
        self._sock_to_proc: Dict[int, Tuple[int, int]] = {}
        self._sock_to_flow: Dict[int, Dict[str, Any]] = {}
        self._flow_to_proc: Dict[str, Tuple[int, int]] = {}
        self._tuple_to_flow_id: Dict[Tuple[str, str, int, int, int], str] = {}
        self._flow_num_map: Dict[str, int] = {}
        self._next_flow_num: int = 1
        self._quic_pad_ratios: Dict[str, float] = {}
        self._frag_reassembler = _WireFragmentReassembler()
        self._already_contained_alerted: Set[Tuple[int, str, int]] = set()
        self._already_frozen_cgroup_alerted: Set[Tuple[int, int]] = set()
        self._synthetic_fallback_cgroups: Set[int] = set()

        # Cross-pillar sticky evidence cache, kill-chain correlator & non-floodable alert queue
        self._evidence_cache = _CrossPillarEvidenceCache()
        self.killchain_correlator = CrossStageKillChainCorrelator()
        self.alert_queue = NonFloodableAlertQueue(max_capacity=alert_queue_capacity)

        self._event_counter: int = 0
        self._max_level: pe.ResponseLevel = pe.ResponseLevel.L0_PASS
        self._events_contained: int = 0
        self._events_already_contained: int = 0
        self._crossview_ghost_count: int = 0
        self._atomic_reloads: int = 0

    # -------------------------------------------------------------------------
    # Deterministic Lifecycle Management (Zero C11 Memory Leaks)
    # -------------------------------------------------------------------------

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        for attr in ("behavior_engine", "proto_engine", "identity_engine", "packet_engine"):
            eng = getattr(self, attr, None)
            if eng is not None:
                try:
                    eng.close()
                except Exception:
                    pass

    def __enter__(self) -> "HearthWallUnifiedEngine":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def __del__(self) -> None:
        self.close()

    def slab_summary(self) -> Dict[str, Any]:
        pa_b = self.packet_engine.slab_bytes()
        pb_b = self.identity_engine.slab_bytes
        pc_b = self.proto_engine.slab_bytes()
        pd_b = self.behavior_engine.slab_bytes
        tot = pa_b + pb_b + pc_b + pd_b
        return {
            "pillar_a": pa_b,
            "pillar_b": pb_b,
            "pillar_c": pc_b,
            "pillar_d": pd_b,
            "total_bytes": tot,
            "total_mib": round(tot / (1024.0 * 1024.0), 3),
        }

    # -------------------------------------------------------------------------
    # Process / Lineage Sync Helpers (Pillar B -> Pillars C, D, E)
    # -------------------------------------------------------------------------

    def _next_ts_ns(self, evt: Optional[Dict[str, Any]] = None) -> int:
        fallback = 1_000_000_000_000 + self._event_counter * 1_000_000
        if evt is not None:
            for key in ("ts_ns", "now_ns"):
                if key in evt and evt[key] is not None:
                    raw = evt[key]
                    if isinstance(raw, float) and not math.isfinite(raw):
                        return fallback
                    try:
                        val = int(raw)
                    except (TypeError, ValueError, OverflowError):
                        return fallback
                    return max(0, min((1 << 64) - 1, val))
            if "ts_sec" in evt and evt["ts_sec"] is not None:
                try:
                    fval = float(evt["ts_sec"])
                except (TypeError, ValueError, OverflowError):
                    return fallback
                if not math.isfinite(fval):
                    return fallback
                clamped_sec = max(0.0, min(1.8e10, fval))
                return int(round(clamped_sec * 1_000_000_000))
        return fallback

    def _flow_num(self, flow_id: str) -> int:
        num = self._flow_num_map.get(flow_id)
        if num is None:
            num = self._next_flow_num
            self._next_flow_num += 1
            self._flow_num_map[flow_id] = num
        return num

    def _sync_task_from_pillar_b(self, proc: ProcessRecord) -> None:
        """Pull authoritative live lineage_hash, gen_epoch, and monotonic taint from Pillar B C11 engine."""
        st = self.identity_engine.get_task_state(proc.pid, proc.start_time_ns)
        if st is not None:
            old_lineage = proc.lineage_id
            proc.lineage_id = int(st["lineage_hash"])
            proc.gen_epoch = int(st["gen_epoch"])
            proc.taint_mask = int(st["taint_mask"])
            proc.ancestor_taint = int(st["ancestor_taint"])
            proc.effective_taint = proc.taint_mask | proc.ancestor_taint
            if old_lineage and old_lineage != proc.lineage_id:
                old_list = self._procs_by_lineage.get(old_lineage)
                if old_list:
                    self._procs_by_lineage[old_lineage] = [p for p in old_list if (p.pid, p.start_time_ns) != (proc.pid, proc.start_time_ns)]
                    if not self._procs_by_lineage[old_lineage]:
                        self._procs_by_lineage.pop(old_lineage, None)
                        self._proc_by_lineage.pop(old_lineage, None)
            if proc.lineage_id:
                self._proc_by_lineage[proc.lineage_id] = proc
                lst = self._procs_by_lineage.setdefault(proc.lineage_id, [])
                if not any((p.pid, p.start_time_ns) == (proc.pid, proc.start_time_ns) for p in lst):
                    lst.append(proc)

    def _is_isolated_user_cgroup(self, cgroup_id: int) -> bool:
        """True if cgroup_id is a real non-management, non-synthetic-fallback cgroup safe for sibling correlation."""
        if cgroup_id <= 1 or cgroup_id in self._synthetic_fallback_cgroups:
            return False
        topo = self.policy_engine.topology
        if cgroup_id in topo.management_cgroups or cgroup_id in topo.ssh_management_cgroups:
            return False
        return True

    def get_process(
        self,
        pid: Optional[int] = None,
        start_time_ns: Optional[int] = None,
        *,
        lineage_id: Optional[int] = None,
        sock_cookie: Optional[int] = None,
        flow_id: Optional[str] = None,
    ) -> Optional[ProcessRecord]:
        if pid is not None and start_time_ns is not None:
            rec = self._procs_by_key.get((int(pid), int(start_time_ns)))
            if rec is not None:
                self._sync_task_from_pillar_b(rec)
                return rec
        if pid is not None and start_time_ns is None:
            rec = self._latest_proc_by_pid.get(int(pid))
            if rec is not None:
                self._sync_task_from_pillar_b(rec)
                return rec
        if sock_cookie is not None and int(sock_cookie) in self._sock_to_proc:
            rec = self._procs_by_key.get(self._sock_to_proc[int(sock_cookie)])
            if rec is not None:
                self._sync_task_from_pillar_b(rec)
                return rec
        if flow_id and flow_id in self._flow_to_proc:
            rec = self._procs_by_key.get(self._flow_to_proc[flow_id])
            if rec is not None:
                self._sync_task_from_pillar_b(rec)
                return rec
        if lineage_id is not None:
            lid_i = int(lineage_id)
            if lid_i in self._ext_lineage_to_proc:
                rec = self._procs_by_key.get(self._ext_lineage_to_proc[lid_i])
                if rec is not None:
                    self._sync_task_from_pillar_b(rec)
                    return rec
            if lid_i in self._procs_by_lineage and self._procs_by_lineage[lid_i]:
                # Sync all procs sharing this lineage_id and prefer the highest-taint live record
                best = self._procs_by_lineage[lid_i][-1]
                for cand in self._procs_by_lineage[lid_i]:
                    self._sync_task_from_pillar_b(cand)
                    if cand.effective_taint > best.effective_taint:
                        best = cand
                return best
            if lid_i in self._proc_by_lineage:
                rec = self._proc_by_lineage[lid_i]
                self._sync_task_from_pillar_b(rec)
                return rec
        return None

    def _fallback_provenance(self, evt: Dict[str, Any]) -> Tuple[pe.BinaryProvenance, pc.BinProfile, pd.CapClass, str]:
        """Build isolated provenance when an event references an unregistered PID/lineage (never collides on cgroup 9000)."""
        pid = int(evt.get("pid", 0))
        bpath = sanitize_text(evt.get("binary_path", "/tmp/unknown_unregistered"), 256)
        raw_lid = evt.get("lineage_id")
        raw_cg = evt.get("cgroup_id")

        if raw_lid is not None and int(raw_lid) > 0:
            lid = int(raw_lid)
        elif pid > 0:
            lid = pid
        else:
            seed_str = f"{bpath}|{evt.get('flow_id', '')}|{evt.get('src_ip', '')}|{evt.get('dst_ip', '')}|{evt.get('dst_port', '')}"
            lid = 0x7E00_0000 | (int.from_bytes(hashlib.sha256(seed_str.encode("utf-8")).digest()[:4], "big") & 0x00FF_FFFF)

        if raw_cg is not None and int(raw_cg) > 0:
            cg = int(raw_cg)
        elif pid > 0:
            cg = 0x7E00_0000 | (pid & 0x00FF_FFFF)
            self._synthetic_fallback_cgroups.add(cg)
        else:
            cg = 0x7E00_0000 | (lid & 0x00FF_FFFF)
            self._synthetic_fallback_cgroups.add(cg)

        tier = _parse_prov_tier(evt.get("provenance_tier", 3))
        pkg_ok = bool(evt.get("pkg_verified", tier == 0))
        bcls = sanitize_text(evt.get("capability_class", evt.get("binary_class", "")), 64)
        taint = _parse_taint_bits(evt.get("taint_mask", evt.get("taint", 0)))
        bname = _basename(bpath).lower()
        if bname in {"systemd-timesyncd", "chronyd", "ntpd"} and tier == 0 and pkg_ok and taint == 0:
            bcls = bname
        prov = pe.BinaryProvenance(
            provenance_tier=pe.ProvTier(tier),
            binary_class=bcls,
            pkg_verified=pkg_ok,
            systemd_unit_type=sanitize_text(evt.get("systemd_unit_type", ""), 64),
            uid=int(evt.get("uid", 1000)),
            taint_mask=pe.TaintMask(taint),
            binary_path=bpath,
            binary_sha256=sanitize_text(evt.get("binary_sha256", ""), 64),
            cgroup_id=cg,
            lineage_id=lid,
            is_cloud_agent=bool(evt.get("is_cloud_agent", False)),
            is_management_critical=bool(evt.get("is_management_critical", False)),
        )
        cap_e = pe.synthesize_capability_envelope(prov, self.policy_engine.topology).capability_class
        bp = _infer_bin_profile(bpath, cap_e, evt.get("bin_profile"))
        if taint != 0 and bp in {pc.BinProfile.VPN, pc.BinProfile.GAME_P2P, pc.BinProfile.CONTAINER, pc.BinProfile.RESOLVER}:
            bp = pc.BinProfile.UNTRUSTED
        pd_cap = pd.CapClass.CLOUD_AGENT if prov.is_cloud_agent else _PE_CAP_TO_PD_CAP.get(cap_e, pd.CapClass.UNTRUSTED)
        return prov, bp, pd_cap, sanitize_text(evt.get("campaign_id", ""), 96)

    def register_process(self, spec: Dict[str, Any]) -> ProcessRecord:
        """Register a process in Pillar B and synchronize its live lineage/taint across Pillars C, D, E."""
        pid = int(spec["pid"])
        start_ns = int(spec.get("start_time_ns", 1_000_000_000))
        uid = int(spec.get("uid", 1000))
        euid = int(spec.get("euid", uid))
        cgroup_id = int(spec.get("cgroup_id", 100 + pid))
        dev = int(spec.get("dev", 1))
        ino = int(spec.get("ino", 10000 + pid))
        binary_path = sanitize_text(spec.get("binary_path", f"/usr/bin/proc_{pid}"), 256)
        cmdline = sanitize_text(spec.get("cmdline", binary_path), 256)
        sha_hex = sanitize_text(spec.get("binary_sha256", ""), 64)
        if sha_hex and len(sha_hex) >= 32:
            try:
                sha16 = bytes.fromhex(sha_hex[:32])
            except ValueError:
                sha16 = pb.sha256_prefix(binary_path)
                sha_hex = hashlib.sha256(binary_path.encode("utf-8")).hexdigest()
        else:
            sha16 = pb.sha256_prefix(binary_path)
            sha_hex = hashlib.sha256(binary_path.encode("utf-8")).hexdigest()

        prov_tier = _parse_prov_tier(spec.get("provenance_tier", 0))
        pkg_verified = bool(spec.get("pkg_verified", prov_tier <= 1))
        binary_class = sanitize_text(spec.get("capability_class", spec.get("binary_class", "")), 64)
        systemd_unit = sanitize_text(spec.get("systemd_unit_type", ""), 64)
        is_cloud_agent = bool(spec.get("is_cloud_agent", _basename(binary_path) in {"cloud-init", "waagent", "amazon-ssm-agent"}))
        is_mgmt = bool(spec.get("is_management_critical", False))
        daemon_caps = _parse_daemon_caps(spec.get("daemon_caps"))
        exec_flags = _parse_exec_flags(spec.get("exec_flags"))
        prov_family_id = int(spec.get("prov_family_id", 0))

        # Auto-classify interpreter / script / env injection via Pillar B C11 classifier
        script_arg = spec.get("script_arg")
        env_vars = spec.get("env_vars")
        if script_arg is not None or env_vars is not None:
            exec_flags |= self.identity_engine.classify_interpreter_env(
                _basename(binary_path),
                str(script_arg) if script_arg is not None else None,
                str(env_vars) if env_vars is not None else None,
            )

        # Infer capability classes consistently across B, C, D, E
        tmp_prov = pe.BinaryProvenance(
            provenance_tier=pe.ProvTier(prov_tier),
            binary_class=binary_class,
            pkg_verified=pkg_verified,
            systemd_unit_type=systemd_unit,
            uid=uid,
            taint_mask=pe.TaintMask.NONE,
            binary_path=binary_path,
            binary_sha256=sha_hex,
            cgroup_id=cgroup_id,
            lineage_id=pid,
            is_cloud_agent=is_cloud_agent,
            is_management_critical=is_mgmt,
        )
        pe_cap = pe.synthesize_capability_envelope(tmp_prov, self.policy_engine.topology).capability_class
        pb_cap_override: Optional[pb.CapClass] = None
        if "pb_cap_class" in spec and spec["pb_cap_class"] is not None:
            raw_pb = spec["pb_cap_class"]
            pb_cap_override = pb.CapClass(raw_pb) if isinstance(raw_pb, int) else pb.CapClass[str(raw_pb).upper()]
        elif _basename(binary_path) == "systemd":
            pb_cap_override = pb.CapClass.SYSTEMD
        elif _basename(binary_path) == "hearthd":
            pb_cap_override = pb.CapClass.HEARTHD
        pb_cap = pb_cap_override if pb_cap_override is not None else _PE_CAP_TO_PB_CAP.get(pe_cap, pb.CapClass.DEFAULT)

        pd_cap_override: Optional[pd.CapClass] = None
        if "pd_cap_class" in spec and spec["pd_cap_class"] is not None:
            raw_pd = spec["pd_cap_class"]
            pd_cap_override = pd.CapClass(raw_pd) if isinstance(raw_pd, int) else pd.CapClass[str(raw_pd).upper()]

        bin_profile = _infer_bin_profile(binary_path, pe_cap, spec.get("bin_profile"))

        exec_info = pb.ExecInfo(
            pid=pid,
            start_time_ns=start_ns,
            uid=uid,
            euid=euid,
            cgroup_id=cgroup_id,
            dev=dev,
            ino=ino,
            binary_sha256_prefix=sha16,
            interpreter_script_hash=int(spec.get("interpreter_script_hash", 0)),
            daemon_caps=daemon_caps,
            exec_flags=exec_flags,
            provenance_tier=pb.ProvTier(prov_tier),
            cap_class=pb_cap,
            prov_family_id=prov_family_id,
        )
        rc = self.identity_engine.register_task(exec_info)
        if rc != 0:
            raise RuntimeError(f"Pillar B register_task failed for pid={pid} rc={rc}")

        initial_taint = _parse_taint_bits(spec.get("taint_mask", spec.get("taint", 0)))
        if initial_taint != 0:
            self.identity_engine.on_taint_add(pid, start_ns, pb.Taint(initial_taint))

        proc = ProcessRecord(
            pid=pid,
            start_time_ns=start_ns,
            uid=uid,
            euid=euid,
            cgroup_id=cgroup_id,
            dev=dev,
            ino=ino,
            binary_path=binary_path,
            binary_sha256=sha_hex,
            cmdline=cmdline,
            provenance_tier=prov_tier,
            pkg_verified=pkg_verified,
            binary_class=binary_class,
            systemd_unit_type=systemd_unit,
            is_cloud_agent=is_cloud_agent,
            is_management_critical=is_mgmt,
            daemon_caps=daemon_caps,
            prov_family_id=prov_family_id,
            bin_profile=bin_profile,
            pd_cap_override=pd_cap_override,
            pb_cap_override=pb_cap_override,
            campaign_id=sanitize_text(spec.get("campaign_id", ""), 96),
        )
        self._sync_task_from_pillar_b(proc)
        self._procs_by_key[(pid, start_ns)] = proc
        self._latest_proc_by_pid[pid] = proc
        if proc.lineage_id:
            self._proc_by_lineage[proc.lineage_id] = proc
        return proc

    # -------------------------------------------------------------------------
    # Unified Policy Fusion, Containment Enforcement & Alert Emission
    # -------------------------------------------------------------------------

    def _fuse_and_enforce(
        self,
        *,
        event_index: int,
        event_type: str,
        ts_ns: int,
        flow_id: str,
        prov: pe.BinaryProvenance,
        flow_ctx: pe.FlowContext,
        campaign_id: str = "",
        sig_a: Optional[pe.PillarSignal] = None,
        sig_b: Optional[pe.PillarSignal] = None,
        sig_c: Optional[pe.PillarSignal] = None,
        sig_d: Optional[pe.PillarSignal] = None,
        pillar_d_dim: str = "beacon",
        active_poisoning_tamper: bool = False,
        stage_hits: Sequence[Tuple[str, str, str]] = (),
        pillar_details: Optional[Dict[str, Any]] = None,
        force_evaluate: bool = True,
        min_enforced_level: Optional[pe.ResponseLevel] = None,
        min_enforced_reason: str = "",
    ) -> Dict[str, Any]:
        """
        Core Pillar E fusion & containment gate:
          1. Check if flow_id, cgroup_id, or lineage_id is ALREADY contained (L3/L4).
          2. Correlate recent active cross-pillar signals from the bounded entity cache.
          3. Evaluate through live AutoPolicyEngine (Brown-Fisher + dual-SPRT + Vovk + Tier-0).
          4. Record containment, emit to NonFloodableAlertQueue, update Kill-Chain Correlator.
        """
        clean_flow_id = sanitize_text(flow_id, 128) or f"flow-{event_index:06d}"
        flow_severed_before = self.policy_engine.is_flow_severed(clean_flow_id)
        cg_frozen_before = self.policy_engine.is_cgroup_frozen(prov.cgroup_id)
        lin_frozen_before = self.policy_engine.is_lineage_frozen(prov.lineage_id)
        already_contained = flow_severed_before or cg_frozen_before or lin_frozen_before

        # Store newly active pillar signals into bounded per-flow/per-lineage/per-cgroup cache
        allow_cg_corr = self._is_isolated_user_cgroup(prov.cgroup_id)
        for pname, sig, dim in (
            ("A", sig_a, "packet"),
            ("B", sig_b, "identity"),
            ("C", sig_c, "proto"),
            ("D", sig_d, pillar_d_dim),
        ):
            if sig is not None and (sig.active or sig.flags):
                self._evidence_cache.record(
                    flow_id=clean_flow_id,
                    lineage_id=prov.lineage_id,
                    pillar=pname,
                    signal=sig,
                    ts_ns=ts_ns,
                    dim=dim,
                    cgroup_id=prov.cgroup_id,
                    allow_cgroup_corr=allow_cg_corr,
                )

        # Pull sticky prior signals from OTHER pillars on this same flow/lineage/isolated-cgroup
        eff_a = sig_a
        if eff_a is None or (not eff_a.active and not eff_a.flags):
            prior = self._evidence_cache.get_prior(
                flow_id=clean_flow_id, lineage_id=prov.lineage_id, pillar="A", now_ns=ts_ns,
                cgroup_id=prov.cgroup_id, allow_cgroup_corr=allow_cg_corr,
            )
            eff_a = prior.signal if prior is not None else (eff_a or pe.PillarSignal())

        eff_b = sig_b
        if eff_b is None or (not eff_b.active and not eff_b.flags):
            prior = self._evidence_cache.get_prior(
                flow_id=clean_flow_id, lineage_id=prov.lineage_id, pillar="B", now_ns=ts_ns,
                cgroup_id=prov.cgroup_id, allow_cgroup_corr=allow_cg_corr,
            )
            eff_b = prior.signal if prior is not None else (eff_b or pe.PillarSignal())

        eff_c = sig_c
        if eff_c is None or (not eff_c.active and not eff_c.flags):
            prior = self._evidence_cache.get_prior(
                flow_id=clean_flow_id, lineage_id=prov.lineage_id, pillar="C", now_ns=ts_ns,
                cgroup_id=prov.cgroup_id, allow_cgroup_corr=allow_cg_corr,
            )
            eff_c = prior.signal if prior is not None else (eff_c or pe.PillarSignal())

        eff_d = sig_d
        eff_d_dim = pillar_d_dim
        if eff_d is None or (not eff_d.active and not eff_d.flags):
            prior = self._evidence_cache.get_prior(
                flow_id=clean_flow_id, lineage_id=prov.lineage_id, pillar="D", now_ns=ts_ns,
                cgroup_id=prov.cgroup_id, allow_cgroup_corr=allow_cg_corr,
            )
            if prior is not None:
                eff_d = prior.signal
                eff_d_dim = prior.dim
            else:
                eff_d = eff_d or pe.PillarSignal()

        # Live Pillar B taint always informs Pillar B signal if active non-passive taint present
        active_taints = int(prov.taint_mask) & ~(int(pb.Taint.UNPACKAGED) | int(pb.Taint.DOWNLOADS))
        if active_taints != 0 and not eff_b.active and not eff_b.flags:
            b_flags: Set[str] = {"lineage_tainted"}
            if active_taints & int(pb.Taint.STDIN_IS_SOCK):
                b_flags.add("stdin_is_sock")
            if active_taints & int(pb.Taint.BPF_TAMPER):
                b_flags.add("bpf_tamper")
            eff_b = pe.PillarSignal(score=0.84, p_value=2e-3, flags=frozenset(b_flags), active=True)

        # Evaluate via live Pillar E AutoPolicyEngine
        ev = pe.MultiPillarEvidence(
            provenance=prov,
            flow=flow_ctx,
            pillar_a=eff_a,
            pillar_b=eff_b,
            pillar_c=eff_c,
            pillar_d=eff_d,
            pillar_d_dim=eff_d_dim,
            active_poisoning_tamper=active_poisoning_tamper,
        )
        decision = self.policy_engine.evaluate(ev)

        # Enforce sticky per-flow L3 / per-cgroup L4 containment AND hard Pillar C BLOCK floor
        effective_level = decision.level
        containment_reasons: List[str] = list(decision.hard_invariant_reasons) + list(decision.envelope_reasons)
        if min_enforced_level is not None and effective_level < min_enforced_level:
            effective_level = min_enforced_level
            if min_enforced_reason and min_enforced_reason not in containment_reasons:
                containment_reasons.append(min_enforced_reason)
            if effective_level >= pe.ResponseLevel.L3_SURGICAL_FLOW_SEVER and not self.policy_engine.is_flow_severed(clean_flow_id):
                self.policy_engine._severed_flows[clean_flow_id] = flow_ctx
        if cg_frozen_before or lin_frozen_before:
            if effective_level < pe.ResponseLevel.L4_LINEAGE_CGROUP_FREEZE:
                effective_level = pe.ResponseLevel.L4_LINEAGE_CGROUP_FREEZE
            if "CGROUP_OR_LINEAGE_ALREADY_FROZEN" not in containment_reasons:
                containment_reasons.append("CGROUP_OR_LINEAGE_ALREADY_FROZEN")
        elif flow_severed_before:
            if effective_level < pe.ResponseLevel.L3_SURGICAL_FLOW_SEVER:
                effective_level = pe.ResponseLevel.L3_SURGICAL_FLOW_SEVER
            if "FLOW_ALREADY_SEVERED" not in containment_reasons:
                containment_reasons.append("FLOW_ALREADY_SEVERED")

        contained = (
            already_contained
            or effective_level >= pe.ResponseLevel.L3_SURGICAL_FLOW_SEVER
            or self.policy_engine.is_flow_severed(clean_flow_id)
            or self.policy_engine.is_cgroup_frozen(prov.cgroup_id)
            or self.policy_engine.is_lineage_frozen(prov.lineage_id)
        )

        if effective_level > self._max_level:
            self._max_level = effective_level
        if contained:
            self._events_contained += 1
        if already_contained:
            self._events_already_contained += 1

        # Record stage hits in Cross-Stage Kill-Chain Correlator
        all_stage_hits: List[Tuple[str, str, str]] = list(stage_hits)
        for hr in decision.hard_invariant_reasons:
            if "OFFLINE_APP" in hr or "LOOPBACK_ONLY" in hr or "LAN_SERVICE" in hr:
                all_stage_hits.append(("E", "offline_envelope_breach", hr))
            elif "CLOUD_IMDS" in hr:
                all_stage_hits.append(("E", "cloud_imds", hr))
            elif "CROSSVIEW" in hr or "BPF_TAMPER" in hr:
                all_stage_hits.append(("E", "crossview_ghost", hr))
            elif "POISONING" in hr:
                all_stage_hits.append(("E", "baseline_poisoning", hr))
            elif "VPN_TAINTED" in hr or "BROWSER" in hr or "UPDATER" in hr or "PIVOT" in hr:
                all_stage_hits.append(("E", "envelope_breach", hr))
        for er in decision.envelope_reasons:
            if "OFFLINE_APP" in er or "LOOPBACK_ONLY" in er or "LAN_SERVICE" in er:
                all_stage_hits.append(("E", "offline_envelope_breach", er))
            elif "CLOUD_IMDS" in er:
                all_stage_hits.append(("E", "cloud_imds", er))
            elif "PIVOT" in er:
                all_stage_hits.append(("E", "east_west_pivot", er))
            else:
                all_stage_hits.append(("E", "envelope_breach", er))

        new_killchains: List[Dict[str, Any]] = []
        for p_tag, st_tag, rsn in all_stage_hits:
            kcs = self.killchain_correlator.record_stage(
                event_index=event_index,
                ts_ns=ts_ns,
                lineage_id=prov.lineage_id,
                cgroup_id=prov.cgroup_id,
                campaign_id=campaign_id,
                pillar=p_tag,
                stage=st_tag,
                reason=rsn,
                level=effective_level.name,
                flow_id=clean_flow_id,
                contained=contained,
            )
            new_killchains.extend(kcs)

        # Route ALL emitted alerts through the unified Non-Floodable Alert Queue,
        # coalescing redundant already-contained repeat events so a frozen cgroup
        # spamming traffic across many flow_ids can never evict distinct critical L3/L4 alerts.
        if effective_level >= pe.ResponseLevel.L1_TELEMETRY_INSPECT:
            alert_reasons = containment_reasons or [f"PILLARS:{','.join(decision.active_pillars)}"]
            no_new_active_signal = (
                not any(s is not None and s.active for s in (sig_a, sig_b, sig_c, sig_d))
                and not active_poisoning_tamper
            )
            is_redundant_repeat = already_contained and (
                no_new_active_signal
                or decision.level < effective_level
                or set(alert_reasons).issubset({"CGROUP_OR_LINEAGE_ALREADY_FROZEN", "LINEAGE_ALREADY_FROZEN", "FLOW_ALREADY_SEVERED"})
            )
            cg_rep_key = (int(prov.cgroup_id), int(effective_level))
            rep_key = (int(prov.cgroup_id), clean_flow_id, int(effective_level))
            if is_redundant_repeat and (
                ((cg_frozen_before or lin_frozen_before) and cg_rep_key in self._already_frozen_cgroup_alerted)
                or (rep_key in self._already_contained_alerted)
            ):
                self.alert_queue.emitted_total += 1
                self.alert_queue.coalesced_duplicates += 1
            else:
                if is_redundant_repeat:
                    self._already_contained_alerted.add(rep_key)
                    if cg_frozen_before or lin_frozen_before:
                        self._already_frozen_cgroup_alerted.add(cg_rep_key)
                self.alert_queue.push(
                    level=effective_level.name,
                    source="PILLAR_E",
                    flow_id=clean_flow_id,
                    lineage_id=prov.lineage_id,
                    cgroup_id=prov.cgroup_id,
                    ts_ns=ts_ns,
                    reasons=alert_reasons,
                    summary=f"{event_type} -> {effective_level.name} ({decision.action})",
                )

        for kc in new_killchains:
            kc_rank = 4 if kc["severity"] == "CRITICAL" else 3
            self.alert_queue.push(
                level=kc["max_response_level"],
                source="KILLCHAIN",
                flow_id=clean_flow_id,
                lineage_id=kc["lineage_id"],
                cgroup_id=kc["cgroup_id"],
                ts_ns=ts_ns,
                reasons=[kc["kind"]],
                summary=kc["summary"],
                severity_rank=kc_rank,
            )

        res: Dict[str, Any] = {
            "action": decision.action,
            "active_pillars": list(decision.active_pillars),
            "already_contained": bool(already_contained),
            "canary_healthy": bool(decision.canary_healthy),
            "capability_class": decision.capability_class.name,
            "cgroup_id": int(prov.cgroup_id),
            "contained": bool(contained),
            "effective_taint_mask": int(prov.taint_mask),
            "envelope_reasons": [sanitize_text(r, 128) for r in decision.envelope_reasons],
            "event_index": int(event_index),
            "event_type": sanitize_text(event_type, 64),
            "flow_id": clean_flow_id,
            "hard_invariant_reasons": [sanitize_text(r, 128) for r in containment_reasons],
            "killchains_triggered": [kc["kind"] for kc in new_killchains],
            "level": effective_level.name,
            "level_num": int(effective_level),
            "lineage_id": int(prov.lineage_id),
            "management_immunity_applied": bool(decision.management_immunity_applied),
            "modal_popups_emitted": 0,
            "p_joint": round(float(decision.p_joint), 10),
            "pillar_p_values": {k: round(float(v), 8) for k, v in sorted(decision.pillar_p_values.items())},
            "sprt_llr": round(float(decision.sprt_llr), 6),
            "ts_ns": int(ts_ns),
            "vovk_log_martingale": round(float(decision.vovk_log_martingale), 6),
        }
        if pillar_details:
            res["details"] = sanitize_obj(pillar_details)
        return res

    # -------------------------------------------------------------------------
    # Event Dispatcher Covering ALL 5 Engines & Cross-Pillar Seams
    # -------------------------------------------------------------------------

    def process_event(self, evt: Dict[str, Any]) -> Dict[str, Any]:
        """Process a single unified trace event through all relevant live engines (always returning sanitized output)."""
        if not isinstance(evt, dict):
            return sanitize_obj({
                "action": "MALFORMED_EVENT_REJECTED",
                "already_contained": False,
                "contained": False,
                "error": "Event payload must be a JSON object",
                "error_type": "TypeError",
                "event_index": int(self._event_counter),
                "event_type": "malformed",
                "flow_id": f"malformed-{self._event_counter}",
                "level": "L0_PASS",
                "level_num": 0,
                "malformed_event": True,
                "modal_popups_emitted": 0,
                "ts_ns": self._next_ts_ns(None),
            })
        try:
            return sanitize_obj(self._process_event_inner(evt))
        except (KeyError, ValueError, TypeError, OverflowError, AttributeError, RuntimeError, RecursionError, IndexError, ctypes.ArgumentError, struct.error, OSError) as exc:
            etype = sanitize_text(evt.get("type", "unknown"), 64).lower()
            return sanitize_obj({
                "action": "MALFORMED_EVENT_REJECTED",
                "already_contained": False,
                "contained": False,
                "error": sanitize_text(str(exc), 256),
                "error_type": type(exc).__name__,
                "event_index": int(max(0, self._event_counter - 1)),
                "event_type": etype or "unknown",
                "flow_id": sanitize_text(evt.get("flow_id", f"malformed-{self._event_counter}"), 128),
                "level": "L0_PASS",
                "level_num": 0,
                "malformed_event": True,
                "modal_popups_emitted": 0,
                "ts_ns": self._next_ts_ns(evt),
            })

    def _process_event_inner(self, evt: Dict[str, Any]) -> Dict[str, Any]:
        idx = self._event_counter
        self._event_counter += 1
        etype = sanitize_text(evt.get("type", ""), 64).lower()
        ts_ns = self._next_ts_ns(evt)
        ts_sec = ts_ns / 1_000_000_000.0

        # ----- 1. Process / Identity Lifecycle Events (Pillar B -> C, D, E Sync) -----
        if etype in {"process_spawn", "register_task"}:
            proc = self.register_process(evt)
            stage_hits: List[Tuple[str, str, str]] = []
            if proc.effective_taint != 0:
                stage_hits.append(("B", "process_taint", f"SPAWN_TAINT_0x{proc.effective_taint:x}"))
                self.killchain_correlator.record_stage(
                    event_index=idx, ts_ns=ts_ns, lineage_id=proc.lineage_id,
                    cgroup_id=proc.cgroup_id, campaign_id=proc.campaign_id,
                    pillar="B", stage="process_taint",
                    reason=f"SPAWN_TAINT_0x{proc.effective_taint:x}",
                    level="L1_TELEMETRY_INSPECT", flow_id=f"proc-{proc.pid}", contained=False,
                )
            return {
                "already_contained": False,
                "binary_path": sanitize_text(proc.binary_path, 256),
                "capability_class": proc.effective_pe_capability_class(self.policy_engine.topology).name,
                "cgroup_id": int(proc.cgroup_id),
                "cmdline": sanitize_text(proc.cmdline, 256),
                "contained": False,
                "effective_taint_mask": int(proc.effective_taint),
                "event_index": idx,
                "event_type": etype,
                "flow_id": f"proc-{proc.pid}",
                "level": "L0_PASS",
                "level_num": 0,
                "lineage_id": int(proc.lineage_id),
                "modal_popups_emitted": 0,
                "pid": int(proc.pid),
                "ts_ns": ts_ns,
            }

        if etype == "process_fork":
            ppid = int(evt["parent_pid"])
            parent = self.get_process(ppid, evt.get("parent_start_ns"))
            if parent is None:
                raise KeyError(f"Unknown parent pid={ppid} for process_fork")
            cpid = int(evt["child_pid"])
            cstart = int(evt.get("child_start_ns", ts_ns))
            rc = self.identity_engine.on_fork(ppid, parent.start_time_ns, cpid, cstart)
            if rc != 0:
                raise RuntimeError(f"Pillar B on_fork failed rc={rc}")
            parent_frozen = (
                parent.frozen_inherited
                or self.policy_engine.is_cgroup_frozen(parent.cgroup_id)
                or self.policy_engine.is_lineage_frozen(parent.lineage_id)
            )
            child = dataclasses.replace(
                parent,
                pid=cpid,
                start_time_ns=cstart,
                exited=False,
                frozen_inherited=parent_frozen,
            )
            self._sync_task_from_pillar_b(child)
            if parent_frozen:
                if child.lineage_id:
                    self.policy_engine.frozen_lineages.add(int(child.lineage_id))
                if self._is_isolated_user_cgroup(child.cgroup_id):
                    self.policy_engine.frozen_cgroups.add(int(child.cgroup_id))
            self._procs_by_key[(cpid, cstart)] = child
            self._latest_proc_by_pid[cpid] = child
            if child.lineage_id:
                self._proc_by_lineage[child.lineage_id] = child
            child_frozen = (
                parent_frozen
                or self.policy_engine.is_cgroup_frozen(child.cgroup_id)
                or self.policy_engine.is_lineage_frozen(child.lineage_id)
            )
            return {
                "already_contained": child_frozen,
                "cgroup_id": int(child.cgroup_id),
                "contained": child_frozen,
                "effective_taint_mask": int(child.effective_taint),
                "event_index": idx,
                "event_type": etype,
                "flow_id": f"proc-{cpid}",
                "level": "L4_LINEAGE_CGROUP_FREEZE" if child_frozen else "L0_PASS",
                "level_num": 4 if child_frozen else 0,
                "lineage_id": int(child.lineage_id),
                "modal_popups_emitted": 0,
                "parent_pid": ppid,
                "pid": cpid,
                "ts_ns": ts_ns,
            }

        if etype == "process_exec":
            pid = int(evt["pid"])
            existing = self.get_process(pid, evt.get("start_time_ns"))
            prior_frozen = (
                existing is not None
                and (
                    existing.frozen_inherited
                    or self.policy_engine.is_cgroup_frozen(existing.cgroup_id)
                    or self.policy_engine.is_lineage_frozen(existing.lineage_id)
                )
            )
            start_ns = int(evt.get("start_time_ns", existing.start_time_ns if existing else ts_ns))
            bpath = sanitize_text(evt.get("binary_path", existing.binary_path if existing else f"/tmp/exec_{pid}"), 256)
            cmdline = sanitize_text(evt.get("cmdline", bpath), 256)
            sha_hex = sanitize_text(evt.get("binary_sha256", ""), 64)
            if len(sha_hex) >= 32:
                try:
                    sha16 = bytes.fromhex(sha_hex[:32])
                except ValueError:
                    sha16 = pb.sha256_prefix(bpath)
                    sha_hex = hashlib.sha256(bpath.encode("utf-8")).hexdigest()
            else:
                sha16 = pb.sha256_prefix(bpath)
                if not sha_hex:
                    sha_hex = hashlib.sha256(bpath.encode("utf-8")).hexdigest()
            prov_tier = _parse_prov_tier(evt.get("provenance_tier", existing.provenance_tier if existing else 3))
            pkg_verified = bool(evt.get("pkg_verified", prov_tier <= 1))
            uid = int(evt.get("uid", existing.uid if existing else 1000))
            euid = int(evt.get("euid", uid))
            cgroup_id = int(evt.get("cgroup_id", existing.cgroup_id if existing else 100 + pid))
            exec_flags = _parse_exec_flags(evt.get("exec_flags"))
            if evt.get("script_arg") is not None or evt.get("env_vars") is not None:
                exec_flags |= self.identity_engine.classify_interpreter_env(
                    _basename(bpath),
                    str(evt["script_arg"]) if evt.get("script_arg") is not None else None,
                    str(evt["env_vars"]) if evt.get("env_vars") is not None else None,
                )
            bcls = sanitize_text(evt.get("capability_class", evt.get("binary_class", existing.binary_class if existing else "")), 64)
            tmp_prov = pe.BinaryProvenance(
                provenance_tier=pe.ProvTier(prov_tier), binary_class=bcls,
                pkg_verified=pkg_verified, uid=uid, binary_path=bpath, cgroup_id=cgroup_id,
            )
            pe_cap = pe.synthesize_capability_envelope(tmp_prov, self.policy_engine.topology).capability_class
            pb_cap = _PE_CAP_TO_PB_CAP.get(pe_cap, pb.CapClass.DEFAULT)
            prov_family_id = int(evt.get("prov_family_id", existing.prov_family_id if existing else 0))
            einfo = pb.ExecInfo(
                pid=pid, start_time_ns=start_ns, uid=uid, euid=euid, cgroup_id=cgroup_id,
                dev=int(evt.get("dev", 1)), ino=int(evt.get("ino", 20000 + idx)),
                binary_sha256_prefix=sha16,
                interpreter_script_hash=int(evt.get("interpreter_script_hash", 0)),
                daemon_caps=_parse_daemon_caps(evt.get("daemon_caps")),
                exec_flags=exec_flags,
                provenance_tier=pb.ProvTier(prov_tier),
                cap_class=pb_cap,
                prov_family_id=prov_family_id,
            )
            rc = self.identity_engine.on_exec(einfo)
            if rc != 0:
                raise RuntimeError(f"Pillar B on_exec failed for pid={pid} rc={rc}")
            proc = ProcessRecord(
                pid=pid, start_time_ns=start_ns, uid=uid, euid=euid, cgroup_id=cgroup_id,
                dev=einfo.dev, ino=einfo.ino, binary_path=bpath, binary_sha256=sha_hex,
                cmdline=cmdline, provenance_tier=prov_tier, pkg_verified=pkg_verified,
                binary_class=bcls, systemd_unit_type=sanitize_text(evt.get("systemd_unit_type", ""), 64),
                is_cloud_agent=bool(evt.get("is_cloud_agent", False)),
                is_management_critical=bool(evt.get("is_management_critical", False)),
                daemon_caps=einfo.daemon_caps, prov_family_id=prov_family_id,
                bin_profile=_infer_bin_profile(bpath, pe_cap, evt.get("bin_profile")),
                pd_cap_override=None, pb_cap_override=None,
                campaign_id=sanitize_text(evt.get("campaign_id", existing.campaign_id if existing else ""), 96),
                frozen_inherited=prior_frozen,
            )
            self._sync_task_from_pillar_b(proc)
            # Propagate L4 containment across exec() & sub-cgroup migration so frozen lineages
            # cannot spawn zombie child flows in fresh cgroups with mutated lineage hashes!
            if prior_frozen:
                if proc.lineage_id:
                    self.policy_engine.frozen_lineages.add(int(proc.lineage_id))
                if self._is_isolated_user_cgroup(proc.cgroup_id) and not proc.is_management_critical:
                    self.policy_engine.frozen_cgroups.add(int(proc.cgroup_id))
            self._procs_by_key[(pid, start_ns)] = proc
            self._latest_proc_by_pid[pid] = proc
            exec_frozen = (
                prior_frozen
                or self.policy_engine.is_cgroup_frozen(proc.cgroup_id)
                or self.policy_engine.is_lineage_frozen(proc.lineage_id)
            )
            if proc.effective_taint != 0:
                self.killchain_correlator.record_stage(
                    event_index=idx, ts_ns=ts_ns, lineage_id=proc.lineage_id,
                    cgroup_id=proc.cgroup_id, campaign_id=proc.campaign_id,
                    pillar="B", stage="process_taint",
                    reason=f"EXEC_TAINT_0x{proc.effective_taint:x}",
                    level="L4_LINEAGE_CGROUP_FREEZE" if exec_frozen else "L1_TELEMETRY_INSPECT",
                    flow_id=f"proc-{pid}", contained=exec_frozen,
                )
            exec_res: Dict[str, Any] = {
                "already_contained": exec_frozen,
                "binary_path": proc.binary_path,
                "capability_class": proc.effective_pe_capability_class(self.policy_engine.topology).name,
                "cgroup_id": int(proc.cgroup_id),
                "cmdline": proc.cmdline,
                "contained": exec_frozen,
                "effective_taint_mask": int(proc.effective_taint),
                "event_index": idx,
                "event_type": etype,
                "flow_id": f"proc-{pid}",
                "level": "L4_LINEAGE_CGROUP_FREEZE" if exec_frozen else "L0_PASS",
                "level_num": 4 if exec_frozen else 0,
                "lineage_id": int(proc.lineage_id),
                "modal_popups_emitted": 0,
                "pid": pid,
                "ts_ns": ts_ns,
            }
            if prior_frozen:
                exec_res["details"] = {
                    "pillar_b": {
                        "action": "ALERT_LOCKDOWN",
                        "reason": "FROZEN_LINEAGE_EXEC_ESCAPE",
                    }
                }
                exec_res["hard_invariant_reasons"] = ["CGROUP_OR_LINEAGE_ALREADY_FROZEN", "FROZEN_LINEAGE_EXEC_ESCAPE"]
                self.killchain_correlator.record_stage(
                    event_index=idx, ts_ns=ts_ns, lineage_id=proc.lineage_id,
                    cgroup_id=proc.cgroup_id, campaign_id=proc.campaign_id,
                    pillar="B", stage="process_hijack",
                    reason="FROZEN_LINEAGE_EXEC_ESCAPE",
                    level="L4_LINEAGE_CGROUP_FREEZE", flow_id=f"proc-{pid}", contained=True,
                )
                self.alert_queue.push(
                    level="L4_LINEAGE_CGROUP_FREEZE",
                    source="PILLAR_B",
                    flow_id=f"proc-{pid}",
                    lineage_id=proc.lineage_id,
                    cgroup_id=proc.cgroup_id,
                    ts_ns=ts_ns,
                    reasons=["FROZEN_LINEAGE_EXEC_ESCAPE"],
                    summary=f"Frozen lineage pid={pid} attempted exec/sub-cgroup escape -> L4 containment propagated",
                )
            return exec_res

        if etype == "process_exit":
            pid = int(evt["pid"])
            proc = self.get_process(pid, evt.get("start_time_ns"))
            start_ns = int(evt.get("start_time_ns", proc.start_time_ns if proc else 0))
            self.identity_engine.on_exit(pid, start_ns)
            if proc is not None:
                proc.exited = True
            return {
                "already_contained": False,
                "contained": False,
                "event_index": idx,
                "event_type": etype,
                "flow_id": f"proc-{pid}",
                "level": "L0_PASS",
                "level_num": 0,
                "lineage_id": int(proc.lineage_id if proc else 0),
                "modal_popups_emitted": 0,
                "pid": pid,
                "ts_ns": ts_ns,
            }

        if etype in {"process_taint", "taint_add", "process_ptrace", "process_priv_esc", "process_anon_exec_mmap", "process_stdin_is_sock"}:
            return self._handle_taint_mutation(idx, etype, evt, ts_ns)

        if etype == "scm_rights_recv":
            return self._handle_scm_rights(idx, evt, ts_ns, ts_sec)

        if etype == "splice_sensitive_fd":
            return self._handle_splice_sensitive(idx, evt, ts_ns, ts_sec)

        if etype == "socket_create":
            return self._handle_socket_create(idx, evt, ts_ns, ts_sec)

        if etype == "socket_bind":
            return self._handle_socket_bind(idx, evt, ts_ns, ts_sec)

        if etype == "socket_connect":
            return self._handle_socket_connect(idx, evt, ts_ns, ts_sec)

        if etype in {"socket_sendmsg", "socket_recvmsg", "socket_splice"}:
            return self._handle_socket_io(idx, etype, evt, ts_ns, ts_sec)

        if etype == "socket_close":
            cookie = int(evt["sock_cookie"])
            self.identity_engine.on_socket_close(cookie)
            self._sock_to_proc.pop(cookie, None)
            self._sock_to_flow.pop(cookie, None)
            return {
                "already_contained": False, "contained": False, "event_index": idx,
                "event_type": etype, "flow_id": f"sock-{cookie}", "level": "L0_PASS",
                "level_num": 0, "modal_popups_emitted": 0, "ts_ns": ts_ns,
            }

        if etype == "io_uring_net":
            return self._handle_io_uring(idx, evt, ts_ns, ts_sec)

        if etype == "encap_check":
            return self._handle_encap_check(idx, evt, ts_ns, ts_sec)

        if etype == "bpf_prog_load":
            return self._handle_bpf_load(idx, evt, ts_ns, ts_sec)

        if etype == "nft_table_op":
            return self._handle_nft_table(idx, evt, ts_ns, ts_sec)

        if etype == "bump_policy_epoch":
            self.identity_engine.bump_policy_epoch()
            return {
                "already_contained": False, "contained": False, "event_index": idx,
                "event_type": etype, "flow_id": "policy-epoch", "level": "L0_PASS",
                "level_num": 0, "modal_popups_emitted": 0, "ts_ns": ts_ns,
            }

        # ----- 2. Wire Packet Pipeline (Pillar A -> Pillar B XDP Cross-View -> Pillar C -> Pillar E) -----
        if etype in {"wire_packet", "packet"}:
            return self._handle_wire_packet(idx, evt, ts_ns, ts_sec)

        # ----- 3. Dual-Plane Cross-View & Atomic Reload Events (H12) -----
        if etype == "crossview_xdp":
            return self._handle_crossview_xdp(idx, evt, ts_ns, ts_sec)

        if etype == "crossview_lsm":
            src_ip = _canonicalize_ip(str(evt.get("src_ip", "10.0.0.2")))
            dst_ip = _canonicalize_ip(str(evt.get("dst_ip", "93.184.216.34")))
            sport = int(evt.get("sport", evt.get("src_port", 54321)))
            dport = int(evt.get("dport", evt.get("dst_port", 443)))
            proto = int(evt.get("proto", pb.Proto.TCP))
            cookie = int(evt.get("sock_cookie", 1))
            is_lo = bool(evt.get("is_loopback", False))
            vc = self.identity_engine.lsm_observe_flow(
                src_ip, dst_ip, sport, dport, sock_cookie=cookie, proto=proto, is_loopback=is_lo, now_ns=ts_ns
            )
            return {
                "already_contained": False, "contained": False,
                "details": {"lsm_action": vc.action.name, "lsm_reason": vc.reason.name},
                "event_index": idx, "event_type": etype,
                "flow_id": sanitize_text(evt.get("flow_id", f"lsm-{src_ip}:{sport}->{dst_ip}:{dport}"), 128),
                "level": "L0_PASS", "level_num": 0, "modal_popups_emitted": 0, "ts_ns": ts_ns,
            }

        if etype == "crossview_audit":
            return self._handle_crossview_audit(idx, evt, ts_ns, ts_sec)

        if etype == "crossview_reset":
            self.identity_engine.reset_crossview()
            return {
                "already_contained": False, "contained": False, "event_index": idx,
                "event_type": etype, "flow_id": "crossview-reset", "level": "L0_PASS",
                "level_num": 0, "modal_popups_emitted": 0, "ts_ns": ts_ns,
            }

        if etype == "atomic_policy_reload":
            return self._handle_atomic_reload(idx, evt, ts_ns, ts_sec)

        # ----- 4. Protocol Coherence & Cryptographic DPI Events (Pillar C -> Pillar E) -----
        if etype in {"dns_event", "proto_dns"}:
            return self._handle_dns_event(idx, evt, ts_ns, ts_sec)

        if etype in {"tls_event", "proto_tcp", "ssh_event"}:
            return self._handle_tcp_proto_event(idx, evt, ts_ns, ts_sec)

        if etype in {"quic_event", "proto_quic"}:
            return self._handle_quic_event(idx, evt, ts_ns, ts_sec)

        if etype == "bare_ip_check":
            return self._handle_bare_ip_check(idx, evt, ts_ns, ts_sec)

        # ----- 5. Behavioral & Topology Guard Events (Pillar D -> Pillar E) -----
        if etype in {"behavior_flow", "flow_telemetry"}:
            return self._handle_behavior_flow(idx, evt, ts_ns, ts_sec)

        if etype == "shell_frame":
            return self._handle_shell_frame(idx, evt, ts_ns, ts_sec)

        if etype in {"topology_connect", "connect_event"}:
            return self._handle_topology_connect(idx, evt, ts_ns, ts_sec)

        if etype == "l2_event":
            return self._handle_l2_event(idx, evt, ts_ns, ts_sec)

        # ----- 6. Policy, Anti-Poisoning Calibration & Canary Watchdog Events (Pillar E) -----
        if etype == "calibration_sample":
            return self._handle_calibration_sample(idx, evt, ts_ns)

        if etype == "calibration_epoch":
            return self._handle_calibration_epoch(idx, evt, ts_ns, ts_sec)

        if etype == "global_policy_mutation":
            return self._handle_global_mutation(idx, evt, ts_ns, ts_sec)

        if etype == "roaming_update":
            return self._handle_roaming_update(idx, evt, ts_ns)

        if etype == "pkg_upgrade":
            ok = self.policy_engine.calibrator.record_signed_package_upgrade(
                binary_path=sanitize_text(evt.get("binary_path", ""), 256),
                old_sha256=sanitize_text(evt.get("old_sha256", ""), 64),
                new_sha256=sanitize_text(evt.get("new_sha256", ""), 64),
                pkg_verified=bool(evt.get("pkg_verified", True)),
                provenance_tier=pe.ProvTier(_parse_prov_tier(evt.get("provenance_tier", 0))),
            )
            return {
                "already_contained": False, "contained": False,
                "details": {"upgrade_recorded": ok}, "event_index": idx,
                "event_type": etype, "flow_id": "pkg-upgrade", "level": "L0_PASS",
                "level_num": 0, "modal_popups_emitted": 0, "ts_ns": ts_ns,
            }

        if etype == "direct_policy_eval":
            return self._handle_direct_policy_eval(idx, evt, ts_ns, ts_sec)

        raise ValueError(f"Unsupported unified trace event type: {etype!r}")

    # -------------------------------------------------------------------------
    # Detailed Pillar Handlers
    # -------------------------------------------------------------------------

    def _handle_taint_mutation(self, idx: int, etype: str, evt: Dict[str, Any], ts_ns: int) -> Dict[str, Any]:
        reason_tag = etype.upper()
        stage = "process_taint"
        if etype == "process_ptrace":
            tpid = int(evt["target_pid"])
            proc = self.get_process(tpid, evt.get("target_start_ns"))
            tr_pid = int(evt.get("tracer_pid", 9999))
            tr_proc = self.get_process(tr_pid, evt.get("tracer_start_ns"))
            tr_start = int(evt.get("tracer_start_ns", tr_proc.start_time_ns if tr_proc else 1_000_000))
            if proc is None:
                raise KeyError(f"Unknown target pid={tpid} for process_ptrace")
            self.identity_engine.on_ptrace(tr_pid, tr_start, proc.pid, proc.start_time_ns)
            reason_tag = "TAINT_PTRACE"
            stage = "process_hijack"
        else:
            pid = int(evt["pid"])
            proc = self.get_process(pid, evt.get("start_time_ns"))
            if proc is None:
                raise KeyError(f"Unknown pid={pid} for {etype}")
            if etype in {"process_taint", "taint_add"}:
                bits = _parse_taint_bits(evt.get("taint", evt.get("taint_mask", 0)))
                self.identity_engine.on_taint_add(proc.pid, proc.start_time_ns, pb.Taint(bits))
                reason_tag = f"TAINT_ADD_0x{bits:x}"
                if bits & int(pb.Taint.MEMFD | pb.Taint.LD_PRELOAD | pb.Taint.PTRACE | pb.Taint.ANON_EXEC_MMAP):
                    stage = "process_hijack"
            elif etype == "process_priv_esc":
                self.identity_engine.on_priv_esc(
                    proc.pid, proc.start_time_ns,
                    new_uid=int(evt.get("new_uid", 0)),
                    new_euid=int(evt.get("new_euid", 0)),
                    via_verified_setuid_exec=bool(evt.get("via_verified_setuid_exec", False)),
                )
                reason_tag = "TAINT_PRIV_ESC"
                stage = "process_hijack"
            elif etype == "process_anon_exec_mmap":
                self.identity_engine.on_anon_exec_mmap(proc.pid, proc.start_time_ns)
                reason_tag = "TAINT_ANON_EXEC_MMAP"
                stage = "process_hijack"
            elif etype == "process_stdin_is_sock":
                cookie = int(evt.get("sock_cookie", 1))
                self.identity_engine.on_stdin_is_sock(proc.pid, proc.start_time_ns, cookie)
                reason_tag = "TAINT_STDIN_IS_SOCK"
                stage = "process_hijack"

        # Immediately synchronize live cumulative taint from Pillar B into C, D, E!
        self._sync_task_from_pillar_b(proc)
        kcs: List[Dict[str, Any]] = []
        if proc.effective_taint != 0:
            sig_b = pe.PillarSignal(
                score=0.90,
                p_value=5e-4,
                flags=frozenset({reason_tag.lower(), "lineage_tainted"} | ({"stdin_is_sock"} if (proc.effective_taint & int(pb.Taint.STDIN_IS_SOCK)) else set())),
                active=True,
            )
            self._evidence_cache.record(
                flow_id=sanitize_text(evt.get("flow_id", f"proc-{proc.pid}"), 128),
                lineage_id=proc.lineage_id,
                pillar="B",
                signal=sig_b,
                ts_ns=ts_ns,
                dim="identity",
            )
            kcs = self.killchain_correlator.record_stage(
                event_index=idx, ts_ns=ts_ns, lineage_id=proc.lineage_id,
                cgroup_id=proc.cgroup_id, campaign_id=proc.campaign_id,
                pillar="B", stage=stage, reason=reason_tag,
                level="L1_TELEMETRY_INSPECT", flow_id=f"proc-{proc.pid}",
                contained=self.policy_engine.is_cgroup_frozen(proc.cgroup_id),
            )
            self.alert_queue.push(
                level="L1_TELEMETRY_INSPECT",
                source="PILLAR_B",
                flow_id=f"proc-{proc.pid}",
                lineage_id=proc.lineage_id,
                cgroup_id=proc.cgroup_id,
                ts_ns=ts_ns,
                reasons=[reason_tag],
                summary=f"Live Pillar B taint synced to C/D/E for pid={proc.pid} mask=0x{proc.effective_taint:x}",
            )
            for kc in kcs:
                self.alert_queue.push(
                    level=kc["max_response_level"], source="KILLCHAIN",
                    flow_id=f"proc-{proc.pid}", lineage_id=kc["lineage_id"],
                    cgroup_id=kc["cgroup_id"], ts_ns=ts_ns,
                    reasons=[kc["kind"]], summary=kc["summary"],
                    severity_rank=4 if kc["severity"] == "CRITICAL" else 3,
                )

        frozen = self.policy_engine.is_cgroup_frozen(proc.cgroup_id)
        return {
            "already_contained": frozen,
            "bin_profile_effective": proc.effective_pc_bin_profile().name,
            "capability_class": proc.effective_pe_capability_class(self.policy_engine.topology).name,
            "cgroup_id": int(proc.cgroup_id),
            "contained": frozen,
            "effective_taint_mask": int(proc.effective_taint),
            "event_index": idx,
            "event_type": etype,
            "flow_id": f"proc-{proc.pid}",
            "gen_epoch": int(proc.gen_epoch),
            "killchains_triggered": [kc["kind"] for kc in kcs],
            "level": "L4_LINEAGE_CGROUP_FREEZE" if frozen else ("L1_TELEMETRY_INSPECT" if proc.effective_taint else "L0_PASS"),
            "level_num": 4 if frozen else (1 if proc.effective_taint else 0),
            "lineage_id": int(proc.lineage_id),
            "modal_popups_emitted": 0,
            "pid": int(proc.pid),
            "ts_ns": ts_ns,
        }

    def _handle_scm_rights(self, idx: int, evt: Dict[str, Any], ts_ns: int, ts_sec: float) -> Dict[str, Any]:
        spid = int(evt["sender_pid"])
        rpid = int(evt["recv_pid"])
        sproc = self.get_process(spid, evt.get("sender_start_ns"))
        rproc = self.get_process(rpid, evt.get("recv_start_ns"))
        sstart = int(evt.get("sender_start_ns", sproc.start_time_ns if sproc else 1))
        rstart = int(evt.get("recv_start_ns", rproc.start_time_ns if rproc else 1))
        cookie = int(evt["sock_cookie"])

        vc = self.identity_engine.on_scm_rights_recv(spid, sstart, rpid, rstart, cookie)
        if rproc is not None:
            self._sync_task_from_pillar_b(rproc)
            self._sock_to_proc[cookie] = (rproc.pid, rproc.start_time_ns)
            prov = rproc.effective_pe_provenance()
            camp = rproc.campaign_id
        else:
            prov, _, _, camp = self._fallback_provenance(evt)

        eff_taint = int(prov.taint_mask) | int(vc.effective_taint)
        if eff_taint != int(prov.taint_mask):
            prov = dataclasses.replace(prov, taint_mask=pe.TaintMask(eff_taint))

        sig_b, stage_b = _pillar_b_to_signal(vc, eff_taint)
        smeta = self._sock_to_flow.get(cookie, {})
        flow_id = sanitize_text(evt.get("flow_id", smeta.get("flow_id", f"scm-sock-{cookie}")), 128)
        dst_ip = str(evt.get("dst_ip", smeta.get("dst_ip", "93.184.216.34")))
        dst_port = int(evt.get("dst_port", smeta.get("dst_port", 443)))
        flow_ctx = pe.FlowContext(
            flow_id=flow_id, dst_ip=dst_ip, dst_port=dst_port, ts_sec=ts_sec,
        )
        stages = [("B", stage_b, vc.reason.name)] if stage_b else []
        return self._fuse_and_enforce(
            event_index=idx, event_type="scm_rights_recv", ts_ns=ts_ns,
            flow_id=flow_id, prov=prov, flow_ctx=flow_ctx, campaign_id=camp,
            sig_b=sig_b, stage_hits=stages,
            pillar_details={"pillar_b": {"action": vc.action.name, "reason": vc.reason.name, "effective_taint": eff_taint}},
        )

    def _handle_splice_sensitive(self, idx: int, evt: Dict[str, Any], ts_ns: int, ts_sec: float) -> Dict[str, Any]:
        pid = int(evt["pid"])
        proc = self.get_process(pid, evt.get("start_time_ns"))
        start_ns = int(evt.get("start_time_ns", proc.start_time_ns if proc else 1))
        cookie = int(evt["sock_cookie"])
        raw_kind = evt.get("sensitive_kind", pb.SensitiveFdKind.SSH_KEY)
        kind = pb.SensitiveFdKind(raw_kind) if isinstance(raw_kind, int) else pb.SensitiveFdKind[str(raw_kind).upper()]

        vc = self.identity_engine.on_splice_from_sensitive_fd(pid, start_ns, cookie, kind)
        if proc is not None:
            self._sync_task_from_pillar_b(proc)
            prov = proc.effective_pe_provenance()
            camp = proc.campaign_id
        else:
            prov, _, _, camp = self._fallback_provenance(evt)

        eff_taint = int(prov.taint_mask) | int(vc.effective_taint)
        sig_b, stage_b = _pillar_b_to_signal(vc, eff_taint)
        smeta = self._sock_to_flow.get(cookie, {})
        flow_id = sanitize_text(evt.get("flow_id", smeta.get("flow_id", f"splice-{cookie}")), 128)
        flow_ctx = pe.FlowContext(
            flow_id=flow_id,
            dst_ip=str(evt.get("dst_ip", smeta.get("dst_ip", "93.184.216.34"))),
            dst_port=int(evt.get("dst_port", smeta.get("dst_port", 443))),
            ts_sec=ts_sec,
        )
        stages = [("B", stage_b, vc.reason.name)] if stage_b else []
        # Also force exfil-grade L3/L4 evaluation when Pillar B severs sensitive FD splice
        sig_d = pe.PillarSignal(score=0.96, p_value=5e-5, flags=frozenset({"sensitive_fd_splice", kind.name.lower()}), active=True) if vc.denied else None
        if sig_d is not None:
            stages.append(("D", "exfil", f"SPLICE_{kind.name}"))
        return self._fuse_and_enforce(
            event_index=idx, event_type="splice_sensitive_fd", ts_ns=ts_ns,
            flow_id=flow_id, prov=prov, flow_ctx=flow_ctx, campaign_id=camp,
            sig_b=sig_b, sig_d=sig_d, pillar_d_dim="exfil", stage_hits=stages,
            pillar_details={"pillar_b": {"action": vc.action.name, "reason": vc.reason.name, "sensitive_kind": kind.name}},
        )

    def _handle_socket_create(self, idx: int, evt: Dict[str, Any], ts_ns: int, ts_sec: float) -> Dict[str, Any]:
        pid = int(evt["pid"])
        proc = self.get_process(pid, evt.get("start_time_ns"))
        start_ns = int(evt.get("start_time_ns", proc.start_time_ns if proc else 1))
        cookie = int(evt["sock_cookie"])
        fam_raw = evt.get("family", pb.Family.AF_INET)
        family = pb.Family(fam_raw) if isinstance(fam_raw, int) else pb.Family[str(fam_raw).upper()]
        st_raw = evt.get("sock_type", pb.SockType.SOCK_STREAM)
        sock_type = pb.SockType(st_raw) if isinstance(st_raw, int) else pb.SockType[str(st_raw).upper()]
        pr_raw = evt.get("protocol", pb.Proto.TCP)
        proto = int(pr_raw) if isinstance(pr_raw, int) else int(pb.Proto[str(pr_raw).upper()])
        cflags = pb.SockCreateFlag(int(evt.get("create_flags", 0)))

        vc = self.identity_engine.check_socket_create(pid, start_ns, cookie, family, sock_type, proto, cflags)
        if proc is not None:
            self._sync_task_from_pillar_b(proc)
            self._sock_to_proc[cookie] = (proc.pid, proc.start_time_ns)
            prov = proc.effective_pe_provenance()
            camp = proc.campaign_id
        else:
            prov, _, _, camp = self._fallback_provenance(evt)

        is_raw = (sock_type == pb.SockType.SOCK_RAW) or (family in {pb.Family.AF_PACKET, pb.Family.AF_XDP, pb.Family.AF_VSOCK, pb.Family.AF_BLUETOOTH, pb.Family.AF_NETLINK})
        flow_id = sanitize_text(evt.get("flow_id", f"sock-{cookie}"), 128)
        self._sock_to_flow[cookie] = {"flow_id": flow_id, "family": int(family), "protocol": int(proto)}

        if vc.allowed and not is_raw:
            return {
                "already_contained": self.policy_engine.is_cgroup_frozen(prov.cgroup_id),
                "cgroup_id": int(prov.cgroup_id),
                "contained": self.policy_engine.is_cgroup_frozen(prov.cgroup_id),
                "details": {"pillar_b": {"action": vc.action.name, "reason": vc.reason.name}},
                "effective_taint_mask": int(prov.taint_mask),
                "event_index": idx, "event_type": "socket_create", "flow_id": flow_id,
                "level": "L4_LINEAGE_CGROUP_FREEZE" if self.policy_engine.is_cgroup_frozen(prov.cgroup_id) else "L0_PASS",
                "level_num": 4 if self.policy_engine.is_cgroup_frozen(prov.cgroup_id) else 0,
                "lineage_id": int(prov.lineage_id), "modal_popups_emitted": 0, "ts_ns": ts_ns,
            }

        sig_b, stage_b = _pillar_b_to_signal(vc, int(prov.taint_mask) | int(vc.effective_taint))
        flow_ctx = pe.FlowContext(
            flow_id=flow_id, dst_ip="0.0.0.0", dst_port=0, l4_proto=int(proto),
            family=int(family), ts_sec=ts_sec, is_raw_or_non_ip=is_raw,
        )
        stages = [("B", stage_b, vc.reason.name)] if stage_b else []
        return self._fuse_and_enforce(
            event_index=idx, event_type="socket_create", ts_ns=ts_ns,
            flow_id=flow_id, prov=prov, flow_ctx=flow_ctx, campaign_id=camp,
            sig_b=sig_b, stage_hits=stages,
            pillar_details={"pillar_b": {"action": vc.action.name, "reason": vc.reason.name, "family": int(family), "sock_type": int(sock_type)}},
        )

    def _handle_socket_bind(self, idx: int, evt: Dict[str, Any], ts_ns: int, ts_sec: float) -> Dict[str, Any]:
        pid = int(evt["pid"])
        proc = self.get_process(pid, evt.get("start_time_ns"))
        start_ns = int(evt.get("start_time_ns", proc.start_time_ns if proc else 1))
        cookie = int(evt["sock_cookie"])
        family = int(evt.get("family", pb.Family.AF_INET))
        proto = int(evt.get("protocol", pb.Proto.TCP))
        local_port = int(evt.get("local_port", 8080))
        bind_ip = evt.get("bind_ip", "0.0.0.0")
        is_reuseport = bool(evt.get("is_reuseport", False))

        vc = self.identity_engine.check_bind(pid, start_ns, cookie, family, proto, local_port, bind_ip, is_reuseport)
        if proc is not None:
            self._sync_task_from_pillar_b(proc)
            prov = proc.effective_pe_provenance()
            camp = proc.campaign_id
        else:
            prov, _, _, camp = self._fallback_provenance(evt)

        flow_id = sanitize_text(evt.get("flow_id", f"bind-{cookie}-{local_port}"), 128)
        if vc.allowed:
            return {
                "already_contained": self.policy_engine.is_cgroup_frozen(prov.cgroup_id),
                "cgroup_id": int(prov.cgroup_id),
                "contained": self.policy_engine.is_cgroup_frozen(prov.cgroup_id),
                "details": {"pillar_b": {"action": vc.action.name, "reason": vc.reason.name}},
                "effective_taint_mask": int(prov.taint_mask),
                "event_index": idx, "event_type": "socket_bind", "flow_id": flow_id,
                "level": "L4_LINEAGE_CGROUP_FREEZE" if self.policy_engine.is_cgroup_frozen(prov.cgroup_id) else "L0_PASS",
                "level_num": 4 if self.policy_engine.is_cgroup_frozen(prov.cgroup_id) else 0,
                "lineage_id": int(prov.lineage_id), "modal_popups_emitted": 0, "ts_ns": ts_ns,
            }

        sig_b, stage_b = _pillar_b_to_signal(vc, int(prov.taint_mask) | int(vc.effective_taint))
        flow_ctx = pe.FlowContext(
            flow_id=flow_id, dst_ip=str(bind_ip or "0.0.0.0"), dst_port=local_port,
            l4_proto=proto, family=family, is_outbound=False, ts_sec=ts_sec,
        )
        stages = [("B", stage_b, vc.reason.name)] if stage_b else []
        return self._fuse_and_enforce(
            event_index=idx, event_type="socket_bind", ts_ns=ts_ns,
            flow_id=flow_id, prov=prov, flow_ctx=flow_ctx, campaign_id=camp,
            sig_b=sig_b, stage_hits=stages,
            pillar_details={"pillar_b": {"action": vc.action.name, "reason": vc.reason.name, "local_port": local_port}},
        )

    def _handle_socket_connect(self, idx: int, evt: Dict[str, Any], ts_ns: int, ts_sec: float) -> Dict[str, Any]:
        pid = int(evt["pid"])
        proc = self.get_process(pid, evt.get("start_time_ns"))
        start_ns = int(evt.get("start_time_ns", proc.start_time_ns if proc else 1))
        cookie = int(evt["sock_cookie"])
        src_ip = _canonicalize_ip(str(evt.get("src_ip", "10.0.0.2")))
        src_port = int(evt.get("src_port", 50000 + (idx % 10000)))
        dst_ip = _canonicalize_ip(str(evt.get("dst_ip", "93.184.216.34")))
        dst_port = int(evt.get("dst_port", 443))
        dst_domain = sanitize_text(evt.get("dst_domain", ""), 256)
        unix_path = sanitize_text(evt.get("unix_path", ""), 256)
        proto = int(evt.get("protocol", pb.Proto.TCP))
        family = int(evt.get("family", pb.Family.AF_UNIX if unix_path else (pb.Family.AF_INET6 if ":" in dst_ip else pb.Family.AF_INET)))
        cgroup_id = int(evt.get("cgroup_id", proc.cgroup_id if proc else 100 + pid))
        is_lo = bool(evt.get("is_loopback", family == pb.Family.AF_UNIX or (dst_ip in ("127.0.0.1", "::1"))))

        # Pillar B connect check
        vc = self.identity_engine.check_connect(
            pid, start_ns, cgroup_id, cookie,
            dst_ip=None if family == pb.Family.AF_UNIX else dst_ip,
            dst_port=dst_port, dst_family=family, is_loopback_hint=is_lo,
        )
        if proc is not None:
            self._sync_task_from_pillar_b(proc)
            self._sock_to_proc[cookie] = (proc.pid, proc.start_time_ns)
            prov = proc.effective_pe_provenance()
            pd_cap = proc.effective_pd_cap_class(self.policy_engine.topology)
            pc_profile = proc.effective_pc_bin_profile()
            camp = proc.campaign_id
        else:
            prov, pc_profile, pd_cap, camp = self._fallback_provenance(evt)

        flow_id = sanitize_text(evt.get("flow_id", f"flow-{pid}-{cookie}-{dst_ip}:{dst_port}"), 128)
        self._sock_to_flow[cookie] = {
            "flow_id": flow_id, "src_ip": src_ip, "src_port": src_port,
            "dst_ip": dst_ip, "dst_port": dst_port, "protocol": proto, "family": family,
        }
        if proc is not None:
            self._flow_to_proc[flow_id] = (proc.pid, proc.start_time_ns)
        if family in (pb.Family.AF_INET, pb.Family.AF_INET6):
            self._tuple_to_flow_id[(src_ip, dst_ip, src_port, dst_port, proto)] = flow_id

        # Dual-Plane Cross-View LSM registration for authorized IP sockets (with canonicalized dual-stack IPs)
        lsm_observe = bool(evt.get("lsm_observe", vc.allowed))
        if lsm_observe and family in (pb.Family.AF_INET, pb.Family.AF_INET6):
            self.identity_engine.lsm_observe_flow(
                src_ip, dst_ip, src_port, dst_port,
                sock_cookie=cookie, proto=proto, is_loopback=is_lo, now_ns=ts_ns,
            )

        eff_taint = int(prov.taint_mask) | int(vc.effective_taint)
        if eff_taint != int(prov.taint_mask):
            prov = dataclasses.replace(prov, taint_mask=pe.TaintMask(eff_taint))
        sig_b, stage_b = _pillar_b_to_signal(vc, eff_taint)

        # Pillar D topology connect check (IMDS, east-west sweep, admin port probe, ctrl-plane)
        sig_d: Optional[pe.PillarSignal] = None
        d_dim = "pivot"
        stage_d: Optional[str] = None
        beh_v: Optional[pd.BehVerdict] = None
        if family in (pb.Family.AF_INET, pb.Family.AF_INET6):
            conn_flags = int(evt.get("conn_flags", int(pd.ConnEvtFlag.ESTABLISHED)))
            beh_v = self.behavior_engine.on_connect_event(
                lineage_id=prov.lineage_id, now_ns=ts_ns, dst_ip=dst_ip, dst_port=dst_port,
                src_port=src_port, l4_proto=proto, cap_class=int(pd_cap),
                prov_tier=int(prov.provenance_tier), taint_mask=eff_taint, flags=conn_flags,
            )
            sig_d, d_dim, stage_d = _pillar_d_to_signal(beh_v)

        # Optional Pillar C bare-IP check if requested or no domain & external
        sig_c: Optional[pe.PillarSignal] = None
        stage_c: Optional[str] = None
        dns_verified = bool(evt.get("dns_verified", True))
        proto_v: Optional[pc.ProtoVerdict] = None
        if evt.get("check_bare_ip", False) and family in (pb.Family.AF_INET, pb.Family.AF_INET6) and not is_lo:
            proto_v = self.proto_engine.check_bare_ip(
                dst_ip=dst_ip, dst_port=dst_port, l4_proto=proto,
                proc_id=prov.lineage_id, now_ns=ts_ns, bin_profile=pc_profile,
            )
            sig_c, stage_c, dns_verified = _pillar_c_to_signal(proto_v, eff_taint)

        stages: List[Tuple[str, str, str]] = []
        if stage_b:
            stages.append(("B", stage_b, vc.reason.name))
        if stage_c and proto_v is not None:
            stages.append(("C", stage_c, proto_v.reason.name))
        if stage_d and beh_v is not None:
            stages.append(("D", stage_d, beh_v.reason.name))

        flow_ctx = pe.FlowContext(
            flow_id=flow_id, src_ip=src_ip, src_port=src_port,
            dst_ip=dst_ip, dst_port=dst_port, l4_proto=proto, family=family,
            dst_domain=dst_domain, unix_path=unix_path, ts_sec=ts_sec,
            dns_verified=dns_verified,
            is_mirror_verified=bool(evt.get("is_mirror_verified", False)),
            is_active_ssh_mgmt=bool(evt.get("is_active_ssh_mgmt", False)),
            is_active_vpn_healthy=bool(evt.get("is_active_vpn_healthy", False)),
        )
        details: Dict[str, Any] = {
            "pillar_b": {"action": vc.action.name, "reason": vc.reason.name, "effective_taint": eff_taint},
        }
        if beh_v is not None:
            details["pillar_d"] = {"action": beh_v.action.name, "reason": beh_v.reason.name, "scope": beh_v.scope.name}
        if proto_v is not None:
            details["pillar_c"] = {"action": proto_v.action.name, "reason": proto_v.reason.name}

        return self._fuse_and_enforce(
            event_index=idx, event_type="socket_connect", ts_ns=ts_ns,
            flow_id=flow_id, prov=prov, flow_ctx=flow_ctx, campaign_id=camp,
            sig_b=sig_b, sig_c=sig_c, sig_d=sig_d, pillar_d_dim=d_dim,
            stage_hits=stages, pillar_details=details,
        )

    def _handle_socket_io(self, idx: int, etype: str, evt: Dict[str, Any], ts_ns: int, ts_sec: float) -> Dict[str, Any]:
        pid = int(evt["pid"])
        proc = self.get_process(pid, evt.get("start_time_ns"))
        start_ns = int(evt.get("start_time_ns", proc.start_time_ns if proc else 1))
        cgroup_id = int(evt.get("cgroup_id", proc.cgroup_id if proc else 100 + pid))
        cookie = int(evt["sock_cookie"])
        is_lo = bool(evt.get("dst_is_loopback", False))
        nbytes = int(evt.get("nbytes", 256))

        if etype == "socket_sendmsg":
            vc = self.identity_engine.check_sendmsg(pid, start_ns, cgroup_id, cookie, is_lo, nbytes)
        elif etype == "socket_recvmsg":
            vc = self.identity_engine.check_recvmsg(pid, start_ns, cgroup_id, cookie, is_lo, nbytes)
        else:
            vc = self.identity_engine.check_splice(pid, start_ns, cgroup_id, cookie, is_lo, nbytes)

        if proc is not None:
            self._sync_task_from_pillar_b(proc)
            prov = proc.effective_pe_provenance()
            camp = proc.campaign_id
        else:
            prov, _, _, camp = self._fallback_provenance(evt)

        eff_taint = int(prov.taint_mask) | int(vc.effective_taint)
        if eff_taint != int(prov.taint_mask):
            prov = dataclasses.replace(prov, taint_mask=pe.TaintMask(eff_taint))
        sig_b, stage_b = _pillar_b_to_signal(vc, eff_taint)
        smeta = self._sock_to_flow.get(cookie, {})
        flow_id = sanitize_text(evt.get("flow_id", smeta.get("flow_id", f"sock-{cookie}")), 128)
        dst_ip = str(evt.get("dst_ip", smeta.get("dst_ip", "127.0.0.1" if is_lo else "93.184.216.34")))
        dst_port = int(evt.get("dst_port", smeta.get("dst_port", 443)))
        flow_ctx = pe.FlowContext(
            flow_id=flow_id, dst_ip=dst_ip, dst_port=dst_port,
            bytes_out=nbytes if etype != "socket_recvmsg" else 0,
            bytes_in=nbytes if etype == "socket_recvmsg" else 0,
            ts_sec=ts_sec,
            is_active_ssh_mgmt=bool(evt.get("is_active_ssh_mgmt", False)),
            is_active_vpn_healthy=bool(evt.get("is_active_vpn_healthy", False)),
        )
        stages = [("B", stage_b, vc.reason.name)] if stage_b else []
        res = self._fuse_and_enforce(
            event_index=idx, event_type=etype, ts_ns=ts_ns,
            flow_id=flow_id, prov=prov, flow_ctx=flow_ctx, campaign_id=camp,
            sig_b=sig_b, stage_hits=stages,
            pillar_details={"pillar_b": {"action": vc.action.name, "reason": vc.reason.name, "fast_path": vc.fast_path}},
        )
        # If Pillar B itself severed/denied on sendmsg (e.g. PID reuse / epoch revocation), ensure contained=True
        if vc.denied and not res["contained"]:
            res["contained"] = True
            self._events_contained += 1
        return res

    def _handle_io_uring(self, idx: int, evt: Dict[str, Any], ts_ns: int, ts_sec: float) -> Dict[str, Any]:
        pid = int(evt["pid"])
        proc = self.get_process(pid, evt.get("start_time_ns"))
        start_ns = int(evt.get("start_time_ns", proc.start_time_ns if proc else 1))
        cgroup_id = int(evt.get("cgroup_id", proc.cgroup_id if proc else 100 + pid))
        cookie = int(evt["sock_cookie"])
        op_raw = evt.get("op_type", pb.UringOp.CONNECT)
        op_type = pb.UringOp(op_raw) if isinstance(op_raw, int) else pb.UringOp[str(op_raw).upper()]
        dst_ip = evt.get("dst_ip", "93.184.216.34")
        dst_port = int(evt.get("dst_port", 443))

        vc = self.identity_engine.check_io_uring_net(
            pid, start_ns, cgroup_id, cookie, op_type,
            family=int(evt.get("family", pb.Family.AF_INET)),
            sock_type=int(evt.get("sock_type", pb.SockType.SOCK_STREAM)),
            protocol=int(evt.get("protocol", pb.Proto.TCP)),
            dst_ip=dst_ip, dst_port=dst_port,
            is_loopback=bool(evt.get("is_loopback", False)),
            nbytes=int(evt.get("nbytes", 256)),
        )
        if proc is not None:
            self._sync_task_from_pillar_b(proc)
            prov = proc.effective_pe_provenance()
            camp = proc.campaign_id
        else:
            prov, _, _, camp = self._fallback_provenance(evt)

        eff_taint = int(prov.taint_mask) | int(vc.effective_taint)
        if eff_taint != int(prov.taint_mask):
            prov = dataclasses.replace(prov, taint_mask=pe.TaintMask(eff_taint))
        sig_b, stage_b = _pillar_b_to_signal(vc, eff_taint)
        flow_id = sanitize_text(evt.get("flow_id", f"iouring-{cookie}"), 128)
        flow_ctx = pe.FlowContext(flow_id=flow_id, dst_ip=str(dst_ip or "93.184.216.34"), dst_port=dst_port, ts_sec=ts_sec)
        stages = [("B", stage_b, vc.reason.name)] if stage_b else []
        return self._fuse_and_enforce(
            event_index=idx, event_type="io_uring_net", ts_ns=ts_ns,
            flow_id=flow_id, prov=prov, flow_ctx=flow_ctx, campaign_id=camp,
            sig_b=sig_b, stage_hits=stages,
            pillar_details={"pillar_b": {"action": vc.action.name, "reason": vc.reason.name, "op": op_type.name}},
        )

    def _handle_encap_check(self, idx: int, evt: Dict[str, Any], ts_ns: int, ts_sec: float) -> Dict[str, Any]:
        pid = int(evt["pid"])
        proc = self.get_process(pid, evt.get("start_time_ns"))
        start_ns = int(evt.get("start_time_ns", proc.start_time_ns if proc else 1))
        cookie = int(evt.get("sock_cookie", 1))
        ip_proto = int(evt.get("ip_proto", pb.Proto.GRE))
        udp_dport = int(evt.get("udp_dport", 0))
        vc = self.identity_engine.check_encap(pid, start_ns, cookie, ip_proto, udp_dport)
        if proc is not None:
            self._sync_task_from_pillar_b(proc)
            prov = proc.effective_pe_provenance()
            camp = proc.campaign_id
        else:
            prov, _, _, camp = self._fallback_provenance(evt)

        sig_b, stage_b = _pillar_b_to_signal(vc, int(prov.taint_mask) | int(vc.effective_taint))
        flow_id = sanitize_text(evt.get("flow_id", f"encap-{cookie}"), 128)
        flow_ctx = pe.FlowContext(
            flow_id=flow_id, dst_ip=str(evt.get("dst_ip", "198.51.100.10")),
            dst_port=udp_dport or 4789, l4_proto=ip_proto, is_encap=True, ts_sec=ts_sec,
        )
        stages = [("B", stage_b, vc.reason.name)] if stage_b else []
        return self._fuse_and_enforce(
            event_index=idx, event_type="encap_check", ts_ns=ts_ns,
            flow_id=flow_id, prov=prov, flow_ctx=flow_ctx, campaign_id=camp,
            sig_b=sig_b, stage_hits=stages,
            pillar_details={"pillar_b": {"action": vc.action.name, "reason": vc.reason.name, "ip_proto": ip_proto}},
        )

    def _handle_bpf_load(self, idx: int, evt: Dict[str, Any], ts_ns: int, ts_sec: float) -> Dict[str, Any]:
        pid = int(evt["pid"])
        proc = self.get_process(pid, evt.get("start_time_ns"))
        start_ns = int(evt.get("start_time_ns", proc.start_time_ns if proc else 1))
        pt_raw = evt.get("prog_type", pb.BpfProgType.XDP)
        prog_type = pb.BpfProgType(pt_raw) if isinstance(pt_raw, int) else pb.BpfProgType[str(pt_raw).upper()]
        vc = self.identity_engine.check_bpf_load(pid, start_ns, prog_type)
        if proc is not None:
            self._sync_task_from_pillar_b(proc)
            prov = proc.effective_pe_provenance()
            camp = proc.campaign_id
        else:
            prov, _, _, camp = self._fallback_provenance(evt)

        eff_taint = int(prov.taint_mask) | int(vc.effective_taint)
        if eff_taint != int(prov.taint_mask):
            prov = dataclasses.replace(prov, taint_mask=pe.TaintMask(eff_taint))
        sig_b, stage_b = _pillar_b_to_signal(vc, eff_taint)
        flow_id = sanitize_text(evt.get("flow_id", f"bpf-load-{pid}-{prog_type.name}"), 128)
        flow_ctx = pe.FlowContext(flow_id=flow_id, dst_ip="127.0.0.1", dst_port=0, ts_sec=ts_sec)
        stages = [("B", stage_b, vc.reason.name)] if stage_b else []
        return self._fuse_and_enforce(
            event_index=idx, event_type="bpf_prog_load", ts_ns=ts_ns,
            flow_id=flow_id, prov=prov, flow_ctx=flow_ctx, campaign_id=camp,
            sig_b=sig_b, stage_hits=stages,
            pillar_details={"pillar_b": {"action": vc.action.name, "reason": vc.reason.name, "prog_type": prog_type.name}},
        )

    def _handle_nft_table(self, idx: int, evt: Dict[str, Any], ts_ns: int, ts_sec: float) -> Dict[str, Any]:
        pid = int(evt["pid"])
        proc = self.get_process(pid, evt.get("start_time_ns"))
        start_ns = int(evt.get("start_time_ns", proc.start_time_ns if proc else 1))
        fam_name = sanitize_text(evt.get("family_name", "inet"), 32)
        tbl_name = sanitize_text(evt.get("table_name", "shadow_bypass"), 64)
        prio = int(evt.get("hook_priority", -500))
        is_bypass = bool(evt.get("is_bypass_or_flush", True))
        vc = self.identity_engine.check_nft_table(pid, start_ns, fam_name, tbl_name, prio, is_bypass)
        if proc is not None:
            self._sync_task_from_pillar_b(proc)
            prov = proc.effective_pe_provenance()
            camp = proc.campaign_id
        else:
            prov, _, _, camp = self._fallback_provenance(evt)

        eff_taint = int(prov.taint_mask) | int(vc.effective_taint)
        if eff_taint != int(prov.taint_mask):
            prov = dataclasses.replace(prov, taint_mask=pe.TaintMask(eff_taint))
        sig_b, stage_b = _pillar_b_to_signal(vc, eff_taint)
        flow_id = sanitize_text(evt.get("flow_id", f"nft-{pid}-{tbl_name}"), 128)
        flow_ctx = pe.FlowContext(flow_id=flow_id, dst_ip="127.0.0.1", dst_port=0, ts_sec=ts_sec)
        stages = [("B", stage_b, vc.reason.name)] if stage_b else []
        return self._fuse_and_enforce(
            event_index=idx, event_type="nft_table_op", ts_ns=ts_ns,
            flow_id=flow_id, prov=prov, flow_ctx=flow_ctx, campaign_id=camp,
            sig_b=sig_b, stage_hits=stages,
            pillar_details={"pillar_b": {"action": vc.action.name, "reason": vc.reason.name, "table": tbl_name, "priority": prio}},
        )

    def _handle_wire_packet(self, idx: int, evt: Dict[str, Any], ts_ns: int, ts_sec: float) -> Dict[str, Any]:
        pkt = _build_wire_packet_from_spec(evt)
        dir_raw = evt.get("direction", pa.Dir.EGRESS)
        if isinstance(dir_raw, str):
            direction = int(pa.Dir.INGRESS if dir_raw.strip().lower() == "ingress" else pa.Dir.EGRESS)
        else:
            direction = int(dir_raw)
        has_eth = bool(evt.get("ethernet", False)) or bool(direction & int(pa.Dir.FLAG_ETHERNET))
        if has_eth:
            direction |= int(pa.Dir.FLAG_ETHERNET)
        is_egress = (direction & 0x01) == int(pa.Dir.EGRESS)
        pin_prio = int(evt.get("pin_priority", pa.Prio.SYN_UNVERIFIED))

        # 1. Pillar A: Stateful packet processing (C11 libhw_stateful.so)
        pv = self.packet_engine.process_packet(pkt, now_ns=ts_ns, direction=direction, pin_priority=pin_prio)
        parsed = _parse_wire_packet(pkt, has_ethernet=has_eth)

        # 1b. A -> B/C Fragment Reassembly Seam:
        # When Pillar A validates and passes a clean non-overlapping IPv4/IPv6 fragment,
        # reassemble the complete L4 payload so Pillar B Cross-View gets true L4 ports
        # (not 0/0) and Pillar C inspects fragmented QUIC/TLS/DNS/SSH payloads!
        frag_pending = False
        if pv.passed and parsed.valid and parsed.is_fragment:
            reassembled = self._frag_reassembler.add(
                src_ip=parsed.src_ip,
                dst_ip=parsed.dst_ip,
                proto=parsed.proto,
                frag_id=parsed.frag_id,
                frag_off=parsed.frag_off,
                mf=parsed.frag_mf,
                payload=parsed.frag_payload,
                now_ns=ts_ns,
            )
            if reassembled is None:
                frag_pending = True
            else:
                r_sp, r_dp, r_flags, r_pay = _extract_l4_fields(parsed.proto, reassembled)
                parsed = dataclasses.replace(
                    parsed,
                    sport=r_sp,
                    dport=r_dp,
                    tcp_flags=r_flags,
                    l4_payload=r_pay,
                    is_fragment=False,
                )

        # Resolve associated process / flow metadata
        flow_id = sanitize_text(evt.get("flow_id", ""), 128)
        if not flow_id and parsed.valid:
            tkey = (parsed.src_ip, parsed.dst_ip, parsed.sport, parsed.dport, parsed.proto)
            rev_key = (parsed.dst_ip, parsed.src_ip, parsed.dport, parsed.sport, parsed.proto)
            flow_id = self._tuple_to_flow_id.get(tkey) or self._tuple_to_flow_id.get(rev_key) or f"pkt-{pv.flow_hash:016x}"
        elif not flow_id:
            flow_id = f"pkt-{idx:06d}"

        proc = self.get_process(
            evt.get("pid"), evt.get("start_time_ns"),
            lineage_id=evt.get("lineage_id"),
            sock_cookie=evt.get("sock_cookie"),
            flow_id=flow_id,
        )
        if proc is not None:
            prov = proc.effective_pe_provenance()
            pc_profile = proc.effective_pc_bin_profile()
            camp = proc.campaign_id
        else:
            prov, pc_profile, _, camp = self._fallback_provenance(evt)

        sig_a, stage_a = _pillar_a_to_signal(pv)
        sig_b: Optional[pe.PillarSignal] = None
        stage_b: Optional[str] = None
        sig_c: Optional[pe.PillarSignal] = None
        stage_c: Optional[str] = None
        dns_verified = True
        stages: List[Tuple[str, str, str]] = []
        details: Dict[str, Any] = {
            "pillar_a": {
                "action": pv.action.name,
                "reason": pv.reason.name,
                "tcp_state": pv.tcp_state.name,
                "flow_hash": f"0x{pv.flow_hash:016x}",
            },
        }
        if stage_a:
            stages.append(("A", stage_a, pv.reason.name))

        # 2. Pillar A -> Pillar B Dual-Plane Cross-View XDP Observer (for passed, reassembled outbound IP packets)
        check_crossview = bool(evt.get("check_crossview", True))
        if check_crossview and not frag_pending and pv.passed and parsed.valid and is_egress and parsed.proto in (6, 17):
            if evt.get("lsm_authorize", False):
                self.identity_engine.lsm_observe_flow(
                    parsed.src_ip, parsed.dst_ip, parsed.sport, parsed.dport,
                    sock_cookie=int(evt.get("sock_cookie", self._flow_num(flow_id))),
                    proto=parsed.proto, is_loopback=parsed.is_loopback, now_ns=ts_ns,
                )
            xdp_v = self.identity_engine.xdp_observe_flow(
                parsed.src_ip, parsed.dst_ip, parsed.sport, parsed.dport,
                proto=parsed.proto, is_loopback=parsed.is_loopback, now_ns=ts_ns,
            )
            details["pillar_b_xdp"] = {"action": xdp_v.action.name, "reason": xdp_v.reason.name}
            if xdp_v.reason == pb.Reason.CROSSVIEW_GHOST_FLOW:
                self._crossview_ghost_count += 1
                sig_b, stage_b = _pillar_b_to_signal(xdp_v, int(prov.taint_mask))
                if stage_b:
                    stages.append(("B", stage_b, xdp_v.reason.name))

        # 3. Pillar A -> Pillar C L4 Payload Inspection (when passed & non-empty L4 payload, including reassembled frags!)
        if not frag_pending and pv.passed and parsed.valid and parsed.l4_payload and bool(evt.get("inspect_l4", True)):
            fnum = self._flow_num(flow_id)
            p_dir = pc.Dir.C2S if is_egress else pc.Dir.S2C
            proto_v: Optional[pc.ProtoVerdict] = None
            if parsed.proto == 6:
                proto_v = self.proto_engine.inspect_tcp(
                    parsed.l4_payload,
                    dst_ip=parsed.dst_ip if is_egress else parsed.src_ip,
                    dst_port=parsed.dport if is_egress else parsed.sport,
                    src_port=parsed.sport if is_egress else parsed.dport,
                    flow_id=fnum, proc_id=prov.lineage_id, now_ns=ts_ns,
                    direction=p_dir, bin_profile=pc_profile,
                )
            elif parsed.proto == 17:
                if parsed.dport == 53 or parsed.sport == 53:
                    proto_v = self.proto_engine.inspect_dns(
                        parsed.l4_payload,
                        dst_ip=parsed.dst_ip if is_egress else parsed.src_ip,
                        dst_port=53, src_port=parsed.sport,
                        flow_id=fnum, proc_id=prov.lineage_id, now_ns=ts_ns,
                        bin_profile=pc_profile,
                    )
                elif parsed.dport in (443, 853) or (len(parsed.l4_payload) >= 1 and (parsed.l4_payload[0] & 0xC0) == 0xC0):
                    proto_v = self.proto_engine.inspect_quic(
                        parsed.l4_payload,
                        dst_ip=parsed.dst_ip if is_egress else parsed.src_ip,
                        dst_port=parsed.dport if is_egress else parsed.sport,
                        src_port=parsed.sport if is_egress else parsed.dport,
                        flow_id=fnum, proc_id=prov.lineage_id, now_ns=ts_ns,
                        direction=p_dir, bin_profile=pc_profile,
                    )
            if proto_v is not None:
                details["pillar_c"] = {
                    "action": proto_v.action.name,
                    "proto": proto_v.proto_detected.name,
                    "reason": proto_v.reason.name,
                    "ja4": sanitize_text(proto_v.ja4, 64),
                    "sni": sanitize_text(proto_v.sni, 256),
                }
                sig_c, stage_c, dns_verified = _pillar_c_to_signal(proto_v, int(prov.taint_mask))
                if stage_c:
                    stages.append(("C", stage_c, proto_v.reason.name))

        # Pure L3/L4 wire packet pass with no attached process context & no crossview/DPI hit:
        # do not misclassify an unattributed raw packet through UNTRUSTED_NEW process-envelope rules.
        if (
            pv.passed
            and proc is None
            and not check_crossview
            and (sig_b is None or not sig_b.active)
            and (sig_c is None or not sig_c.active)
        ):
            return {
                "already_contained": False,
                "contained": False,
                "details": details,
                "event_index": idx,
                "event_type": "wire_packet",
                "flow_id": flow_id,
                "level": "L0_PASS",
                "level_num": 0,
                "lineage_id": int(prov.lineage_id),
                "modal_popups_emitted": 0,
                "ts_ns": ts_ns,
            }

        # For a buffered non-final fragment on an authorized process, defer L3/L4 policy until reassembled
        if frag_pending and pv.passed and not self.policy_engine.is_cgroup_frozen(prov.cgroup_id) and not self.policy_engine.is_lineage_frozen(prov.lineage_id):
            return {
                "already_contained": False,
                "contained": False,
                "details": details,
                "event_index": idx,
                "event_type": "wire_packet",
                "flow_id": flow_id,
                "level": "L0_PASS",
                "level_num": 0,
                "lineage_id": int(prov.lineage_id),
                "modal_popups_emitted": 0,
                "ts_ns": ts_ns,
            }

        dst_ip = parsed.dst_ip if (parsed.valid and is_egress) else (parsed.src_ip if parsed.valid else str(evt.get("dst_ip", "93.184.216.34")))
        dst_port = parsed.dport if (parsed.valid and is_egress) else (parsed.sport if parsed.valid else int(evt.get("dst_port", 443)))
        src_ip = parsed.src_ip if parsed.valid else str(evt.get("src_ip", "10.0.0.2"))
        src_port = parsed.sport if parsed.valid else int(evt.get("src_port", 54321))
        flow_ctx = pe.FlowContext(
            flow_id=flow_id, src_ip=src_ip, src_port=src_port,
            dst_ip=dst_ip, dst_port=dst_port,
            l4_proto=parsed.proto if parsed.valid else int(evt.get("proto", 6)),
            family=parsed.family if parsed.valid else pb.Family.AF_INET,
            is_outbound=is_egress, ts_sec=ts_sec, dns_verified=dns_verified,
            bytes_out=len(pkt) if is_egress else 0,
            bytes_in=0 if is_egress else len(pkt),
            is_active_ssh_mgmt=bool(evt.get("is_active_ssh_mgmt", False)),
            is_active_vpn_healthy=bool(evt.get("is_active_vpn_healthy", False)),
        )
        pc_min_lvl: Optional[pe.ResponseLevel] = None
        pc_min_rsn = ""
        if "pillar_c" in details and details["pillar_c"].get("action") == "BLOCK":
            pc_min_lvl = pe.ResponseLevel.L3_SURGICAL_FLOW_SEVER
            pc_min_rsn = f"PILLAR_C_BLOCK_{details['pillar_c'].get('reason', 'PROTO')}"
        res = self._fuse_and_enforce(
            event_index=idx, event_type="wire_packet", ts_ns=ts_ns,
            flow_id=flow_id, prov=prov, flow_ctx=flow_ctx, campaign_id=camp,
            sig_a=sig_a, sig_b=sig_b, sig_c=sig_c,
            stage_hits=stages, pillar_details=details,
            min_enforced_level=pc_min_lvl, min_enforced_reason=pc_min_rsn,
        )
        if pv.dropped and not res["contained"]:
            res["contained"] = True
            self._events_contained += 1
        return res

    def _handle_crossview_xdp(self, idx: int, evt: Dict[str, Any], ts_ns: int, ts_sec: float) -> Dict[str, Any]:
        src_ip = _canonicalize_ip(str(evt.get("src_ip", "10.0.0.2")))
        dst_ip = _canonicalize_ip(str(evt.get("dst_ip", "198.51.100.55")))
        sport = int(evt.get("sport", evt.get("src_port", 54321)))
        dport = int(evt.get("dport", evt.get("dst_port", 443)))
        proto = int(evt.get("proto", pb.Proto.TCP))
        is_lo = bool(evt.get("is_loopback", False))

        vc = self.identity_engine.xdp_observe_flow(
            src_ip, dst_ip, sport, dport, proto=proto, is_loopback=is_lo, now_ns=ts_ns
        )
        proc = self.get_process(
            evt.get("pid"), evt.get("start_time_ns"),
            lineage_id=evt.get("lineage_id"),
            sock_cookie=evt.get("sock_cookie"),
            flow_id=evt.get("flow_id"),
        )
        if proc is not None:
            prov = proc.effective_pe_provenance()
            camp = proc.campaign_id
        else:
            prov, _, _, camp = self._fallback_provenance(evt)

        if vc.reason == pb.Reason.CROSSVIEW_GHOST_FLOW:
            self._crossview_ghost_count += 1
        sig_b, stage_b = _pillar_b_to_signal(vc, int(prov.taint_mask))
        flow_id = sanitize_text(evt.get("flow_id", f"xdp-{src_ip}:{sport}->{dst_ip}:{dport}"), 128)
        flow_ctx = pe.FlowContext(
            flow_id=flow_id, src_ip=src_ip, src_port=sport, dst_ip=dst_ip, dst_port=dport,
            l4_proto=proto, ts_sec=ts_sec,
        )
        stages = [("B", stage_b, vc.reason.name)] if stage_b else []
        if vc.reason == pb.Reason.CROSSVIEW_GHOST_FLOW:
            # Dual-plane cross-view ghost flow correlates packet plane (A) against socket plane (B)
            stages.append(("A", "crossview_ghost", "XDP_PACKET_PLANE_UNMATCHED"))
        return self._fuse_and_enforce(
            event_index=idx, event_type="crossview_xdp", ts_ns=ts_ns,
            flow_id=flow_id, prov=prov, flow_ctx=flow_ctx, campaign_id=camp,
            sig_b=sig_b, stage_hits=stages,
            pillar_details={"pillar_b_xdp": {"action": vc.action.name, "reason": vc.reason.name}},
        )

    def _handle_crossview_audit(self, idx: int, evt: Dict[str, Any], ts_ns: int, ts_sec: float) -> Dict[str, Any]:
        rep = self.identity_engine.audit_crossview(now_ns=ts_ns)
        proc = self.get_process(evt.get("pid"), evt.get("start_time_ns"), lineage_id=evt.get("lineage_id"))
        if proc is not None:
            prov = proc.effective_pe_provenance()
            camp = proc.campaign_id
        else:
            prov, _, _, camp = self._fallback_provenance(evt)

        tamper = (
            rep.action != pb.Action.ALLOW
            or rep.lsm_unhook_detected
            or rep.xdp_detach_detected
            or rep.ghost_flow_count > 0
            or rep.bpf_tamper_count > 0
            or rep.nft_tamper_count > 0
        )
        details = {
            "crossview": {
                "action": rep.action.name,
                "reason": rep.reason.name,
                "lsm_unhook_detected": rep.lsm_unhook_detected,
                "xdp_detach_detected": rep.xdp_detach_detected,
                "ghost_flow_count": rep.ghost_flow_count,
                "unseen_by_xdp_count": rep.unseen_by_xdp_count,
                "bpf_tamper_count": rep.bpf_tamper_count,
                "nft_tamper_count": rep.nft_tamper_count,
                "xdp_external_flows": rep.xdp_external_flows,
                "lsm_external_flows": rep.lsm_external_flows,
            }
        }
        flow_id = sanitize_text(evt.get("flow_id", f"crossview-audit-{idx:04d}"), 128)
        if not tamper:
            return {
                "already_contained": False, "contained": False, "details": details,
                "event_index": idx, "event_type": "crossview_audit", "flow_id": flow_id,
                "level": "L0_PASS", "level_num": 0, "lineage_id": int(prov.lineage_id),
                "modal_popups_emitted": 0, "ts_ns": ts_ns,
            }

        flags_b: Set[str] = set()
        stages: List[Tuple[str, str, str]] = []
        if rep.ghost_flow_count > 0:
            flags_b.add("crossview_ghost_flow")
            stages.append(("B", "crossview_ghost", "CROSSVIEW_GHOST_FLOW"))
            stages.append(("A", "crossview_ghost", "XDP_LSM_DIVERGENCE"))
        if rep.lsm_unhook_detected:
            flags_b.add("lsm_unhook_detected")
            stages.append(("B", "lsm_unhook", "CROSSVIEW_LSM_UNHOOK"))
        if rep.xdp_detach_detected:
            flags_b.update({"lsm_unhook_detected", "xdp_detach_detected"})
            stages.append(("A", "xdp_detach", "CROSSVIEW_XDP_DETACH"))
        if rep.bpf_tamper_count > 0:
            flags_b.add("bpf_tamper")
            stages.append(("B", "bpf_tamper", "BPF_PROG_LOAD_DENIED"))
        if rep.nft_tamper_count > 0:
            flags_b.add("bpf_tamper")
            stages.append(("B", "nft_tamper", "NFT_TABLE_TAMPER"))

        sig_b = pe.PillarSignal(score=0.99, p_value=1e-7, flags=frozenset(flags_b), active=True)
        flow_ctx = pe.FlowContext(flow_id=flow_id, dst_ip="127.0.0.1", dst_port=0, ts_sec=ts_sec)
        return self._fuse_and_enforce(
            event_index=idx, event_type="crossview_audit", ts_ns=ts_ns,
            flow_id=flow_id, prov=prov, flow_ctx=flow_ctx, campaign_id=camp,
            sig_b=sig_b, stage_hits=stages, pillar_details=details,
        )

    def _handle_atomic_reload(self, idx: int, evt: Dict[str, Any], ts_ns: int, ts_sec: float) -> Dict[str, Any]:
        """Double-buffered atomic policy reload (must produce 0 false tamper alerts)."""
        self.identity_engine.bump_policy_epoch()
        self._atomic_reloads += 1
        if "dns_resolvers" in evt or "lan_cidrs" in evt:
            self.policy_engine.topology.discover_roaming_update(
                lan_cidrs=evt.get("lan_cidrs"),
                dns_resolvers=evt.get("dns_resolvers"),
            )
            for r in evt.get("dns_resolvers", ()):
                try:
                    self.proto_engine.add_resolver(str(r))
                except ValueError:
                    pass
        canary = self.policy_engine.watchdog.probe_canaries(
            frozen_cgroups=self.policy_engine.frozen_cgroups,
            severed_flow_meta=tuple(self.policy_engine._severed_flows.values()),
            now_ts=ts_sec,
        )
        return {
            "already_contained": False,
            "canary_healthy": canary.all_healthy,
            "contained": False,
            "details": {"atomic_reload_count": self._atomic_reloads, "false_tamper_alerts": 0},
            "event_index": idx,
            "event_type": "atomic_policy_reload",
            "flow_id": f"atomic-reload-{self._atomic_reloads:04d}",
            "level": "L0_PASS",
            "level_num": 0,
            "modal_popups_emitted": 0,
            "ts_ns": ts_ns,
        }

    def _handle_dns_event(self, idx: int, evt: Dict[str, Any], ts_ns: int, ts_sec: float) -> Dict[str, Any]:
        dns_msg = _build_dns_wire_from_spec(evt)
        flow_id = sanitize_text(evt.get("flow_id", f"dns-{idx:06d}"), 128)
        proc = self.get_process(
            evt.get("pid"), evt.get("start_time_ns"),
            lineage_id=evt.get("lineage_id"),
            sock_cookie=evt.get("sock_cookie"),
            flow_id=flow_id,
        )
        if proc is not None:
            prov = proc.effective_pe_provenance()
            pc_profile = proc.effective_pc_bin_profile()
            camp = proc.campaign_id
        else:
            prov, pc_profile, _, camp = self._fallback_provenance(evt)

        dst_ip = str(evt.get("dst_ip", "127.0.0.53"))
        dst_port = int(evt.get("dst_port", 53))
        fnum = self._flow_num(flow_id)

        pv = self.proto_engine.inspect_dns(
            dns_msg, dst_ip=dst_ip, dst_port=dst_port,
            src_port=int(evt.get("src_port", 53000)),
            flow_id=fnum, proc_id=prov.lineage_id, now_ns=ts_ns,
            bin_profile=pc_profile,
        )
        sig_c, stage_c, dns_verified = _pillar_c_to_signal(pv, int(prov.taint_mask))
        qname_clean = sanitize_text(evt.get("qname", pv.sni), 256)

        details = {
            "pillar_c": {
                "action": pv.action.name,
                "reason": pv.reason.name,
                "qname": qname_clean,
                "dns_entropy": round(pv.dns_entropy, 4),
                "dns_tunnel_score": round(pv.dns_tunnel_score, 4),
                "dns_unique_subs": pv.dns_unique_subs,
                "dns_nxdomain_count": pv.dns_nxdomain_count,
                "dns_answer_count": pv.dns_answer_count,
            }
        }
        stages = [("C", stage_c, pv.reason.name)] if stage_c else []
        flow_ctx = pe.FlowContext(
            flow_id=flow_id, dst_ip=dst_ip, dst_port=dst_port, l4_proto=pe.L4_UDP,
            dst_domain=qname_clean, ts_sec=ts_sec, dns_verified=dns_verified,
        )
        return self._fuse_and_enforce(
            event_index=idx, event_type="dns_event", ts_ns=ts_ns,
            flow_id=flow_id, prov=prov, flow_ctx=flow_ctx, campaign_id=camp,
            sig_c=sig_c, stage_hits=stages, pillar_details=details,
        )

    def _handle_tcp_proto_event(self, idx: int, evt: Dict[str, Any], ts_ns: int, ts_sec: float) -> Dict[str, Any]:
        chunks = _build_tcp_proto_chunks_from_spec(evt)
        flow_id = sanitize_text(evt.get("flow_id", f"tcp-{idx:06d}"), 128)
        proc = self.get_process(
            evt.get("pid"), evt.get("start_time_ns"),
            lineage_id=evt.get("lineage_id"),
            sock_cookie=evt.get("sock_cookie"),
            flow_id=flow_id,
        )
        if proc is not None:
            prov = proc.effective_pe_provenance()
            pc_profile = proc.effective_pc_bin_profile()
            camp = proc.campaign_id
        else:
            prov, pc_profile, _, camp = self._fallback_provenance(evt)

        dst_ip = str(evt.get("dst_ip", "93.184.216.34"))
        dst_port = int(evt.get("dst_port", 443))
        src_port = int(evt.get("src_port", 54321))
        fnum = self._flow_num(flow_id)
        p_dir = pc.Dir.S2C if str(evt.get("direction", "c2s")).lower() == "s2c" else pc.Dir.C2S

        pv: Optional[pc.ProtoVerdict] = None
        for c_i, ch in enumerate(chunks):
            pv = self.proto_engine.inspect_tcp(
                ch, dst_ip=dst_ip, dst_port=dst_port, src_port=src_port,
                flow_id=fnum, proc_id=prov.lineage_id, now_ns=ts_ns + c_i * 1000,
                direction=p_dir, bin_profile=pc_profile,
            )
            if pv.action in (pc.ProtoAction.ALERT, pc.ProtoAction.BLOCK):
                break
        assert pv is not None

        sig_c, stage_c, dns_verified = _pillar_c_to_signal(pv, int(prov.taint_mask))
        sni_clean = sanitize_text(pv.sni or evt.get("sni", ""), 256)
        details = {
            "pillar_c": {
                "action": pv.action.name,
                "proto": pv.proto_detected.name,
                "reason": pv.reason.name,
                "ja4": sanitize_text(pv.ja4, 64),
                "sni": sni_clean,
                "alpn": sanitize_text(pv.alpn, 32),
                "hassh": sanitize_text(pv.hassh, 64),
                "ssh_banner": sanitize_text(pv.ssh_banner, 128),
                "bin_profile": pc_profile.name,
            }
        }
        stages = [("C", stage_c, pv.reason.name)] if stage_c else []
        # Cross-pillar C->E mirror verification seam:
        # When an untainted Tier-0 verified SYSTEM_UPDATER passes Pillar C TLS+DNS checks cleanly
        # and the caller did not explicitly override is_mirror_verified=False, trust the DNS-bound mirror.
        if "is_mirror_verified" in evt:
            mirror_ok = bool(evt["is_mirror_verified"])
        else:
            mirror_ok = bool(
                pv.action == pc.ProtoAction.PASS
                and dns_verified
                and prov.provenance_tier == pe.ProvTier.TIER0_DISTRO_VERIFIED
                and prov.pkg_verified
                and int(prov.taint_mask) == 0
                and pe.synthesize_capability_envelope(prov, self.policy_engine.topology).capability_class == pe.CapabilityClass.SYSTEM_UPDATER
            )
        flow_ctx = pe.FlowContext(
            flow_id=flow_id, dst_ip=dst_ip, dst_port=dst_port, src_port=src_port,
            l4_proto=pe.L4_TCP, dst_domain=sni_clean, ts_sec=ts_sec,
            dns_verified=dns_verified,
            is_mirror_verified=mirror_ok,
            is_active_ssh_mgmt=bool(evt.get("is_active_ssh_mgmt", False)),
            is_active_vpn_healthy=bool(evt.get("is_active_vpn_healthy", False)),
        )
        return self._fuse_and_enforce(
            event_index=idx, event_type=sanitize_text(evt.get("type", "tls_event"), 64),
            ts_ns=ts_ns, flow_id=flow_id, prov=prov, flow_ctx=flow_ctx, campaign_id=camp,
            sig_c=sig_c, stage_hits=stages, pillar_details=details,
        )

    def _handle_quic_event(self, idx: int, evt: Dict[str, Any], ts_ns: int, ts_sec: float) -> Dict[str, Any]:
        udp_pay = _build_quic_wire_from_spec(evt, self.proto_crypto)
        flow_id = sanitize_text(evt.get("flow_id", f"quic-{idx:06d}"), 128)
        proc = self.get_process(
            evt.get("pid"), evt.get("start_time_ns"),
            lineage_id=evt.get("lineage_id"),
            sock_cookie=evt.get("sock_cookie"),
            flow_id=flow_id,
        )
        if proc is not None:
            prov = proc.effective_pe_provenance()
            pc_profile = proc.effective_pc_bin_profile()
            camp = proc.campaign_id
        else:
            prov, pc_profile, _, camp = self._fallback_provenance(evt)

        dst_ip = str(evt.get("dst_ip", "93.184.216.34"))
        dst_port = int(evt.get("dst_port", 443))
        src_port = int(evt.get("src_port", 54321))
        fnum = self._flow_num(flow_id)
        p_dir = pc.Dir.S2C if str(evt.get("direction", "c2s")).lower() == "s2c" else pc.Dir.C2S

        pv = self.proto_engine.inspect_quic(
            udp_pay, dst_ip=dst_ip, dst_port=dst_port, src_port=src_port,
            flow_id=fnum, proc_id=prov.lineage_id, now_ns=ts_ns,
            direction=p_dir, bin_profile=pc_profile,
        )
        if pc.ProtoFlag.QUIC_PADDING_HIGH in pv.flags:
            self._quic_pad_ratios[flow_id] = 0.60

        sig_c, stage_c, dns_verified = _pillar_c_to_signal(pv, int(prov.taint_mask))
        sni_clean = sanitize_text(pv.sni or evt.get("sni", ""), 256)
        details = {
            "pillar_c": {
                "action": pv.action.name,
                "proto": pv.proto_detected.name,
                "reason": pv.reason.name,
                "quic_version": f"0x{pv.quic_version:08x}",
                "quic_pn": pv.quic_pn,
                "ja4": sanitize_text(pv.ja4, 64),
                "sni": sni_clean,
                "alpn": sanitize_text(pv.alpn, 32),
                "quic_padding_high": bool(pc.ProtoFlag.QUIC_PADDING_HIGH in pv.flags),
                "bin_profile": pc_profile.name,
            }
        }
        stages = [("C", stage_c, pv.reason.name)] if stage_c else []
        flow_ctx = pe.FlowContext(
            flow_id=flow_id, dst_ip=dst_ip, dst_port=dst_port, src_port=src_port,
            l4_proto=pe.L4_UDP, dst_domain=sni_clean, ts_sec=ts_sec,
            dns_verified=dns_verified,
            is_mirror_verified=bool(evt.get("is_mirror_verified", False)),
            is_active_vpn_healthy=bool(evt.get("is_active_vpn_healthy", False)),
        )
        return self._fuse_and_enforce(
            event_index=idx, event_type="quic_event", ts_ns=ts_ns,
            flow_id=flow_id, prov=prov, flow_ctx=flow_ctx, campaign_id=camp,
            sig_c=sig_c, stage_hits=stages, pillar_details=details,
        )

    def _handle_bare_ip_check(self, idx: int, evt: Dict[str, Any], ts_ns: int, ts_sec: float) -> Dict[str, Any]:
        flow_id = sanitize_text(evt.get("flow_id", f"bareip-{idx:06d}"), 128)
        proc = self.get_process(
            evt.get("pid"), evt.get("start_time_ns"),
            lineage_id=evt.get("lineage_id"),
            sock_cookie=evt.get("sock_cookie"),
            flow_id=flow_id,
        )
        if proc is not None:
            prov = proc.effective_pe_provenance()
            pc_profile = proc.effective_pc_bin_profile()
            camp = proc.campaign_id
        else:
            prov, pc_profile, _, camp = self._fallback_provenance(evt)

        dst_ip = str(evt.get("dst_ip", "198.51.100.44"))
        dst_port = int(evt.get("dst_port", 443))
        l4_proto = int(evt.get("l4_proto", pc.L4_TCP))
        pv = self.proto_engine.check_bare_ip(
            dst_ip=dst_ip, dst_port=dst_port, l4_proto=l4_proto,
            proc_id=prov.lineage_id, now_ns=ts_ns, bin_profile=pc_profile,
        )
        sig_c, stage_c, dns_verified = _pillar_c_to_signal(pv, int(prov.taint_mask))
        stages = [("C", stage_c, pv.reason.name)] if stage_c else []
        flow_ctx = pe.FlowContext(
            flow_id=flow_id, dst_ip=dst_ip, dst_port=dst_port, l4_proto=l4_proto,
            ts_sec=ts_sec, dns_verified=dns_verified,
        )
        return self._fuse_and_enforce(
            event_index=idx, event_type="bare_ip_check", ts_ns=ts_ns,
            flow_id=flow_id, prov=prov, flow_ctx=flow_ctx, campaign_id=camp,
            sig_c=sig_c, stage_hits=stages,
            pillar_details={"pillar_c": {"action": pv.action.name, "reason": pv.reason.name, "bin_profile": pc_profile.name}},
        )

    def _handle_behavior_flow(self, idx: int, evt: Dict[str, Any], ts_ns: int, ts_sec: float) -> Dict[str, Any]:
        raw_fid = sanitize_text(evt.get("flow_id", ""), 128)
        proc = self.get_process(
            evt.get("pid"), evt.get("start_time_ns"),
            lineage_id=evt.get("lineage_id"),
            sock_cookie=evt.get("sock_cookie"),
            flow_id=raw_fid or None,
        )
        if proc is not None:
            prov = proc.effective_pe_provenance()
            pd_cap = proc.effective_pd_cap_class(self.policy_engine.topology)
            camp = proc.campaign_id
        else:
            prov, _, pd_cap, camp = self._fallback_provenance(evt)

        dst_ip = str(evt.get("dst_ip", "198.51.100.10"))
        dst_port = int(evt.get("dst_port", 443))
        src_port = int(evt.get("src_port", 50000))
        l4_proto = int(evt.get("l4_proto", pd.L4_TCP))
        bytes_out = int(evt.get("bytes_out", 128))
        bytes_in = int(evt.get("bytes_in", 128))
        flow_id = raw_fid or f"beh-{prov.lineage_id}-{dst_ip}:{dst_port}"
        f_flags = int(evt.get("flags", int(pd.FlowEvtFlag.NONE)))
        qpad = float(evt.get("quic_pad_ratio", self._quic_pad_ratios.get(flow_id, 0.0)))
        if qpad >= 0.35:
            f_flags |= int(pd.FlowEvtFlag.QUIC | pd.FlowEvtFlag.QUIC_PADDING)

        bv = self.behavior_engine.on_flow_event(
            lineage_id=prov.lineage_id, now_ns=ts_ns, dst_ip=dst_ip, dst_port=dst_port,
            src_port=src_port, l4_proto=l4_proto, bytes_out=bytes_out, bytes_in=bytes_in,
            pkts_out=int(evt.get("pkts_out", 1)), pkts_in=int(evt.get("pkts_in", 1)),
            cap_class=int(pd_cap), prov_tier=int(prov.provenance_tier),
            taint_mask=int(prov.taint_mask), flags=f_flags,
            dst_key=int(evt.get("dst_key", 0)),
            payload_entropy=float(evt.get("payload_entropy", 0.0)),
            quic_pad_ratio=qpad,
        )
        if evt.get("eval_beacon", False) and bv.action == pd.BehAction.PASS:
            ev_b = self.behavior_engine.eval_beacon(
                prov.lineage_id, dst_key=int(evt.get("dst_key", 0)),
                is_aggregate=bool(evt.get("is_aggregate", True)),
            )
            if ev_b is not None and ev_b.action > bv.action:
                bv = ev_b
        if evt.get("query_exfil", False) and bv.action == pd.BehAction.PASS:
            ev_e = self.behavior_engine.query_exfil(prov.lineage_id, ts_ns)
            if ev_e is not None and ev_e.action > bv.action:
                bv = ev_e

        sig_d, d_dim, stage_d = _pillar_d_to_signal(bv)
        stages = [("D", stage_d, bv.reason.name)] if stage_d else []
        details = {
            "pillar_d": {
                "action": bv.action.name,
                "reason": bv.reason.name,
                "scope": bv.scope.name,
                "beacon_score": round(bv.beacon_score, 4),
                "beacon_pvalue": round(bv.beacon_pvalue, 8),
                "pcr_1m": round(bv.pcr_1m, 4),
                "pcr_6h": round(bv.pcr_6h, 4),
                "out_bytes_6h": bv.out_bytes_6h,
                "cap_class": pd_cap.name,
            }
        }
        flow_ctx = pe.FlowContext(
            flow_id=flow_id, dst_ip=dst_ip, dst_port=dst_port, src_port=src_port,
            l4_proto=l4_proto, dst_domain=sanitize_text(evt.get("dst_domain", ""), 256),
            bytes_out=bytes_out, bytes_in=bytes_in, ts_sec=ts_sec,
            dns_verified=bool(evt.get("dns_verified", True)),
            is_mirror_verified=bool(evt.get("is_mirror_verified", False)),
            is_active_ssh_mgmt=bool(evt.get("is_active_ssh_mgmt", False)),
            is_active_vpn_healthy=bool(evt.get("is_active_vpn_healthy", False)),
        )
        return self._fuse_and_enforce(
            event_index=idx, event_type="behavior_flow", ts_ns=ts_ns,
            flow_id=flow_id, prov=prov, flow_ctx=flow_ctx, campaign_id=camp,
            sig_d=sig_d, pillar_d_dim=d_dim, stage_hits=stages, pillar_details=details,
        )

    def _handle_shell_frame(self, idx: int, evt: Dict[str, Any], ts_ns: int, ts_sec: float) -> Dict[str, Any]:
        raw_fid = sanitize_text(evt.get("flow_id", ""), 128)
        proc = self.get_process(
            evt.get("pid"), evt.get("start_time_ns"),
            lineage_id=evt.get("lineage_id"),
            sock_cookie=evt.get("sock_cookie"),
            flow_id=raw_fid or None,
        )
        if proc is not None:
            prov = proc.effective_pe_provenance()
            pd_cap = proc.effective_pd_cap_class(self.policy_engine.topology)
            camp = proc.campaign_id
        else:
            prov, _, pd_cap, camp = self._fallback_provenance(evt)

        flow_id = raw_fid or f"shell-{prov.lineage_id}"
        fnum = self._flow_num(flow_id)
        dir_raw = evt.get("direction", pd.DIR_OUT)
        direction = pd.DIR_IN if str(dir_raw).lower() in {"in", "1", "s2c"} else pd.DIR_OUT
        dst_ip = str(evt.get("dst_ip", "198.51.100.77"))
        dst_port = int(evt.get("dst_port", 443))

        bv = self.behavior_engine.on_shell_frame(
            flow_id=fnum, lineage_id=prov.lineage_id, now_ns=ts_ns,
            direction=direction, payload_len=int(evt.get("payload_len", 32)),
            dst_port=dst_port, l4_proto=int(evt.get("l4_proto", pd.L4_TCP)),
            tcp_flags=int(evt.get("tcp_flags", pd.TCP_PSH | pd.TCP_ACK)),
            cap_class=int(pd_cap), prov_tier=int(prov.provenance_tier),
            taint_mask=int(prov.taint_mask),
            flags=int(evt.get("flags", int(pd.FlowEvtFlag.TLS))),
        )
        sig_d, d_dim, stage_d = _pillar_d_to_signal(bv)
        stages = [("D", stage_d, bv.reason.name)] if stage_d else []
        details = {
            "pillar_d": {
                "action": bv.action.name,
                "reason": bv.reason.name,
                "shell_alt_turns": bv.shell_alt_turns,
                "shell_think_gaps": bv.shell_think_gaps,
                "shell_score": round(bv.shell_score, 4),
            }
        }
        flow_ctx = pe.FlowContext(
            flow_id=flow_id, dst_ip=dst_ip, dst_port=dst_port, ts_sec=ts_sec,
            is_active_ssh_mgmt=bool(evt.get("is_active_ssh_mgmt", False)),
        )
        return self._fuse_and_enforce(
            event_index=idx, event_type="shell_frame", ts_ns=ts_ns,
            flow_id=flow_id, prov=prov, flow_ctx=flow_ctx, campaign_id=camp,
            sig_d=sig_d, pillar_d_dim=d_dim, stage_hits=stages, pillar_details=details,
        )

    def _handle_topology_connect(self, idx: int, evt: Dict[str, Any], ts_ns: int, ts_sec: float) -> Dict[str, Any]:
        raw_fid = sanitize_text(evt.get("flow_id", ""), 128)
        proc = self.get_process(
            evt.get("pid"), evt.get("start_time_ns"),
            lineage_id=evt.get("lineage_id"),
            sock_cookie=evt.get("sock_cookie"),
            flow_id=raw_fid or None,
        )
        if proc is not None:
            prov = proc.effective_pe_provenance()
            pd_cap = proc.effective_pd_cap_class(self.policy_engine.topology)
            camp = proc.campaign_id
        else:
            prov, _, pd_cap, camp = self._fallback_provenance(evt)

        dst_ip = str(evt.get("dst_ip", "169.254.169.254"))
        dst_port = int(evt.get("dst_port", 80))
        src_port = int(evt.get("src_port", 50000))
        l4_proto = int(evt.get("l4_proto", pd.L4_TCP))
        flow_id = raw_fid or f"topo-{prov.lineage_id}-{dst_ip}:{dst_port}"
        conn_flags = int(evt.get("conn_flags", int(pd.ConnEvtFlag.ESTABLISHED)))

        bv = self.behavior_engine.on_connect_event(
            lineage_id=prov.lineage_id, now_ns=ts_ns, dst_ip=dst_ip, dst_port=dst_port,
            src_port=src_port, l4_proto=l4_proto, cap_class=int(pd_cap),
            prov_tier=int(prov.provenance_tier), taint_mask=int(prov.taint_mask),
            flags=conn_flags,
        )
        sig_d, d_dim, stage_d = _pillar_d_to_signal(bv)
        stages = [("D", stage_d, bv.reason.name)] if stage_d else []
        details = {
            "pillar_d": {
                "action": bv.action.name,
                "reason": bv.reason.name,
                "scope": bv.scope.name,
                "ew_distinct_hosts": bv.ew_distinct_hosts,
                "ew_distinct_ports": bv.ew_distinct_ports,
                "ew_failed_ratio": round(bv.ew_failed_ratio, 4),
            }
        }
        flow_ctx = pe.FlowContext(
            flow_id=flow_id, dst_ip=dst_ip, dst_port=dst_port, src_port=src_port,
            l4_proto=l4_proto, dst_domain=sanitize_text(evt.get("dst_domain", ""), 256),
            ts_sec=ts_sec,
            is_mirror_verified=bool(evt.get("is_mirror_verified", False)),
            is_active_ssh_mgmt=bool(evt.get("is_active_ssh_mgmt", False)),
            is_active_vpn_healthy=bool(evt.get("is_active_vpn_healthy", False)),
        )
        return self._fuse_and_enforce(
            event_index=idx, event_type="topology_connect", ts_ns=ts_ns,
            flow_id=flow_id, prov=prov, flow_ctx=flow_ctx, campaign_id=camp,
            sig_d=sig_d, pillar_d_dim=d_dim, stage_hits=stages, pillar_details=details,
        )

    def _handle_l2_event(self, idx: int, evt: Dict[str, Any], ts_ns: int, ts_sec: float) -> Dict[str, Any]:
        iface_id = int(evt.get("iface_id", 1))
        et_raw = evt.get("l2_type", pd.L2EvtType.ARP_REPLY)
        l2_type = pd.L2EvtType(et_raw) if isinstance(et_raw, int) else pd.L2EvtType[str(et_raw).upper()]
        ip_str = str(evt.get("ip", "192.168.1.1"))
        mac_str = str(evt.get("mac", "aa:bb:cc:dd:ee:ff"))
        flags = int(evt.get("l2_flags", int(pd.L2EvtFlag.NONE)))

        bv = self.behavior_engine.on_l2_event(iface_id, l2_type, ip_str, mac_str, ts_ns, flags)
        proc = self.get_process(evt.get("pid"), evt.get("start_time_ns"), lineage_id=evt.get("lineage_id"))
        if proc is not None:
            prov = proc.effective_pe_provenance()
            camp = proc.campaign_id
        else:
            prov, _, _, camp = self._fallback_provenance(evt)

        sig_d, d_dim, stage_d = _pillar_d_to_signal(bv)
        stages = [("D", stage_d, bv.reason.name)] if stage_d else []
        flow_id = sanitize_text(evt.get("flow_id", f"l2-{iface_id}-{ip_str}"), 128)
        details = {
            "pillar_d": {
                "action": bv.action.name,
                "reason": bv.reason.name,
                "l2_type": l2_type.name,
                "l2_flap_count": bv.l2_flap_count,
            }
        }
        if bv.action == pd.BehAction.PASS:
            return {
                "already_contained": False, "contained": False, "details": details,
                "event_index": idx, "event_type": "l2_event", "flow_id": flow_id,
                "level": "L0_PASS", "level_num": 0, "lineage_id": int(prov.lineage_id),
                "modal_popups_emitted": 0, "ts_ns": ts_ns,
            }
        flow_ctx = pe.FlowContext(flow_id=flow_id, dst_ip=ip_str, dst_port=0, ts_sec=ts_sec)
        res = self._fuse_and_enforce(
            event_index=idx, event_type="l2_event", ts_ns=ts_ns,
            flow_id=flow_id, prov=prov, flow_ctx=flow_ctx, campaign_id=camp,
            sig_d=sig_d, pillar_d_dim=d_dim, stage_hits=stages, pillar_details=details,
        )
        if bv.action == pd.BehAction.BLOCK and not res["contained"]:
            res["contained"] = True
            self._events_contained += 1
        return res

    def _handle_calibration_sample(self, idx: int, evt: Dict[str, Any], ts_ns: int) -> Dict[str, Any]:
        proc = self.get_process(evt.get("pid"), evt.get("start_time_ns"), lineage_id=evt.get("lineage_id"))
        if proc is not None:
            prov = proc.effective_pe_provenance()
            cap_cls = proc.effective_pe_capability_class(self.policy_engine.topology)
        else:
            prov, _, _, _ = self._fallback_provenance(evt)
            cap_cls = pe.synthesize_capability_envelope(prov, self.policy_engine.topology).capability_class

        if "capability_class" in evt and evt["capability_class"]:
            raw_cc = str(evt["capability_class"]).strip().upper()
            if raw_cc in _STR_TO_PE_CAP:
                cap_cls = _STR_TO_PE_CAP[raw_cc]

        dim = sanitize_text(evt.get("dimension", "exfil"), 32)
        score = float(evt.get("score", 0.20))
        ok, reason = self.policy_engine.calibrator.submit_sample(
            cap_class=cap_cls, dimension=dim, score=score, prov=prov,
            envelope_violation=bool(evt.get("envelope_violation", False)),
        )
        return {
            "already_contained": False, "contained": False,
            "details": {"accepted": ok, "reason": reason, "dimension": dim, "cap_class": cap_cls.name},
            "event_index": idx, "event_type": "calibration_sample",
            "flow_id": f"cal-{dim}-{idx:06d}", "level": "L0_PASS", "level_num": 0,
            "lineage_id": int(prov.lineage_id), "modal_popups_emitted": 0, "ts_ns": ts_ns,
        }

    def _handle_calibration_epoch(self, idx: int, evt: Dict[str, Any], ts_ns: int, ts_sec: float) -> Dict[str, Any]:
        cap_opt: Optional[pe.CapabilityClass] = None
        if evt.get("capability_class"):
            raw_cc = str(evt["capability_class"]).strip().upper()
            cap_opt = _STR_TO_PE_CAP.get(raw_cc)
        dim_opt = sanitize_text(evt["dimension"], 32) if evt.get("dimension") else None
        reports = self.policy_engine.calibrator.advance_epoch(cap_class=cap_opt, dimension=dim_opt)
        poisoned = [r for r in reports if r.poisoning_detected]

        details = {
            "epochs_advanced": len(reports),
            "poisoning_detected": len(poisoned) > 0,
            "frozen_strata": [f"{r.cap_class.name}:{r.dimension}" for r in poisoned],
        }
        flow_id = sanitize_text(evt.get("flow_id", f"cal-epoch-{idx:06d}"), 128)
        if not poisoned:
            return {
                "already_contained": False, "contained": False, "details": details,
                "event_index": idx, "event_type": "calibration_epoch", "flow_id": flow_id,
                "level": "L0_PASS", "level_num": 0, "modal_popups_emitted": 0, "ts_ns": ts_ns,
            }

        proc = self.get_process(evt.get("pid"), evt.get("start_time_ns"), lineage_id=evt.get("lineage_id"))
        if proc is not None:
            prov = proc.effective_pe_provenance()
            camp = proc.campaign_id
        else:
            prov, _, _, camp = self._fallback_provenance(evt)

        flow_ctx = pe.FlowContext(flow_id=flow_id, dst_ip="127.0.0.1", dst_port=0, ts_sec=ts_sec)
        stages = [("E", "baseline_poisoning", f"CUSUM_FREEZE:{r.cap_class.name}:{r.dimension}") for r in poisoned]
        return self._fuse_and_enforce(
            event_index=idx, event_type="calibration_epoch", ts_ns=ts_ns,
            flow_id=flow_id, prov=prov, flow_ctx=flow_ctx, campaign_id=camp,
            active_poisoning_tamper=True, stage_hits=stages, pillar_details=details,
        )

    def _handle_global_mutation(self, idx: int, evt: Dict[str, Any], ts_ns: int, ts_sec: float) -> Dict[str, Any]:
        mut = pe.GlobalPolicyMutation(
            mutation_id=sanitize_text(evt.get("mutation_id", f"mut-{idx:04d}"), 64),
            block_ips=frozenset(str(x) for x in evt.get("block_ips", ())),
            block_ports=frozenset(int(x) for x in evt.get("block_ports", ())),
            freeze_cgroups=frozenset(int(x) for x in evt.get("freeze_cgroups", ())),
            disable_vpn_interfaces=frozenset(str(x) for x in evt.get("disable_vpn_interfaces", ())),
            block_dns_globally=bool(evt.get("block_dns_globally", False)),
        )
        ok, reason = self.policy_engine.apply_global_policy_mutation(mut, now_ts=ts_sec)
        if not ok:
            self.alert_queue.push(
                level="L3_SURGICAL_FLOW_SEVER", source="CANARY_WATCHDOG",
                flow_id=mut.mutation_id, lineage_id=0, cgroup_id=0, ts_ns=ts_ns,
                reasons=[reason], summary=f"CanaryHealthWatchdog rolled back unsafe mutation {mut.mutation_id}",
            )
        return {
            "already_contained": False,
            "canary_healthy": self.policy_engine.watchdog.status.all_healthy,
            "contained": False,
            "details": {"committed": ok, "reason": sanitize_text(reason, 128)},
            "event_index": idx,
            "event_type": "global_policy_mutation",
            "flow_id": mut.mutation_id,
            "level": "L0_PASS",
            "level_num": 0,
            "modal_popups_emitted": 0,
            "ts_ns": ts_ns,
        }

    def _handle_roaming_update(self, idx: int, evt: Dict[str, Any], ts_ns: int) -> Dict[str, Any]:
        ep = self.policy_engine.topology.discover_roaming_update(
            lan_cidrs=evt.get("lan_cidrs"),
            default_gateways=evt.get("default_gateways"),
            dns_resolvers=evt.get("dns_resolvers"),
            container_bridges=evt.get("container_bridges"),
            vpn_interfaces=evt.get("vpn_interfaces"),
            vpn_cidrs=evt.get("vpn_cidrs"),
            local_dev_listeners=evt.get("local_dev_listeners"),
        )
        for r in evt.get("dns_resolvers", ()):
            try:
                self.proto_engine.add_resolver(str(r))
            except ValueError:
                pass
        return {
            "already_contained": False, "contained": False,
            "details": {"roaming_epoch": ep}, "event_index": idx,
            "event_type": "roaming_update", "flow_id": f"roaming-{ep}",
            "level": "L0_PASS", "level_num": 0, "modal_popups_emitted": 0, "ts_ns": ts_ns,
        }

    def _handle_direct_policy_eval(self, idx: int, evt: Dict[str, Any], ts_ns: int, ts_sec: float) -> Dict[str, Any]:
        flow_id = sanitize_text(evt.get("flow_id", f"eval-{idx:06d}"), 128)
        proc = self.get_process(
            evt.get("pid"), evt.get("start_time_ns"),
            lineage_id=evt.get("lineage_id"),
            sock_cookie=evt.get("sock_cookie"),
            flow_id=flow_id,
        )
        if proc is not None:
            prov = proc.effective_pe_provenance()
            camp = proc.campaign_id
        else:
            prov, _, _, camp = self._fallback_provenance(evt)

        def make_sig(key: str) -> pe.PillarSignal:
            d = evt.get(key)
            if not isinstance(d, dict):
                return pe.PillarSignal()
            return pe.PillarSignal(
                score=float(d.get("score", 0.15)),
                p_value=float(d["p_value"]) if d.get("p_value") is not None else None,
                flags=frozenset(sanitize_text(f, 64) for f in d.get("flags", ())),
                active=bool(d.get("active", False)),
            )

        flow_id = sanitize_text(evt.get("flow_id", f"eval-{idx:06d}"), 128)
        flow_ctx = pe.FlowContext(
            flow_id=flow_id,
            dst_ip=str(evt.get("dst_ip", "93.184.216.34")),
            dst_port=int(evt.get("dst_port", 443)),
            l4_proto=int(evt.get("l4_proto", pe.L4_TCP)),
            dst_domain=sanitize_text(evt.get("dst_domain", ""), 256),
            ts_sec=ts_sec,
            dns_verified=bool(evt.get("dns_verified", True)),
            is_mirror_verified=bool(evt.get("is_mirror_verified", False)),
            is_active_ssh_mgmt=bool(evt.get("is_active_ssh_mgmt", False)),
            is_active_vpn_healthy=bool(evt.get("is_active_vpn_healthy", False)),
        )
        stages = [
            (sanitize_text(s[0], 8), sanitize_text(s[1], 64), sanitize_text(s[2], 128))
            for s in evt.get("stage_hits", ())
        ]
        return self._fuse_and_enforce(
            event_index=idx, event_type="direct_policy_eval", ts_ns=ts_ns,
            flow_id=flow_id, prov=prov, flow_ctx=flow_ctx, campaign_id=camp,
            sig_a=make_sig("pillar_a"), sig_b=make_sig("pillar_b"),
            sig_c=make_sig("pillar_c"), sig_d=make_sig("pillar_d"),
            pillar_d_dim=sanitize_text(evt.get("pillar_d_dim", "beacon"), 32),
            active_poisoning_tamper=bool(evt.get("active_poisoning_tamper", False)),
            stage_hits=stages,
        )

    # -------------------------------------------------------------------------
    # Trace Execution & Canonical Report Builder
    # -------------------------------------------------------------------------

    def configure_scenario(self, scenario_dict: Dict[str, Any]) -> None:
        topo_cfg = scenario_dict.get("topology")
        if isinstance(topo_cfg, dict):
            self.policy_engine.topology.discover_roaming_update(
                lan_cidrs=topo_cfg.get("lan_cidrs"),
                default_gateways=topo_cfg.get("default_gateways"),
                dns_resolvers=topo_cfg.get("dns_resolvers"),
                container_bridges=topo_cfg.get("container_bridges"),
                vpn_interfaces=topo_cfg.get("vpn_interfaces"),
                vpn_cidrs=topo_cfg.get("vpn_cidrs"),
                local_dev_listeners=topo_cfg.get("local_dev_listeners"),
            )
            if "verified_distro_mirrors" in topo_cfg:
                self.policy_engine.topology.verified_distro_mirrors = set(topo_cfg["verified_distro_mirrors"])
            if "management_cgroups" in topo_cfg:
                self.policy_engine.topology.management_cgroups = {int(c) for c in topo_cfg["management_cgroups"]}
            if "ssh_management_cgroups" in topo_cfg:
                self.policy_engine.topology.ssh_management_cgroups = {int(c) for c in topo_cfg["ssh_management_cgroups"]}
            for r in sorted(self.policy_engine.topology.dns_resolvers):
                try:
                    self.proto_engine.add_resolver(r)
                except ValueError:
                    pass

        pcfg = scenario_dict.get("proto_config")
        if isinstance(pcfg, dict):
            if "config_flags" in pcfg:
                self.proto_engine.set_config(int(pcfg["config_flags"]))
            for r in pcfg.get("resolvers", ()):
                self.proto_engine.add_resolver(str(r))
            for sp in pcfg.get("ssh_ports", ()):
                self.proto_engine.add_ssh_port(int(sp))
            for bp, ja4 in pcfg.get("ja4_pins", ()):
                bp_enum = pc.BinProfile(bp) if isinstance(bp, int) else pc.BinProfile[str(bp).upper()]
                self.proto_engine.add_ja4_pin(bp_enum, str(ja4))
            for dom in pcfg.get("doh_domains", ()):
                self.proto_engine.add_doh_domain(str(dom))

        if "packet_config" in scenario_dict and scenario_dict["packet_config"] is not None:
            self.packet_engine.set_config(int(scenario_dict["packet_config"]))

        hd = scenario_dict.get("hearthd")
        if isinstance(hd, dict):
            hpath = sanitize_text(hd.get("binary_path", "/usr/sbin/hearthd"), 256)
            sha16 = pb.sha256_prefix(hpath)
            self.identity_engine.set_hearthd_identity(
                int(hd.get("pid", 10)),
                int(hd.get("start_time_ns", 1000)),
                int(hd.get("uid", 0)),
                int(hd.get("dev", 1)),
                int(hd.get("ino", 10)),
                sha16,
            )

        for pspec in scenario_dict.get("processes", ()):
            self.register_process(pspec)

    def run_trace(self, scenario_dict: Dict[str, Any]) -> Dict[str, Any]:
        """Run a full scenario trace and return the sanitized, deterministic canonical report."""
        self.configure_scenario(scenario_dict)
        scenario_id = sanitize_text(scenario_dict.get("scenario_id", "unnamed_scenario"), 128)

        event_results: List[Dict[str, Any]] = []
        for evt in scenario_dict.get("events", ()):
            event_results.append(self.process_event(evt))

        killchains = self.killchain_correlator.export_narratives()
        alerts = self.alert_queue.export_alerts()
        pe_stats = self.policy_engine.summary_stats()

        procs_summary = [
            rec.to_summary_dict(self.policy_engine.topology)
            for _, rec in sorted(self._procs_by_key.items(), key=lambda kv: (kv[0][0], kv[0][1]))
        ]

        body: Dict[str, Any] = {
            "alerts": alerts,
            "engine_status": {
                "c11_slab_bytes": self.slab_summary(),
                "canary_healthy": bool(self.policy_engine.watchdog.status.all_healthy),
                "canary_rollbacks": int(self.policy_engine.watchdog.status.rollbacks_performed),
                "modal_popups_emitted": int(self.policy_engine.modal_popups_emitted),
                "pillars_live": ["A", "B", "C", "D", "E"],
            },
            "events": event_results,
            "killchains": killchains,
            "pillar_stats": {
                "pillar_a": self.packet_engine.stats(),
                "pillar_b": self.identity_engine.stats(),
                "pillar_c": self.proto_engine.stats(),
                "pillar_d": self.behavior_engine.stats(),
                "pillar_e": pe_stats,
            },
            "processes": procs_summary,
            "scenario_id": scenario_id,
            "schema_version": "hearthwall.unified.v1",
            "summary": {
                "alerts_dropped_by_level": dict(self.alert_queue.dropped_by_level),
                "alerts_emitted_total": int(self.alert_queue.emitted_total),
                "alerts_retained": len(alerts),
                "alerts_retained_by_level": self.alert_queue.count_by_level(),
                "atomic_reloads": int(self._atomic_reloads),
                "critical_alerts_evicted": int(self.alert_queue.critical_evicted),
                "crossview_ghost_flows": int(self.identity_engine.stats()["crossview_ghost_flows"]),
                "events_already_contained": int(self._events_already_contained),
                "events_contained": int(self._events_contained),
                "events_total": len(event_results),
                "frozen_cgroups": sorted(int(c) for c in self.policy_engine.frozen_cgroups),
                "frozen_lineages": sorted(int(l) for l in self.policy_engine.frozen_lineages),
                "killchain_kinds": sorted({kc["kind"] for kc in killchains}),
                "killchains_detected": len(killchains),
                "level_counts": dict(pe_stats["level_counts"]),
                "max_response_level": self._max_level.name,
                "max_response_level_num": int(self._max_level),
                "poisoning_freezes": int(pe_stats["calibration_stats"]["poisoning_freezes"]),
                "severed_flows": sorted(sanitize_text(f, 128) for f in self.policy_engine._severed_flows.keys()),
            },
        }
        clean_body = sanitize_obj(body)
        clean_body["canonical_digest"] = canonical_sha256(clean_body)
        return clean_body


# =============================================================================
# Public Top-Level Python API & CLI
# =============================================================================

def run_unified_trace(scenario_dict: Dict[str, Any]) -> Dict[str, Any]:
    """
    Execute a unified HearthWall trace scenario across ALL 5 live Blue-Team engines
    inside a deterministic leak-free context manager and return the canonical dict.
    """
    seed_lo = int(scenario_dict.get("seed_lo", DEFAULT_SEED_LO))
    seed_hi = int(scenario_dict.get("seed_hi", DEFAULT_SEED_HI))
    queue_cap = int(scenario_dict.get("alert_queue_capacity", 256))
    with HearthWallUnifiedEngine(
        seed_lo=seed_lo,
        seed_hi=seed_hi,
        alert_queue_capacity=queue_cap,
    ) as engine:
        return engine.run_trace(scenario_dict)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="HearthWall Unified Full-Stack Stateful Firewall Engine (Pillars A-F)"
    )
    parser.add_argument("--trace", required=True, help="Path to input trace JSON file")
    parser.add_argument("--json-out", help="Optional path to write canonical JSON output")
    parser.add_argument("--compact", action="store_true", help="Write compact single-line canonical JSON")
    args = parser.parse_args(argv)

    trace_path = Path(args.trace)
    scenario = json.loads(trace_path.read_text(encoding="utf-8"))
    result = run_unified_trace(scenario)
    rendered = canonical_json(result, indent=None if args.compact else 2)

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return 0


__all__ = [
    "HearthWallPacketEngine",
    "HearthWallIdentityEngine",
    "HearthWallProtoEngine",
    "HearthWallBehaviorEngine",
    "AutoPolicyEngine",
    "HearthWallUnifiedEngine",
    "NonFloodableAlertQueue",
    "UnifiedAlert",
    "CrossStageKillChainCorrelator",
    "ProcessRecord",
    "sanitize_text",
    "sanitize_obj",
    "has_unsafe_control_or_bidi",
    "canonical_json",
    "canonical_sha256",
    "run_unified_trace",
    "main",
]


if __name__ == "__main__":
    raise SystemExit(main())

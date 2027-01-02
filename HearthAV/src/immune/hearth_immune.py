"""HearthImmune Unified ImmuneEngine Orchestrator, AuditLedger, and AutonomyCircuitBreaker."""
from __future__ import annotations

import argparse
from collections import OrderedDict
from contextlib import nullcontext
import copy
import hashlib
import json
import math
import os
import platform
import secrets
import sqlite3
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Sequence

try:
    from . import hi_bindings as _hib, hearth_immune_ipc as _hipc
    from .hearth_immune_ledger import AuditLedger, ReleasedAssessments
    from .hearth_immune_ml import LiquidImmuneSentinel, TelemetryAssessment
    from .hearth_immune_persist import InventoryIncomplete, PersistenceHealer
    from .hearth_immune_reflex import EsysGuard, HomeostaticReflex
    from .hearth_immune_shadow import ShadowJournal
    from .hearth_immune_verify import PostHealVerifier
except ImportError:
    import hi_bindings as _hib, hearth_immune_ipc as _hipc
    from hearth_immune_ledger import AuditLedger, ReleasedAssessments
    from hearth_immune_ml import LiquidImmuneSentinel, TelemetryAssessment
    from hearth_immune_persist import InventoryIncomplete, PersistenceHealer
    from hearth_immune_reflex import EsysGuard, HomeostaticReflex
    from hearth_immune_shadow import ShadowJournal
    from hearth_immune_verify import PostHealVerifier

(
    HI_REPLACE_FSYNC_DIR, HI_REPLACE_REJECT_HARDLINK, ContainmentRecord, EvidenceSnapshot,
    HICore, HIError, HealIncidentReport, HealStatus, PersistHealReport, PersistenceVector,
    ResponseLevel, RestoreProof, RollbackReport, ShadowBackend, ThreatSignal, TrustLevel,
    UndoReceipt, VerificationReport, VerifyFinding, VerifyVerdict, canonical_json,
    ensure_private_dir, get_core, verify_proof_binding,
) = (
    _hib.HI_REPLACE_FSYNC_DIR, _hib.HI_REPLACE_REJECT_HARDLINK, _hib.ContainmentRecord,
    _hib.EvidenceSnapshot, _hib.HICore, _hib.HIError, _hib.HealIncidentReport,
    _hib.HealStatus, _hib.PersistHealReport, _hib.PersistenceVector, _hib.ResponseLevel,
    _hib.RestoreProof, _hib.RollbackReport, _hib.ShadowBackend, _hib.ThreatSignal,
    _hib.TrustLevel, _hib.UndoReceipt, _hib.VerificationReport, _hib.VerifyFinding,
    _hib.VerifyVerdict, _hib.canonical_json, _hib.ensure_private_dir, _hib.get_core,
    _hib.verify_proof_binding,
)
(
    AutonomyCircuitBreaker, ImmuneControlServer, _bump_thaw_gen, _compute_thaw_ledger_mac,
    _load_or_create_thaw_key, _mint_thaw_token, _read_boot_id,
    _read_thaw_gen_stamp, _request_live_reset_breaker, _request_live_thaw, _request_live_undo,
    _verify_immune_authority, _verify_thaw_ledger_mac, _verify_thaw_token,
) = (
    _hipc.AutonomyCircuitBreaker, _hipc.ImmuneControlServer, _hipc.bump_thaw_gen,
    _hipc.compute_thaw_ledger_mac,
    _hipc.load_or_create_thaw_key, _hipc.mint_thaw_token, _hipc.read_boot_id,
    _hipc.read_thaw_gen_stamp, _hipc.request_live_reset_breaker, _hipc.request_live_thaw,
    _hipc.request_live_undo, _hipc.verify_immune_authority, _hipc.verify_thaw_ledger_mac,
    _hipc.verify_thaw_token,
)

__all__ = [
    "AuditLedger",
    "AutonomyCircuitBreaker",
    "ImmuneEngine",
    "LiquidImmuneSentinel",
    "TelemetryAssessment",
    "TrustLevel",
    "ResponseLevel",
    "ShadowBackend",
    "VerifyVerdict",
    "HealStatus",
    "PersistenceVector",
    "ThreatSignal",
    "EvidenceSnapshot",
    "ContainmentRecord",
    "RestoreProof",
    "RollbackReport",
    "PersistHealReport",
    "VerifyFinding",
    "VerificationReport",
    "UndoReceipt",
    "HealIncidentReport",
    "available",
    "initialize_baseline",
    "cli",
]

SUPPORTED_ARCHES: tuple[str, ...] = ("x86_64", "aarch64", "ppc64le", "riscv64")

_IMMUNE_EXTRA_PREF_KEYS = frozenset({"immune_mode", "immune_shadow_mb"})
_VALID_IMMUNE_MODES = frozenset({"observe", "freeze_only", "graduated"})
_VALID_SHADOW_MBS = frozenset({64, 128, 256, 512, 1024, 2048, 4096})


_IMMUNE_KEY_NAME = "immune.key"


def _load_or_create_immune_key(state_dir: Path, *, create: bool = False) -> bytes | None:
    """Load root-brokered thaw key if available, else 32-byte 0600 HMAC key in state_dir."""
    return _load_or_create_thaw_key(state_dir, create=create)


class ImmuneEngine:
    """Unified closed-loop HearthImmune orchestrator."""

    def __init__(
        self,
        state_dir: Path,
        home_root: Path,
        sys_root: Path,
        protected_roots: Sequence[Path],
        proc_root: Path = Path("/proc"),
        cgroup_root: Path = Path("/sys/fs/cgroup"),
        boot_root: Path = Path("/boot"),
        bpf_root: Path = Path("/sys/fs/bpf"),
        preferences: dict[str, Any] | None = None,
        shadow_backend: ShadowBackend = ShadowBackend.AUTO,
        shadow_quota_bytes: int = 64 * 1024 * 1024,
        repo_roots: Sequence[Path] = (),
        mountinfo_path: Path = Path("/proc/self/mountinfo"),
        sign_key: bytes | None = None,
        manage_shadows: bool = True,
        ledger_mode: str | None = None,
    ) -> None:
        self.core: HICore = get_core()
        self.state_dir = ensure_private_dir(Path(state_dir))
        if sign_key is None:
            try:
                sign_key = _load_or_create_immune_key(self.state_dir, create=False)
            except (OSError, ValueError):
                sign_key = None
        self._sign_key: bytes | None = sign_key
        self.home_root = Path(home_root).resolve()
        self.sys_root = Path(sys_root).resolve()
        self.protected_roots = tuple(Path(r).resolve() for r in protected_roots)
        self.proc_root = Path(proc_root)
        self.cgroup_root = Path(cgroup_root)
        self.boot_root = Path(boot_root)
        self.bpf_root = Path(bpf_root)
        self.preferences: dict[str, Any] | None = (
            dict(preferences) if preferences is not None else None
        )

        self.vault_dir = ensure_private_dir(self.state_dir / "vault")
        self.shadow_dir = ensure_private_dir(self.state_dir / "shadow")
        self.baseline_dir = ensure_private_dir(self.state_dir / "baseline")

        self.ledger = AuditLedger(self.state_dir / "ledger.db", mode=ledger_mode or ("rwc" if manage_shadows else "rw"))
        self.circuit_breaker = AutonomyCircuitBreaker(ledger=self.ledger)
        self._sync_breaker_canary_events()
        self.esys_guard = EsysGuard(proc_root=self.proc_root, core=self.core)
        self.reflex = HomeostaticReflex(
            vault_dir=self.vault_dir,
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            esys_guard=self.esys_guard,
            core=self.core,
            external_thaw_check=self._is_externally_thawed,
            on_external_thaw=self._handle_damper_external_thaw,
        )
        self.shadow = ShadowJournal(
            shadow_dir=self.shadow_dir,
            vault_dir=self.vault_dir,
            protected_roots=self.protected_roots,
            backend=shadow_backend,
            max_total_bytes=shadow_quota_bytes,
            core=self.core,
            manage_storage=manage_shadows,
        )
        self.persist = PersistenceHealer(
            home_root=self.home_root,
            sys_root=self.sys_root,
            baseline_dir=self.baseline_dir,
            vault_dir=self.vault_dir,
            repo_roots=repo_roots,
            mountinfo_path=mountinfo_path,
            core=self.core,
            sign_key=self._sign_key,
        )
        self.verifier = PostHealVerifier(
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            boot_root=self.boot_root,
            bpf_root=self.bpf_root,
            mountinfo_path=mountinfo_path,
            persist_healer=self.persist,
            core=self.core,
        )
        self.ml_sentinel = LiquidImmuneSentinel(
            state_dir=self.state_dir / "ml",
            sign_key=self._sign_key,
        )
        self.ml_checkpoint_error = False

        self._lock = threading.RLock()
        self._incident_trust: dict[str, TrustLevel] = {}
        self._incident_lineage: dict[str, str] = {}
        self._model_holds: OrderedDict[str, None] = OrderedDict()
        self._thaw_gen_stamp = _read_thaw_gen_stamp(self.state_dir)
        self._last_thaw_seq = self.ledger.latest_thaw_seq()
        self._released = ReleasedAssessments(_hipc._boottime_ns)
        if manage_shadows and self._last_thaw_seq:
            _, events = self.ledger.list_thaws_since(max(0, self._last_thaw_seq - 512))
            for event in events:
                self._released.remember(event, self._sign_key)
        self._externally_thawed_ids: set[str] = set()
        self._consumed_thaw_nonces: OrderedDict[str, int] = OrderedDict()
        self._on_thaw_callback: Callable[[str, str, bool], None] | None = None
        self._control = ImmuneControlServer(self.state_dir)

        # Online behavioral baseline checkpointing (W2-7 anti-poisoning)
        self._baseline_learning_frozen = False
        self._behavioral_baseline_anchor: dict[str, Any] = {"version": 1, "profiles": {}}
        self._behavioral_baseline_live: dict[str, Any] = copy.deepcopy(
            self._behavioral_baseline_anchor
        )
        self._behavioral_anchor_sha256: str = hashlib.sha256(
            canonical_json(self._behavioral_baseline_anchor).encode("ascii")
        ).hexdigest()
        self._load_ml_checkpoint_best_effort()
        if manage_shadows:
            self._resume_learning_if_clear(resume=False)

    def _sync_breaker_canary_events(self) -> None:
        """Restore persisted canary-triggered M3 strikes into the live breaker."""
        loaded = self.ledger.load_canary_events()
        with self.circuit_breaker._lock:
            self.circuit_breaker._canary_events = loaded
            self.circuit_breaker._prune(self.circuit_breaker._now())

    def _record_confirmed_m3_strike(
        self, signal: ThreatSignal, cont_m3: ContainmentRecord, bin_sha: str | None,
    ) -> None:
        """Charge a circuit-breaker strike only after confirmed live M3 eviction."""
        if cont_m3.response_level != ResponseLevel.M3 or not cont_m3.affected_pids:
            return
        tripped = self.circuit_breaker.record_m3_execution(
            signal.lineage_id,
            binary_sha256=bin_sha,
            canary_tripped=signal.canary_tripped,
        )
        if signal.canary_tripped:
            with self.circuit_breaker._lock:
                canary_snapshot = list(self.circuit_breaker._canary_events)
            self.ledger.save_canary_events(canary_snapshot)
        if tripped:
            self.ledger.add(
                "circuit_breaker_tripped",
                "immune",
                incident_id=signal.incident_id,
                lineage_id=signal.lineage_id,
                held_at="M3_post_evict",
            )

    def _is_externally_thawed(self, incident_id: str) -> bool:
        if incident_id in self._externally_thawed_ids:
            return True
        stamp = _read_thaw_gen_stamp(self.state_dir)
        if stamp is None or stamp == self._thaw_gen_stamp:
            return False
        self.sync_external_control()
        return incident_id in self._externally_thawed_ids

    def _handle_damper_external_thaw(self, incident_id: str) -> None:
        _ = incident_id
        self.sync_external_control()

    def sync_external_control(self) -> list[dict[str, Any]]:
        """Reconcile cross-process CLI thaws into live dampers, ML sentinel, and breaker."""
        stamp = _read_thaw_gen_stamp(self.state_dir)
        if stamp is None or stamp == self._thaw_gen_stamp:
            return []
        callbacks: list[tuple[str, str, bool]] = []
        with self._lock:
            stamp = _read_thaw_gen_stamp(self.state_dir)
            if stamp is None or stamp == self._thaw_gen_stamp:
                return []
            new_seq, events = self.ledger.list_thaws_since(self._last_thaw_seq)
            self._thaw_gen_stamp = stamp
            self._last_thaw_seq = max(self._last_thaw_seq, new_seq)
            if not events:
                return []
            key = self._sign_key
            if key is None:
                try:
                    key = _load_or_create_immune_key(self.state_dir, create=False)
                    if key is not None:
                        self._sign_key = key
                except (OSError, ValueError):
                    key = None
            verified_events: list[dict[str, Any]] = []
            for ev in events:
                inc_id = ev["incident_id"]
                if not _verify_thaw_ledger_mac(key, ev, consume_conn=self.ledger._conn, consume_lock=self.ledger._lock, mem_nonces=self._consumed_thaw_nonces):
                    self.ledger.add(
                        "immune_unauthorized_thaw",
                        "immune",
                        incident_id=str(inc_id)[:128],
                        event="immune.unauthorized_thaw",
                        reason="invalid_ledger_mac",
                    )
                    continue
                fp = bool(ev.get("mark_false_positive", False))
                self._released.remember(ev, key)
                if len(self._externally_thawed_ids) >= 512:
                    self._externally_thawed_ids.clear()
                self._externally_thawed_ids.add(inc_id)
                self.reflex.unthrottle_m1(inc_id)
                self.reflex.thaw_m2(inc_id)
                lin = self._incident_lineage.get(inc_id) or ev.get("lineage_id") or ""
                if lin:
                    self.ml_sentinel.reset_lineage(lin)
                callbacks.append((inc_id, lin, fp))
                verified_events.append(ev)
            if verified_events:
                self._resume_learning_if_clear()
                self.circuit_breaker.reload_from_ledger()
                self._sync_breaker_canary_events()
        cb = self._on_thaw_callback
        if cb is not None:
            for inc_id, lin, fp in callbacks:
                try:
                    cb(inc_id, lin, fp)
                except Exception:
                    pass
        return verified_events

    def start_control_server(
        self, *, on_thaw: Callable[[str, str, bool], None] | None = None
    ) -> bool:
        """Bind a same-UID SO_PEERCRED SEQPACKET control socket for live CLI thaws."""
        if on_thaw is not None:
            self._on_thaw_callback = on_thaw
        return self._control.start()

    def control_fd(self) -> int | None:
        return self._control.fileno()

    def stop_control_server(self) -> None:
        self._control.stop()

    def poll_control(self) -> list[dict[str, Any]]:
        """Process authenticated live IPC thaw requests and shared-ledger thaw updates."""
        handled = list(self.sync_external_control())
        key = self._sign_key
        if key is None:
            try:
                key = _load_or_create_immune_key(self.state_dir, create=False)
                if key is not None:
                    self._sign_key = key
            except (OSError, ValueError):
                key = None
        handled.extend(
            self._control.poll(
                lambda inc_id, fp, tok=None, touch=None: (
                    self.thaw_incident(
                        inc_id, mark_false_positive=fp, auth_token=tok, require_auth=True, touch_proof=touch
                    ),
                    bool(self.ml_sentinel.telemetry_summary().get("frozen", False)),
                ),
                handle_undo=lambda inc_id, tok=None, touch=None: self.undo_incident(
                    inc_id, actor="user", auth_token=tok, require_auth=True, touch_proof=touch
                ),
                handle_reset_breaker=lambda reason, tok=None, touch=None: self.reset_circuit_breaker(
                    actor="user", reason=reason, auth_token=tok, touch_proof=touch,
                    require_auth=True, require_physical_touch=True,
                ),
                verify_auth=lambda tok, inc_id, fp, touch=None: (
                    _verify_thaw_token(
                        key, tok, inc_id, fp, consume=False, consumed_nonces=self._consumed_thaw_nonces,
                        db_conn=self.ledger._conn, db_lock=self.ledger._lock,
                    )
                    and _verify_immune_authority(
                        self.state_dir, "thaw", inc_id, touch_proof=touch, consume=False,
                    )
                ),
                verify_undo_auth=lambda tok, inc_id, touch=None: (
                    _verify_thaw_token(
                        key, tok, inc_id, True, consume=False, consumed_nonces=self._consumed_thaw_nonces,
                        db_conn=self.ledger._conn, db_lock=self.ledger._lock,
                        allowed_actions=("undo",), ignore_false_positive=True,
                    )
                    and _verify_immune_authority(
                        self.state_dir, "undo", inc_id, touch_proof=touch, consume=False,
                    )
                ),
                verify_reset_auth=lambda tok, touch=None: (
                    _verify_thaw_token(
                        key, tok, "circuit-breaker", False, consume=False,
                        consumed_nonces=self._consumed_thaw_nonces,
                        db_conn=self.ledger._conn, db_lock=self.ledger._lock,
                        allowed_actions=("reset_breaker",), ignore_false_positive=True,
                    )
                    and _verify_immune_authority(
                        self.state_dir, "reset_breaker", "circuit-breaker",
                        touch_proof=touch, require_physical_touch=True, consume=False,
                    )
                ),
                require_auth=True,
                require_verified_peer=True,
                pass_auth_token=True,
            )
        )
        return handled

    def prepare_live_session(
        self,
        *,
        on_thaw: Callable[[str, str, bool], None] | None = None,
        readonly_home: bool = False,
        document_suffixes: frozenset[str] | set[str] | None = None,
    ) -> bool:
        """Start live controls without accepting the current configuration as clean."""
        if self._sign_key is None:
            key = _load_or_create_immune_key(self.state_dir, create=True)
            if key is None:
                raise ValueError("No key available for authenticated live controls")
            self.set_sign_key(key)
        baseline_ok = self.persist.load_baseline()
        if not readonly_home:
            for root in self.protected_roots:
                self.shadow.snapshot_existing_baseline(
                    root, capture_files=True, allowed_suffixes=document_suffixes,
                )
        self.start_control_server(on_thaw=on_thaw)
        return baseline_ok

    def _load_ml_checkpoint_best_effort(self) -> bool:
        """Fail-closed load of HMAC-authenticated ML calibration state when present."""
        if self._sign_key is None or self.ml_sentinel.state_dir is None:
            return False
        ck_path = self.ml_sentinel.state_dir / "immune-ml-v1.json"
        if not ck_path.exists() and not ck_path.is_symlink():
            return False
        try:
            ok = self.ml_sentinel.load_state()
            self.ml_checkpoint_error = not ok
            return ok
        except (OSError, ValueError):
            self.ml_sentinel.rollback_calibration()
            self.ml_checkpoint_error = True
            return False

    def set_sign_key(self, key: bytes) -> None:
        """Bind a verified 32-byte HMAC key across persistence and ML checkpointing."""
        raw = bytes(key)
        with self._lock:
            self._sign_key = raw
            self.persist._sign_key = raw
            self.ml_sentinel.set_sign_key(raw)
        self._load_ml_checkpoint_best_effort()
        self._resume_learning_if_clear(resume=False)

    def checkpoint_ml(self) -> Path | None:
        """Atomically persist HMAC-authenticated LiquidImmuneSentinel calibration state."""
        self.sync_external_control()
        if self._sign_key is None or self.ml_checkpoint_error:
            return None
        # Check at the normal checkpoint cadence, never on each process sample.
        if self.ml_sentinel.hold_receipt:
            self._resume_learning_if_clear(resume=False)
        return self.ml_sentinel.checkpoint_state()

    # ------------------------------------------------------------------
    # Fail-Closed Preferences Validation (Invariant I2)
    # ------------------------------------------------------------------
    def authorize_preferences(self, prefs: dict[str, Any] | None) -> bool:
        """Fail-closed validation aligned with HearthAV/preferences_store.py."""
        if type(prefs) is not dict or not prefs:
            return False
        try:
            from . import preferences_store as _prefs_mod
        except ImportError:
            import preferences_store as _prefs_mod

        allowed_keys = set(_prefs_mod.DEFAULTS.keys()) | _IMMUNE_EXTRA_PREF_KEYS
        # Strictly reject unexpected keys (no paths, commands, callbacks, or rule code)
        if not set(prefs.keys()).issubset(allowed_keys):
            return False

        base_prefs = {
            k: v for k, v in prefs.items() if k not in _IMMUNE_EXTRA_PREF_KEYS
        }
        try:
            _prefs_mod.validate(base_prefs)
        except ValueError:
            return False

        if prefs.get("watch_processes") is not True:
            return False
        if prefs.get("immune_heal") is not True:
            return False
        mode = prefs.get("immune_mode", "graduated")
        if type(mode) is not str or mode not in _VALID_IMMUNE_MODES:
            return False
        if mode == "observe":
            return False
        if "immune_shadow_mb" in prefs:
            smb = prefs["immune_shadow_mb"]
            if type(smb) is not int or smb not in _VALID_SHADOW_MBS:
                return False
        return True

    # ------------------------------------------------------------------
    # Behavioral Baseline Freeze & Rollback (W2-7)
    # ------------------------------------------------------------------
    def checkpoint_behavioral_baseline(self, baseline_state: dict[str, Any]) -> str:
        with self._lock:
            self._behavioral_baseline_anchor = copy.deepcopy(baseline_state)
            self._behavioral_baseline_live = copy.deepcopy(baseline_state)
            self._behavioral_anchor_sha256 = hashlib.sha256(
                canonical_json(self._behavioral_baseline_anchor).encode("ascii")
            ).hexdigest()
            return self._behavioral_anchor_sha256

    def update_behavioral_baseline(self, key: str, value: Any) -> bool:
        """Refuses updates while frozen during an active incident (W2-7)."""
        with self._lock:
            if self._baseline_learning_frozen:
                return False
            self._behavioral_baseline_live.setdefault("profiles", {})[key] = value
            return True

    def rollback_behavioral_baseline(self, incident_id: str) -> bool:
        with self._lock:
            expected_sha = hashlib.sha256(
                canonical_json(self._behavioral_baseline_anchor).encode("ascii")
            ).hexdigest()
            if expected_sha != self._behavioral_anchor_sha256:
                return False
            self._behavioral_baseline_live = copy.deepcopy(self._behavioral_baseline_anchor)
            self.ml_sentinel.rollback_calibration()
            self._resume_learning_if_clear()
            self.ledger.add(
                "immune_healed",
                "immune",
                incident_id=incident_id,
                baseline_rolled_back=True,
                anchor_sha256=expected_sha,
            )
            return True

    def assess_telemetry(
        self,
        lineage_id: str,
        features: Sequence[Any],
        dt_seconds: float,
        *,
        pids: Sequence[int] = (),
        cgroup_path: Path | None = None,
        tainted_paths: Sequence[Path] = (),
        corroborated: bool = False,
        canary_tripped: bool = False,
        allow_adapt: bool = False,
        is_benign_hint: bool = False,
        incident_id: str | None = None,
        min_dispatch_level: int = 1,
        expected_start_ticks: int | None = None,
    ) -> tuple[TelemetryAssessment, HealIncidentReport | None]:
        """Evaluate continuous-time telemetry and dispatch graduated M1/M2 immune reflexes.

        Safety invariant: Without independent corroboration or a canary trip,
        ML-driven escalation strictly caps at M1 (throttle) or M2 (reversible
        stasis) and freezes online baseline adaptation (W2-7).
        """
        self.sync_external_control()
        released = self._released.level(lineage_id, pids, expected_start_ticks)
        assessment = self.ml_sentinel.observe(
            lineage_id,
            features,
            dt_seconds,
            allow_adapt=bool(allow_adapt and not self._baseline_learning_frozen and not released),
            is_benign_hint=bool(is_benign_hint and not released),
        )
        dispatch_floor = max(1, int(min_dispatch_level), released + 1)
        if assessment.recommended_level < dispatch_floor and not corroborated and not canary_tripped:
            return assessment, None
        inc = incident_id or f"ml-{assessment.lineage_id}-{int(time.time())}"
        sources = ("immune_ml.liquid_ct", *assessment.top_factors[:2])
        sig = ThreatSignal(
            incident_id=inc,
            lineage_id=assessment.lineage_id,
            pids=tuple(int(p) for p in pids),
            score=assessment.score,
            corroborated=bool(corroborated),
            detector_sources=sources,
            cgroup_path=cgroup_path,
            tainted_paths=tuple(tainted_paths),
            canary_tripped=bool(canary_tripped),
            expected_start_ticks=expected_start_ticks,
        )
        rep = self.handle_signal(
            sig,
            m1_threshold=assessment.threshold_m1,
            m2_threshold=assessment.threshold_m2,
        )
        # The containment path has already recorded the reason for a pause.
        # Freezing again here would erase the process lifetime receipt.
        return assessment, rep

    # ------------------------------------------------------------------
    # Monotonic Trust Latch Helper
    # ------------------------------------------------------------------
    def _latch_trust(self, incident_id: str, candidate: TrustLevel) -> TrustLevel:
        with self._lock:
            prev = self._incident_trust.get(incident_id, TrustLevel.L0)
            nxt = TrustLevel(max(int(prev), int(candidate)))
            self._incident_trust[incident_id] = nxt
            return nxt

    # ------------------------------------------------------------------
    # Closed-Loop Signal Handler (M0 -> M1 -> M2 -> M3 -> M4 -> Verify -> M5)
    # ------------------------------------------------------------------
    @staticmethod
    def _safe_threshold(val: Any, default: float, lo: float, hi: float) -> float:
        """Fail-closed finite threshold clamp (rejects NaN, Inf, bool, and non-numbers)."""
        if type(val) not in (int, float) or not math.isfinite(val):
            return max(lo, min(hi, float(default)))
        return max(lo, min(hi, float(val)))

    @staticmethod
    def _make_m0_report(
        inc_id: str,
        trust: TrustLevel,
        t0: float,
        containment: ContainmentRecord | None = None,
    ) -> HealIncidentReport:
        return HealIncidentReport(
            incident_id=inc_id,
            status=HealStatus.ALLOWED_M0,
            trust_level=trust,
            final_response=ResponseLevel.M0,
            containment=containment,
            rollback=None,
            persist_heal=None,
            verification=None,
            proof_ids=(),
            total_elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def _signal_starts(self, signal: ThreatSignal) -> dict[int, int]:
        """Bind process lifetimes before any blocking verification or evidence I/O."""
        ticks = signal.expected_start_ticks
        if ticks is None:
            return self.reflex.live_starts(signal.pids)
        if type(ticks) is not int or ticks <= 0 or len(signal.pids) != 1:
            return {}
        return {signal.pids[0]: ticks}

    def _record_containment(self, signal: ThreatSignal, record: ContainmentRecord) -> None:
        """Persist exactly the lifetimes signalled, or release an unrecordable hold."""
        inc_id = signal.incident_id
        if not signal.pids:
            # Offline assessments can suspend calibration but can never
            # provide a process target for a later thaw.
            self._model_holds[inc_id] = None
            if len(self._model_holds) > 512:
                self._model_holds.popitem(last=False)
            self._freeze_learning()
            return
        throttle = record.response_level == ResponseLevel.M1
        starts = self.reflex.held_starts(inc_id)
        try:
            receipt = self.ledger.add(
                "immune_throttled" if throttle else "immune_frozen", "immune",
                incident_id=inc_id, lineage_id=signal.lineage_id,
                pids=list(record.affected_pids), start_ticks={str(p): s for p, s in starts.items()},
                boot_id=_read_boot_id(), backend=record.backend, cgroup_path=record.cgroup_path,
                latency_ms=round(record.latency_ms, 3),
            )
        except (sqlite3.Error, ValueError, OSError) as exc:
            if throttle:
                self.reflex.unthrottle_m1(inc_id)
            else:
                self.reflex.thaw_m2(inc_id)
            raise OSError("could not record active process hold") from exc
        temporary = record.backend == "pidfd_fallback" and self._sign_key is not None
        self._freeze_learning(hold_receipt=receipt if temporary else None)

    def handle_signal(
        self,
        signal: ThreatSignal,
        verify_overrides: dict[str, Any] | None = None,
        *,
        m1_threshold: float = 0.35,
        m2_threshold: float = 0.70,
    ) -> HealIncidentReport:
        t0 = time.perf_counter()
        inc_id = signal.incident_id
        overrides = dict(verify_overrides or {})
        self._incident_lineage[inc_id] = signal.lineage_id
        observed = self._signal_starts(signal)
        self._model_holds.pop(inc_id, None)

        # 1. Verify AuditLedger hash chain (fail closed on ledger tamper!)
        chain_status = self.ledger.verify_chain()
        if not chain_status.get("ok", False):
            trust = self._latch_trust(inc_id, TrustLevel.L3)
            f = VerifyFinding(
                code="LEDGER_TAMPERED",
                severity=TrustLevel.L3,
                detail=f"Audit ledger chain verification failed: {chain_status.get('error')}",
                artifact=str(self.ledger.db_path),
            )
            m5_path = self.escalate_m5(inc_id, trust, [f], evidence=None)
            return HealIncidentReport(
                incident_id=inc_id,
                status=HealStatus.ESCALATED_M5,
                trust_level=trust,
                final_response=ResponseLevel.M5,
                containment=None,
                rollback=None,
                persist_heal=None,
                verification=None,
                proof_ids=(),
                m5_manifest_path=str(m5_path),
                total_elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )

        # 2. Immutable E_sys exclusion check (Invariant I1)
        actionable_pids, skipped_esys = self.esys_guard.filter_targets(signal.pids)
        if signal.pids and not actionable_pids:
            blocked_rec = ContainmentRecord(
                incident_id=inc_id,
                response_level=ResponseLevel.M0,
                backend="esys_blocked",
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                affected_pids=(),
                skipped_esys_pids=tuple(skipped_esys),
                cgroup_path=str(signal.cgroup_path) if signal.cgroup_path else None,
            )
            return self._make_m0_report(inc_id, self._latch_trust(inc_id, TrustLevel.L0), t0, blocked_rec)

        starts = self.reflex.live_starts(actionable_pids, observed)
        if len(starts) != len(actionable_pids) or (signal.expected_start_ticks is not None and not starts):
            return self._make_m0_report(inc_id, self._latch_trust(inc_id, TrustLevel.L0), t0)

        # 3. Monotonic Trust Boundary Check (Invariant I3: L3/L4 NEVER live-healed!)
        trust = self._latch_trust(inc_id, signal.trust_hint)
        if trust >= TrustLevel.L3:
            self._baseline_learning_frozen = True
            cont = None
            if actionable_pids and self.authorize_preferences(self.preferences):
                cont = self.reflex.freeze_m2(
                    inc_id, actionable_pids, cgroup_path=signal.cgroup_path, expected_starts=starts,
                )
                if cont.affected_pids:
                    self._record_containment(signal, cont)
            l3_finding = VerifyFinding(
                code="KERNEL_TRUST_BOUNDARY_BREACH",
                severity=trust,
                detail=f"Incident {inc_id} latched at {trust.name}; live healing prohibited",
                artifact=signal.lineage_id,
            )
            m5_path = self.escalate_m5(
                inc_id,
                trust,
                [l3_finding],
                evidence=cont.evidence if cont else None,
            )
            return HealIncidentReport(
                incident_id=inc_id,
                status=HealStatus.ESCALATED_M5,
                trust_level=trust,
                final_response=ResponseLevel.M5,
                containment=cont,
                rollback=None,
                persist_heal=None,
                verification=None,
                proof_ids=(),
                m5_manifest_path=str(m5_path),
                total_elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )

        # 4. Fail-Closed Preference Authorization (Invariant I2)
        if not self.authorize_preferences(self.preferences):
            return self._make_m0_report(inc_id, trust, t0)

        immune_mode = (self.preferences or {}).get("immune_mode", "graduated")
        if type(signal.score) not in (int, float) or not 0 <= signal.score <= 1:
            return self._make_m0_report(inc_id, trust, t0)

        # 5. Graduated M0 -> M1 -> M2 Decision (synchronized with fail-closed finite thresholds)
        m1_thr = self._safe_threshold(m1_threshold, 0.35, 0.20, 0.60)
        m2_thr = self._safe_threshold(m2_threshold, 0.70, m1_thr + 0.20, 0.90)
        if signal.score < m1_thr and not signal.corroborated and not signal.canary_tripped:
            return self._make_m0_report(inc_id, trust, t0)

        if signal.score < m2_thr and not signal.corroborated and not signal.canary_tripped:
            cont = self.reflex.throttle_m1(
                inc_id, actionable_pids, cgroup_path=signal.cgroup_path, expected_starts=starts,
            )
            if actionable_pids and not cont.affected_pids:
                return self._make_m0_report(inc_id, trust, t0, cont)
            self._record_containment(signal, cont)
            return HealIncidentReport(
                incident_id=inc_id,
                status=HealStatus.THROTTLED_M1,
                trust_level=trust,
                final_response=ResponseLevel.M1,
                containment=cont,
                rollback=None,
                persist_heal=None,
                verification=None,
                proof_ids=(),
                total_elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )

        # Enter M2 Reversible Stasis + freeze online baseline learning
        cont_m2 = (
            self.reflex.freeze_m2(
                inc_id, actionable_pids, cgroup_path=signal.cgroup_path, expected_starts=starts,
            )
            if actionable_pids
            else ContainmentRecord(
                incident_id=inc_id,
                response_level=ResponseLevel.M2,
                backend="no_live_pids",
                latency_ms=0.0,
                affected_pids=(),
                skipped_esys_pids=tuple(skipped_esys),
            )
        )
        if actionable_pids and not cont_m2.affected_pids:
            return self._make_m0_report(inc_id, trust, t0, cont_m2)
        self._record_containment(signal, cont_m2)

        # If not dual-corroborated (and no canary) OR freeze_only mode -> stay at M2
        if (immune_mode == "freeze_only" or not (signal.corroborated or signal.canary_tripped)
                or len(cont_m2.affected_pids) != len(actionable_pids)
                or self.reflex.live_starts(actionable_pids, starts) != starts):
            return HealIncidentReport(
                incident_id=inc_id,
                status=HealStatus.FROZEN_M2,
                trust_level=trust,
                final_response=ResponseLevel.M2,
                containment=cont_m2,
                rollback=None,
                persist_heal=None,
                verification=None,
                proof_ids=(),
                total_elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )

        # 6. Autonomy Circuit Breaker Guardrail (W2-6)
        bin_sha = signal.binary_sha256
        if not bin_sha and cont_m2.evidence is not None and cont_m2.evidence.exe_sha256:
            unique_shas = sorted({v for v in cont_m2.evidence.exe_sha256.values() if v})
            if len(unique_shas) == 1:
                bin_sha = unique_shas[0]
            elif unique_shas:
                bin_sha = hashlib.sha256(":".join(unique_shas).encode("ascii")).hexdigest()
        if self.circuit_breaker.is_open:
            self.ledger.add(
                "circuit_breaker_tripped",
                "immune",
                incident_id=inc_id,
                lineage_id=signal.lineage_id,
                held_at="M2",
            )
            return HealIncidentReport(
                incident_id=inc_id,
                status=HealStatus.CIRCUIT_BREAKER_HELD_M2,
                trust_level=trust,
                final_response=ResponseLevel.M2,
                containment=cont_m2,
                rollback=None,
                persist_heal=None,
                verification=None,
                proof_ids=(),
                total_elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )

        # 7. M3 Surgical Eviction
        cont_m3 = (
            self.reflex.evict_m3(inc_id, actionable_pids, cgroup_path=signal.cgroup_path)
            if actionable_pids
            else ContainmentRecord(
                incident_id=inc_id,
                response_level=ResponseLevel.M3,
                backend="no_live_pids",
                latency_ms=0.0,
                affected_pids=(),
                skipped_esys_pids=tuple(skipped_esys),
                evidence=cont_m2.evidence,
            )
        )
        if actionable_pids and cont_m3.response_level != ResponseLevel.M3:
            return HealIncidentReport(
                incident_id=inc_id, status=HealStatus.EVICTION_UNCONFIRMED, trust_level=trust,
                final_response=ResponseLevel.M2, containment=cont_m3, rollback=None,
                persist_heal=None, verification=None, proof_ids=(),
                total_elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )
        self._record_confirmed_m3_strike(signal, cont_m3, bin_sha)
        self.ledger.add(
            "immune_evicted",
            "immune",
            incident_id=inc_id,
            lineage_id=signal.lineage_id,
            pids=list(cont_m3.affected_pids),
            backend=cont_m3.backend,
        )

        return self._repair_and_verify(signal, cont_m3, actionable_pids, overrides, trust, t0)

    def _repair_and_verify(
        self, signal: ThreatSignal, cont_m3: ContainmentRecord, actionable_pids: Sequence[int],
        overrides: dict[str, Any], trust: TrustLevel, t0: float,
    ) -> HealIncidentReport:
        """Restore incident-bound copies and independently verify residuals before success."""
        inc_id = signal.incident_id
        writer_reads = overrides.pop("writer_reads", None)
        tainted_markers = overrides.pop("tainted_markers", None)
        root_lineages = [signal.lineage_id, *signal.associated_lineages]
        tainted_lineages = self.shadow.resolve_tainted_lineages(
            root_lineages, writer_reads=writer_reads
        )

        rollback = self.shadow.rollback_lineage(inc_id, tainted_lineages, ledger=self.ledger)
        persist_heal = self.persist.heal(
            inc_id,
            tainted_paths=signal.tainted_paths or (),
            tainted_markers=tainted_markers,
            ledger=self.ledger,
        )

        # Monotonic trust updates based on observed damage scope
        if rollback.restored_files or persist_heal.removed_rogue_files or persist_heal.hunk_reverted_files:
            trust = self._latch_trust(inc_id, TrustLevel.L1)
        if any(
            self.persist.is_system_path(p)
            for p in (*persist_heal.removed_rogue_files, *persist_heal.hunk_reverted_files)
        ):
            trust = self._latch_trust(inc_id, TrustLevel.L2)
        if persist_heal.bind_mounts_flagged or "BASELINE_POISONED" in persist_heal.failed_targets.values():
            trust = self._latch_trust(inc_id, TrustLevel.L3)

        self.rollback_behavioral_baseline(inc_id)

        all_proofs = (*rollback.proofs, *persist_heal.proofs)
        proof_ids = tuple(p.proof_id for p in all_proofs)

        # 9. Post-heal cross-view verification
        expected_dead = list(cont_m3.affected_pids)
        for p in actionable_pids:
            if p not in expected_dead:
                expected_dead.append(p)
        dead_starts = self.reflex.held_starts(inc_id)

        verification = self.verifier.verify(
            incident_id=inc_id,
            expected_dead_pids=expected_dead,
            expected_dead_starts=dead_starts or None,
            cgroup_path=signal.cgroup_path,
            observed_scheduler_pids=overrides.get("observed_scheduler_pids"),
            bpf_progs_snapshot=overrides.get("bpf_progs_snapshot"),
            lkm_proc_modules=overrides.get("lkm_proc_modules"),
            lkm_sys_modules=overrides.get("lkm_sys_modules"),
            pkg_integrity_results=overrides.get("pkg_integrity_results"),
            verifier_db_ok=overrides.get("verifier_db_ok", True),
            tainted_paths=signal.tainted_paths,
        )

        trust = self._latch_trust(inc_id, verification.effective_trust_level)

        # Carry repair failures forward even if the separate verification pass succeeds.
        extra_findings: list[VerifyFinding] = list(verification.findings)
        for path_k, reason in rollback.failed_files.items():
            extra_findings.append(
                VerifyFinding(
                    code="SHADOW_ROLLBACK_FAILED",
                    severity=TrustLevel.L2,
                    detail=f"Shadow rollback failed for {path_k}: {reason}",
                    artifact=path_k,
                )
            )
        for path_k, reason in persist_heal.failed_targets.items():
            sev = TrustLevel.L3 if reason == "BASELINE_POISONED" else TrustLevel.L2
            extra_findings.append(
                VerifyFinding(
                    code="PERSIST_HEAL_FAILED",
                    severity=sev,
                    detail=f"Persistence heal failed for {path_k}: {reason}",
                    artifact=path_k,
                )
            )
            trust = self._latch_trust(inc_id, sev)

        has_failure = (
            verification.verdict != VerifyVerdict.VERIFIED_CLEAN
            or trust >= TrustLevel.L3
            or bool(rollback.failed_files)
            or bool(persist_heal.failed_targets)
        )

        if has_failure:
            m5_path = self.escalate_m5(
                inc_id,
                trust,
                extra_findings,
                evidence=cont_m3.evidence,
            )
            return HealIncidentReport(
                incident_id=inc_id,
                status=HealStatus.ESCALATED_M5,
                trust_level=trust,
                final_response=ResponseLevel.M5,
                containment=cont_m3,
                rollback=rollback,
                persist_heal=persist_heal,
                verification=verification,
                proof_ids=proof_ids,
                m5_manifest_path=str(m5_path),
                total_elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )

        self.ledger.add(
            "immune_healed",
            "immune",
            incident_id=inc_id,
            trust_level=int(trust),
            response_level=int(ResponseLevel.M4),
            proof_count=len(proof_ids),
            verdict=verification.verdict.value,
        )
        self.ledger.add(
            "immune_verified",
            "immune",
            incident_id=inc_id,
            verdict=verification.verdict.value,
            trust_level=int(trust),
        )

        return HealIncidentReport(
            incident_id=inc_id,
            status=HealStatus.HEALED_VERIFIED,
            trust_level=trust,
            final_response=ResponseLevel.M4,
            containment=cont_m3,
            rollback=rollback,
            persist_heal=persist_heal,
            verification=verification,
            proof_ids=proof_ids,
            m5_manifest_path=None,
            total_elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )

    # ------------------------------------------------------------------
    # Reversibility: Thaw & 1-Click Undo
    # ------------------------------------------------------------------
    def incident_status(self) -> dict[str, Any] | None:
        """Return the same verified, current-boot inventory to live and CLI clients."""
        return self.ledger.incident_overview(
            self._sign_key, _read_boot_id(), self.reflex.releasable_targets,
            hold_receipt=self.ml_sentinel.hold_receipt,
        )

    def _freeze_learning(self, *, hold_receipt: str | None = None) -> None:
        self._baseline_learning_frozen = True
        self.ml_sentinel.freeze_calibration(hold_receipt=hold_receipt)

    def _resume_learning_if_clear(self, *, resume: bool = True) -> None:
        """One approved release cannot authorize learning from another held process."""
        if self._model_holds or self.ml_checkpoint_error or os.path.lexists(self.state_dir / "m5_escalation.json"):
            self._freeze_learning()
            return
        receipt = self.ml_sentinel.hold_receipt
        if receipt:
            boot_id = _read_boot_id()
            holds = self.ledger.learning_holds(receipt, self._sign_key, boot_id)
            if holds is None or (holds and not self.reflex.retire_exited(holds, boot_id)):
                self._baseline_learning_frozen = True
                return
            # A confirmed process exit or already-closed hold is independent of
            # a user's decision to release an app. It grants no false-positive dismissal.
            resume = True
        else:
            status = self.incident_status()
            if status is None or status["active_holds"]:
                self._freeze_learning()
                return
        if self.reflex.has_active_containment():
            self._freeze_learning(hold_receipt=receipt)
            return
        if resume:
            self._baseline_learning_frozen = False
            self.ml_sentinel.unfreeze_calibration()
        else:
            self._baseline_learning_frozen = bool(self.ml_sentinel.telemetry_summary()["frozen"])

    def _release_recorded(self, recorded: dict[str, Any]) -> bool:
        if recorded["boot_id"] != _read_boot_id():
            return False
        if recorded["backend"] == "pidfd_fallback":
            remaining = {}
            released = self.reflex.thaw_pids_cross_process(
                recorded["pids"], recorded["start_ticks"], periodic=recorded["action"] == "immune_throttled",
                remaining=remaining,
            )
            if remaining and len(remaining) < len(recorded["pids"]):
                self.ledger.record_partial_release(recorded["incident_id"], remaining, recorded["boot_id"])
            return released
        pids = self.reflex.releasable_targets(recorded)
        if not pids:
            return False
        cg = recorded.get("cgroup_path")
        if cg and recorded["backend"] == "cgroup_v2":
            return self.reflex.thaw_cgroup_cross_process(cg, recorded["action"])
        return False

    def thaw_incident(
        self,
        incident_id: str,
        mark_false_positive: bool = False,
        *,
        auth_token: dict[str, Any] | None = None,
        require_auth: bool = False,
        touch_proof: dict[str, Any] | None = None,
        require_physical_touch: bool = False,
        authority_state_dir: Path | None = None,
        pkcheck_runner: Callable[..., Any] | None = None,
        env: Any = None,
    ) -> bool:
        if not _verify_immune_authority(
            self.state_dir, "thaw", incident_id,
            touch_proof=touch_proof, require_physical_touch=require_physical_touch,
            authority_state_dir=authority_state_dir, pkcheck_runner=pkcheck_runner, env=env,
        ):
            self.ledger.add(
                "immune_unauthorized_thaw", "immune",
                incident_id=str(incident_id)[:128], event="immune.unauthorized_thaw",
                reason="physical_touch_required",
            )
            return False
        if require_auth or auth_token is not None:
            if not _verify_thaw_token(
                self._sign_key,
                auth_token,
                incident_id,
                bool(mark_false_positive),
                consume=True,
                consumed_nonces=self._consumed_thaw_nonces,
                db_conn=self.ledger._conn,
                db_lock=self.ledger._lock,
            ):
                self.ledger.add(
                    "immune_unauthorized_thaw",
                    "immune",
                    incident_id=str(incident_id)[:128],
                    event="immune.unauthorized_thaw",
                    reason="invalid_auth_token",
                )
                return False
        held = self.reflex.held_starts(incident_id)
        local_unthrottled = self.reflex.unthrottle_m1(incident_id)
        local_thawed = self.reflex.thaw_m2(incident_id)
        remaining = self.reflex.held_starts(incident_id)
        if remaining:
            # Keep failed targets retryable. Do not turn this request into a
            # second attempt through the same process's ledger.
            if len(remaining) < len(held):
                self.ledger.record_partial_release(incident_id, remaining, _read_boot_id())
            return False
        if incident_id in self._model_holds:
            self._model_holds.pop(incident_id, None)
            local_thawed = True
        recorded = None
        if not (local_thawed or local_unthrottled):
            recorded = self.ledger.find_incident_containment(incident_id, sign_key=self._sign_key)
            if recorded is not None and not self._release_recorded(recorded):
                return False
            if recorded is not None and incident_id not in self._incident_lineage:
                self._incident_lineage[incident_id] = recorded["lineage_id"]
        if not (local_unthrottled or local_thawed or recorded is not None):
            self.ledger.add(
                "immune_unauthorized_thaw",
                "immune",
                incident_id=str(incident_id)[:128],
                event="immune.unauthorized_thaw",
                reason="unknown_incident",
            )
            return False
        lin = self._incident_lineage.get(
            incident_id, recorded["lineage_id"] if recorded is not None else incident_id
        )
        tripped = bool(mark_false_positive and self.circuit_breaker.record_false_positive_undo(lin))
        thaw_fields: dict[str, Any] = {
            "incident_id": incident_id,
            "lineage_id": lin,
            "mark_false_positive": bool(mark_false_positive),
        }
        if self._sign_key is not None:
            bid = _read_boot_id()
            if bid:
                was_m1 = local_unthrottled or (recorded and recorded["action"] == "immune_throttled")
                tnonce = self._released.nonce(incident_id, mark_false_positive, 1 if was_m1 else 2)
                thaw_fields["boot_id"] = bid
                thaw_fields["thaw_nonce"] = tnonce
                thaw_fields["auth_mac"] = _compute_thaw_ledger_mac(
                    self._sign_key, bid, incident_id, tnonce, mark_false_positive=bool(mark_false_positive), lineage_id=lin, nonce_cache=self._consumed_thaw_nonces
                )
        self.ledger.add("immune_thawed", "user", **thaw_fields)
        self._released.remember(thaw_fields, self._sign_key)
        if tripped:
            self.ledger.add(
                "circuit_breaker_tripped",
                "immune",
                incident_id=incident_id,
                lineage_id=lin,
                reason="false_positive_thaw",
            )
        new_stamp = _bump_thaw_gen(self.core, self.state_dir, incident_id)
        with self._lock:
            if new_stamp is not None:
                self._thaw_gen_stamp = new_stamp
            self._last_thaw_seq = max(self._last_thaw_seq, self.ledger.latest_thaw_seq())
        self.ml_sentinel.reset_lineage(lin)
        self._resume_learning_if_clear()
        try:
            self.checkpoint_ml()
        except (OSError, ValueError):
            pass
        cb = self._on_thaw_callback
        if cb is not None:
            try:
                cb(incident_id, lin, bool(mark_false_positive))
            except Exception:
                pass
        return local_thawed or local_unthrottled or recorded is not None

    def undo_incident(
        self,
        incident_id: str,
        actor: str = "user",
        auth_token: dict[str, Any] | str | None = None,
        *,
        require_auth: bool = False,
        touch_proof: dict[str, Any] | None = None,
        require_physical_touch: bool = False,
        authority_state_dir: Path | None = None,
        pkcheck_runner: Callable[..., Any] | None = None,
        env: Any = None,
    ) -> UndoReceipt:
        if not _verify_immune_authority(
            self.state_dir, "undo", incident_id,
            touch_proof=touch_proof, require_physical_touch=require_physical_touch,
            authority_state_dir=authority_state_dir, pkcheck_runner=pkcheck_runner, env=env,
        ):
            self.ledger.add(
                "immune_unauthorized_undo", "immune",
                incident_id=str(incident_id)[:128], event="immune.unauthorized_undo",
                reason="physical_touch_required",
            )
            return UndoReceipt(
                incident_id=incident_id, proof_ids=(), restored_count=0,
                verified_sha256_matches=0, failed={"auth": "physical_touch_required"},
            )
        if require_auth or auth_token is not None:
            if not _verify_thaw_token(
                self._sign_key,
                auth_token,
                incident_id,
                True,
                consume=True,
                consumed_nonces=self._consumed_thaw_nonces,
                db_conn=self.ledger._conn,
                db_lock=self.ledger._lock,
                allowed_actions=("undo",),
                ignore_false_positive=True,
            ):
                self.ledger.add(
                    "immune_unauthorized_undo",
                    "immune",
                    incident_id=str(incident_id)[:128],
                    event="immune.unauthorized_undo",
                    reason="invalid_auth_token",
                )
                return UndoReceipt(
                    incident_id=incident_id,
                    proof_ids=(),
                    restored_count=0,
                    verified_sha256_matches=0,
                    failed={"auth": "invalid_auth_token"},
                )
        proofs = self.ledger.verified_incident_proofs(incident_id)
        if proofs is None:
            return UndoReceipt(
                incident_id=incident_id, proof_ids=(), restored_count=0, verified_sha256_matches=0,
                failed={"ledger": "recovery_history_unverified"},
            )
        proof_ids: list[str] = []
        restored_count = 0
        verified_matches = 0
        failed: dict[str, str] = {}

        for proof in proofs:
            proof_ids.append(proof.proof_id)
            if proof.operation == "shadow_rollback":
                ok = self.shadow.undo_proof(proof, ledger=self.ledger)
            else:
                ok = self.persist.undo_proof(proof, ledger=self.ledger)
            if ok:
                restored_count += 1
                if proof.pre_heal_sha256 is not None:
                    verified_matches += 1
            else:
                failed[proof.proof_id] = f"undo_failed_for_{proof.target_path}"

        if actor == "user" and restored_count > 0:
            lin = self._incident_lineage.get(incident_id, incident_id)
            if self.circuit_breaker.record_false_positive_undo(lin):
                self.ledger.add(
                    "circuit_breaker_tripped",
                    "immune",
                    incident_id=incident_id,
                    lineage_id=lin,
                    reason="false_positive_undo",
                )

        return UndoReceipt(
            incident_id=incident_id,
            proof_ids=tuple(proof_ids),
            restored_count=restored_count,
            verified_sha256_matches=verified_matches,
            failed=failed,
        )

    def reset_circuit_breaker(
        self,
        *,
        actor: str = "user",
        reason: str = "manual_reset",
        auth_token: dict[str, Any] | None = None,
        touch_proof: dict[str, Any] | None = None,
        require_auth: bool = True,
        require_physical_touch: bool = False,
        authority_state_dir: Path | None = None,
        pkcheck_runner: Callable[..., Any] | None = None,
        env: Any = None,
    ) -> bool:
        """Authenticated, audited reset of an open AutonomyCircuitBreaker via authority_gate."""
        clean_reason = str(reason or "manual_reset").strip()[:128]
        if not clean_reason or not clean_reason.isascii():
            return False
        if require_auth or auth_token is not None:
            if not _verify_thaw_token(
                self._sign_key, auth_token, "circuit-breaker", False, consume=True,
                consumed_nonces=self._consumed_thaw_nonces, db_conn=self.ledger._conn,
                db_lock=self.ledger._lock, allowed_actions=("reset_breaker",), ignore_false_positive=True,
            ):
                self.ledger.add(
                    "immune_unauthorized_reset", "immune",
                    event="immune.unauthorized_reset", reason="invalid_auth_token",
                )
                return False
        if not _verify_immune_authority(
            self.state_dir, "reset_breaker", "circuit-breaker",
            touch_proof=touch_proof, require_physical_touch=require_physical_touch,
            authority_state_dir=authority_state_dir, pkcheck_runner=pkcheck_runner, env=env,
        ):
            self.ledger.add(
                "immune_unauthorized_reset", "immune",
                event="immune.unauthorized_reset", reason="physical_touch_required",
            )
            return False
        self.circuit_breaker.reset(actor=actor, authorized=True)
        self.ledger.save_canary_events([])
        self.ledger.add(
            "circuit_breaker_reset", actor, reason=clean_reason,
            boot_id=_read_boot_id(), reset_nonce=secrets.token_hex(12),
        )
        return True

    # ------------------------------------------------------------------
    # M5 Offline Rescue Escalation Manifest (ABI_CONTRACT Section 4.3)
    # ------------------------------------------------------------------
    def escalate_m5(
        self,
        incident_id: str,
        trust_level: TrustLevel,
        findings: Sequence[VerifyFinding],
        evidence: EvidenceSnapshot | None = None,
    ) -> Path:
        latched = self._latch_trust(incident_id, max(trust_level, TrustLevel.L3))
        self._freeze_learning()

        evidence_sha: str | None = None
        if evidence is not None:
            ev_obj = {
                "incident_id": evidence.incident_id,
                "pids": list(evidence.pids),
                "exe_paths": {str(k): v for k, v in sorted(evidence.exe_paths.items())},
                "exe_sha256": {str(k): v for k, v in sorted(evidence.exe_sha256.items())},
                "fileless_pids": list(evidence.fileless_pids),
                "io_uring_pids": list(evidence.io_uring_pids),
            }
            evidence_sha = hashlib.sha256(canonical_json(ev_obj).encode("ascii")).hexdigest()

        body = {
            "schema_version": 1,
            "incident_id": incident_id,
            "escalated_at": int(time.time()),
            "trust_level": latched.name,
            "live_heal_prohibited": True,
            "recommended_action": "hearthav_offline_rescue",
            "containment_active": bool(self.reflex.held_starts(incident_id)),
            "findings": [
                {
                    "code": f.code,
                    "severity": int(f.severity),
                    "detail": f.detail,
                    "artifact": f.artifact,
                }
                for f in findings
            ],
            "evidence_sha256": evidence_sha,
        }
        manifest_sha = hashlib.sha256(canonical_json(body).encode("ascii")).hexdigest()
        manifest = dict(body)
        manifest["manifest_sha256"] = manifest_sha

        manifest_path = self.state_dir / "m5_escalation.json"
        self.core.atomic_replace_file(
            manifest_path,
            canonical_json(manifest).encode("ascii"),
            mode=0o600,
            flags=HI_REPLACE_REJECT_HARDLINK | HI_REPLACE_FSYNC_DIR,
        )

        # Log to ledger only if ledger itself isn't corrupt
        try:
            self.ledger.add(
                "immune_escalated_m5",
                "immune",
                incident_id=incident_id,
                trust_level=latched.name,
                finding_count=len(findings),
                manifest_sha256=manifest_sha,
            )
        except Exception:
            pass

        return manifest_path

    def close(self, *, save_checkpoint: bool = True) -> None:
        self.stop_control_server()
        ended = self.reflex.end_dampers()
        for incident in ended:
            try:
                self.ledger.add("immune_damper_ended", "immune", incident_id=incident)
            except sqlite3.Error:
                pass
        self.shadow.close()
        if save_checkpoint:
            try:
                if ended and self.ml_sentinel.hold_receipt:
                    self._resume_learning_if_clear()
                self.checkpoint_ml()
            except (OSError, ValueError):
                pass
        self.ledger.close()


# ---------------------------------------------------------------------------
# HearthAV Production Integration Helpers (Phase 4)
# ---------------------------------------------------------------------------
def available() -> bool:
    """Return True iff 64-bit Linux native libhi_core.so is present and matches HI-ABI-001."""
    if sys.platform != "linux" or platform.machine() not in SUPPORTED_ARCHES:
        return False
    here = Path(__file__).resolve().parent
    lib_path = here / "libhi_core.so"
    if not lib_path.is_file():
        for root in (here, here.parent.parent if here.parent.name == "src" else here):
            cand = root / "prebuilt" / "libhi_core.so"
            if cand.is_file():
                lib_path = cand
                break
    if not lib_path.is_file() or lib_path.is_symlink():
        return False
    try:
        return get_core(lib_path).abi_version() == 1
    except (OSError, HIError):
        return False


def _default_home_and_state(
    home: Path | None = None, state_dir: Path | None = None
) -> tuple[Path, Path]:
    if home is None or state_dir is None:
        try:
            import scanner  # type: ignore[import-not-found]

            default_home = Path(scanner.HOME)
            default_state = Path(scanner.STATE) / "immune"
        except ImportError:
            default_home = Path.home()
            default_state = default_home / ".local/state/hearthav-desktop/immune"
        home = Path(home) if home is not None else default_home
        state_dir = Path(state_dir) if state_dir is not None else default_state
    return Path(home), Path(state_dir)


def initialize_baseline(
    home: Path | None = None,
    state_dir: Path | None = None,
    sys_root: Path | None = None,
    *,
    refresh: bool = False,
) -> dict[str, Any]:
    """Enroll once or verify the existing baseline. Only explicit refresh may replace it."""
    hroot, sdir = _default_home_and_state(home, state_dir)
    ensure_private_dir(sdir)
    sroot = Path(sys_root) if sys_root is not None else Path("/")
    docs = hroot / "Documents"
    protected = [docs] if docs.exists() else [hroot]

    key = _load_or_create_immune_key(sdir, create=True)
    engine = ImmuneEngine(
        state_dir=sdir,
        home_root=hroot,
        sys_root=sroot,
        protected_roots=protected,
        sign_key=key,
        manage_shadows=False,
        ledger_mode="rwc",
    )
    try:
        with engine.shadow.exclusive_refresh() if refresh else nullcontext():
            manifest, captured = engine.persist.enroll_baseline(refresh=refresh)
        engine.ledger.add(
            "immune_verified",
            "system",
            action_detail="baseline_initialized" if captured else "baseline_verified",
            files_tracked=len(manifest.get("files", {})),
            manifest_digest=manifest.get("manifest_digest"),
        )
        return {
            "ok": True,
            "state_dir": str(sdir),
            "home_root": str(hroot),
            "files_tracked": len(manifest.get("files", {})),
            "manifest_digest": manifest.get("manifest_digest"),
        }
    finally:
        engine.close(save_checkpoint=False)


def _live_monitor_immune_status() -> dict[str, Any] | None:
    """Read live HearthImmune status reported by the active session monitor, if running."""
    try:
        import scan_preflight  # type: ignore[import-not-found]
        import state_fs  # type: ignore[import-not-found]

        snap = scan_preflight.monitor_status(state_fs.STATE)
    except Exception:
        return None
    if isinstance(snap, dict) and snap.get("active") is True and isinstance(snap.get("immune"), dict):
        return snap["immune"]
    return None


def _baseline_cli(home: Path, state: Path, system: Path) -> int:
    try:
        summary = initialize_baseline(home=home, state_dir=state, sys_root=system, refresh=True)
    except BlockingIOError:
        print(json.dumps({"ok": False, "error": "LIVE_BASELINE_IN_USE",
                          "hint": "Stop the active monitor before refreshing a trusted baseline."}, sort_keys=True))
        return 2
    except InventoryIncomplete as exc:
        print(json.dumps({"ok": False, "error": exc.code}, sort_keys=True))
        return 2
    print(json.dumps(summary, sort_keys=True, indent=2))
    return 0


def _history_problem(state: Path) -> str | None:
    """Separate first use from a missing ledger alongside existing recovery data."""
    try:
        if os.path.lexists(state / "ledger.db"):
            return None
        with os.scandir(state) as entries:
            return "missing" if next(entries, None) is not None else "uninitialized"
    except FileNotFoundError:
        return "uninitialized"
    except OSError:
        return "unavailable"


def _existing_client(home: Path, state: Path, system: Path, command: str) -> ImmuneEngine | None:
    """Open existing history only. Status and verification cannot write to its tables."""
    try:
        return ImmuneEngine(
            state_dir=state, home_root=home, sys_root=system,
            # Undo covers verified document proofs in any monitored home folder.
            protected_roots=[home] if command == "undo" else [home / "Documents"],
            manage_shadows=False, ledger_mode="ro" if command in ("status", "verify") else "rw",
        )
    except (OSError, sqlite3.Error, ValueError):
        return None


def _status_cli(hroot: Path, sdir: Path, sroot: Path, *, include_live: bool) -> int:
    avail = available()
    abi_ver = get_core().abi_version() if avail else None
    enabled = False
    try:
        import preferences_store  # type: ignore[import-not-found]

        enabled = bool(preferences_store.read().get("immune_heal", False))
    except Exception:
        enabled = False
    baseline_present = (sdir / "baseline" / "baseline_manifest.json").is_file()
    baseline_valid = False
    ledger_valid = False
    incidents = None
    m5_escalated = (sdir / "m5_escalation.json").is_file()
    ml_info = None
    ml_checkpoint_error = False
    problem = _history_problem(sdir)
    eng = _existing_client(hroot, sdir, sroot, "status") if avail and problem is None else None
    if eng is not None:
        try:
            if baseline_present and eng._sign_key is not None:
                baseline_valid = eng.persist.verify_baseline_integrity()
            incidents = eng.incident_status()
            ledger_valid = incidents is not None
            problem = None if ledger_valid else "unverified"
            ml_info = eng.ml_sentinel.telemetry_summary()
            ml_checkpoint_error = bool(eng.ml_checkpoint_error)
        finally:
            eng.close(save_checkpoint=False)
    live_immune = _live_monitor_immune_status() if include_live else None
    live_active = bool(live_immune and live_immune.get("active"))
    if live_immune and isinstance(live_immune.get("ml_sentinel"), dict):
        ml_info = dict(live_immune["ml_sentinel"])
    if live_immune and live_immune.get("ml_checkpoint_error"):
        ml_checkpoint_error = True
    out = {
        "available": avail,
        "abi_version": abi_ver,
        "enabled": enabled,
        "live_monitor_active": live_active,
        "state_dir": str(sdir),
        "baseline_present": baseline_present,
        "baseline_valid": baseline_valid,
        "ledger_valid": ledger_valid,
        "ledger_state": "verified" if ledger_valid else (problem or "unavailable"),
        "incidents": incidents,
        "m5_escalated": m5_escalated,
        "ml_checkpoint_error": ml_checkpoint_error,
        "ml_sentinel": ml_info,
    }
    print(json.dumps(out, sort_keys=True, indent=2))
    return 0


def _immune_arguments(argv: list[str]) -> argparse.Namespace:
    """Parse desktop recovery commands without opening incident history."""
    parser = argparse.ArgumentParser(
        prog="hearthav immune",
        description="HearthImmune · automated containment, rollback and verification",
    )
    parser.add_argument("--state-dir", type=Path, default=None, help=argparse.SUPPRESS)
    parser.add_argument("--home-root", type=Path, default=None, help=argparse.SUPPRESS)
    parser.add_argument("--sys-root", type=Path, default=None, help=argparse.SUPPRESS)
    sub = parser.add_subparsers(dest="subcommand", required=True)
    sub.add_parser("status", help="show readiness, active holds and incident IDs for thaw and undo")
    sub.add_parser("verify", help="run post-heal cross-view and persistence verification")
    sub.add_parser("baseline", help="accept current startup settings as trusted while monitoring is stopped")
    thaw_p = sub.add_parser("thaw", help="release the processes held for one M1/M2 incident")
    thaw_p.add_argument("incident_id", help="incident ID to thaw")
    thaw_p.add_argument("--false-positive", action="store_true", help="record this thaw as a false positive on the circuit breaker")
    thaw_p.add_argument("--touch-proof", default=None, help="JSON FIDO2 challenge/signature proof")
    undo_p = sub.add_parser("undo", help="revert a prior immune heal using SHA-256 RestoreProofs")
    undo_p.add_argument("incident_id", help="incident ID to undo")
    undo_p.add_argument("--touch-proof", default=None, help="JSON FIDO2 challenge/signature proof")
    reset_p = sub.add_parser("reset-breaker", help="reset an open autonomy circuit breaker with authorization")
    reset_p.add_argument("--reason", default="manual_reset", help="audit reason for resetting the circuit breaker")
    reset_p.add_argument("--touch-proof", default=None, help="JSON FIDO2 challenge/signature proof")
    return parser.parse_args(argv)


def _verify_cli(eng: ImmuneEngine) -> int:
    """Check signed history before presenting any post-recovery verification."""
    if eng.incident_status() is None:
        print(json.dumps({"ok": False, "error": "INCIDENT_HISTORY_UNVERIFIED",
                          "ledger_state": "unverified"}, sort_keys=True))
        return 2
    if eng._sign_key is not None:
        eng.persist.load_baseline()
    report = eng.verifier.verify("cli-verify")
    out = {
        "incident_id": report.incident_id,
        "verdict": report.verdict.value,
        "effective_trust_level": report.effective_trust_level.name,
        "cgroup_empty": report.cgroup_empty,
        "survivor_pids": list(report.survivor_pids),
        "persistence_residuals": list(report.persistence_residuals),
        "findings": [{"code": f.code, "severity": f.severity.name, "detail": f.detail, "artifact": f.artifact} for f in report.findings],
        "elapsed_ms": round(report.elapsed_ms, 3),
    }
    print(json.dumps(out, sort_keys=True, indent=2))
    return 0 if report.verdict == VerifyVerdict.VERIFIED_CLEAN else 2


def _reset_cli(eng: ImmuneEngine, sdir: Path, args: argparse.Namespace, tproof: dict | None) -> int:
    """Try the live owner before the independently authorized local path."""
    k = None
    tok = None
    try:
        k = _load_or_create_immune_key(sdir, create=False)
        if k is not None:
            tok = _mint_thaw_token(k, "circuit-breaker", False, action="reset_breaker")
    except (OSError, ValueError):
        tok = None
    live = _request_live_reset_breaker(sdir, reason=args.reason, auth_token=tok, touch_proof=tproof)
    if live is not None and (live.get("reset") or live.get("error") != "unauthorized"):
        print(json.dumps(live, sort_keys=True, indent=2))
        return 0 if live.get("reset") else 2
    if live is not None and k is not None:
        tok = _mint_thaw_token(k, "circuit-breaker", False, action="reset_breaker")
    ok = eng.reset_circuit_breaker(
        actor="user", reason=args.reason, auth_token=tok,
        require_auth=(tok is not None), require_physical_touch=True, touch_proof=tproof,
    )
    print(json.dumps({"ok": ok, "reset": ok, "handled_by": "direct_fallback"}, sort_keys=True, indent=2))
    return 0 if ok else 2


def cli(argv: list[str]) -> int:
    """CLI entry point for `hearthav immune {status,verify,baseline,thaw,undo}`."""
    args = _immune_arguments(argv)
    tproof = None
    if getattr(args, "touch_proof", None) is not None:
        import authority_gate as _ag
        try:
            tproof = _ag.parse_touch_proof_json(args.touch_proof)
        except (ValueError, json.JSONDecodeError):
            print(json.dumps({"ok": False, "error": "invalid_touch_proof"}, sort_keys=True))
            return 2
    hroot, sdir = _default_home_and_state(args.home_root, args.state_dir)
    sroot = Path(args.sys_root) if args.sys_root is not None else Path("/")

    if args.subcommand == "status":
        return _status_cli(hroot, sdir, sroot, include_live=args.state_dir is None)

    if not available():
        print(json.dumps({"ok": False, "error": "HearthImmune native library unavailable"}, sort_keys=True))
        return 2

    if args.subcommand == "baseline":
        return _baseline_cli(hroot, sdir, sroot)

    if args.subcommand == "thaw":
        tok = None
        try:
            k = _load_or_create_immune_key(sdir, create=False)
            if k is not None:
                tok = _mint_thaw_token(k, args.incident_id, bool(args.false_positive))
        except (OSError, ValueError):
            tok = None
        live_reply = _request_live_thaw(
            sdir, args.incident_id, bool(args.false_positive), auth_token=tok, touch_proof=tproof
        )
        if live_reply is not None:
            out = {
                "incident_id": live_reply["incident_id"],
                "thawed": bool(live_reply["thawed"]),
                "false_positive": bool(args.false_positive),
                "ml_frozen": bool(live_reply["ml_frozen"]),
                "handled_by": str(live_reply.get("handled_by", "live_monitor")),
            }
            print(json.dumps(out, sort_keys=True, indent=2))
            return 0 if out["thawed"] else 2

    problem = _history_problem(sdir)
    eng = _existing_client(hroot, sdir, sroot, args.subcommand) if problem is None else None
    if eng is None:
        print(json.dumps({"ok": False, "error": "INCIDENT_HISTORY_UNAVAILABLE",
                          "ledger_state": problem or "unavailable"}, sort_keys=True))
        return 2
    try:
        if args.subcommand == "thaw":
            thawed = eng.thaw_incident(args.incident_id, mark_false_positive=bool(args.false_positive), touch_proof=tproof)
            out = {
                "incident_id": args.incident_id,
                "thawed": bool(thawed),
                "false_positive": bool(args.false_positive),
                "ml_frozen": bool(eng.ml_sentinel.telemetry_summary().get("frozen", False)),
                "handled_by": "direct_fallback",
            }
            print(json.dumps(out, sort_keys=True, indent=2))
            return 0 if thawed else 2

        if args.subcommand == "verify":
            return _verify_cli(eng)
        if args.subcommand == "undo":
            tok = None
            try:
                k = _load_or_create_immune_key(sdir, create=False)
                if k is not None:
                    tok = _mint_thaw_token(k, args.incident_id, True, action="undo")
            except (OSError, ValueError):
                tok = None
            live_reply = _request_live_undo(sdir, args.incident_id, auth_token=tok, touch_proof=tproof)
            if live_reply is not None:
                out = {
                    "incident_id": live_reply["incident_id"],
                    "proof_ids": [],
                    "restored_count": int(live_reply.get("restored_count", 0)),
                    "verified_sha256_matches": 0,
                    "failed": {},
                    "handled_by": str(live_reply.get("handled_by", "live_monitor")),
                }
                print(json.dumps(out, sort_keys=True, indent=2))
                return 0 if out["restored_count"] > 0 else 2
            receipt = eng.undo_incident(args.incident_id, actor="user", touch_proof=tproof)
            out = {
                "incident_id": receipt.incident_id,
                "proof_ids": list(receipt.proof_ids),
                "restored_count": receipt.restored_count,
                "verified_sha256_matches": receipt.verified_sha256_matches,
                "failed": receipt.failed,
            }
            print(json.dumps(out, sort_keys=True, indent=2))
            return 0 if (receipt.proof_ids and not receipt.failed) else 2
        if args.subcommand == "reset-breaker":
            return _reset_cli(eng, sdir, args, tproof)
    finally:
        # A successful thaw checkpoints its own changes. Other CLI clients
        # must never replace the monitor's calibration with an older copy.
        eng.close(save_checkpoint=False)
    return 2


def _register_preferences_hooks() -> None:
    """Register HearthImmune hooks via S0 preferences_store (zero S2 coupling)."""
    try:
        import preferences_store  # type: ignore[import-not-found]
    except ImportError:
        return
    preferences_store.register_feature_hooks(
        "immune_heal",
        available=lambda: available(),
        initialize_baseline=lambda home=None, state_dir=None, sys_root=None: initialize_baseline(
            home=home, state_dir=state_dir, sys_root=sys_root
        ),
        error_types=(HIError,),
    )


_register_preferences_hooks()

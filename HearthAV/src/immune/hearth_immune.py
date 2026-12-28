"""HearthImmune Unified ImmuneEngine Orchestrator, AuditLedger, and AutonomyCircuitBreaker."""
from __future__ import annotations

import argparse
from collections import OrderedDict
import copy
import hashlib
import json
import math
import os
import platform
import re
import secrets
import sqlite3
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Sequence

try:
    from . import hi_bindings as _hib, hearth_immune_ipc as _hipc
    from .hearth_immune_ml import LiquidImmuneSentinel, TelemetryAssessment
    from .hearth_immune_persist import PersistenceHealer
    from .hearth_immune_reflex import EsysGuard, HomeostaticReflex
    from .hearth_immune_shadow import ShadowJournal
    from .hearth_immune_verify import PostHealVerifier
except ImportError:
    import hi_bindings as _hib, hearth_immune_ipc as _hipc
    from hearth_immune_ml import LiquidImmuneSentinel, TelemetryAssessment
    from hearth_immune_persist import PersistenceHealer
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
    _ensure_consumed_nonces_table, _load_or_create_thaw_key, _mint_thaw_token, _read_boot_id,
    _read_thaw_gen_stamp, _request_live_reset_breaker, _request_live_thaw,
    _verify_immune_authority, _verify_thaw_ledger_mac, _verify_thaw_token,
) = (
    _hipc.AutonomyCircuitBreaker, _hipc.ImmuneControlServer, _hipc.bump_thaw_gen,
    _hipc.compute_thaw_ledger_mac, _hipc.ensure_consumed_nonces_table,
    _hipc.load_or_create_thaw_key, _hipc.mint_thaw_token, _hipc.read_boot_id,
    _hipc.read_thaw_gen_stamp, _hipc.request_live_reset_breaker, _hipc.request_live_thaw,
    _hipc.verify_immune_authority, _hipc.verify_thaw_ledger_mac, _hipc.verify_thaw_token,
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

_ACTION_RE = re.compile(r"^[a-z_]{1,40}$")
_GENESIS_HASH = "0" * 64
_MAX_BODY_BYTES = 8192
_IMMUNE_EXTRA_PREF_KEYS = frozenset({"immune_mode", "immune_shadow_mb"})
_VALID_IMMUNE_MODES = frozenset({"observe", "freeze_only", "graduated"})
_VALID_SHADOW_MBS = frozenset({64, 128, 256, 512, 1024, 2048, 4096})


class AuditLedger:
    """Hash-chained SQLite audit ledger compatible with HearthAV/ledger.py semantics."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        ensure_private_dir(self.db_path.parent)
        self._lock = threading.RLock()
        old_umask = os.umask(0o077)
        try:
            self._conn = sqlite3.connect(
                str(self.db_path), timeout=5.0, check_same_thread=False, isolation_level=None
            )
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=FULL")
            had_meta_table = (
                self._conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='ledger_meta'"
                ).fetchone()
                is not None
            )
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS ledger_entries (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    at INTEGER NOT NULL,
                    action TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    body TEXT NOT NULL,
                    previous TEXT NOT NULL,
                    hash TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ledger_meta (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    seq INTEGER NOT NULL,
                    head TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS circuit_breaker_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    is_open INTEGER NOT NULL,
                    m3_events TEXT NOT NULL,
                    fp_events TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS vault_proofs (
                    proof_id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    operation TEXT NOT NULL,
                    target_path TEXT NOT NULL,
                    pre_heal_sha256 TEXT,
                    restored_sha256 TEXT,
                    undo_vault_path TEXT,
                    mode INTEGER NOT NULL,
                    binding_sha256 TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_proofs_incident ON vault_proofs(incident_id);
                """
            )
            _ensure_consumed_nonces_table(self._conn)
            if not had_meta_table:
                last = self._conn.execute(
                    "SELECT seq, hash FROM ledger_entries ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                init_seq = int(last[0]) if last else 0
                init_head = str(last[1]) if last else _GENESIS_HASH
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    self._conn.execute(
                        "INSERT OR IGNORE INTO ledger_meta(id, seq, head) VALUES (1, ?, ?)",
                        (init_seq, init_head),
                    )
                    self._conn.execute("COMMIT")
                except Exception:
                    if self._conn.in_transaction:
                        self._conn.execute("ROLLBACK")
                    raise
        finally:
            os.umask(old_umask)
        self._restrict_db_permissions()

    def _restrict_db_permissions(self) -> None:
        for suffix in ("", "-wal", "-shm"):
            p = Path(f"{self.db_path}{suffix}")
            try:
                if p.exists() and not p.is_symlink():
                    os.chmod(p, 0o600)
            except OSError:
                pass

    def load_breaker_state(self) -> tuple[bool, list[tuple[float, str]], list[tuple[float, str]]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT is_open, m3_events, fp_events FROM circuit_breaker_state WHERE id = 1"
            ).fetchone()
        if not row:
            return False, [], []
        try:
            m3_raw = json.loads(row[1])
            fp_raw = json.loads(row[2])
            m3 = [(float(ts), str(k)) for ts, k in m3_raw] if isinstance(m3_raw, list) else []
            fp = [(float(ts), str(k)) for ts, k in fp_raw] if isinstance(fp_raw, list) else []
            return bool(row[0]), m3, fp
        except (ValueError, TypeError, json.JSONDecodeError):
            # Fail closed: treat corrupted breaker state as OPEN
            return True, [], []

    def save_breaker_state(
        self,
        is_open: bool,
        m3_events: list[tuple[float, str]],
        fp_events: list[tuple[float, str]],
    ) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "INSERT OR REPLACE INTO circuit_breaker_state(id, is_open, m3_events, fp_events) VALUES (1, ?, ?, ?)",
                    (1 if is_open else 0, canonical_json([[float(ts), str(k)] for ts, k in m3_events]), canonical_json([[float(ts), str(k)] for ts, k in fp_events])),
                )
                self._conn.execute("COMMIT")
            except Exception:
                if self._conn.in_transaction: self._conn.execute("ROLLBACK")
                raise
            self._restrict_db_permissions()

    @staticmethod
    def _entry_hash(
        seq: int, at: int, action: str, actor: str, body: str, previous: str
    ) -> str:
        payload = canonical_json([seq, at, action, actor, body, previous]).encode("ascii")
        return hashlib.sha256(payload).hexdigest()

    def add(self, action: str, actor: str, **fields: Any) -> str:
        if not _ACTION_RE.match(action):
            raise ValueError(f"Invalid ledger action name: {action!r}")
        actor_clean = str(actor or "immune")[:64]
        body = canonical_json(fields)
        if len(body.encode("ascii")) > _MAX_BODY_BYTES:
            body = canonical_json({"truncated": True, "keys": sorted(fields.keys())})
        at = int(time.time())

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute("SELECT seq, hash FROM ledger_entries ORDER BY seq DESC LIMIT 1").fetchone()
                next_seq = (int(row[0]) if row else 0) + 1
                previous = str(row[1]) if row else _GENESIS_HASH
                digest = self._entry_hash(next_seq, at, action, actor_clean, body, previous)
                self._conn.execute(
                    "INSERT INTO ledger_entries(seq, at, action, actor, body, previous, hash) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (next_seq, at, action, actor_clean, body, previous, digest),
                )
                self._conn.execute("UPDATE ledger_meta SET seq = ?, head = ? WHERE id = 1", (next_seq, digest))
                self._conn.execute("COMMIT")
            except Exception:
                if self._conn.in_transaction: self._conn.execute("ROLLBACK")
                raise
            self._restrict_db_permissions()
            return digest

    def record_proof(self, proof: RestoreProof, actor: str = "immune") -> None:
        if not verify_proof_binding(proof):
            raise ValueError(f"RestoreProof binding mismatch for {proof.proof_id}")
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "INSERT OR REPLACE INTO vault_proofs(proof_id, incident_id, created_at, operation, target_path, pre_heal_sha256, restored_sha256, undo_vault_path, mode, binding_sha256) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (proof.proof_id, proof.incident_id, int(proof.created_at), proof.operation, proof.target_path, proof.pre_heal_sha256, proof.restored_sha256, proof.undo_vault_path, int(proof.mode), proof.binding_sha256),
                )
                self._conn.execute("COMMIT")
            except Exception:
                if self._conn.in_transaction: self._conn.execute("ROLLBACK")
                raise
            self.add(
                "immune_proof_prepared",
                actor,
                incident_id=proof.incident_id,
                proof_id=proof.proof_id,
                operation=proof.operation,
                target_path=proof.target_path,
                binding_sha256=proof.binding_sha256,
            )

    def get_proof(self, proof_id: str) -> RestoreProof | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT proof_id, incident_id, created_at, operation, target_path,
                       pre_heal_sha256, restored_sha256, undo_vault_path, mode, binding_sha256
                FROM vault_proofs WHERE proof_id = ?
                """,
                (proof_id,),
            ).fetchone()
        if not row:
            return None
        proof = RestoreProof(
            proof_id=row[0],
            incident_id=row[1],
            created_at=int(row[2]),
            operation=row[3],
            target_path=row[4],
            pre_heal_sha256=row[5],
            restored_sha256=row[6],
            undo_vault_path=row[7],
            mode=int(row[8]),
            binding_sha256=row[9],
        )
        return proof if verify_proof_binding(proof) else None

    def list_incident_proofs(self, incident_id: str) -> list[RestoreProof]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT proof_id, incident_id, created_at, operation, target_path,
                       pre_heal_sha256, restored_sha256, undo_vault_path, mode, binding_sha256
                FROM vault_proofs WHERE incident_id = ?
                ORDER BY created_at DESC, rowid DESC
                """,
                (incident_id,),
            ).fetchall()
        out: list[RestoreProof] = []
        for row in rows:
            p = RestoreProof(
                proof_id=row[0],
                incident_id=row[1],
                created_at=int(row[2]),
                operation=row[3],
                target_path=row[4],
                pre_heal_sha256=row[5],
                restored_sha256=row[6],
                undo_vault_path=row[7],
                mode=int(row[8]),
                binding_sha256=row[9],
            )
            out.append(p)
        return out

    def find_incident_containment(
        self, incident_id: str, *, sign_key: bytes | None = None
    ) -> dict[str, Any] | None:
        """Return latest active M1/M2 containment metadata for an incident from a verified ledger."""
        if not self.verify_chain().get("ok", False):
            return None
        with self._lock:
            rows = self._conn.execute(
                "SELECT action, body FROM ledger_entries "
                "WHERE action IN ('immune_throttled', 'immune_frozen', 'immune_evicted', 'immune_thawed') "
                "ORDER BY seq ASC"
            ).fetchall()
        active: dict[str, Any] | None = None
        for action, raw_body in rows:
            try:
                body = json.loads(raw_body)
            except (TypeError, ValueError, json.JSONDecodeError):
                continue
            if not isinstance(body, dict) or body.get("incident_id") != incident_id:
                continue
            if action in ("immune_throttled", "immune_frozen"):
                raw_pids = body.get("pids")
                pids = [int(p) for p in raw_pids if type(p) is int and p > 1] if isinstance(raw_pids, list) else []
                active = {
                    "action": action,
                    "incident_id": incident_id,
                    "lineage_id": str(body.get("lineage_id") or incident_id),
                    "pids": pids,
                    "backend": str(body.get("backend") or ""),
                    "cgroup_path": body.get("cgroup_path") if isinstance(body.get("cgroup_path"), str) else None,
                }
            elif action == "immune_evicted" or (action == "immune_thawed" and (sign_key is None or _verify_thaw_ledger_mac(sign_key, body))):
                active = None
        return active

    def latest_thaw_seq(self) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COALESCE(MAX(seq), 0) FROM ledger_entries WHERE action = 'immune_thawed'"
            ).fetchone()
        return int(row[0]) if row else 0

    def list_thaws_since(self, last_seq: int) -> tuple[int, list[dict[str, Any]]]:
        """Return verified `immune_thawed` ledger entries strictly newer than `last_seq`."""
        if not self.verify_chain().get("ok", False):
            return last_seq, []
        with self._lock:
            rows = self._conn.execute(
                "SELECT seq, body FROM ledger_entries "
                "WHERE action = 'immune_thawed' AND seq > ? ORDER BY seq ASC",
                (int(last_seq),),
            ).fetchall()
        max_seq = int(last_seq)
        out: list[dict[str, Any]] = []
        for seq, raw_body in rows:
            seq_i = int(seq)
            if seq_i > max_seq:
                max_seq = seq_i
            try:
                body = json.loads(raw_body)
            except (TypeError, ValueError, json.JSONDecodeError):
                continue
            if isinstance(body, dict) and isinstance(body.get("incident_id"), str):
                out.append({
                    "seq": seq_i,
                    "incident_id": body["incident_id"],
                    "lineage_id": str(body.get("lineage_id") or ""),
                    "mark_false_positive": bool(body.get("mark_false_positive", False)),
                    "boot_id": body.get("boot_id"),
                    "thaw_nonce": body.get("thaw_nonce"),
                    "auth_mac": body.get("auth_mac"),
                })
        return max_seq, out

    def verify_chain(self) -> dict[str, Any]:
        with self._lock:
            self._conn.execute("BEGIN")
            try:
                rows = self._conn.execute("SELECT seq, at, action, actor, body, previous, hash FROM ledger_entries ORDER BY seq ASC").fetchall()
                meta_row = self._conn.execute("SELECT seq, head FROM ledger_meta WHERE id = 1").fetchone()
                proof_rows = self._conn.execute("SELECT proof_id, incident_id, created_at, operation, target_path, pre_heal_sha256, restored_sha256, undo_vault_path, mode, binding_sha256 FROM vault_proofs").fetchall()
            finally:
                if self._conn.in_transaction: self._conn.execute("COMMIT")

        if meta_row is None:
            return {
                "ok": False,
                "count": len(rows),
                "head_hash": _GENESIS_HASH,
                "error": "ledger_meta_missing",
            }
        meta_seq, meta_head = int(meta_row[0]), str(meta_row[1])

        expected_prev = _GENESIS_HASH
        expected_seq = 1
        head = _GENESIS_HASH
        last_seq = 0
        for seq, at, action, actor, body, previous, stored_hash in rows:
            if seq != expected_seq:
                return {
                    "ok": False,
                    "count": len(rows),
                    "head_hash": head,
                    "error": f"sequence_gap_at_{seq}",
                }
            if previous != expected_prev:
                return {
                    "ok": False,
                    "count": len(rows),
                    "head_hash": head,
                    "error": f"previous_hash_mismatch_at_{seq}",
                }
            recomputed = self._entry_hash(seq, at, action, actor, body, previous)
            if recomputed != stored_hash:
                return {
                    "ok": False,
                    "count": len(rows),
                    "head_hash": head,
                    "error": f"entry_hash_mismatch_at_{seq}",
                }
            expected_prev = stored_hash
            head = stored_hash
            last_seq = int(seq)
            expected_seq += 1

        if last_seq != meta_seq or head != meta_head:
            return {
                "ok": False,
                "count": len(rows),
                "head_hash": head,
                "error": f"ledger_truncated_or_head_mismatch(expected_seq={meta_seq},got={last_seq})",
            }

        for row in proof_rows:
            p = RestoreProof(
                proof_id=row[0],
                incident_id=row[1],
                created_at=int(row[2]),
                operation=row[3],
                target_path=row[4],
                pre_heal_sha256=row[5],
                restored_sha256=row[6],
                undo_vault_path=row[7],
                mode=int(row[8]),
                binding_sha256=row[9],
            )
            if not verify_proof_binding(p):
                return {
                    "ok": False,
                    "count": len(rows),
                    "head_hash": head,
                    "error": f"proof_binding_tampered_{p.proof_id}",
                }

        return {"ok": True, "count": len(rows), "head_hash": head, "error": None}

    def close(self) -> None:
        with self._lock:
            self._conn.close()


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

        self.ledger = AuditLedger(self.state_dir / "ledger.db")
        self.circuit_breaker = AutonomyCircuitBreaker(ledger=self.ledger)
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
        self._thaw_gen_stamp = _read_thaw_gen_stamp(self.state_dir)
        self._last_thaw_seq = self.ledger.latest_thaw_seq()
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
                if len(self._externally_thawed_ids) >= 512:
                    self._externally_thawed_ids.clear()
                self._externally_thawed_ids.add(inc_id)
                self.reflex.unthrottle_m1(inc_id)
                self.reflex.thaw_m2(inc_id)
                lin = self._incident_lineage.get(inc_id) or ev.get("lineage_id") or ""
                if lin:
                    self.ml_sentinel.reset_lineage(lin)
                self._baseline_learning_frozen = False
                self.ml_checkpoint_error = False
                self.ml_sentinel.unfreeze_calibration()
                callbacks.append((inc_id, lin, fp))
                verified_events.append(ev)
            if verified_events:
                self.circuit_breaker.reload_from_ledger()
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
    ) -> bool:
        """Load or capture clean baselines, snapshot protected origins, and start live IPC."""
        manifest_path = self.state_dir / "baseline" / "baseline_manifest.json"
        baseline_ok = True
        if manifest_path.is_file():
            baseline_ok = bool(self.persist.load_baseline())
        else:
            if getattr(self.persist, "_sign_key", None) is None:
                key = _load_or_create_immune_key(self.state_dir, create=True)
                if key is not None:
                    self.set_sign_key(key)
                self.persist.capture_baseline(label="clean", sign_key=key)
            else:
                self.persist.capture_baseline(label="clean")
        if not readonly_home:
            for root in self.protected_roots:
                self.shadow.snapshot_existing_baseline(root, capture_files=True)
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

    def checkpoint_ml(self) -> Path | None:
        """Atomically persist HMAC-authenticated LiquidImmuneSentinel calibration state."""
        self.sync_external_control()
        if self._sign_key is None or self.ml_checkpoint_error:
            return None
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
            self._baseline_learning_frozen = False
            self.ml_checkpoint_error = False
            self.ml_sentinel.rollback_calibration()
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
    ) -> tuple[TelemetryAssessment, HealIncidentReport | None]:
        """Evaluate continuous-time telemetry and dispatch graduated M1/M2 immune reflexes.

        Safety invariant: Without independent corroboration or a canary trip,
        ML-driven escalation strictly caps at M1 (throttle) or M2 (reversible
        stasis) and freezes online baseline adaptation (W2-7).
        """
        self.sync_external_control()
        assessment = self.ml_sentinel.observe(
            lineage_id,
            features,
            dt_seconds,
            allow_adapt=bool(allow_adapt and not self._baseline_learning_frozen),
            is_benign_hint=is_benign_hint,
        )
        dispatch_floor = max(1, int(min_dispatch_level))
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
        )
        rep = self.handle_signal(
            sig,
            m1_threshold=assessment.threshold_m1,
            m2_threshold=assessment.threshold_m2,
        )
        if int(rep.final_response) >= int(ResponseLevel.M1):
            self.ml_sentinel.freeze_calibration()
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

        # 3. Monotonic Trust Boundary Check (Invariant I3: L3/L4 NEVER live-healed!)
        trust = self._latch_trust(inc_id, signal.trust_hint)
        if trust >= TrustLevel.L3:
            self._baseline_learning_frozen = True
            cont = (
                self.reflex.freeze_m2(inc_id, actionable_pids, cgroup_path=signal.cgroup_path)
                if actionable_pids
                else None
            )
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

        # 5. Graduated M0 -> M1 -> M2 Decision (synchronized with fail-closed finite thresholds)
        m1_thr = self._safe_threshold(m1_threshold, 0.35, 0.20, 0.60)
        m2_thr = self._safe_threshold(m2_threshold, 0.70, m1_thr + 0.20, 0.90)
        if signal.score < m1_thr and not signal.corroborated and not signal.canary_tripped:
            return self._make_m0_report(inc_id, trust, t0)

        if signal.score < m2_thr and not signal.corroborated and not signal.canary_tripped:
            self._baseline_learning_frozen = True
            cont = self.reflex.throttle_m1(inc_id, actionable_pids, cgroup_path=signal.cgroup_path)
            self.ledger.add(
                "immune_throttled",
                "immune",
                incident_id=inc_id,
                lineage_id=signal.lineage_id,
                pids=list(cont.affected_pids),
                backend=cont.backend, cgroup_path=cont.cgroup_path,
            )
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
        self._baseline_learning_frozen = True
        cont_m2 = (
            self.reflex.freeze_m2(inc_id, actionable_pids, cgroup_path=signal.cgroup_path)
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
        self.ledger.add(
            "immune_frozen",
            "immune",
            incident_id=inc_id,
            lineage_id=signal.lineage_id,
            pids=list(cont_m2.affected_pids),
            backend=cont_m2.backend, cgroup_path=cont_m2.cgroup_path,
            latency_ms=round(cont_m2.latency_ms, 3),
        )

        # If not dual-corroborated (and no canary) OR freeze_only mode -> stay at M2
        if immune_mode == "freeze_only" or not (signal.corroborated or signal.canary_tripped):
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
        was_open = self.circuit_breaker.is_open
        tripped = self.circuit_breaker.record_m3_execution(
            signal.lineage_id,
            binary_sha256=signal.binary_sha256,
            canary_tripped=signal.canary_tripped,
        )
        if was_open or tripped:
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
        self.ledger.add(
            "immune_evicted",
            "immune",
            incident_id=inc_id,
            lineage_id=signal.lineage_id,
            pids=list(cont_m3.affected_pids),
            backend=cont_m3.backend,
        )

        # 8. M4 Surgical Tissue Repair (Shadow Rollback + 16-Vector Persistence + Baseline Rollback)
        writer_reads = overrides.pop("writer_reads", None)
        tainted_markers = overrides.pop("tainted_markers", None)
        root_lineages = [signal.lineage_id, *signal.associated_lineages]
        tainted_lineages = self.shadow.resolve_tainted_lineages(
            root_lineages, writer_reads=writer_reads
        )

        rollback = self.shadow.rollback_lineage(inc_id, tainted_lineages, ledger=self.ledger)
        persist_heal = self.persist.heal(
            inc_id,
            tainted_paths=signal.tainted_paths,
            tainted_markers=tainted_markers,
            ledger=self.ledger,
        )

        # Monotonic trust updates based on observed damage scope
        if rollback.restored_files or persist_heal.removed_rogue_files or persist_heal.hunk_reverted_files:
            trust = self._latch_trust(inc_id, TrustLevel.L1)
        sys_prefix = str(self.sys_root)
        if any(
            p.startswith(sys_prefix)
            for p in (*persist_heal.removed_rogue_files, *persist_heal.hunk_reverted_files)
        ):
            trust = self._latch_trust(inc_id, TrustLevel.L2)
        if persist_heal.bind_mounts_flagged or "BASELINE_POISONED" in persist_heal.failed_targets.values():
            trust = self._latch_trust(inc_id, TrustLevel.L3)

        self.rollback_behavioral_baseline(inc_id)

        all_proofs = (*rollback.proofs, *persist_heal.proofs)
        proof_ids = tuple(p.proof_id for p in all_proofs)

        # 9. Post-Heal Cross-View Verification (0.0% False Clean Rate!)
        expected_dead = list(cont_m3.affected_pids)
        for p in actionable_pids:
            if p not in expected_dead:
                expected_dead.append(p)

        verification = self.verifier.verify(
            incident_id=inc_id,
            expected_dead_pids=expected_dead,
            cgroup_path=signal.cgroup_path,
            observed_scheduler_pids=overrides.get("observed_scheduler_pids"),
            bpf_progs_snapshot=overrides.get("bpf_progs_snapshot"),
            lkm_proc_modules=overrides.get("lkm_proc_modules"),
            lkm_sys_modules=overrides.get("lkm_sys_modules"),
            pkg_integrity_results=overrides.get("pkg_integrity_results"),
            verifier_db_ok=overrides.get("verifier_db_ok", True),
        )

        trust = self._latch_trust(inc_id, verification.effective_trust_level)

        # Merge any M4 repair failures into verification findings so FCR is strictly 0.0%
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
        local_unthrottled = self.reflex.unthrottle_m1(incident_id)
        local_thawed = self.reflex.thaw_m2(incident_id)
        recorded = None
        if not (local_thawed or local_unthrottled):
            recorded = self.ledger.find_incident_containment(incident_id, sign_key=self._sign_key)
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
                tnonce = secrets.token_hex(16)
                thaw_fields["boot_id"] = bid
                thaw_fields["thaw_nonce"] = tnonce
                thaw_fields["auth_mac"] = _compute_thaw_ledger_mac(
                    self._sign_key, bid, incident_id, tnonce, mark_false_positive=bool(mark_false_positive), lineage_id=lin, nonce_cache=self._consumed_thaw_nonces
                )
        self.ledger.add("immune_thawed", "user", **thaw_fields)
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
        cross_thawed = False
        if recorded is not None:
            if recorded.get("action") == "immune_throttled":
                # Allow any concurrent damper worker without IPC socket to observe thaw.gen and exit.
                time.sleep(0.035)
            cg_path = recorded.get("cgroup_path")
            if cg_path:
                cross_thawed = self.reflex.thaw_cgroup_cross_process(cg_path, recorded["action"]) or cross_thawed
            if recorded["pids"]:
                cross_thawed = self.reflex.thaw_pids_cross_process(recorded["pids"]) or cross_thawed
        self.ml_sentinel.reset_lineage(lin)
        self._baseline_learning_frozen = False
        self.ml_checkpoint_error = False
        self.ml_sentinel.unfreeze_calibration()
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
        return local_thawed or local_unthrottled or cross_thawed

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
        proofs = self.ledger.list_incident_proofs(incident_id)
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
        self._baseline_learning_frozen = True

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
            "containment_active": True,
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
        if save_checkpoint:
            try:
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
) -> dict[str, Any]:
    """Create 0700 immune state_dir and capture initial clean persistence baseline."""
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
    )
    try:
        manifest = engine.persist.capture_baseline(label="clean", sign_key=key)
        engine.ledger.add(
            "immune_verified",
            "system",
            action_detail="baseline_initialized",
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
        engine.close()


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


def cli(argv: list[str]) -> int:
    """CLI entry point for `hearthav immune {status,verify,baseline,thaw,undo}`."""
    parser = argparse.ArgumentParser(
        prog="hearthav immune",
        description="HearthImmune · automated containment, rollback and verification",
    )
    parser.add_argument("--state-dir", type=Path, default=None, help=argparse.SUPPRESS)
    parser.add_argument("--home-root", type=Path, default=None, help=argparse.SUPPRESS)
    parser.add_argument("--sys-root", type=Path, default=None, help=argparse.SUPPRESS)
    sub = parser.add_subparsers(dest="subcommand", required=True)
    sub.add_parser("status", help="show HearthImmune readiness, baseline and ledger status")
    sub.add_parser("verify", help="run post-heal cross-view and persistence verification")
    sub.add_parser("baseline", help="capture or refresh clean 16-vector persistence baseline")
    thaw_p = sub.add_parser("thaw", help="resume a process held in M1/M2 containment and unfreeze calibration")
    thaw_p.add_argument("incident_id", help="incident ID to thaw")
    thaw_p.add_argument("--false-positive", action="store_true", help="record this thaw as a false positive on the circuit breaker")
    thaw_p.add_argument("--touch-proof", default=None, help="JSON FIDO2 challenge/signature proof")
    undo_p = sub.add_parser("undo", help="revert a prior immune heal using SHA-256 RestoreProofs")
    undo_p.add_argument("incident_id", help="incident ID to undo")
    undo_p.add_argument("--touch-proof", default=None, help="JSON FIDO2 challenge/signature proof")
    reset_p = sub.add_parser("reset-breaker", help="reset an open autonomy circuit breaker with authorization")
    reset_p.add_argument("--reason", default="manual_reset", help="audit reason for resetting the circuit breaker")
    reset_p.add_argument("--touch-proof", default=None, help="JSON FIDO2 challenge/signature proof")

    args = parser.parse_args(argv)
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
        m5_escalated = (sdir / "m5_escalation.json").is_file()
        ml_info = None
        ml_checkpoint_error = False
        if avail and sdir.is_dir():
            eng = ImmuneEngine(
                state_dir=sdir,
                home_root=hroot,
                sys_root=sroot,
                protected_roots=[hroot / "Documents"],
            )
            try:
                if baseline_present:
                    baseline_valid = eng.persist.verify_baseline_integrity()
                ledger_valid = bool(eng.ledger.verify_chain().get("ok", False))
                ml_info = eng.ml_sentinel.telemetry_summary()
                ml_checkpoint_error = bool(eng.ml_checkpoint_error)
            finally:
                eng.close(save_checkpoint=False)
        live_immune = _live_monitor_immune_status() if args.state_dir is None else None
        live_active = bool(live_immune and live_immune.get("active"))
        if live_immune and isinstance(live_immune.get("ml_sentinel"), dict):
            ml_info = dict(live_immune["ml_sentinel"])
        out = {
            "available": avail,
            "abi_version": abi_ver,
            "enabled": enabled,
            "live_monitor_active": live_active,
            "state_dir": str(sdir),
            "baseline_present": baseline_present,
            "baseline_valid": baseline_valid,
            "ledger_valid": ledger_valid,
            "m5_escalated": m5_escalated,
            "ml_checkpoint_error": ml_checkpoint_error,
            "ml_sentinel": ml_info,
        }
        print(json.dumps(out, sort_keys=True, indent=2))
        return 0

    if not available():
        print(json.dumps({"ok": False, "error": "HearthImmune native library unavailable"}, sort_keys=True))
        return 2

    if args.subcommand == "baseline":
        summary = initialize_baseline(home=hroot, state_dir=sdir, sys_root=sroot)
        print(json.dumps(summary, sort_keys=True, indent=2))
        return 0

    ensure_private_dir(sdir)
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

    eng = ImmuneEngine(
        state_dir=sdir,
        home_root=hroot,
        sys_root=sroot,
        protected_roots=[hroot / "Documents"],
    )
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
            if (sdir / "baseline" / "baseline_manifest.json").exists():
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

        if args.subcommand == "undo":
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
    finally:
        eng.close(save_checkpoint=(args.subcommand != "verify"))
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

# SPDX-License-Identifier: GPL-2.0-only
"""HearthImmune incident ledger, recovery proofs and containment history."""
from __future__ import annotations

from collections import OrderedDict
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import threading
import time
from typing import Any, Callable, Sequence

try:
    from .hearth_immune_ipc import INCIDENT_ID_RE, ensure_consumed_nonces_table, verify_thaw_ledger_mac
    from .hi_bindings import RestoreProof, canonical_json, ensure_private_dir, verify_proof_binding
except ImportError:
    from hearth_immune_ipc import INCIDENT_ID_RE, ensure_consumed_nonces_table, verify_thaw_ledger_mac
    from hi_bindings import RestoreProof, canonical_json, ensure_private_dir, verify_proof_binding

_ACTION_RE = re.compile(r"^[a-z_]{1,40}$")
_BOOT_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
_GENESIS_HASH = "0" * 64
_MAX_BODY_BYTES = 8192
_RECOVERY_EVENTS = frozenset((
    "immune_proof_prepared", "immune_proof_applied", "immune_undo_claimed",
    "immune_undone", "immune_healed",
))
_STATE_MACHINE_ACTIONS = frozenset((
    "immune_frozen", "immune_throttled", "immune_thaw_partial", "immune_thawed",
    "immune_evicted", "immune_damper_ended", "immune_proof_applied", "immune_undo_claimed",
))


class ReleasedAssessments:
    """Briefly avoid repeating a dismissed model action for the same process lifetime."""

    _ML_ID = re.compile(r"ml-([0-9]{1,10})-([0-9]{1,20})-[0-9]{1,20}")
    _TIMED_NONCE = re.compile(r"fp([12])-([0-9a-f]{16})-[0-9a-f]{32}")
    _WINDOW_NS = 15_000_000_000

    def __init__(self, clock: Callable[[], int]) -> None:
        self.clock = clock
        self._released = OrderedDict()

    def nonce(self, incident: str, false_positive: bool, level: int) -> str:
        """The existing boot-bound thaw MAC covers the level, time and 128 random bits."""
        random_part = secrets.token_hex(16)
        if false_positive and self._ML_ID.fullmatch(incident) and level in (1, 2):
            return f"fp{level}-{self.clock():016x}-{random_part}"
        return random_part

    def remember(self, event: dict, key: bytes | None) -> None:
        """Only signed explicit dismissals count. Older untimed receipts grant no grace."""
        if event.get("mark_false_positive") is not True:
            return
        nonce = self._TIMED_NONCE.fullmatch(str(event.get("thaw_nonce")))
        actor = self._ML_ID.fullmatch(str(event.get("incident_id")))
        if not nonce or not actor or not verify_thaw_ledger_mac(key, event):
            return
        start = int(nonce[2], 16)
        if not 0 <= self.clock() - start < self._WINDOW_NS:
            return
        identity = (event.get("lineage_id"), int(actor[1]), int(actor[2]))
        self._released[identity] = (start, int(nonce[1]))
        self._released.move_to_end(identity)
        if len(self._released) > 512:
            self._released.popitem(last=False)

    def level(self, lineage: str, pids: Sequence[int], ticks: int | None) -> int:
        if len(pids) != 1 or type(ticks) is not int or ticks <= 0:
            return 0
        identity = (lineage, pids[0], ticks)
        entry = self._released.get(identity)
        if entry and 0 <= self.clock() - entry[0] < self._WINDOW_NS:
            return entry[1]
        self._released.pop(identity, None)
        return 0


class _IncidentRecovery:
    """Replay one incident in ledger order, independent of the system clock."""

    def __init__(self) -> None:
        self.prepared: dict[str, tuple[str, str]] = {}
        self.applied: dict[str, None] = {}
        self.legacy: set[str] = set()
        self.claimed: set[str] = set()
        self.undone: set[str] = set()

    def observe(self, action: str, event: dict) -> None:
        if action == "immune_healed":
            # Older ledgers had just one completion event per incident.
            # Partial or failed legacy repairs have no per-file confirmation.
            if self.legacy and event.get("proof_count") == len(self.prepared):
                for key in self.prepared:
                    if key in self.legacy:
                        self.applied[key] = None
            return
        key = event["proof_id"]
        if action == "immune_proof_prepared":
            if key in self.prepared:
                raise ValueError("duplicate recovery proof")
            self.prepared[key] = (event["operation"], event["binding_sha256"])
            if "requires_completion" not in event:
                self.legacy.add(key)
            return
        if action == "immune_undone":
            if key not in self.legacy and key not in self.claimed:
                raise ValueError("undo without a reservation")
            self.undone.add(key)
            return
        if self.prepared[key][1] != event["binding_sha256"]:
            raise ValueError("incorrect recovery proof binding")
        if action == "immune_proof_applied":
            if key in self.applied or key in self.legacy:
                raise ValueError("duplicate recovery confirmation")
            self.applied[key] = None
        elif action == "immune_undo_claimed":
            if key not in self.applied or key in self.claimed or key in self.undone:
                raise ValueError("invalid undo reservation")
            self.claimed.add(key)

    def pending(self, proofs: dict[str, RestoreProof]) -> list[RestoreProof] | None:
        actual = {key: (p.operation, p.binding_sha256) for key, p in proofs.items()}
        if self.prepared != actual:
            return None
        return [proofs[key] for key in reversed(self.applied)
                if key not in self.claimed and key not in self.undone]


class AuditLedger:
    """Hash-chained SQLite audit ledger compatible with HearthAV/ledger.py semantics."""

    def __init__(self, db_path: Path, *, mode: str = "rwc") -> None:
        self.db_path = Path(db_path)
        if mode == "rwc":
            ensure_private_dir(self.db_path.parent)
            self._verify_db_and_sidecars(require_main=False)
        elif mode in ("ro", "rw"):
            self._verify_db_and_sidecars(require_main=True)
        else:
            raise ValueError("Unknown ledger access mode")
        self._lock = threading.RLock()
        old_umask = os.umask(0o077)
        try:
            self._conn = sqlite3.connect(
                self.db_path.absolute().as_uri() + "?mode=" + mode, uri=True,
                timeout=5.0, check_same_thread=False, isolation_level=None,
            )
            if mode != "rwc":
                # Passive clients must never enroll an empty database or
                # fill in missing history tables during a status refresh.
                tables = {r[0] for r in self._conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if not {"ledger_entries", "ledger_meta", "vault_proofs"}.issubset(tables):
                    raise sqlite3.DatabaseError("Missing incident history")
                if mode == "ro":
                    return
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
                    fp_events TEXT NOT NULL,
                    canary_events TEXT NOT NULL DEFAULT '[]'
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
                CREATE UNIQUE INDEX IF NOT EXISTS idx_single_undo_claim
                    ON ledger_entries(body) WHERE action = 'immune_undo_claimed';
                """
            )
            if not self._has_canary_events_column():
                self._conn.execute(
                    "ALTER TABLE circuit_breaker_state ADD COLUMN canary_events TEXT NOT NULL DEFAULT '[]'"
                )
            ensure_consumed_nonces_table(self._conn)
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
        except (sqlite3.Error, OSError, ValueError):
            if hasattr(self, "_conn"):
                self._conn.close()
            raise
        finally:
            os.umask(old_umask)
        self._restrict_db_permissions()

    def _verify_db_and_sidecars(self, *, require_main: bool) -> None:
        dir_fd = os.open(self.db_path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            for suffix in ("", "-wal", "-shm", "-journal"):
                name = self.db_path.name + suffix
                try:
                    st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                except FileNotFoundError:
                    if suffix == "" and require_main:
                        raise ValueError("Unavailable incident history")
                    continue
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.getuid():
                    raise ValueError("Unsafe incident history path")
                if suffix == "" and require_main and not st.st_size:
                    raise ValueError("Unavailable incident history")
                if st.st_mode & 0o077:
                    raise ValueError("Incident history permissions are too open")
        finally:
            os.close(dir_fd)

    def _restrict_db_permissions(self) -> None:
        for suffix in ("", "-wal", "-shm", "-journal"):
            p = Path(f"{self.db_path}{suffix}")
            try:
                fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            except OSError:
                continue
            try:
                st = os.fstat(fd)
                if stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_nlink == 1:
                    if stat.S_IMODE(st.st_mode) != 0o600:
                        os.fchmod(fd, 0o600)
            except OSError:
                pass
            finally:
                os.close(fd)

    def _has_canary_events_column(self) -> bool:
        cols = {str(r[1]) for r in self._conn.execute("PRAGMA table_info(circuit_breaker_state)")}
        return "canary_events" in cols

    @staticmethod
    def _parse_breaker_events(raw: str) -> list[tuple[float, str]]:
        parsed = json.loads(raw)
        if not isinstance(parsed, list):
            raise ValueError("breaker events must be a list")
        out: list[tuple[float, str]] = []
        for ts, k in parsed:
            ft = float(ts)
            if not math.isfinite(ft):
                raise ValueError("non-finite breaker event timestamp")
            out.append((ft, str(k)))
        return out

    def load_breaker_state(self) -> tuple[bool, list[tuple[float, str]], list[tuple[float, str]]]:
        with self._lock:
            has_canary = self._has_canary_events_column()
            query = (
                "SELECT is_open, m3_events, fp_events, canary_events FROM circuit_breaker_state WHERE id = 1"
                if has_canary
                else "SELECT is_open, m3_events, fp_events FROM circuit_breaker_state WHERE id = 1"
            )
            row = self._conn.execute(query).fetchone()
            trip_row = self._conn.execute(
                "SELECT COALESCE(MAX(seq), 0) FROM ledger_entries WHERE action = 'circuit_breaker_tripped'"
            ).fetchone()
            reset_row = self._conn.execute(
                "SELECT COALESCE(MAX(seq), 0) FROM ledger_entries WHERE action = 'circuit_breaker_reset'"
            ).fetchone()
        ledger_open = bool(trip_row and int(trip_row[0]) > (int(reset_row[0]) if reset_row else 0))
        if not row:
            return ledger_open, [], []
        try:
            m3 = self._parse_breaker_events(row[1])
            fp = self._parse_breaker_events(row[2])
            if has_canary:
                self._parse_breaker_events(row[3])
            return bool(row[0]) or ledger_open, m3, fp
        except (ValueError, TypeError, json.JSONDecodeError):
            # Fail closed: treat corrupted breaker state as OPEN
            return True, [], []

    def load_canary_events(self) -> list[tuple[float, str]]:
        """Restore persisted canary-triggered M3 strikes (empty list if legacy/absent)."""
        with self._lock:
            if not self._has_canary_events_column():
                return []
            row = self._conn.execute(
                "SELECT canary_events FROM circuit_breaker_state WHERE id = 1"
            ).fetchone()
        if not row:
            return []
        try:
            return self._parse_breaker_events(row[0])
        except (ValueError, TypeError, json.JSONDecodeError):
            return []

    def save_breaker_state(
        self,
        is_open: bool,
        m3_events: list[tuple[float, str]],
        fp_events: list[tuple[float, str]],
        canary_events: list[tuple[float, str]] | None = None,
    ) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                if canary_events is None:
                    prev = self._conn.execute(
                        "SELECT canary_events FROM circuit_breaker_state WHERE id = 1"
                    ).fetchone()
                    canary_json = str(prev[0]) if prev else "[]"
                else:
                    canary_json = canonical_json([[float(ts), str(k)] for ts, k in canary_events])
                self._conn.execute(
                    "INSERT OR REPLACE INTO circuit_breaker_state(id, is_open, m3_events, fp_events, canary_events) VALUES (1, ?, ?, ?, ?)",
                    (1 if is_open else 0, canonical_json([[float(ts), str(k)] for ts, k in m3_events]), canonical_json([[float(ts), str(k)] for ts, k in fp_events]), canary_json),
                )
                self._conn.execute("COMMIT")
            except Exception:
                if self._conn.in_transaction: self._conn.execute("ROLLBACK")
                raise
            self._restrict_db_permissions()

    def save_canary_events(self, canary_events: list[tuple[float, str]]) -> None:
        """Persist canary-triggered M3 strikes without disturbing other breaker columns."""
        encoded = canonical_json([[float(ts), str(k)] for ts, k in canary_events])
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    "UPDATE circuit_breaker_state SET canary_events = ? WHERE id = 1",
                    (encoded,),
                )
                if cur.rowcount == 0:
                    self._conn.execute(
                        "INSERT INTO circuit_breaker_state(id, is_open, m3_events, fp_events, canary_events) VALUES (1, 0, '[]', '[]', ?)",
                        (encoded,),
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
        return self._append(action, actor, fields)

    def _append(
        self, action: str, actor: str, fields: dict[str, Any], proof: RestoreProof | None = None,
    ) -> str:
        if not _ACTION_RE.match(action):
            raise ValueError(f"Invalid ledger action name: {action!r}")
        actor_clean = str(actor or "immune")[:64]
        body = canonical_json(fields)
        if len(body.encode("ascii")) > _MAX_BODY_BYTES:
            if proof is not None:
                # A long path can expand during JSON encoding. Keep the
                # binding to the full proof, which includes the original path.
                body = canonical_json({
                    "proof_id": proof.proof_id, "binding_sha256": proof.binding_sha256,
                    "incident_id": proof.incident_id, "operation": proof.operation,
                    "requires_completion": True,
                })
                if len(body.encode("ascii")) > _MAX_BODY_BYTES:
                    raise ValueError("Recovery proof metadata too large")
            elif action == "immune_undone":
                body = canonical_json({key: fields[key] for key in ("proof_id", "incident_id")})
                if len(body.encode("ascii")) > _MAX_BODY_BYTES:
                    raise ValueError("Recovery undo metadata too large")
            elif action in _STATE_MACHINE_ACTIONS:
                raise ValueError(f"Ledger payload for {action} exceeds {_MAX_BODY_BYTES} bytes")
            else:
                body = canonical_json({"truncated": True, "keys": sorted(fields.keys())})
        at = int(time.time())
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                if proof is not None:
                    self._conn.execute(
                        """INSERT INTO vault_proofs(
                               proof_id, incident_id, created_at, operation, target_path, pre_heal_sha256,
                               restored_sha256, undo_vault_path, mode, binding_sha256
                           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        (proof.proof_id, proof.incident_id, int(proof.created_at), proof.operation,
                         proof.target_path, proof.pre_heal_sha256, proof.restored_sha256,
                         proof.undo_vault_path, int(proof.mode), proof.binding_sha256),
                    )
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
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise
            self._restrict_db_permissions()
            return digest

    def record_proof(self, proof: RestoreProof, actor: str = "immune") -> None:
        """Commit the proof and its history entry in one SQLite transaction."""
        if not verify_proof_binding(proof):
            raise ValueError(f"RestoreProof binding mismatch for {proof.proof_id}")
        try:
            self._append("immune_proof_prepared", actor, {
                "incident_id": proof.incident_id, "proof_id": proof.proof_id,
                "operation": proof.operation, "target_path": proof.target_path,
                "binding_sha256": proof.binding_sha256, "requires_completion": True,
            }, proof)
        except (sqlite3.Error, UnicodeError) as exc:
            raise OSError("could not persist recovery proof") from exc

    def _proof_event(self, action: str, actor: str, proof: RestoreProof) -> None:
        # The canonical body is stable across clients and process restarts.
        # Never include a clock, an actor or a path in the unique reservation.
        if not verify_proof_binding(proof):
            raise OSError("invalid recovery proof")
        try:
            self.add(action, actor, incident_id=proof.incident_id,
                     proof_id=proof.proof_id, binding_sha256=proof.binding_sha256)
        except sqlite3.Error as exc:
            raise OSError("could not commit recovery event") from exc

    def mark_applied(self, proof: RestoreProof) -> None:
        """Confirm publication after a successful file operation."""
        self._proof_event("immune_proof_applied", "immune", proof)

    def claim_undo(self, proof: RestoreProof) -> None:
        """Reserve once before undo. An interrupted claim requires manual review."""
        self._proof_event("immune_undo_claimed", "user", proof)

    _PROOFS = """SELECT proof_id, incident_id, created_at, operation, target_path,
                        pre_heal_sha256, restored_sha256, undo_vault_path, mode, binding_sha256
                 FROM vault_proofs"""
    _ORDER = " ORDER BY created_at DESC, rowid DESC"

    @staticmethod
    def _proof(row: tuple) -> RestoreProof:
        return RestoreProof(
            proof_id=row[0], incident_id=row[1], created_at=int(row[2]), operation=row[3],
            target_path=row[4], pre_heal_sha256=row[5], restored_sha256=row[6],
            undo_vault_path=row[7], mode=int(row[8]), binding_sha256=row[9],
        )

    def get_proof(self, proof_id: str) -> RestoreProof | None:
        with self._lock:
            row = self._conn.execute(self._PROOFS + " WHERE proof_id = ?", (proof_id,)).fetchone()
        if row is None:
            return None
        proof = self._proof(row)
        return proof if verify_proof_binding(proof) else None

    def list_incident_proofs(self, incident_id: str) -> list[RestoreProof]:
        """List raw history for inspection. Undo uses verified_incident_proofs instead."""
        with self._lock:
            rows = self._conn.execute(
                self._PROOFS + " WHERE incident_id = ?" + self._ORDER, (incident_id,),
            ).fetchall()
        return [self._proof(row) for row in rows]

    def verified_incident_proofs(self, incident_id: str) -> list[RestoreProof] | None:
        """Bind every proof used by undo to the history in the same read transaction."""
        try:
            rows, meta, proof_rows = self._snapshot()
            if not self._verify_snapshot(rows, meta, proof_rows)["ok"]:
                return None
            history = _IncidentRecovery()
            for _, _, action, _, body, _, _ in rows:
                if action not in _RECOVERY_EVENTS:
                    continue
                event = json.loads(body)
                if isinstance(event, dict) and event.get("incident_id") == incident_id:
                    history.observe(action, event)
            return history.pending({row[0]: self._proof(row) for row in proof_rows if row[1] == incident_id})
        except (sqlite3.Error, ValueError, KeyError, TypeError, RecursionError, OverflowError):
            return None

    @staticmethod
    def _containment_event(action: str, body: dict[str, Any]) -> dict[str, Any] | None:
        pids = body.get("pids")
        starts = body.get("start_ticks")
        boot = body.get("boot_id")
        if not (isinstance(pids, list) and pids and isinstance(starts, dict) and isinstance(boot, str) and boot):
            return None
        if any(type(p) is not int or p <= 1 for p in pids):
            return None
        ticks = {pid: starts.get(str(pid)) for pid in pids}
        if any(type(t) is not int or t <= 0 for t in ticks.values()):
            return None
        incident_id = body["incident_id"]
        return {
            "action": action, "incident_id": incident_id,
            "lineage_id": str(body.get("lineage_id") or incident_id),
            "pids": pids, "start_ticks": ticks, "boot_id": boot,
            "backend": str(body.get("backend") or ""),
            "cgroup_path": body.get("cgroup_path") if isinstance(body.get("cgroup_path"), str) else None,
        }

    @staticmethod
    def _filter_targets(held: dict, assigned: set, remaining: set | None) -> None:
        """Keep only the original targets still owned by this incident."""
        boot, starts = held["boot_id"], held["start_ticks"]
        original = {(boot, p, tick) for p, tick in starts.items()}
        targets = original - assigned
        if remaining is not None:
            targets &= remaining
        held["pids"] = [p for p in held["pids"] if (boot, p, starts[p]) in targets]
        held["start_ticks"] = {p: starts[p] for p in held["pids"]}
        assigned.update(original)

    @classmethod
    def _active_from_rows(cls, rows: list, sign_key: bytes | None) -> dict[str, dict]:
        """Newest first. Never revive a previous owner after its successor was released."""
        active, seen, assigned, remaining, thawed_boots = {}, set(), set(), {}, {}
        for _, _, action, _, raw, _, _ in reversed(rows):
            if action not in ("immune_throttled", "immune_frozen", "immune_evicted",
                              "immune_thawed", "immune_damper_ended", "immune_thaw_partial"):
                continue
            body = json.loads(raw)
            incident = body.get("incident_id") if isinstance(body, dict) else None
            if not isinstance(incident, str) or not INCIDENT_ID_RE.fullmatch(incident):
                continue
            if action == "immune_thawed" and sign_key is not None:
                ev_bid = body.get("boot_id")
                norm_bid = ev_bid.strip().lower() if isinstance(ev_bid, str) else ""
                if not _BOOT_UUID.fullmatch(norm_bid) or not verify_thaw_ledger_mac(sign_key, body, boot_id=norm_bid):
                    continue
                thawed_boots.setdefault(incident, set()).add(norm_bid)
                continue
            if action == "immune_thaw_partial":
                # A partial receipt can only remove authority. Intersect
                # with every narrower list and the original hold below.
                subset = cls._containment_event(action, body)
                if subset and incident not in seen:
                    keys = {(subset["boot_id"], pid, tick) for pid, tick in subset["start_ticks"].items()}
                    remaining[incident] = remaining.get(incident, keys) & keys
                continue
            if action in ("immune_throttled", "immune_frozen"):
                held = cls._containment_event(action, body)
                if held:
                    cls._filter_targets(held, assigned, remaining.get(incident))
                    if (incident not in seen and held["pids"]
                            and held["boot_id"].strip().lower() not in thawed_boots.get(incident, ())):
                        active[incident] = held
            seen.add(incident)
        return active

    def record_partial_release(self, incident_id: str, starts: dict[int, int], boot_id: str) -> None:
        """Prevent a retry by another client from resuming an already released sibling."""
        self.add("immune_thaw_partial", "user", incident_id=incident_id, boot_id=boot_id,
                 pids=list(starts), start_ticks={str(p): s for p, s in starts.items()})

    def find_incident_containment(
        self, incident_id: str, *, sign_key: bytes | None = None
    ) -> dict[str, Any] | None:
        """Return only active, lifetime-bound targets from one verified snapshot."""
        try:
            rows, meta, proofs = self._snapshot()
            if self._verify_snapshot(rows, meta, proofs).get("ok", False):
                return self._active_from_rows(rows, sign_key).get(incident_id)
        except (sqlite3.Error, ValueError, KeyError, TypeError, RecursionError, OverflowError):
            pass
        return None

    def learning_holds(
        self, receipt: str, sign_key: bytes | None, boot_id: str,
    ) -> dict[str, dict] | None:
        """Require the exact freeze receipt and all identities before retiring a pause.

        The user-facing overview omits unreadable and older process lifetimes.
        An empty overview alone cannot establish that it is safe to learn.
        """
        try:
            if not sign_key or not _BOOT_UUID.fullmatch(boot_id):
                return None
            rows, meta, proofs = self._snapshot()
            if not self._verify_snapshot(rows, meta, proofs)["ok"]:
                return None
            found = False
            for _, _, action, _, raw, _, digest in rows:
                if action not in ("immune_throttled", "immune_frozen", "immune_thaw_partial"):
                    continue
                body = json.loads(raw)
                record = self._containment_event(action, body)
                if (not record or not _BOOT_UUID.fullmatch(record["boot_id"])
                        or not INCIDENT_ID_RE.fullmatch(record["incident_id"])):
                    return None
                if digest == receipt:
                    found = action != "immune_thaw_partial" and record["backend"] == "pidfd_fallback"
            if found:
                return self._active_from_rows(rows, sign_key)
        except (sqlite3.Error, ValueError, KeyError, TypeError, AttributeError, RecursionError, OverflowError):
            pass
        return None

    @classmethod
    def _recovery_groups(cls, rows: list, proofs: list) -> tuple[list, list, list]:
        """Report only confirmed repairs. A claim without completion needs manual review."""
        by_incident: dict[str, dict] = {}
        for row in proofs:
            by_incident.setdefault(row[1], {})[row[0]] = cls._proof(row)
        histories: dict[str, _IncidentRecovery] = {}
        for _, _, action, _, raw, _, _ in rows:
            if action not in _RECOVERY_EVENTS:
                continue
            event = json.loads(raw)
            incident = event["incident_id"]
            history = histories.pop(incident, None) or _IncidentRecovery()
            history.observe(action, event)
            histories[incident] = history
        pending, interrupted, unconfirmed = [], [], []
        for incident, history in reversed(histories.items()):
            ready = history.pending(by_incident.pop(incident, {}))
            if ready is None:
                raise ValueError("recovery ledger mismatch")
            if not INCIDENT_ID_RE.fullmatch(incident) or incident.startswith("-"):
                continue
            if ready:
                pending.append({"incident_id": incident, "files": len(ready)})
            claimed = history.claimed - history.undone
            if claimed:
                interrupted.append({"incident_id": incident, "files": len(claimed)})
            unknown = history.prepared.keys() - history.applied.keys() - history.undone
            if unknown:
                unconfirmed.append({"incident_id": incident, "files": len(unknown)})
        if by_incident:
            raise ValueError("unbound recovery proof")
        return pending, interrupted, unconfirmed

    def incident_overview(
        self, sign_key: bytes | None, boot_id: str, live_targets: Callable[[dict], list[int]],
        *, hold_receipt: str | None = None,
    ) -> dict[str, Any] | None:
        """List at most 32 recent incidents per category, without names, paths or proof secrets."""
        try:
            rows, meta, proofs = self._snapshot()
            if not self._verify_snapshot(rows, meta, proofs)["ok"]:
                return None
            if hold_receipt and not any(row[6] == hold_receipt and row[2] in ("immune_frozen", "immune_throttled")
                                        for row in rows):
                return None
            holds = []
            for incident, record in self._active_from_rows(rows, sign_key).items():
                if record["boot_id"] != boot_id or incident.startswith("-"):
                    continue
                pids = live_targets(record)
                if pids:
                    holds.append({
                        "incident_id": incident,
                        "level": "M2" if record["action"] == "immune_frozen" else "M1",
                        "pids": pids[:32], "processes": len(pids),
                    })
            pending, interrupted, unconfirmed = self._recovery_groups(rows, proofs)
            groups = {"active_holds": holds, "pending_undo": pending, "interrupted_undo": interrupted,
                      "unconfirmed_repairs": unconfirmed}
            return {**{k: v[:32] for k, v in groups.items()},
                    "omitted": {k: len(v) - 32 for k, v in groups.items() if len(v) > 32}}
        except (sqlite3.Error, ValueError, KeyError, TypeError, RecursionError, OverflowError):
            return None

    def latest_thaw_seq(self) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COALESCE(MAX(seq), 0) FROM ledger_entries WHERE action = 'immune_thawed'"
            ).fetchone()
        return int(row[0]) if row else 0

    def list_thaws_since(self, last_seq: int) -> tuple[int, list[dict[str, Any]]]:
        """Return verified `immune_thawed` ledger entries strictly newer than `last_seq`."""
        snapshot = self._snapshot()
        if not self._verify_snapshot(*snapshot).get("ok", False):
            return last_seq, []
        rows = ((seq, raw) for seq, _, action, _, raw, _, _ in snapshot[0]
                if action == "immune_thawed" and seq > last_seq)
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

    def _snapshot(self) -> tuple[list, tuple | None, list]:
        with self._lock:
            self._conn.execute("BEGIN")
            try:
                rows = self._conn.execute("SELECT seq, at, action, actor, body, previous, hash FROM ledger_entries ORDER BY seq ASC").fetchall()
                meta_row = self._conn.execute("SELECT seq, head FROM ledger_meta WHERE id = 1").fetchone()
                proof_rows = self._conn.execute(self._PROOFS + self._ORDER).fetchall()
                return rows, meta_row, proof_rows
            finally:
                if self._conn.in_transaction:
                    self._conn.execute("COMMIT")

    def verify_chain(self) -> dict[str, Any]:
        return self._verify_snapshot(*self._snapshot())

    def _verify_snapshot(self, rows: list, meta_row: tuple | None, proof_rows: list) -> dict[str, Any]:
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
            p = self._proof(row)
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

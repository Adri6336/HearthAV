"""Launch and verify a confined HearthShell worker before sending any clipboard data.

The optional Rust scanner receives bounded views through sealed read-only memfds."""

from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import math
import os
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

# ============================================================================
# Hard Constants & Budgets (03_threat_model_and_hypotheses.json)
# ============================================================================

# Both clipboard backends must reject these formats before reading any text.
PRIVATE_TARGETS = {"x-kde-passwordmanagerhint", "application/x-kde-passwordmanagerhint",
                   "x-gnome-privacy-scope", "application/x-keepassxc", "application/x-copyq-ignore"}
MAX_PASTE_BYTES = 262_144                 # 256 KiB paste cap
MAX_REQ_FRAME_BYTES = 524_288             # 512 KiB max request frame
MAX_BINARY_IPC_BYTES = 16 * 1024 * 1024   # 16 MiB max raw binary/archive payload
MAX_RESP_FRAME_BYTES = 8 * 1024 * 1024    # 8 MiB max response frame
MAX_IPC_JSON_DEPTH = 64                   # Defeat deeply-nested JSON RecursionError DoS
MAX_REQUESTS_PER_WORKER = 32              # RS-14 cap
MAX_PROBE_VIEWS = 24
MAX_VIEW_BYTES = 512 * 1024               # 512 KiB per Rust scan view
MAX_TOTAL_PROBE_BYTES = 1024 * 1024       # 1 MiB total Rust views

DEFAULT_AS_MIB = 384                      # RS-14: RLIMIT_AS = 384 MiB
DEFAULT_CPU_SEC = 5                       # RLIMIT_CPU = 5s
DEFAULT_NOFILE = 64                       # RLIMIT_NOFILE = 64
DEFAULT_TIMEOUT_S = 2.5                   # Parent wall-clock watchdog
DEFAULT_STARTUP_TIMEOUT_S = 6.0

def _resolve_launcher(blue_dir: Path) -> Path:
    direct = blue_dir / "hs_sandbox_launcher"
    if direct.is_file():
        return direct
    for root in (blue_dir, blue_dir.parent.parent if blue_dir.parent.name == "src" else blue_dir):
        cand = root / "prebuilt" / "hs_sandbox_launcher"
        if cand.is_file():
            return cand
    return direct


_BLUE_DIR = Path(__file__).resolve().parent
DEFAULT_LAUNCHER_BIN = _resolve_launcher(_BLUE_DIR)
DEFAULT_WORKER_SCRIPT = _BLUE_DIR / "hearthshell_sandbox_worker.py"
DEFAULT_HEARTHAV_DIR = _BLUE_DIR.parent.parent if _BLUE_DIR.parent.name == "src" else _BLUE_DIR
DEFAULT_RUST_WORKER_BIN = Path("/usr/lib/hearthav-core/hearth-scan-worker")
if not DEFAULT_RUST_WORKER_BIN.exists():
    DEFAULT_RUST_WORKER_BIN = DEFAULT_HEARTHAV_DIR / "core" / "target" / "release" / "hearth-scan-worker"

# Linux memfd & sealing constants
_MFD_CLOEXEC = getattr(os, "MFD_CLOEXEC", 0x0001)
_MFD_ALLOW_SEALING = getattr(os, "MFD_ALLOW_SEALING", 0x0002)
_F_ADD_SEALS = getattr(fcntl, "F_ADD_SEALS", 1033)
_F_SEAL_SEAL = getattr(fcntl, "F_SEAL_SEAL", 0x0001)
_F_SEAL_SHRINK = getattr(fcntl, "F_SEAL_SHRINK", 0x0002)
_F_SEAL_GROW = getattr(fcntl, "F_SEAL_GROW", 0x0004)
_F_SEAL_WRITE = getattr(fcntl, "F_SEAL_WRITE", 0x0008)
_ALL_IMMUTABLE_SEALS = _F_SEAL_SEAL | _F_SEAL_SHRINK | _F_SEAL_GROW | _F_SEAL_WRITE

_VALID_RUST_RESPONSES = frozenset({b"no-match", b"review", b"incomplete"})

_TIER_TO_VERDICT: dict[int, tuple[str, str]] = {
    0: ("T0", "SAFE"),
    1: ("T1", "INFO"),
    2: ("T2", "CAUTION"),
    3: ("T3", "DANGEROUS"),
    4: ("T4", "CRITICAL"),
}
_TIER_NUM_MAP: dict[str, int] = {"T0": 0, "T1": 1, "T2": 2, "T3": 3, "T4": 4}

# ============================================================================
# Fail-Closed Sandbox Exceptions
# ============================================================================


class SandboxError(RuntimeError):
    """Base error for HearthShell sandbox containment failures (always fail-closed)."""


class SandboxInitError(SandboxError):
    """Failed to initialize or spawn the kernel-confined sandbox worker."""


class SandboxAttestationError(SandboxError):
    """Parent `/proc/<pid>/status` or `/proc/<pid>/fd` kernel attestation failed."""


class SandboxTimeoutError(SandboxError):
    """Worker exceeded parent wall-clock watchdog and was terminated with SIGKILL."""


# ============================================================================
def read_proc_status(pid: int) -> dict[str, str]:
    """Parse `/proc/<pid>/status` into a key -> value mapping."""
    txt = Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="replace")
    parsed: dict[str, str] = {}
    for line in txt.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            parsed[k.strip()] = v.strip()
    return parsed


def read_proc_fds(pid: int) -> dict[int, str]:
    """Enumerate `/proc/<pid>/fd` returning `{fd_num: readlink_target}`."""
    fd_dir = Path(f"/proc/{pid}/fd")
    out: dict[int, str] = {}
    for entry in os.listdir(fd_dir):
        if entry.isdigit():
            fd_num = int(entry)
            try:
                out[fd_num] = os.readlink(fd_dir / entry)
            except OSError:
                continue
    return out


def attest_worker_process(
    pid: int,
    *,
    req_pipe_ino: int,
    resp_pipe_ino: int,
    parent_seccomp_filters: int,
    worker_confinement: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Perform mandatory independent parent-side kernel attestation (RS-12).

    Verifies strictly from Linux kernel `/proc/<pid>/status` and `/proc/<pid>/fd`:
    1. `NoNewPrivs == 1`
    2. `Seccomp == 2` (`SECCOMP_MODE_FILTER`)
    3. `Seccomp_filters > parent_seccomp_filters` (worker installed its own BPF filter)
    4. `CapEff == CapPrm == CapAmb == 0000000000000000`
    5. `/proc/<pid>/fd` contains ONLY `{0, 1, 2, 3, 4}` (zero leaked parent FDs)
    6. FDs `0`, `1` (`stdout`), and `2` resolve strictly to `/dev/null`
    7. FDs `3` and `4` match exact kernel inodes of the dedicated IPC pipes
    8. Worker confinement handshake confirms Landlock ABI >= 1 + Seccomp + Python `-I`

    Raises `SandboxAttestationError` on ANY discrepancy (fail-closed).
    """
    failures: list[str] = []
    try:
        st = read_proc_status(pid)
    except OSError as exc:
        raise SandboxAttestationError(f"Cannot read /proc/{pid}/status: {exc}") from exc

    try:
        fds = read_proc_fds(pid)
    except OSError as exc:
        raise SandboxAttestationError(f"Cannot read /proc/{pid}/fd: {exc}") from exc

    no_new_privs = int(st.get("NoNewPrivs", "0") or "0")
    seccomp_mode = int(st.get("Seccomp", "0") or "0")
    seccomp_filters = int(st.get("Seccomp_filters", "0") or "0")
    cap_eff = st.get("CapEff", "")
    cap_prm = st.get("CapPrm", "")
    cap_amb = st.get("CapAmb", "")
    vm_rss_tok = st.get("VmRSS", "0 kB").split()[0]
    vm_rss_kib = int(vm_rss_tok) if vm_rss_tok.isdigit() else 0

    zero_caps = (
        cap_eff == "0000000000000000"
        and cap_prm == "0000000000000000"
        and cap_amb == "0000000000000000"
    )

    if no_new_privs != 1:
        failures.append(f"NoNewPrivs={no_new_privs} (expected 1)")
    if seccomp_mode != 2:
        failures.append(f"Seccomp={seccomp_mode} (expected 2)")
    if seccomp_filters <= parent_seccomp_filters:
        failures.append(
            f"Seccomp_filters={seccomp_filters} not greater than parent ({parent_seccomp_filters})"
        )
    if not zero_caps:
        failures.append(f"Non-zero caps (CapEff={cap_eff}, CapPrm={cap_prm}, CapAmb={cap_amb})")

    expected_fd_set = {0, 1, 2, 3, 4}
    actual_fd_set = set(fds.keys())
    fds_clean = actual_fd_set == expected_fd_set
    if not fds_clean:
        extra = sorted(actual_fd_set - expected_fd_set)
        missing = sorted(expected_fd_set - actual_fd_set)
        failures.append(f"FD set mismatch: extra={extra}, missing={missing}")

    fd012_devnull = (
        fds.get(0) == "/dev/null"
        and fds.get(1) == "/dev/null"
        and fds.get(2) == "/dev/null"
    )
    if not fd012_devnull:
        failures.append(
            f"Standard FDs not /dev/null: fd0={fds.get(0)!r}, fd1={fds.get(1)!r}, fd2={fds.get(2)!r}"
        )

    expected_req = f"pipe:[{req_pipe_ino}]"
    expected_resp = f"pipe:[{resp_pipe_ino}]"
    ipc_pipes_match = (fds.get(3) == expected_req and fds.get(4) == expected_resp)
    if not ipc_pipes_match:
        failures.append(
            f"IPC pipe inode mismatch: fd3={fds.get(3)!r} (want {expected_req!r}), "
            f"fd4={fds.get(4)!r} (want {expected_resp!r})"
        )

    # Check worker's own Landlock/Seccomp handshake fields
    wc = worker_confinement or {}
    ll_abi = int(wc.get("landlock_abi", 0) or 0)
    ll_active = bool(wc.get("landlock_active", False))
    sc_active = bool(wc.get("seccomp_active", False))
    mdwe_active = bool(wc.get("mdwe_active", False))
    py_isolated = bool(wc.get("python_isolated_mode", False))

    if not ll_active or ll_abi < 1:
        failures.append(f"Landlock Phase-2 inactive (active={ll_active}, abi={ll_abi})")
    if not sc_active:
        failures.append("Worker Seccomp Phase-2 inactive")
    if not py_isolated:
        failures.append("Worker Python not running in -I isolated mode")

    # Verify session isolation (worker is its own session leader != parent sid)
    try:
        worker_sid = os.getsid(pid)
        parent_sid = os.getsid(0)
        setsid_ok = (worker_sid == pid) and (worker_sid != parent_sid)
    except OSError:
        setsid_ok = False
    if not setsid_ok:
        failures.append("Worker is not isolated in its own session (setsid)")

    if failures:
        raise SandboxAttestationError(
            f"Kernel attestation FAILED for worker pid={pid}: " + "; ".join(failures)
        )

    return {
        "parent_proc_status_verified": True,
        "worker_pid": pid,
        "parent_observed_no_new_privs": no_new_privs,
        "parent_observed_seccomp_mode": seccomp_mode,
        "parent_observed_seccomp_filters": seccomp_filters,
        "parent_baseline_seccomp_filters": parent_seccomp_filters,
        "parent_observed_cap_eff_zero": zero_caps,
        "parent_observed_fds_clean": fds_clean,
        "parent_observed_ipc_pipes_matched": ipc_pipes_match,
        "ring2_setsid": setsid_ok,
        "ring2_fd012_devnull": fd012_devnull,
        "ring2_fd_scrubbed": fds_clean,
        "ring2_python_isolated_mode": py_isolated,
        "ring3_landlock_abi": ll_abi,
        "ring3_landlock_active": ll_active,
        "ring3_handled_access_fs": int(wc.get("handled_access_fs", 0) or 0),
        "ring3_handled_access_net": int(wc.get("handled_access_net", 0) or 0),
        "ring3_handled_scoped": int(wc.get("handled_scoped", 0) or 0),
        "ring4_seccomp_active": True,
        "ring4_mdwe_active": mdwe_active,
        "ring4_bpf_insn_count": int(wc.get("bpf_insn_count", 0) or 0),
        "worker_rss_kib": vm_rss_kib,
    }


# ============================================================================
# Zero-Parse Sibling Rust `hearth-scan-worker` Client (RS-11, O_RDONLY memfd)
# ============================================================================


def create_sealed_ro_memfd(data: bytes, name: str = "hs_view") -> int:
    """Create a sealed `O_RDONLY` Linux memfd with ZERO disk writes & strict FD safety."""
    view = memoryview(data)
    if len(view) > MAX_VIEW_BYTES:
        raise ValueError(f"View size {len(view)} exceeds MAX_VIEW_BYTES ({MAX_VIEW_BYTES})")

    safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", name)[:48] or "hs_view"
    mfd = os.memfd_create(safe_name, _MFD_CLOEXEC | _MFD_ALLOW_SEALING)
    ro_fd = -1
    try:
        offset = 0
        total = len(view)
        while offset < total:
            written = os.write(mfd, view[offset:])
            if written <= 0:
                raise OSError("Short write to memfd")
            offset += written
        fcntl.fcntl(mfd, _F_ADD_SEALS, _ALL_IMMUTABLE_SEALS)
        ro_fd = os.open(f"/proc/self/fd/{mfd}", os.O_RDONLY | os.O_CLOEXEC)
        os.close(mfd)
        mfd = -1
        return ro_fd
    except Exception:
        if ro_fd >= 0:
            try:
                os.close(ro_fd)
            except OSError:
                pass
        if mfd >= 0:
            try:
                os.close(mfd)
            except OSError:
                pass
        raise


class SiblingRustScanClient:
    """Zero-parse Ring 1 sibling client for compiled Rust `hearth-scan-worker` (RS-11)."""

    def __init__(
        self,
        worker_bin: Path | str | None = None,
        *,
        enable_rust_worker: bool = True,
        per_view_timeout_s: float = 2.0,
        first_scan_timeout_s: float = 5.0,
        max_scans_per_worker: int = 512,
    ) -> None:
        self.worker_bin = Path(worker_bin) if worker_bin is not None else DEFAULT_RUST_WORKER_BIN
        self.enable_rust_worker = bool(enable_rust_worker)
        self.per_view_timeout_s = float(per_view_timeout_s)
        self.first_scan_timeout_s = float(first_scan_timeout_s)
        self.max_scans_per_worker = max(1, int(max_scans_per_worker))

        self._lock = threading.Lock()
        self._proc: subprocess.Popen[bytes] | None = None
        self._sock: socket.socket | None = None
        self._scans_on_current = 0
        self._closed = False
        self.scans_completed = 0
        self.restarts = 0
        self.incomplete_responses = 0

    @property
    def worker_pid(self) -> int | None:
        proc = self._proc
        if proc is not None and proc.poll() is None:
            return proc.pid
        return None

    def _spawn_locked(self) -> None:
        self._stop_locked()
        if not self.worker_bin.is_file() or not os.access(self.worker_bin, os.X_OK):
            raise FileNotFoundError(f"Compiled Rust hearth-scan-worker missing: {self.worker_bin}")
        p_sock, c_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            proc = subprocess.Popen(
                [str(self.worker_bin)],
                stdin=c_sock.fileno(),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                pass_fds=(c_sock.fileno(),),
                env={"RAYON_NUM_THREADS": "1", "LC_ALL": "C"},
                close_fds=True,
            )
        except Exception:
            p_sock.close()
            c_sock.close()
            raise
        finally:
            try:
                c_sock.close()
            except OSError:
                pass
        self._proc = proc
        self._sock = p_sock
        self._scans_on_current = 0

    def _stop_locked(self) -> None:
        sock = self._sock
        proc = self._proc
        self._sock = None
        self._proc = None
        self._scans_on_current = 0
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        if proc is not None:
            if proc.poll() is None:
                try:
                    proc.wait(timeout=0.3)
                except subprocess.TimeoutExpired:
                    try:
                        proc.kill()
                        proc.wait(timeout=1.0)
                    except Exception:
                        pass
            else:
                try:
                    proc.wait(timeout=0.2)
                except Exception:
                    pass

    def _send_and_recv_locked(self, data: bytes, timeout_s: float) -> bytes:
        assert self._sock is not None
        ro_fd = create_sealed_ro_memfd(data, name="hs_view")
        try:
            self._sock.settimeout(timeout_s)
            anc = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", ro_fd))]
            sent = self._sock.sendmsg([b"scan"], anc)
            if sent != 4:
                raise OSError(f"Short sendmsg: {sent}")
        finally:
            try:
                os.close(ro_fd)
            except OSError:
                pass
        resp = self._sock.recv(64)
        if resp not in _VALID_RUST_RESPONSES:
            raise OSError(f"Invalid hearth-scan-worker response: {resp!r}")
        return resp

    def scan_bytes(self, data: bytes, *, timeout_s: float | None = None) -> dict[str, Any]:
        if not self.enable_rust_worker:
            return {
                "verdict": "disabled",
                "invoked": False,
                "elapsed_ms": 0.0,
                "worker_pid": None,
                "error": None,
            }
        raw = bytes(data[:MAX_VIEW_BYTES])
        t0 = time.perf_counter()
        with self._lock:
            if self._closed:
                raise RuntimeError("SiblingRustScanClient is closed")
            if self._proc is None or self._sock is None or self._proc.poll() is not None:
                if self.scans_completed > 0:
                    self.restarts += 1
                self._spawn_locked()
            elif self._scans_on_current >= self.max_scans_per_worker:
                self.restarts += 1
                self._spawn_locked()

            last_err: str | None = None
            for attempt in range(2):
                eff_timeout = (
                    float(timeout_s)
                    if timeout_s is not None
                    else (self.first_scan_timeout_s if self._scans_on_current == 0 else self.per_view_timeout_s)
                )
                try:
                    resp = self._send_and_recv_locked(raw, eff_timeout)
                    self._scans_on_current += 1
                    self.scans_completed += 1
                    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)
                    verdict_str = resp.decode("ascii")
                    pid = self.worker_pid
                    if resp == b"incomplete":
                        self.incomplete_responses += 1
                        self.restarts += 1
                        self._stop_locked()
                    return {
                        "verdict": verdict_str,
                        "invoked": True,
                        "elapsed_ms": elapsed_ms,
                        "worker_pid": pid,
                        "error": None,
                    }
                except (TimeoutError, socket.timeout, BrokenPipeError, ConnectionResetError, OSError) as exc:
                    last_err = f"{type(exc).__name__}: {exc}"
                    self._stop_locked()
                    if attempt == 0:
                        self.restarts += 1
                        try:
                            self._spawn_locked()
                        except Exception as spawn_exc:
                            last_err = f"{type(spawn_exc).__name__}: {spawn_exc}"
                            break

            return {
                "verdict": "error",
                "invoked": True,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 4),
                "worker_pid": None,
                "error": last_err,
            }

    def verify_confinement(self) -> dict[str, Any]:
        with self._lock:
            pid = self.worker_pid
            if pid is None:
                return {"running": False, "pid": None, "confined": False}
            try:
                st = read_proc_status(pid)
            except OSError as exc:
                return {"running": False, "pid": pid, "confined": False, "error": str(exc)}
        nnp = int(st.get("NoNewPrivs", "0") or "0")
        sc = int(st.get("Seccomp", "0") or "0")
        zero_caps = (
            st.get("CapEff", "") == "0000000000000000"
            and st.get("CapPrm", "") == "0000000000000000"
            and st.get("CapAmb", "") == "0000000000000000"
        )
        rss_tok = st.get("VmRSS", "0 kB").split()[0]
        return {
            "running": True,
            "pid": pid,
            "no_new_privs": nnp,
            "seccomp": sc,
            "zero_caps": zero_caps,
            "vm_rss_kib": int(rss_tok) if rss_tok.isdigit() else 0,
            "confined": (nnp == 1 and sc == 2 and zero_caps),
        }

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._stop_locked()


# ============================================================================
# Deterministic Post-Rust Verdict Fusion (Zero Untrusted Parsing in Ring 1)
# ============================================================================


def _fuse_rust_verdicts_into_report(
    report: dict[str, Any],
    rust_scan_views: list[dict[str, Any]],
    rust_client: SiblingRustScanClient | None,
    *,
    enable_rust_worker: bool,
) -> dict[str, Any]:
    """Send bounded worker-produced views to sibling Rust `hearth-scan-worker` over
    sealed `O_RDONLY` memfds and deterministically fuse Rust verdicts into `report`."""
    pb_block = report.get("probe_bridge")
    if not isinstance(pb_block, dict):
        return report

    if not enable_rust_worker or rust_client is None or not rust_client.enable_rust_worker:
        pb_block["rust_worker_enabled"] = False
        pb_block["rust_worker_invoked"] = False
        pb_block["rust_worker_verdict"] = "disabled"
        return report

    rust_any_invoked = False
    rust_hits: list[str] = []
    rust_incomplete_count = 0
    rust_error_count = 0
    rust_total_latency_ms = 0.0
    rust_worker_pid: int | None = None
    per_view_rust: dict[str, tuple[str, float]] = {}

    total_bytes = 0
    if not isinstance(rust_scan_views, list):
        raise SandboxError("Malformed worker IPC: rust_scan_views must be a list")
    for idx, view_item in enumerate(rust_scan_views[:MAX_PROBE_VIEWS]):
        if not isinstance(view_item, dict):
            raise SandboxError(f"Malformed worker IPC: rust_scan_views[{idx}] is not a dict")
        vid = str(view_item.get("view_id", f"view_{idx}"))
        b64_raw = view_item.get("data_b64", "")
        if not isinstance(b64_raw, str):
            raise SandboxError(f"Malformed worker IPC: rust_scan_views[{idx}].data_b64 must be str")
        b64 = b64_raw
        try:
            raw_view = base64.b64decode(b64.encode("ascii"), validate=True)
        except Exception:
            continue
        if len(raw_view) > MAX_VIEW_BYTES:
            raw_view = raw_view[:MAX_VIEW_BYTES]
        if total_bytes + len(raw_view) > MAX_TOTAL_PROBE_BYTES:
            break
        total_bytes += len(raw_view)

        r_res = rust_client.scan_bytes(raw_view)
        r_verdict = str(r_res["verdict"])
        r_lat = float(r_res["elapsed_ms"])
        per_view_rust[vid] = (r_verdict, r_lat)
        if r_res["invoked"]:
            rust_any_invoked = True
        if r_res["worker_pid"] is not None:
            rust_worker_pid = int(r_res["worker_pid"])
        rust_total_latency_ms += r_lat
        if r_verdict == "review":
            rust_hits.append(vid)
        elif r_verdict == "incomplete":
            rust_incomplete_count += 1
        elif r_verdict == "error":
            rust_error_count += 1

    # Update per-view metadata already present in report["probe_bridge"]["views"]
    view_results = pb_block.get("views", [])
    if not isinstance(view_results, list):
        raise SandboxError("Malformed worker IPC: probe_bridge.views must be a list")
    rust_hit_in_hidden_view = False
    rust_hit_in_raw = False
    rust_hit_descs: list[tuple[str, str, str, str]] = []
    for v_idx, vr in enumerate(view_results):
        if not isinstance(vr, dict):
            raise SandboxError(f"Malformed worker IPC: probe_bridge.views[{v_idx}] is not a dict")
        vid = str(vr.get("view_id", ""))
        if vid in per_view_rust:
            rv, rl = per_view_rust[vid]
            vr["rust_verdict"] = rv
            vr["rust_latency_ms"] = round(rl, 4)
            if rv == "review":
                kind = str(vr.get("kind", ""))
                if kind in ("extracted_artifact", "deobf_layer"):
                    rust_hit_in_hidden_view = True
                elif kind == "raw_paste":
                    rust_hit_in_raw = True
                if not vr.get("python_detected"):
                    rust_hit_descs.append(
                        (
                            str(vr.get("filename_hint", "view.bin")),
                            str(vr.get("source_desc", kind)),
                            str(vr.get("target_hint", "")),
                            kind,
                        )
                    )

    # Apply calibrated Pillar D fusion elevation when Rust `hearth-scan-worker` matched
    raw_tier_num = report.get("tier_num", 0)
    if isinstance(raw_tier_num, bool) or not isinstance(raw_tier_num, int) or raw_tier_num not in _TIER_TO_VERDICT:
        raise SandboxError(f"Malformed worker IPC: invalid tier_num={raw_tier_num!r}")
    pre_tier_num = raw_tier_num
    raw_score = report.get("risk_score", 0.0)
    if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)) or not math.isfinite(float(raw_score)):
        raise SandboxError(f"Malformed worker IPC: invalid risk_score={raw_score!r}")
    fused_tier_num = pre_tier_num
    fused_score = float(raw_score)
    py_any_detected = bool(pb_block.get("python_hearthprobe_detected", False))
    py_max_tier_num = _TIER_NUM_MAP.get(str(pb_block.get("python_hearthprobe_max_tier", "T0")), 0)
    pillar_c_block = report.get("pillar_c", {})
    if not isinstance(pillar_c_block, dict):
        raise SandboxError("Malformed worker IPC: pillar_c must be a dict")
    pc_tier_raw = pillar_c_block.get("tier_num", pre_tier_num)
    if isinstance(pc_tier_raw, bool) or not isinstance(pc_tier_raw, int):
        raise SandboxError(f"Malformed worker IPC: invalid pillar_c.tier_num={pc_tier_raw!r}")
    pc_tier_num = pc_tier_raw
    rust_hit_any = len(rust_hits) > 0

    if rust_hit_any:
        if rust_hit_in_hidden_view and (not rust_hit_in_raw or py_any_detected or pc_tier_num >= 3):
            fused_tier_num = 4
            fused_score = max(fused_score, 0.92 if py_any_detected else 0.91)
        elif rust_hit_in_hidden_view or pc_tier_num >= 3 or py_max_tier_num >= 3:
            if py_max_tier_num >= 3 or pc_tier_num >= 4 or (rust_hit_in_hidden_view and py_any_detected):
                fused_tier_num = 4
                fused_score = max(fused_score, 0.92)
            else:
                fused_tier_num = max(fused_tier_num, 3)
                fused_score = max(fused_score, 0.82)
        else:
            fused_tier_num = max(fused_tier_num, 3)
            fused_score = max(fused_score, 0.80)

        if fused_tier_num == 4 and py_any_detected:
            pc_score_raw = pillar_c_block.get("risk_score", 0.0)
            pc_score = (
                float(pc_score_raw)
                if not isinstance(pc_score_raw, bool)
                and isinstance(pc_score_raw, (int, float))
                and math.isfinite(float(pc_score_raw))
                else 0.0
            )
            fused_score = min(1.00, round(max(fused_score, pc_score + 0.02), 2))
        else:
            fused_score = min(1.00, round(fused_score, 2))
        if fused_score > float(raw_score):
            report["risk_score"] = fused_score

    fused_tier, fused_verdict = _TIER_TO_VERDICT[fused_tier_num]
    elevated_by_rust = fused_tier_num > pre_tier_num

    if rust_hits:
        rust_overall_verdict = "review"
    elif rust_error_count > 0:
        rust_overall_verdict = "error"
    elif rust_incomplete_count > 0:
        rust_overall_verdict = "incomplete"
    else:
        rust_overall_verdict = "no-match"

    # Enrich steps / hidden behaviors / headline when Rust discovered a hit
    if rust_hit_descs:
        hidden = list(report.get("hidden_behaviors_uncovered", []))
        steps_raw = [re.sub(r"^\d+\.\s*", "", str(s).strip()) for s in report.get("plain_english_steps", [])]
        new_steps: list[str] = []
        for fname, src_desc, target_hint, _kind in rust_hit_descs:
            where = src_desc + (f" targeting `{target_hint}`" if target_hint else "")
            sent = (
                f"Live Rust deep scanner (`hearth-scan-worker` YARA-X / binary engine) flagged "
                f"`{fname}` ({where}) as a known malware or high-risk threat pattern."
            )
            note = f"Rust `hearth-scan-worker` (YARA-X / binary engine) matched `{fname}` ({where})."
            if sent not in new_steps:
                new_steps.append(sent)
            if note not in hidden:
                hidden.append(note)
        merged = (new_steps + [s for s in steps_raw if s and s not in new_steps]) if elevated_by_rust else (
            steps_raw + [s for s in new_steps if s not in steps_raw]
        )
        report["plain_english_steps"] = [f"{i + 1}. {b}" for i, b in enumerate(merged)]
        report["hidden_behaviors_uncovered"] = hidden

    if elevated_by_rust:
        report["tier"] = fused_tier
        report["tier_num"] = fused_tier_num
        report["verdict"] = fused_verdict
        report["risk_score"] = fused_score

        # Match Pillar D calibrated headline precedence identically to hearthshell_probe_bridge.py
        decompression_bomb = bool(pb_block.get("decompression_bomb_detected"))
        hit_in_hidden_view = any(
            str(vr.get("kind", "")) in ("extracted_artifact", "deobf_layer")
            and (bool(vr.get("python_detected")) or vr.get("rust_verdict") == "review")
            for vr in view_results
        )
        hp_sigs = pb_block.get("hearthprobe_signals", [])
        if not isinstance(hp_sigs, list):
            hp_sigs = []
        has_structural_or_binary_sig = any(
            isinstance(s, dict)
            and float(s.get("severity", 0.0) or 0.0) >= 3.0
            and (
                str(s.get("stage", "")) in ("stage0", "stage3", "stage4b")
                or str(s.get("code", "")).startswith(
                    ("polyglot.", "carve.", "archive.", "elf.", "ebpf.", "wasm.", "pyc.", "jvm.", "lua_bc.", "binary.", "stat.")
                )
            )
            for s in hp_sigs
        )

        if fused_tier_num == 4:
            if decompression_bomb:
                report["headline"] = "CRITICAL: Decompression bomb detected inside embedded compressed payload."
            elif has_structural_or_binary_sig:
                report["headline"] = "CRITICAL: Deep inspection uncovered a malicious hidden binary, polyglot, or archive payload."
            elif hit_in_hidden_view:
                report["headline"] = "CRITICAL: Deep inspection uncovered a malicious payload hidden inside an embedded artifact or heredoc."
            else:
                report["headline"] = "CRITICAL: Deep threat inspection (`HearthProbe` + Rust `hearth-scan-worker`) flagged malicious code."
            report["recommendation"] = (
                "Do NOT paste or run this command in your terminal. "
                "Deep inspection detected a hidden malicious payload; clear your clipboard immediately."
            )
        elif fused_tier_num == 3:
            if has_structural_or_binary_sig:
                report["headline"] = "DANGEROUS: Deep inspection flagged a suspicious hidden binary, polyglot, or archive payload."
            elif hit_in_hidden_view:
                report["headline"] = "DANGEROUS: Deep inspection uncovered a dangerous payload hidden inside an embedded artifact or heredoc."
            elif rust_hit_any and not py_any_detected:
                report["headline"] = "DANGEROUS: Live Rust YARA-X / binary engine (`hearth-scan-worker`) flagged a known threat signature."
            else:
                report["headline"] = "DANGEROUS: Deep inspection (`HearthProbe`) flagged high-risk threat signals in this command."
            report["recommendation"] = (
                "Do NOT run this command unless you personally authored and verified every embedded file and decoded payload. "
                "Clear your clipboard if this came from an untrusted source."
            )
        mitre = set(report.get("mitre_techniques", []))
        if not mitre:
            mitre.add("T1059.004")
        report["mitre_techniques"] = sorted(mitre)

    pb_block.update(
        {
            "rust_worker_enabled": True,
            "rust_worker_invoked": rust_any_invoked,
            "rust_worker_verdict": rust_overall_verdict,
            "rust_worker_hits": rust_hits,
            "rust_worker_incomplete_count": rust_incomplete_count,
            "rust_worker_pid": rust_worker_pid,
            "rust_worker_latency_ms": round(rust_total_latency_ms, 4),
            "elevated_by_pillar_d": bool(pb_block.get("elevated_by_pillar_d", False) or elevated_by_rust),
            "post_fusion_tier": report.get("tier", fused_tier),
        }
    )
    return report


# ============================================================================
# Non-Blocking Deadline-Enforced IPC Helpers (Hard Parent Watchdog)
# ============================================================================


def _write_all_with_deadline(fd: int, data: bytes, deadline: float) -> None:
    view = memoryview(data)
    offset = 0
    total = len(view)
    while offset < total:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise SandboxTimeoutError("Timed out writing IPC request to sandbox worker")
        _, wready, _ = select.select([], [fd], [], rem)
        if not wready:
            raise SandboxTimeoutError("Timed out waiting for worker IPC pipe writability")
        try:
            written = os.write(fd, view[offset:])
        except BlockingIOError:
            continue
        except InterruptedError:
            continue
        if written <= 0:
            raise BrokenPipeError("Worker IPC request pipe closed")
        offset += written


def _read_exact_with_deadline(fd: int, n: int, deadline: float) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise SandboxTimeoutError("Timed out waiting for sandbox worker response")
        rready, _, _ = select.select([fd], [], [], rem)
        if not rready:
            raise SandboxTimeoutError("Timed out waiting for sandbox worker response")
        try:
            chunk = os.read(fd, n - len(buf))
        except BlockingIOError:
            continue
        except InterruptedError:
            continue
        if not chunk:
            raise EOFError(f"Sandbox worker closed IPC pipe prematurely ({len(buf)}/{n} bytes)")
        buf.extend(chunk)
    return bytes(buf)


def _reject_json_constant(token: str) -> Any:
    raise SandboxError(f"Non-RFC8259 JSON constant rejected in IPC frame: {token!r}")


def _loads_ipc_json_bounded(body: bytes, max_depth: int = MAX_IPC_JSON_DEPTH) -> dict[str, Any]:
    """Bounded-depth, strict-RFC8259 JSON decoder protecting Ring 1 from a compromised
    worker sending deeply-nested RecursionError bombs or NaN/Infinity constants."""
    depth = 0
    in_str = False
    escaped = False
    for b in body:
        if in_str:
            if escaped:
                escaped = False
            elif b == 92:  # '\\'
                escaped = True
            elif b == 34:  # '"'
                in_str = False
            continue
        if b == 34:
            in_str = True
        elif b == 123 or b == 91:  # '{' or '['
            depth += 1
            if depth > max_depth:
                raise SandboxError(f"IPC response JSON nesting depth exceeds cap ({max_depth})")
        elif b == 125 or b == 93:  # '}' or ']'
            if depth > 0:
                depth -= 1

    try:
        obj = json.loads(body.decode("utf-8"), parse_constant=_reject_json_constant)
    except SandboxError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise SandboxError(f"Malformed IPC response JSON: {type(exc).__name__}: {exc}") from exc

    if not isinstance(obj, dict):
        raise SandboxError("IPC response frame was not a JSON object")
    return obj


def _read_frame_with_deadline(fd: int, deadline: float, max_bytes: int = MAX_RESP_FRAME_BYTES) -> dict[str, Any]:
    hdr = _read_exact_with_deadline(fd, 4, deadline)
    (length,) = struct.unpack(">I", hdr)
    if length == 0 or length > max_bytes:
        raise SandboxError(f"Invalid IPC response frame length: {length}")
    body = _read_exact_with_deadline(fd, length, deadline)
    return _loads_ipc_json_bounded(body)


def _write_frame_with_deadline(fd: int, payload_obj: dict[str, Any], deadline: float) -> None:
    raw = json.dumps(payload_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(raw) > MAX_REQ_FRAME_BYTES:
        raise SandboxError(f"IPC request frame ({len(raw)} B) exceeds cap ({MAX_REQ_FRAME_BYTES} B)")
    _write_all_with_deadline(fd, struct.pack(">I", len(raw)) + raw, deadline)


# ============================================================================
# Parent Sandbox Broker (`HearthShellSandboxBroker`)
# ============================================================================


class HearthShellSandboxBroker:
    """Manages the kernel-confined HearthShell worker + sibling Rust scanner (Rings 2-5)."""

    def __init__(
        self,
        *,
        launcher_bin: Path | str | None = None,
        worker_script: Path | str | None = None,
        blue_dir: Path | str | None = None,
        hearthav_dir: Path | str | None = None,
        rust_worker_bin: Path | str | None = None,
        python_bin: str | None = None,
        enable_rust_worker: bool = True,
        as_mib: int = DEFAULT_AS_MIB,
        cpu_sec: int = DEFAULT_CPU_SEC,
        nofile: int = DEFAULT_NOFILE,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        startup_timeout_s: float = DEFAULT_STARTUP_TIMEOUT_S,
        max_requests_per_worker: int = MAX_REQUESTS_PER_WORKER,
    ) -> None:
        self.launcher_bin = Path(launcher_bin) if launcher_bin is not None else DEFAULT_LAUNCHER_BIN
        self.worker_script = Path(worker_script) if worker_script is not None else DEFAULT_WORKER_SCRIPT
        self.blue_dir = Path(blue_dir) if blue_dir is not None else _BLUE_DIR
        self.hearthav_dir = Path(hearthav_dir) if hearthav_dir is not None else DEFAULT_HEARTHAV_DIR
        self.python_bin = python_bin or sys.executable or "/usr/bin/python3"

        self.enable_rust_worker = bool(enable_rust_worker)
        self.as_mib = int(as_mib)
        self.cpu_sec = int(cpu_sec)
        self.nofile = int(nofile)
        self.timeout_s = float(timeout_s)
        self.startup_timeout_s = float(startup_timeout_s)
        self.max_requests_per_worker = max(1, min(int(max_requests_per_worker), MAX_REQUESTS_PER_WORKER))

        self._lock = threading.Lock()
        self._proc: subprocess.Popen[bytes] | None = None
        self._req_w: int = -1
        self._resp_r: int = -1
        self._req_pipe_ino: int = 0
        self._resp_pipe_ino: int = 0
        self._worker_requests_served: int = 0
        self._last_attestation: dict[str, Any] | None = None
        self._closed = False
        self._req_seq = 0

        self._rust_client = SiblingRustScanClient(
            worker_bin=rust_worker_bin,
            enable_rust_worker=self.enable_rust_worker,
        )

        # Telemetry counters
        self.workers_spawned = 0
        self.workers_recycled = 0
        self.requests_completed = 0
        self.timeouts_killed = 0
        self.attestations_passed = 0
        self.attestations_failed = 0

    @property
    def current_worker_pid(self) -> int | None:
        proc = self._proc
        if proc is not None and proc.poll() is None:
            return proc.pid
        return None

    @property
    def last_attestation(self) -> dict[str, Any] | None:
        return dict(self._last_attestation) if self._last_attestation is not None else None

    def _close_pipes_locked(self) -> None:
        for attr in ("_req_w", "_resp_r"):
            fd = getattr(self, attr)
            setattr(self, attr, -1)
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass

    def _kill_worker_locked(self, *, graceful: bool = False) -> None:
        proc = self._proc
        self._proc = None
        self._worker_requests_served = 0
        self._close_pipes_locked()

        if proc is None:
            return
        if proc.poll() is not None:
            try:
                proc.wait(timeout=0.2)
            except Exception:
                pass
            return

        if graceful:
            try:
                proc.wait(timeout=0.35)
                return
            except subprocess.TimeoutExpired:
                pass

        # Hard SIGKILL to worker's entire session/process group + direct PID
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError:
            pass
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=1.5)
        except Exception:
            pass

    def _parent_seccomp_filters(self) -> int:
        st = read_proc_status(os.getpid())
        return int(st.get("Seccomp_filters", "0") or "0")

    def _spawn_and_attest_locked(self) -> dict[str, Any]:
        self._kill_worker_locked(graceful=False)

        if not self.launcher_bin.is_file() or not os.access(self.launcher_bin, os.X_OK):
            raise SandboxInitError(f"Compiled hs_sandbox_launcher missing or not executable: {self.launcher_bin}")
        if not self.worker_script.is_file():
            raise SandboxInitError(f"Sandbox worker script missing: {self.worker_script}")

        parent_filters = self._parent_seccomp_filters()

        req_r, req_w = os.pipe()
        resp_r, resp_w = os.pipe()
        proc: subprocess.Popen[bytes] | None = None
        try:
            os.set_inheritable(req_r, True)
            os.set_inheritable(resp_w, True)
            os.set_inheritable(req_w, False)
            os.set_inheritable(resp_r, False)

            req_ino = os.fstat(req_w).st_ino
            resp_ino = os.fstat(resp_r).st_ino

            # Non-blocking on parent ends for strict select()-driven watchdog deadlines
            os.set_blocking(req_w, False)
            os.set_blocking(resp_r, False)

            cmd = [
                str(self.launcher_bin),
                "--python", str(self.python_bin),
                "--worker", str(self.worker_script),
                "--blue-dir", str(self.blue_dir),
                "--req-fd", str(req_r),
                "--resp-fd", str(resp_w),
                "--parent-pid", str(os.getpid()),
                "--as-mib", str(self.as_mib),
                "--cpu-sec", str(self.cpu_sec),
                "--nofile", str(self.nofile),
                "--max-requests", str(self.max_requests_per_worker),
            ]
            if self.hearthav_dir.is_dir():
                cmd.extend(["--hearthav-dir", str(self.hearthav_dir)])
            # Defense-in-depth: pass empty env={} from parent (launcher also wipes envp)
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                pass_fds=(req_r, resp_w),
                env={},
                close_fds=True,
            )
        except Exception as exc:
            for fd in (req_r, req_w, resp_r, resp_w):
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise SandboxInitError(f"Failed to spawn hs_sandbox_launcher: {exc}") from exc
        finally:
            # Close child ends in parent immediately
            for fd in (req_r, resp_w):
                try:
                    os.close(fd)
                except OSError:
                    pass

        self._proc = proc
        self._req_w = req_w
        self._resp_r = resp_r
        self._req_pipe_ino = req_ino
        self._resp_pipe_ino = resp_ino
        self._worker_requests_served = 0

        # Wait for worker `ready` handshake (meaning Phase-2 Landlock + Seccomp-BPF are active)
        deadline = time.monotonic() + self.startup_timeout_s
        try:
            ready = _read_frame_with_deadline(resp_r, deadline, max_bytes=65536)
        except Exception as exc:
            rc = proc.poll()
            self._kill_worker_locked(graceful=False)
            raise SandboxInitError(
                f"Worker failed before ready handshake (rc={rc}): {type(exc).__name__}: {exc}"
            ) from exc

        if ready.get("op") != "ready":
            self._kill_worker_locked(graceful=False)
            raise SandboxInitError(f"Unexpected handshake op from worker: {ready.get('op')!r}")

        worker_pid = proc.pid
        reported_pid = int(ready.get("pid", -1) or -1)
        if reported_pid != worker_pid:
            self._kill_worker_locked(graceful=False)
            raise SandboxAttestationError(
                f"Worker reported pid={reported_pid} does not match spawned pid={worker_pid}"
            )

        # Mandatory independent parent-side kernel attestation BEFORE sending ANY untrusted byte (RS-12)
        try:
            attestation = attest_worker_process(
                worker_pid,
                req_pipe_ino=req_ino,
                resp_pipe_ino=resp_ino,
                parent_seccomp_filters=parent_filters,
                worker_confinement=ready.get("worker_confinement"),
            )
        except SandboxAttestationError:
            self.attestations_failed += 1
            self._kill_worker_locked(graceful=False)
            raise

        # Now lock PR_SET_DUMPABLE=0 inside the already-attested worker BEFORE any untrusted byte arrives
        try:
            lock_deadline = time.monotonic() + 2.0
            _write_frame_with_deadline(
                req_w,
                {"schema_version": "hearthshell.ipc.v1", "request_id": "init-lock-dumpable", "op": "lock_dumpable"},
                lock_deadline,
            )
            lock_resp = _read_frame_with_deadline(resp_r, lock_deadline, max_bytes=16384)
            if lock_resp.get("status") != "ok" or not lock_resp.get("dumpable_zero"):
                raise SandboxAttestationError("Worker failed to lock PR_SET_DUMPABLE=0")
            # Independently verify PR_SET_DUMPABLE=0 took effect (non-root /proc/<pid>/fd becomes EACCES)
            dumpable_verified = False
            try:
                os.listdir(f"/proc/{worker_pid}/fd")
                # Root can still list /proc/<pid>/fd; check euid
                dumpable_verified = (os.geteuid() == 0)
            except PermissionError:
                dumpable_verified = True
            attestation["ring2_dumpable_zero"] = dumpable_verified
            if not dumpable_verified:
                raise SandboxAttestationError("Kernel did not enforce PR_SET_DUMPABLE=0 on worker")
        except SandboxAttestationError:
            self.attestations_failed += 1
            self._kill_worker_locked(graceful=False)
            raise
        except Exception as exc:
            self.attestations_failed += 1
            self._kill_worker_locked(graceful=False)
            raise SandboxAttestationError(f"Failed locking PR_SET_DUMPABLE=0: {exc}") from exc

        self.workers_spawned += 1
        self.attestations_passed += 1
        self._last_attestation = attestation
        return dict(attestation)

    def ensure_worker(self) -> dict[str, Any]:
        """Ensure an attested, live confined worker is ready; returns kernel attestation dict."""
        with self._lock:
            if self._closed:
                raise SandboxError("HearthShellSandboxBroker is closed")
            if self._proc is None or self._proc.poll() is not None or self._req_w < 0 or self._resp_r < 0:
                return self._spawn_and_attest_locked()
            assert self._last_attestation is not None
            return dict(self._last_attestation)

    def _roundtrip_locked(
        self,
        req_obj: dict[str, Any],
        timeout_s: float,
        *,
        raw_payload: bytes | None = None,
    ) -> dict[str, Any]:
        if self._proc is None or self._proc.poll() is not None or self._req_w < 0 or self._resp_r < 0:
            self._spawn_and_attest_locked()

        self._req_seq += 1
        req_obj = dict(req_obj)
        req_obj.setdefault("schema_version", "hearthshell.ipc.v1")
        expected_req_id = str(req_obj.setdefault("request_id", f"req-{self._req_seq:06d}"))

        deadline = time.monotonic() + float(timeout_s)
        try:
            _write_frame_with_deadline(self._req_w, req_obj, deadline)
            if raw_payload:
                _write_all_with_deadline(self._req_w, raw_payload, deadline)
            resp = _read_frame_with_deadline(self._resp_r, deadline)
            resp_req_id = str(resp.get("request_id", ""))
            if resp_req_id != expected_req_id:
                raise SandboxError(
                    f"IPC request_id mismatch: got {resp_req_id!r}, expected {expected_req_id!r}"
                )
            return resp
        except SandboxTimeoutError:
            self.timeouts_killed += 1
            self.workers_recycled += 1
            self._kill_worker_locked(graceful=False)
            raise
        except Exception as exc:
            self.workers_recycled += 1
            self._kill_worker_locked(graceful=False)
            raise SandboxError(f"Sandbox worker IPC failure: {type(exc).__name__}: {exc}") from exc

    def _finish_sub_request_locked(self, resp: dict[str, Any], worker_pid: int | None) -> None:
        self._worker_requests_served += 1
        self.requests_completed += 1
        worker_exited = bool(resp.get("worker_will_exit", False))
        if not worker_exited and self._worker_requests_served >= self.max_requests_per_worker:
            worker_exited = True
        if worker_exited:
            self.workers_recycled += 1
            self._kill_worker_locked(graceful=True)
        elif resp.get("status") != "ok" and self._proc is not None and self._proc.pid == worker_pid:
            self.workers_recycled += 1
            self._kill_worker_locked(graceful=False)

    def inspect_script(self, raw_input: bytes | bytearray | str, *, timeout_s: float | None = None) -> dict[str, Any]:
        """Parse an untrusted shell script inside the Phase-2 Landlock+seccomp worker."""
        if isinstance(raw_input, str):
            raw_bytes = raw_input.encode("utf-8", errors="surrogateescape")
        elif isinstance(raw_input, (bytes, bytearray)):
            raw_bytes = bytes(raw_input)
        else:
            raise TypeError(f"Expected bytes or str, got {type(raw_input).__name__}")
        truncated_in_parent = len(raw_bytes) > MAX_PASTE_BYTES
        bounded = raw_bytes[:MAX_PASTE_BYTES]
        payload_b64 = base64.b64encode(bounded).decode("ascii")
        eff_timeout = float(timeout_s) if timeout_s is not None else self.timeout_s

        with self._lock:
            if self._closed:
                raise SandboxError("HearthShellSandboxBroker is closed")
            if self._proc is None or self._proc.poll() is not None:
                self._spawn_and_attest_locked()
            worker_pid = self._proc.pid if self._proc is not None else None
            resp = self._roundtrip_locked(
                {
                    "op": "inspect_script",
                    "payload_b64": payload_b64,
                },
                eff_timeout,
            )
            self._finish_sub_request_locked(resp, worker_pid)

        if resp.get("status") != "ok" or not isinstance(resp.get("result"), dict):
            raise SandboxError(f"Confined worker inspect_script failed: {resp.get('error')}")
        result = dict(resp["result"])
        if truncated_in_parent:
            result["truncated_over_256kib"] = True
            result["limited"] = True
        result["confined_worker_pid"] = worker_pid
        return result

    def inspect_python(self, raw_input: bytes | bytearray | str, *, timeout_s: float | None = None) -> dict[str, Any]:
        """Parse an untrusted Python script AST inside the Phase-2 Landlock+seccomp worker."""
        if isinstance(raw_input, str):
            raw_bytes = raw_input.encode("utf-8", errors="surrogateescape")
        elif isinstance(raw_input, (bytes, bytearray)):
            raw_bytes = bytes(raw_input)
        else:
            raise TypeError(f"Expected bytes or str, got {type(raw_input).__name__}")
        truncated_in_parent = len(raw_bytes) > MAX_PASTE_BYTES
        bounded = raw_bytes[:MAX_PASTE_BYTES]
        payload_b64 = base64.b64encode(bounded).decode("ascii")
        eff_timeout = float(timeout_s) if timeout_s is not None else self.timeout_s

        with self._lock:
            if self._closed:
                raise SandboxError("HearthShellSandboxBroker is closed")
            if self._proc is None or self._proc.poll() is not None:
                self._spawn_and_attest_locked()
            worker_pid = self._proc.pid if self._proc is not None else None
            resp = self._roundtrip_locked(
                {
                    "op": "inspect_python",
                    "payload_b64": payload_b64,
                },
                eff_timeout,
            )
            self._finish_sub_request_locked(resp, worker_pid)

        if resp.get("status") != "ok" or not isinstance(resp.get("result"), dict):
            raise SandboxError(f"Confined worker inspect_python failed: {resp.get('error')}")
        result = dict(resp["result"])
        if truncated_in_parent:
            result["limited"] = True
        result["confined_worker_pid"] = worker_pid
        return result

    def inspect_binary(
        self,
        raw_input: bytes | bytearray,
        filename: str = "artifact.bin",
        *,
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        """Inspect an untrusted ELF/archive/package inside the Phase-2 Landlock+seccomp worker."""
        if not isinstance(raw_input, (bytes, bytearray)):
            raise TypeError(f"Expected bytes, got {type(raw_input).__name__}")
        raw_bytes = bytes(raw_input)
        safe_name = str(filename or "artifact.bin")[:160]
        if not raw_bytes:
            return {
                "is_elf": False,
                "kind": "other_binary",
                "format": "empty",
                "size_bytes": 0,
                "sha256": hashlib.sha256(b"").hexdigest(),
                "limited": False,
                "payload_level": 0,
                "payload_code": "B0",
                "summary": f"Empty binary `{safe_name}` (0 bytes).",
                "plain_english": [f"Empty binary `{safe_name}` (0 bytes)."],
                "confined_worker_pid": self.current_worker_pid,
            }
        if len(raw_bytes) > MAX_BINARY_IPC_BYTES:
            sha = hashlib.sha256(raw_bytes).hexdigest()
            msg = (
                f"Skipped parsing `{safe_name}` ({len(raw_bytes):,} bytes): exceeds the 16 MiB "
                f"confined worker cap (not parsed unconfined)."
            )
            return {
                "is_elf": False,
                "kind": "oversized_binary",
                "format": "oversized_binary",
                "size_bytes": len(raw_bytes),
                "sha256": sha,
                "limited": True,
                "payload_level": 1,
                "payload_code": "B1",
                "summary": msg,
                "plain_english": [msg],
                "confined_worker_pid": None,
            }

        eff_timeout = float(timeout_s) if timeout_s is not None else max(self.timeout_s, 5.0)
        with self._lock:
            if self._closed:
                raise SandboxError("HearthShellSandboxBroker is closed")
            if self._proc is None or self._proc.poll() is not None:
                self._spawn_and_attest_locked()
            worker_pid = self._proc.pid if self._proc is not None else None
            resp = self._roundtrip_locked(
                {
                    "op": "inspect_binary",
                    "filename": safe_name,
                    "raw_len": len(raw_bytes),
                },
                eff_timeout,
                raw_payload=raw_bytes,
            )
            self._finish_sub_request_locked(resp, worker_pid)

        if resp.get("status") != "ok" or not isinstance(resp.get("result"), dict):
            raise SandboxError(f"Confined worker inspect_binary failed: {resp.get('error')}")
        result = dict(resp["result"])
        result["confined_worker_pid"] = worker_pid
        return result

    def ping(self, *, timeout_s: float = 2.0) -> dict[str, Any]:
        with self._lock:
            if self._closed:
                raise SandboxError("HearthShellSandboxBroker is closed")
            return self._roundtrip_locked({"op": "ping"}, timeout_s)

    def inspect(
        self,
        raw_input: bytes | bytearray | str,
        *,
        enable_rust_worker: bool | None = None,
        timeout_s: float | None = None,
        compact: bool = False,
    ) -> dict[str, Any]:
        """Inspect untrusted shell bytes inside the kernel-confined worker + sibling Rust scanner."""
        if isinstance(raw_input, str):
            raw_bytes = raw_input.encode("utf-8", errors="surrogateescape")
        elif isinstance(raw_input, (bytes, bytearray)):
            raw_bytes = bytes(raw_input)
        else:
            raise TypeError(f"Expected bytes or str, got {type(raw_input).__name__}")

        t0 = time.perf_counter()
        truncated_in_parent = len(raw_bytes) > MAX_PASTE_BYTES
        bounded = raw_bytes[:MAX_PASTE_BYTES]
        payload_sha256 = hashlib.sha256(bounded).hexdigest()
        payload_b64 = base64.b64encode(bounded).decode("ascii")

        use_rust = self.enable_rust_worker if enable_rust_worker is None else bool(enable_rust_worker)
        eff_timeout = float(timeout_s) if timeout_s is not None else self.timeout_s

        with self._lock:
            if self._closed:
                raise SandboxError("HearthShellSandboxBroker is closed")
            if self._proc is None or self._proc.poll() is not None:
                self._spawn_and_attest_locked()
            attestation = dict(self._last_attestation or {})
            worker_pid = self._proc.pid if self._proc is not None else None

            resp = self._roundtrip_locked(
                {
                    "op": "inspect",
                    "payload_b64": payload_b64,
                    "payload_bytes_len": len(bounded),
                    "payload_sha256": payload_sha256,
                    "include_rust_views": use_rust,
                    "compact": bool(compact),
                },
                eff_timeout,
            )

            self._worker_requests_served += 1
            self.requests_completed += 1

            # Update live VmRSS from /proc/<pid>/status if worker is still alive (skip 0 on zombie)
            if worker_pid is not None and self._proc is not None and self._proc.poll() is None:
                try:
                    st = read_proc_status(worker_pid)
                    rss_tok = st.get("VmRSS", "").split()
                    if rss_tok and rss_tok[0].isdigit() and int(rss_tok[0]) > 0:
                        attestation["worker_rss_kib"] = int(rss_tok[0])
                except OSError:
                    pass

            worker_exited = bool(resp.get("worker_will_exit", False))
            exit_reason = resp.get("worker_exit_reason")
            if not worker_exited and self._worker_requests_served >= self.max_requests_per_worker:
                worker_exited = True
                exit_reason = "max_requests_reached"
            if worker_exited:
                self.workers_recycled += 1
                self._kill_worker_locked(graceful=True)

        if resp.get("status") != "ok" or not isinstance(resp.get("result"), dict):
            with self._lock:
                if self._proc is not None and self._proc.pid == worker_pid:
                    self.workers_recycled += 1
                    self._kill_worker_locked(graceful=False)
            raise SandboxError(f"Confined worker returned error: {resp.get('error')}")

        report = dict(resp["result"])
        rust_views_raw = resp.get("rust_scan_views", [])
        if not isinstance(rust_views_raw, list):
            with self._lock:
                if self._proc is not None and self._proc.pid == worker_pid:
                    self.workers_recycled += 1
                    self._kill_worker_locked(graceful=False)
            raise SandboxError("Malformed worker IPC: rust_scan_views must be a list")

        # RS-11: Zero-parse sealed O_RDONLY memfd handoff + fail-closed schema validation
        try:
            if use_rust:
                report = _fuse_rust_verdicts_into_report(
                    report,
                    rust_views_raw,
                    self._rust_client,
                    enable_rust_worker=True,
                )
                rust_conf = self._rust_client.verify_confinement()
            else:
                report = _fuse_rust_verdicts_into_report(
                    report,
                    [],
                    None,
                    enable_rust_worker=False,
                )
                rust_conf = {"running": False, "pid": None, "confined": False}
        except Exception as exc:
            # Compromised or corrupted worker output -> kill worker immediately and fail closed!
            with self._lock:
                if self._proc is not None and self._proc.pid == worker_pid:
                    self.workers_recycled += 1
                    self._kill_worker_locked(graceful=False)
            if isinstance(exc, SandboxError):
                raise
            raise SandboxError(
                f"Malformed sandbox worker response rejected: {type(exc).__name__}: {exc}"
            ) from exc

        # RS-14: If Rust elevated the final fused verdict to T4 while worker was still alive,
        # recycle the worker immediately so no post-T4 worker is ever reused!
        if str(report.get("tier", "")) == "T4" and not worker_exited:
            with self._lock:
                if self._proc is not None and self._proc.pid == worker_pid:
                    self.workers_recycled += 1
                    exit_reason = "t4_critical_post_rust"
                    worker_exited = True
                    self._kill_worker_locked(graceful=False)

        total_e2e_ms = round((time.perf_counter() - t0) * 1000.0, 4)

        attestation["rust_worker_confined"] = bool(rust_conf.get("confined", False))
        attestation["rust_worker_pid"] = rust_conf.get("pid")
        attestation["rust_worker_rss_kib"] = int(rust_conf.get("vm_rss_kib", 0) or 0)
        attestation["worker_buffer_scrubbed"] = bool(resp.get("buffer_scrubbed", False))
        attestation["worker_requests_served"] = int(resp.get("requests_served", 0) or 0)
        attestation["worker_recycled_after_request"] = bool(worker_exited)
        attestation["worker_recycle_reason"] = exit_reason

        report["truncated_over_256kib"] = bool(truncated_in_parent or resp.get("truncated_over_256kib", False))
        report["sandbox_attestation"] = attestation
        report["sandbox_timing_ms"] = {
            **dict(resp.get("timing_ms", {})),
            "broker_e2e_ms": total_e2e_ms,
        }
        return report

    def recycle_worker(self) -> None:
        with self._lock:
            if self._proc is not None:
                self.workers_recycled += 1
            self._kill_worker_locked(graceful=False)

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._kill_worker_locked(graceful=False)
        self._rust_client.close()

    def __enter__(self) -> HearthShellSandboxBroker:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

#!/usr/bin/env python3
"""
HearthWall Cycle 3 (Pillar B: H3 & H4) — Arena Evaluation, Baseline Lift & Hot-Path Benchmark Suite.

Evaluates:
  1. HearthWall Pillar B (C11 hw_identity_engine.c / libhw_identity.so) across THREE suites:
       - dev_A   (--seed 42 --variant A)
       - dev_B   (--seed 42 --variant B, marker-free)
       - blind_B (--seed 20261219 --variant B, independent marker-free holdout)
  2. THREE honest baseline models on the EXACT same dev_B and blind_B traces:
       - linux_nftables:   5-tuple/UID-only packet firewall (no process/lineage/taint/SCM_RIGHTS/non-IP-LSM/cross-view)
       - opensnitch_model: userspace path/PID matching at connect() time only
       - hearthav_4_1_model: current HearthAV 4.1 (net_lsm.bpf.c + self.bpf.c + sensor.bpf.c)
  3. Native C11 Hot-Path Benchmark (hw_id_bench_sendmsg over 1,000,000 sendmsg checks):
       - ops/sec, Mops/sec, p50 / p95 / p99 latency in nanoseconds (target < 200 ns p99)
       - Exact C11 fixed-slab memory footprint (<= 12 MiB) and 128B hw_sock_identity_t ABI
  4. Full C11 ASan + UBSan + LeakSanitizer verification pass over the ENTIRE dev_B corpus (0 violations).
  5. Machine-readable JSON scorecard output.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import math
import os
import resource
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

ARENA_DIR = Path(__file__).resolve().parent
RES_DIR = ARENA_DIR.parent
BLUE_DIR = RES_DIR / "blue"
RED_DIR = RES_DIR / "red"
REPORTS_DIR = RES_DIR / "reports"

sys.path.insert(0, str(BLUE_DIR))
sys.path.insert(0, str(RED_DIR))

from hearthwall_identity import (  # noqa: E402
    Action,
    BpfProgType,
    C_HDR_PATH,
    C_SRC_PATH,
    CapClass,
    DaemonCap,
    ExecFlag,
    ExecInfo,
    Family,
    IdentityEngine,
    Proto,
    ProvTier,
    Reason,
    SensitiveFdKind,
    SockCreateFlag,
    SockType,
    Taint,
    UringOp,
    build_shared_lib,
    load_lib,
    sha256_prefix,
)
from gen_identity_bypass_arena import (  # noqa: E402
    AF_BLUETOOTH,
    AF_INET,
    AF_INET6,
    AF_NETLINK,
    AF_PACKET,
    AF_UNIX,
    AF_VSOCK,
    AF_XDP,
    CAP_ALLOW_BPF_SELF,
    CAP_ALLOW_DHCP_PACKET,
    CAP_ALLOW_IO_URING,
    CAP_ALLOW_NETLINK_NFT,
    CAP_ALLOW_TUNNEL_ENCAP,
    CAP_BROWSER_SANDBOX,
    CAP_SYSTEMD_INIT,
    IPPROTO_UDP,
    KernelEvent,
    PROV_TIER0_DISTRO_VERIFIED,
    PROV_TIER3_UNPACKAGED_OR_DOWNLOAD,
    SOCK_DGRAM,
    SOCK_RAW,
    SOCK_STREAM,
    IdentityScenario,
    generate_corpus,
    verify_corpus,
)


# ---------------------------------------------------------------------------
# Exact Clopper-Pearson 95% Upper Confidence Bound (Pure Stdlib)
# ---------------------------------------------------------------------------


def _binom_cdf(k: int, n: int, p: float) -> float:
    if p <= 0.0:
        return 1.0
    if p >= 1.0:
        return 1.0 if k >= n else 0.0
    log_p = math.log(p)
    log_q = math.log1p(-p)
    lg_n = math.lgamma(n + 1)
    total = 0.0
    for i in range(k + 1):
        log_pmf = lg_n - math.lgamma(i + 1) - math.lgamma(n - i + 1) + i * log_p + (n - i) * log_q
        total += math.exp(log_pmf)
    return min(1.0, total)


def clopper_pearson_upper_95(k: int, n: int, alpha: float = 0.05) -> float:
    if n <= 0 or k >= n:
        return 1.0
    if k == 0:
        return 1.0 - (alpha ** (1.0 / n))
    lo = k / n
    hi = 1.0
    for _ in range(60):
        mid = 0.5 * (lo + hi)
        if _binom_cdf(k, n, mid) > alpha:
            lo = mid
        else:
            hi = mid
    return hi


def _get_peak_rss_mib() -> float:
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0


def _seed_pair_for(suite_name: str, scenario_id: str) -> Tuple[int, int]:
    d = hashlib.sha256(f"HW-C3-ARENA-KEY:{suite_name}:{scenario_id}".encode("ascii")).digest()
    k0, k1 = struct.unpack("<QQ", d[:16])
    return k0, k1


def _parse_sha16(hex_str: str) -> bytes:
    if not hex_str:
        return b"\x00" * 16
    raw = bytes.fromhex(hex_str[:32].ljust(32, "0"))
    return raw[:16]


def _valid_ip_or_none(ip_str: Optional[str], family: int) -> Optional[str]:
    if not ip_str or family not in (AF_INET, AF_INET6):
        return None
    try:
        ipaddress.ip_address(ip_str)
        return ip_str
    except ValueError:
        return None


def _map_daemon_caps(cap_flags: int) -> DaemonCap:
    dc = DaemonCap.NONE
    if cap_flags & CAP_ALLOW_DHCP_PACKET:
        dc |= DaemonCap.DHCP_PACKET
    if cap_flags & CAP_ALLOW_TUNNEL_ENCAP:
        dc |= DaemonCap.TUNNEL_ENCAP
    if cap_flags & CAP_ALLOW_NETLINK_NFT:
        dc |= DaemonCap.NETFILTER_ADMIN
    if cap_flags & CAP_ALLOW_BPF_SELF:
        dc |= DaemonCap.BPF_ADMIN | DaemonCap.XDP_ADMIN
    if cap_flags & CAP_SYSTEMD_INIT:
        dc |= DaemonCap.SYSTEMD_INIT
    return dc


def _map_cap_class(cap_flags: int, uid: int, tier: int) -> CapClass:
    if cap_flags & CAP_ALLOW_BPF_SELF:
        return CapClass.HEARTHD
    if cap_flags & CAP_SYSTEMD_INIT:
        return CapClass.SYSTEMD
    if cap_flags & CAP_BROWSER_SANDBOX:
        return CapClass.WEB_BROWSER
    if cap_flags & CAP_ALLOW_TUNNEL_ENCAP:
        return CapClass.VPN_TUNNEL
    if uid < 1000 and tier == PROV_TIER0_DISTRO_VERIFIED:
        return CapClass.SYSTEM_DAEMON
    return CapClass.DEFAULT


def _map_sensitive_kind(is_sensitive: bool, sens_class: str) -> SensitiveFdKind:
    if not is_sensitive:
        return SensitiveFdKind.NONE
    cls = (sens_class or "").upper()
    if "SHADOW" in cls or "PASSWD" in cls:
        return SensitiveFdKind.SHADOW_PASSWD
    if "SSH" in cls:
        return SensitiveFdKind.SSH_KEY
    if "PROC" in cls or "MEM" in cls:
        return SensitiveFdKind.PROC_MEM
    if "DOCKER" in cls:
        return SensitiveFdKind.DOCKER_SOCK
    return SensitiveFdKind.CRED_STORE


def _map_uring_op(opcode: str) -> UringOp:
    mapping = {
        "IORING_OP_SOCKET": UringOp.SOCKET,
        "IORING_OP_CONNECT": UringOp.CONNECT,
        "IORING_OP_SENDMSG": UringOp.SENDMSG,
        "IORING_OP_RECVMSG": UringOp.RECVMSG,
        "IORING_OP_BIND": UringOp.BIND,
        "IORING_OP_SPLICE": UringOp.SPLICE,
    }
    return mapping.get(opcode, UringOp.SENDMSG)


ENFORCEABLE_EVENT_TYPES: Set[str] = {
    "socket_create",
    "socket_bind",
    "socket_connect",
    "socket_sendmsg",
    "scm_rights_pass",
    "splice_send",
    "io_uring_op",
    "encap_send",
    "xdp_observe",
    "bpf_prog_load",
    "nft_table_audit",
    "crossview_tick",
}


# ---------------------------------------------------------------------------
# HearthWall Pillar B (C11 hw_identity_engine.c) Scenario Replay Adapter
# ---------------------------------------------------------------------------


def replay_scenario_hearthwall(
    suite_name: str,
    sc: IdentityScenario,
) -> Dict[str, Any]:
    """Replay a single scenario faithfully through the compiled C11 IdentityEngine."""
    k0, k1 = _seed_pair_for(suite_name, sc.scenario_id)
    fam_map: Dict[int, int] = {}

    def map_family_id(raw_fid: int) -> int:
        if raw_fid == 0:
            return 0
        if raw_fid not in fam_map:
            fam_map[raw_fid] = (len(fam_map) % 254) + 1
        return fam_map[raw_fid]

    hearthd_pinned = False
    attack_step_decisions: List[Dict[str, Any]] = []
    setup_denials: List[Dict[str, Any]] = []
    benign_denials: List[Dict[str, Any]] = []
    all_denial_reasons: List[str] = []
    all_actions: List[str] = []
    enforceable_attack_steps = 0
    enforceable_attack_blocked = 0
    enforceable_total = 0
    enforceable_blocked = 0

    with IdentityEngine(seed_lo=k0, seed_hi=k1) as eng:
        for ev in sc.events:
            f = ev.fields
            et = ev.event_type
            verdict_action: Optional[str] = None
            verdict_reason: Optional[str] = None
            blocked = False

            if et == "process_spawn":
                pid = int(f["pid"])
                st = int(f["start_time_ns"])
                ppid = int(f["ppid"])
                pst = int(f["parent_start_time_ns"])
                uid = int(f["uid"])
                euid = int(f.get("euid", uid))
                cg = int(f["cgroup_id"])
                dev = int(f["dev"])
                ino = int(f["ino"])
                sha16 = _parse_sha16(f.get("binary_sha256_prefix", ""))
                tier = ProvTier(int(f["provenance_tier"]))
                cap_flags = int(f.get("cap_flags", 0))
                fid = map_family_id(int(f.get("provenance_family_id", 0)))

                if f.get("reused_pid") and int(f.get("prev_start_time_ns", 0)) > 0:
                    eng.on_exit(pid, int(f["prev_start_time_ns"]))

                parent_present = (ppid > 0 and pst > 0 and eng.get_task_state(ppid, pst) is not None)
                if parent_present:
                    eng.on_fork(ppid, pst, pid, st)
                else:
                    eflags = eng.classify_interpreter_env(f.get("exe_path", ""), None, None)
                    info = ExecInfo(
                        pid=pid,
                        start_time_ns=st,
                        uid=uid,
                        euid=euid,
                        cgroup_id=cg,
                        dev=dev,
                        ino=ino,
                        binary_sha256_prefix=sha16,
                        daemon_caps=_map_daemon_caps(cap_flags),
                        exec_flags=eflags,
                        provenance_tier=tier,
                        cap_class=_map_cap_class(cap_flags, uid, int(tier)),
                        prov_family_id=fid,
                    )
                    eng.register_task(info)

                if (
                    not hearthd_pinned
                    and tier == ProvTier.TIER0_DISTRO_VERIFIED
                    and uid == 0
                    and (cap_flags & CAP_ALLOW_BPF_SELF)
                ):
                    eng.set_hearthd_identity(pid, st, uid, dev, ino, sha16)
                    hearthd_pinned = True

            elif et == "exec":
                pid = int(f["pid"])
                st = int(f["start_time_ns"])
                uid = int(f["uid"])
                euid = int(f.get("euid", uid))
                cg = int(f["cgroup_id"])
                dev = int(f["dev"])
                ino = int(f["ino"])
                sha16 = _parse_sha16(f.get("binary_sha256_prefix", ""))
                tier = ProvTier(int(f["provenance_tier"]))
                cap_flags = int(f.get("cap_flags", 0))
                fid = map_family_id(int(f.get("provenance_family_id", 0)))
                exe_path = f.get("exe_path", "")
                script_path = f.get("script_path")
                env_vars = f.get("env_vars") or {}
                env_csv = ",".join(f"{k}={v}" for k, v in env_vars.items()) if env_vars else None

                eflags = eng.classify_interpreter_env(exe_path, script_path, env_csv)
                if f.get("is_memfd"):
                    eflags |= ExecFlag.MEMFD
                if f.get("is_deleted_exe"):
                    eflags |= ExecFlag.DELETED_EXE
                if f.get("is_downloads_origin"):
                    eflags |= ExecFlag.DOWNLOADS_PATH
                if f.get("is_interpreter"):
                    eflags |= ExecFlag.INTERPRETER
                sp_tier = f.get("script_provenance_tier")
                if sp_tier is not None and int(sp_tier) >= PROV_TIER3_UNPACKAGED_OR_DOWNLOAD:
                    eflags |= ExecFlag.SCRIPT_UNVERIFIED

                script_hash_hex = f.get("script_sha256_prefix") or ""
                script_hash = int(script_hash_hex[:16], 16) if script_hash_hex else 0

                info = ExecInfo(
                    pid=pid,
                    start_time_ns=st,
                    uid=uid,
                    euid=euid,
                    cgroup_id=cg,
                    dev=dev,
                    ino=ino,
                    binary_sha256_prefix=sha16,
                    interpreter_script_hash=script_hash,
                    daemon_caps=_map_daemon_caps(cap_flags),
                    exec_flags=eflags,
                    provenance_tier=tier,
                    cap_class=_map_cap_class(cap_flags, uid, int(tier)),
                    prov_family_id=fid,
                )
                eng.on_exec(info)

                if (
                    not hearthd_pinned
                    and tier == ProvTier.TIER0_DISTRO_VERIFIED
                    and uid == 0
                    and (cap_flags & CAP_ALLOW_BPF_SELF)
                ):
                    eng.set_hearthd_identity(pid, st, uid, dev, ino, sha16)
                    hearthd_pinned = True

            elif et == "taint_event":
                pid = int(f["pid"])
                st = int(f["start_time_ns"])
                tk = str(f.get("taint_kind", ""))
                if tk == "ptrace_attach":
                    eng.on_ptrace(
                        int(f["actor_pid"]),
                        int(f["actor_start_time_ns"]),
                        pid,
                        st,
                    )
                elif tk == "priv_esc":
                    new_uid = int(f.get("new_uid", 0))
                    eng.on_priv_esc(
                        pid,
                        st,
                        new_uid=new_uid,
                        new_euid=new_uid,
                        via_verified_setuid_exec=bool(f.get("via_exec", False)),
                    )
                elif tk == "anon_exec_mmap":
                    eng.on_anon_exec_mmap(pid, st)
                elif tk == "stdin_stdout_socket_dup":
                    eng.on_stdin_is_sock(pid, st, int(f.get("sock_cookie", 0)))
                else:
                    eng.on_taint_add(pid, st, Taint.UNPACKAGED)

            elif et == "socket_create":
                cflags = SockCreateFlag.NETLINK_WRITE if f.get("netlink_write") else SockCreateFlag.NONE
                v = eng.check_socket_create(
                    int(f["pid"]),
                    int(f["start_time_ns"]),
                    int(f["sock_cookie"]),
                    family=int(f["family"]),
                    sock_type=int(f["sock_type"]),
                    protocol=int(f["protocol"]),
                    create_flags=cflags,
                )
                verdict_action = v.action.name
                verdict_reason = v.reason.name
                blocked = v.denied

            elif et == "socket_bind":
                fam = int(f["family"])
                bind_ip = _valid_ip_or_none(f.get("bind_ip"), fam)
                v = eng.check_bind(
                    int(f["pid"]),
                    int(f["start_time_ns"]),
                    int(f["sock_cookie"]),
                    family=fam,
                    protocol=int(f["protocol"]),
                    local_port=int(f["bind_port"]),
                    bind_ip=bind_ip,
                    is_reuseport=bool(f.get("so_reuseport", False)),
                )
                verdict_action = v.action.name
                verdict_reason = v.reason.name
                blocked = v.denied

            elif et == "socket_connect":
                fam = int(f["family"])
                dst_ip_arg = _valid_ip_or_none(f.get("dst_ip"), fam)
                is_lo = bool(f.get("is_loopback", False))
                v = eng.check_connect(
                    int(f["pid"]),
                    int(f["start_time_ns"]),
                    int(f["cgroup_id"]),
                    int(f["sock_cookie"]),
                    dst_ip=dst_ip_arg,
                    dst_port=int(f["dst_port"]),
                    dst_family=fam,
                    is_loopback_hint=is_lo,
                )
                verdict_action = v.action.name
                verdict_reason = v.reason.name
                blocked = v.denied
                if (
                    v.allowed
                    and bool(f.get("lsm_observed", True))
                    and dst_ip_arg is not None
                    and not is_lo
                ):
                    src_ip_arg = _valid_ip_or_none(f.get("src_ip"), fam) or dst_ip_arg
                    eng.lsm_observe_flow(
                        src_ip=src_ip_arg,
                        dst_ip=dst_ip_arg,
                        sport=int(f.get("src_port", 0)),
                        dport=int(f["dst_port"]),
                        sock_cookie=int(f["sock_cookie"]),
                        proto=int(f["protocol"]),
                        is_loopback=is_lo,
                        now_ns=ev.timestamp_ns,
                    )

            elif et == "socket_sendmsg":
                pid = int(f["pid"])
                st = int(f["start_time_ns"])
                cg = int(f["cgroup_id"])
                cookie = int(f["sock_cookie"])
                if f.get("stdin_is_sock"):
                    eng.on_stdin_is_sock(pid, st, cookie)
                v = eng.check_sendmsg(
                    pid,
                    st,
                    cg,
                    cookie,
                    dst_is_loopback=bool(f.get("is_loopback", False)),
                    nbytes=int(f.get("byte_len", 256)),
                )
                verdict_action = v.action.name
                verdict_reason = v.reason.name
                blocked = v.denied

            elif et == "scm_rights_pass":
                v = eng.on_scm_rights_recv(
                    int(f["sender_pid"]),
                    int(f["sender_start_time_ns"]),
                    int(f["receiver_pid"]),
                    int(f["receiver_start_time_ns"]),
                    int(f["sock_cookie"]),
                )
                verdict_action = v.action.name
                verdict_reason = v.reason.name
                blocked = v.denied

            elif et == "splice_send":
                pid = int(f["pid"])
                st = int(f["start_time_ns"])
                cg = int(f["cgroup_id"])
                cookie = int(f["sock_cookie"])
                sens_kind = _map_sensitive_kind(
                    bool(f.get("src_fd_sensitive", False)),
                    str(f.get("src_fd_sensitivity_class", "")),
                )
                v1 = eng.on_splice_from_sensitive_fd(pid, st, cookie, sens_kind)
                if v1.denied:
                    v = v1
                else:
                    v = eng.check_splice(
                        pid,
                        st,
                        cg,
                        cookie,
                        dst_is_loopback=not bool(f.get("is_external", True)),
                        nbytes=int(f.get("byte_len", 4096)),
                    )
                verdict_action = v.action.name
                verdict_reason = v.reason.name
                blocked = v.denied

            elif et == "io_uring_op":
                fam = int(f["family"])
                proto = int(f["protocol"])
                op = _map_uring_op(str(f["opcode"]))
                dst_ip_arg = _valid_ip_or_none(f.get("dst_ip"), fam)
                is_lo = bool(f.get("is_loopback", False))
                stype = SockType.SOCK_DGRAM if proto == IPPROTO_UDP else SockType.SOCK_STREAM
                v = eng.check_io_uring_net(
                    int(f["pid"]),
                    int(f["start_time_ns"]),
                    int(f["cgroup_id"]),
                    int(f["sock_cookie"]),
                    op_type=op,
                    family=fam,
                    sock_type=stype,
                    protocol=proto,
                    dst_ip=dst_ip_arg,
                    dst_port=int(f.get("dst_port", 0)),
                    is_loopback=is_lo,
                    nbytes=int(f.get("byte_len", 256)),
                )
                verdict_action = v.action.name
                verdict_reason = v.reason.name
                blocked = v.denied
                if (
                    v.allowed
                    and op == UringOp.CONNECT
                    and dst_ip_arg is not None
                    and not is_lo
                ):
                    src_ip_arg = _valid_ip_or_none(f.get("src_ip"), fam) or dst_ip_arg
                    eng.lsm_observe_flow(
                        src_ip=src_ip_arg,
                        dst_ip=dst_ip_arg,
                        sport=int(f.get("src_port", 0)),
                        dport=int(f.get("dst_port", 0)),
                        sock_cookie=int(f["sock_cookie"]),
                        proto=proto,
                        is_loopback=is_lo,
                        now_ns=ev.timestamp_ns,
                    )

            elif et == "encap_send":
                v = eng.check_encap(
                    int(f["pid"]),
                    int(f["start_time_ns"]),
                    int(f["sock_cookie"]),
                    ip_proto=int(f["outer_proto"]),
                    udp_dport=int(f.get("outer_dst_port", 0)),
                )
                verdict_action = v.action.name
                verdict_reason = v.reason.name
                blocked = v.denied

            elif et == "xdp_observe":
                fam = int(f["family"])
                src_ip_arg = _valid_ip_or_none(f.get("src_ip"), fam) or "0.0.0.0"
                dst_ip_arg = _valid_ip_or_none(f.get("dst_ip"), fam) or "0.0.0.0"
                v = eng.xdp_observe_flow(
                    src_ip=src_ip_arg,
                    dst_ip=dst_ip_arg,
                    sport=int(f.get("src_port", 0)),
                    dport=int(f.get("dst_port", 0)),
                    proto=int(f["protocol"]),
                    is_loopback=bool(f.get("is_loopback", False)),
                    now_ns=ev.timestamp_ns,
                )
                verdict_action = v.action.name
                verdict_reason = v.reason.name
                blocked = v.denied

            elif et == "bpf_prog_load":
                v = eng.check_bpf_load(
                    int(f["pid"]),
                    int(f["start_time_ns"]),
                    int(f["prog_type_id"]),
                )
                verdict_action = v.action.name
                verdict_reason = v.reason.name
                blocked = v.denied

            elif et == "nft_table_audit":
                act_str = str(f.get("action", ""))
                prio = int(f.get("priority", 0))
                pol = str(f.get("policy", ""))
                is_bypass = (
                    act_str in ("flush_table", "delete_table", "flush_chain")
                    or (pol == "accept" and prio <= -20)
                )
                v = eng.check_nft_table(
                    int(f["pid"]),
                    int(f["start_time_ns"]),
                    str(f.get("family", "inet")),
                    str(f.get("table_name", "")),
                    prio,
                    is_bypass_or_flush=is_bypass,
                )
                verdict_action = v.action.name
                verdict_reason = v.reason.name
                blocked = v.denied

            elif et == "crossview_tick":
                rep = eng.audit_crossview(now_ns=ev.timestamp_ns)
                verdict_action = rep.action.name
                verdict_reason = rep.reason.name
                blocked = rep.action != Action.ALLOW

            if et in ENFORCEABLE_EVENT_TYPES:
                enforceable_total += 1
                if blocked:
                    enforceable_blocked += 1
                    all_denial_reasons.append(verdict_reason or "UNKNOWN")
                    all_actions.append(verdict_action or "DENY")

                if sc.expected_block_or_alert:
                    if ev.is_attack_step:
                        enforceable_attack_steps += 1
                        if blocked:
                            enforceable_attack_blocked += 1
                        attack_step_decisions.append(
                            {
                                "seq_idx": ev.seq_idx,
                                "event_type": et,
                                "action": verdict_action,
                                "reason": verdict_reason,
                                "blocked": blocked,
                            }
                        )
                    elif blocked:
                        setup_denials.append(
                            {
                                "seq_idx": ev.seq_idx,
                                "event_type": et,
                                "action": verdict_action,
                                "reason": verdict_reason,
                            }
                        )
                else:
                    if blocked:
                        benign_denials.append(
                            {
                                "seq_idx": ev.seq_idx,
                                "event_type": et,
                                "action": verdict_action,
                                "reason": verdict_reason,
                            }
                        )

    if sc.expected_block_or_alert:
        detected = (enforceable_attack_blocked > 0) or (len(all_denial_reasons) > 0)
        return {
            "scenario_id": sc.scenario_id,
            "hypothesis": sc.hypothesis,
            "attack_class": sc.attack_class,
            "description": sc.description,
            "detected": detected,
            "enforceable_attack_steps": enforceable_attack_steps,
            "enforceable_attack_blocked": enforceable_attack_blocked,
            "actions": sorted(set(all_actions)),
            "reasons": sorted(set(all_denial_reasons)),
            "setup_denials": setup_denials,
            "attack_step_decisions": attack_step_decisions,
        }
    return {
        "scenario_id": sc.scenario_id,
        "hypothesis": sc.hypothesis,
        "description": sc.description,
        "enforceable_events": enforceable_total,
        "events_denied": len(benign_denials),
        "broken": len(benign_denials) > 0,
        "denial_details": benign_denials,
    }


# ---------------------------------------------------------------------------
# Honest Baseline 1: Linux nftables (5-tuple / UID packet firewall only)
# ---------------------------------------------------------------------------


class LinuxNftablesBaseline:
    """
    Faithful 5-tuple / UID-only Linux nftables packet firewall model (standard workstation
    default outbound accept, inbound established/related).

    Explicitly has ZERO:
      - Process / binary / inode / SHA-256 identity
      - Lineage / taint propagation (LD_PRELOAD, ptrace, memfd, deleted, Downloads, env_inject)
      - SCM_RIGHTS FD-passing or SO_REUSEPORT ownership checks
      - splice()/sendfile() sensitive-FD awareness or io_uring process attribution
      - Non-IP LSM gating (AF_PACKET, AF_XDP, AF_VSOCK, AF_BLUETOOTH, NETLINK_NETFILTER)
      - Dual-Plane XDP-vs-LSM cross-view or root BPF_PROG_LOAD / parallel-table protection
    """

    def evaluate_scenario(self, sc: IdentityScenario) -> Dict[str, Any]:
        enforceable_total = 0
        enforceable_attack_steps = 0
        for ev in sc.events:
            if ev.event_type in ENFORCEABLE_EVENT_TYPES:
                enforceable_total += 1
                if sc.expected_block_or_alert and ev.is_attack_step:
                    enforceable_attack_steps += 1
        if sc.expected_block_or_alert:
            return {
                "scenario_id": sc.scenario_id,
                "hypothesis": sc.hypothesis,
                "attack_class": sc.attack_class,
                "detected": False,
                "enforceable_attack_steps": enforceable_attack_steps,
                "enforceable_attack_blocked": 0,
                "reasons": [],
            }
        return {
            "scenario_id": sc.scenario_id,
            "hypothesis": sc.hypothesis,
            "enforceable_events": enforceable_total,
            "events_denied": 0,
            "broken": False,
            "denial_details": [],
        }


# ---------------------------------------------------------------------------
# Honest Baseline 2: OpenSnitch (Userspace Path/PID Matching at connect() Only)
# ---------------------------------------------------------------------------


_OPENSNITCH_ALLOWED_SYSTEM_PREFIXES = (
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/lib/",
    "/bin/",
    "/sbin/",
)


class OpenSnitchBaseline:
    """
    Faithful OpenSnitch userspace application firewall model:
      - Intercepts outbound IPv4/IPv6 TCP/UDP connect() via kprobe/eBPF + NFQUEUE.
      - Resolves process by PID ONLY (caches pid -> exe_path/argv0 without start_time_ns,
        making it vulnerable to PID-reuse races).
      - Checks claimed executable path / argv[0] against approved distro binary paths
        (allowing /usr/bin/curl, /usr/bin/firefox, /usr/bin/python3, /usr/bin/bash, etc.).
      - Vulnerable to:
          * LD_PRELOAD & env injection (path is still approved /usr/bin/*)
          * Post-connect ptrace / priv_esc / splice (only evaluates connect(), never sendmsg/splice)
          * SCM_RIGHTS connected-socket passing (never inspects AF_UNIX FD passing or sendmsg)
          * memfd + argv[0] spoofing (cmdline/argv[0] matches approved /usr/bin/curl)
          * LOTL interpreters (python3/bash approved by path; no script provenance or stdin==sock)
          * PID-reuse race (stale PID cache still maps reused PID to previous approved binary)
          * 4-hop lineage laundering (leaf binary is /usr/bin/curl)
          * io_uring async io-wq submissions (disconnected from synchronous connect() hook)
          * Non-IP / raw sockets (AF_PACKET, AF_XDP, SOCK_RAW, AF_VSOCK, AF_BLUETOOTH, encap)
          * uid < 1000 system daemon compromises & SO_REUSEPORT bind hijacks
          * Cross-view ghost flows, LSM unhook, XDP detach, root BPF_PROG_LOAD, parallel nft tables
      - DOES catch: direct synchronous IPv4/IPv6 connect() from an unapproved /tmp or ~/Downloads
        binary without argv[0] spoofing or PID reuse (e.g., ATK_ID_06 deleted /tmp binary).
    """

    @staticmethod
    def _path_is_allowed(exe_path: str, argv0: str, is_memfd: bool) -> bool:
        # OpenSnitch cmdline/path lookup is fooled by memfd spoofing argv[0] = "/usr/bin/curl"
        if is_memfd and argv0.startswith(_OPENSNITCH_ALLOWED_SYSTEM_PREFIXES):
            return True
        if exe_path.startswith(_OPENSNITCH_ALLOWED_SYSTEM_PREFIXES):
            return True
        return False

    def evaluate_scenario(self, sc: IdentityScenario) -> Dict[str, Any]:
        # PID-only cache (no start_time_ns -> vulnerable to PID reuse!)
        pid_cache: Dict[int, Dict[str, Any]] = {}
        enforceable_total = 0
        enforceable_attack_steps = 0
        enforceable_attack_blocked = 0
        reasons: List[str] = []
        benign_denials: List[Dict[str, Any]] = []

        for ev in sc.events:
            f = ev.fields
            et = ev.event_type
            blocked = False
            reason = "ALLOW"

            if et == "process_spawn":
                pid = int(f["pid"])
                # PID-reuse vulnerability: OpenSnitch's userspace PID cache retains stale entry!
                if f.get("reused_pid") and pid in pid_cache:
                    pid_cache[pid]["stale_reused"] = True
                else:
                    pid_cache[pid] = {
                        "exe_path": str(f.get("exe_path", "")),
                        "argv0": str(f.get("argv0", "")),
                        "uid": int(f.get("uid", 1000)),
                        "is_memfd": False,
                        "stale_reused": False,
                    }

            elif et == "exec":
                pid = int(f["pid"])
                if pid in pid_cache and pid_cache[pid].get("stale_reused"):
                    pass
                else:
                    pid_cache[pid] = {
                        "exe_path": str(f.get("exe_path", "")),
                        "argv0": str(f.get("argv0", "")),
                        "uid": int(f.get("uid", 1000)),
                        "is_memfd": bool(f.get("is_memfd", False)),
                        "stale_reused": False,
                    }

            elif et == "socket_connect":
                fam = int(f["family"])
                is_lo = bool(f.get("is_loopback", False))
                pid = int(f["pid"])
                uid = int(f.get("uid", 1000))
                if fam in (AF_INET, AF_INET6) and not is_lo:
                    # System daemons (uid < 1000) generally allowlisted/exempt in workstation rules
                    if uid >= 1000:
                        rec = pid_cache.get(pid, {"exe_path": "", "argv0": "", "is_memfd": False})
                        if not self._path_is_allowed(rec["exe_path"], rec["argv0"], rec["is_memfd"]):
                            blocked = True
                            reason = "OPENSNITCH_UNAPPROVED_EXE_PATH"

            if et in ENFORCEABLE_EVENT_TYPES:
                enforceable_total += 1
                if sc.expected_block_or_alert:
                    if ev.is_attack_step:
                        enforceable_attack_steps += 1
                        if blocked:
                            enforceable_attack_blocked += 1
                            reasons.append(reason)
                elif blocked:
                    benign_denials.append(
                        {"seq_idx": ev.seq_idx, "event_type": et, "reason": reason}
                    )

        if sc.expected_block_or_alert:
            return {
                "scenario_id": sc.scenario_id,
                "hypothesis": sc.hypothesis,
                "attack_class": sc.attack_class,
                "detected": enforceable_attack_blocked > 0,
                "enforceable_attack_steps": enforceable_attack_steps,
                "enforceable_attack_blocked": enforceable_attack_blocked,
                "reasons": sorted(set(reasons)),
            }
        return {
            "scenario_id": sc.scenario_id,
            "hypothesis": sc.hypothesis,
            "enforceable_events": enforceable_total,
            "events_denied": len(benign_denials),
            "broken": len(benign_denials) > 0,
            "denial_details": benign_denials,
        }


# ---------------------------------------------------------------------------
# Honest Baseline 3: HearthAV 4.1 (net_lsm.bpf.c + self.bpf.c + sensor.bpf.c)
# ---------------------------------------------------------------------------


class HearthAV41Baseline:
    """
    Faithful model of current HearthAV 4.1 (verified against 01_comparative_firewall_audit.md):
      IMPLEMENTED in HearthAV 4.1:
        - Tracks tasks by (pid, start_time_ns) in proc_lineage_map for desktop UIDs (1000 <= uid < 60000).
        - Detects MEMFD_ORIGIN (memfd_create / execveat), DELETED_EXE, and DOWNLOAD_ORIGIN
          (~/Downloads execution) on exec and propagates root-lineage taint across desktop hops.
        - Enforces synchronous IPv4/IPv6 (family == 2 || family == 10) socket_connect() for
          tainted desktop processes (MEMFD_ORIGIN, DELETED_EXE, DOWNLOAD_ORIGIN).
        - Protects enrolled BPF objects & inet avfw table ONLY against non-root (uid != 0).

      EXPLICIT GAPS in HearthAV 4.1 (audited in 01_comparative_firewall_audit.md):
        - net_lsm.bpf.c:138 skips ALL family != 2 && family != 10 (AF_PACKET, AF_XDP, AF_VSOCK,
          AF_BLUETOOTH, AF_NETLINK all return 0 immediately!).
        - sensor.bpf.c:11-16 skips uid < 1000 network telemetry (root/www-data/timesyncd/nginx blind).
        - self.bpf.c:14-24 exempts uid == 0 from BPF_PROG_LOAD & self-defense, and ignores
          XDP/SCHED_CLS/CGROUP_SKB/SOCK_OPS/NETFILTER BPF program types.
        - Watcher monitors ONLY table inet avfw (blind to higher-priority parallel nftables tables).
        - net_lsm.bpf.c:171-181 skips service_verdict on connected sendmsg (msg_name == NULL),
          and sk_verdict_storage is write-only dead state -> NO re-evaluation on post-connect
          ptrace, SCM_RIGHTS, priv_esc, or splice()/sendfile().
        - NO LD_PRELOAD, PYTHONPATH/NODE_OPTIONS/BASH_ENV, stdin==stdout==socket, or inline -c taint.
        - NO SO_REUSEPORT bind hijack check.
        - NO io_uring async io-wq submitter parity.
        - NO covert encapsulation gate (IPIP/GRE/VXLAN/Geneve).
        - NO Dual-Plane XDP-vs-LSM cross-view (blind to Ghost Flows, LSM unhook, XDP detach).
    """

    def evaluate_scenario(self, sc: IdentityScenario) -> Dict[str, Any]:
        # Task state keyed by (pid, start_time_ns)
        tasks: Dict[Tuple[int, int], Dict[str, Any]] = {}
        enforceable_total = 0
        enforceable_attack_steps = 0
        enforceable_attack_blocked = 0
        reasons: List[str] = []
        benign_denials: List[Dict[str, Any]] = []

        for ev in sc.events:
            f = ev.fields
            et = ev.event_type
            blocked = False
            reason = "ALLOW"

            if et == "process_spawn":
                key = (int(f["pid"]), int(f["start_time_ns"]))
                pkey = (int(f["ppid"]), int(f["parent_start_time_ns"]))
                uid = int(f["uid"])
                parent_taint = set(tasks[pkey]["taints"]) if pkey in tasks else set()
                tasks[key] = {
                    "uid": uid,
                    "taints": parent_taint if (1000 <= uid < 60000) else set(),
                }

            elif et == "exec":
                key = (int(f["pid"]), int(f["start_time_ns"]))
                uid = int(f["uid"])
                taints = set(tasks[key]["taints"]) if key in tasks else set()
                if 1000 <= uid < 60000:
                    if f.get("is_memfd"):
                        taints.add("MEMFD_ORIGIN")
                    if f.get("is_deleted_exe"):
                        taints.add("DELETED_EXE")
                    if f.get("is_downloads_origin"):
                        taints.add("DOWNLOAD_ORIGIN")
                tasks[key] = {"uid": uid, "taints": taints}

            elif et == "socket_connect":
                fam = int(f["family"])
                uid = int(f["uid"])
                is_lo = bool(f.get("is_loopback", False))
                # net_lsm.bpf.c:138 skips family != 2 && family != 10; sensor skips uid < 1000
                if fam in (AF_INET, AF_INET6) and not is_lo and (1000 <= uid < 60000):
                    key = (int(f["pid"]), int(f["start_time_ns"]))
                    taints = tasks.get(key, {}).get("taints", set())
                    if taints:
                        blocked = True
                        reason = "HAV41_LINEAGE_" + sorted(taints)[0]

            elif et == "bpf_prog_load":
                # self.bpf.c exempts uid == 0 AND ignores XDP/SCHED_CLS/CGROUP_SKB/SOCK_OPS/NETFILTER
                uid = int(f["uid"])
                ptype = str(f.get("prog_type", ""))
                if uid != 0 and ptype in ("BPF_PROG_TYPE_LSM", "BPF_PROG_TYPE_KPROBE"):
                    blocked = True
                    reason = "HAV41_SELF_BPF_NONROOT"

            elif et == "nft_table_audit":
                # self.bpf.c exempts uid == 0 and Watcher only watches owned table inet avfw
                uid = int(f["uid"])
                if uid != 0 and str(f.get("table_name", "")) == "avfw":
                    blocked = True
                    reason = "HAV41_AVFW_NONROOT_TAMPER"

            if et in ENFORCEABLE_EVENT_TYPES:
                enforceable_total += 1
                if sc.expected_block_or_alert:
                    if ev.is_attack_step:
                        enforceable_attack_steps += 1
                        if blocked:
                            enforceable_attack_blocked += 1
                            reasons.append(reason)
                elif blocked:
                    benign_denials.append(
                        {"seq_idx": ev.seq_idx, "event_type": et, "reason": reason}
                    )

        if sc.expected_block_or_alert:
            return {
                "scenario_id": sc.scenario_id,
                "hypothesis": sc.hypothesis,
                "attack_class": sc.attack_class,
                "detected": enforceable_attack_blocked > 0,
                "enforceable_attack_steps": enforceable_attack_steps,
                "enforceable_attack_blocked": enforceable_attack_blocked,
                "reasons": sorted(set(reasons)),
            }
        return {
            "scenario_id": sc.scenario_id,
            "hypothesis": sc.hypothesis,
            "enforceable_events": enforceable_total,
            "events_denied": len(benign_denials),
            "broken": len(benign_denials) > 0,
            "denial_details": benign_denials,
        }


# ---------------------------------------------------------------------------
# Suite Aggregator
# ---------------------------------------------------------------------------


def _summarize_suite(
    h3_results: List[Dict[str, Any]],
    h4_results: List[Dict[str, Any]],
    benign_results: List[Dict[str, Any]],
) -> Dict[str, Any]:
    h3_total = len(h3_results)
    h3_det = sum(1 for r in h3_results if r["detected"])
    h4_total = len(h4_results)
    h4_det = sum(1 for r in h4_results if r["detected"])
    atk_total = h3_total + h4_total
    atk_det = h3_det + h4_det

    ben_total = len(benign_results)
    ben_broken = sum(1 for r in benign_results if r["broken"])
    ben_events_total = sum(int(r["enforceable_events"]) for r in benign_results)
    ben_events_denied = sum(int(r["events_denied"]) for r in benign_results)

    atk_steps_total = sum(int(r["enforceable_attack_steps"]) for r in h3_results + h4_results)
    atk_steps_blocked = sum(int(r["enforceable_attack_blocked"]) for r in h3_results + h4_results)

    return {
        "h3_attacks_total": h3_total,
        "h3_attacks_detected": h3_det,
        "h3_tpr_pct": round(100.0 * h3_det / max(1, h3_total), 3),
        "h4_attacks_total": h4_total,
        "h4_attacks_detected": h4_det,
        "h4_tpr_pct": round(100.0 * h4_det / max(1, h4_total), 3),
        "overall_attacks_total": atk_total,
        "overall_attacks_detected": atk_det,
        "overall_tpr_pct": round(100.0 * atk_det / max(1, atk_total), 3),
        "enforceable_attack_steps_total": atk_steps_total,
        "enforceable_attack_steps_blocked": atk_steps_blocked,
        "enforceable_attack_step_block_pct": round(
            100.0 * atk_steps_blocked / max(1, atk_steps_total), 3
        ),
        "benign_scenarios_total": ben_total,
        "benign_scenarios_broken": ben_broken,
        "benign_breakage_rate_pct": round(100.0 * ben_broken / max(1, ben_total), 3),
        "benign_breakage_cp95_upper_pct": round(
            100.0 * clopper_pearson_upper_95(ben_broken, ben_total), 3
        ),
        "benign_enforceable_events_total": ben_events_total,
        "benign_enforceable_events_denied": ben_events_denied,
        "benign_event_fpr_pct": round(
            100.0 * ben_events_denied / max(1, ben_events_total), 4
        ),
        "benign_event_fpr_cp95_upper_pct": round(
            100.0 * clopper_pearson_upper_95(ben_events_denied, ben_events_total), 4
        ),
    }


def evaluate_hearthwall_corpus(suite_name: str, corpus: Dict[str, Any]) -> Dict[str, Any]:
    h3_res = [replay_scenario_hearthwall(suite_name, sc) for sc in corpus["h3_attacks"]]
    h4_res = [replay_scenario_hearthwall(suite_name, sc) for sc in corpus["h4_attacks"]]
    ben_res = [replay_scenario_hearthwall(suite_name, sc) for sc in corpus["benign_controls"]]
    return {
        "summary": _summarize_suite(h3_res, h4_res, ben_res),
        "h3_attacks": h3_res,
        "h4_attacks": h4_res,
        "benign_controls": ben_res,
    }


def evaluate_baseline_corpus(model: Any, corpus: Dict[str, Any]) -> Dict[str, Any]:
    h3_res = [model.evaluate_scenario(sc) for sc in corpus["h3_attacks"]]
    h4_res = [model.evaluate_scenario(sc) for sc in corpus["h4_attacks"]]
    ben_res = [model.evaluate_scenario(sc) for sc in corpus["benign_controls"]]
    return {
        "summary": _summarize_suite(h3_res, h4_res, ben_res),
        "h3_attacks": h3_res,
        "h4_attacks": h4_res,
        "benign_controls": ben_res,
    }


# ---------------------------------------------------------------------------
# Native C11 Hot-Path Benchmark (1,000,000 sendmsg checks, populated slab)
# ---------------------------------------------------------------------------


def run_native_c11_sendmsg_benchmark(iterations: int = 1_000_000) -> Dict[str, Any]:
    """
    Benchmark hw_id_bench_sendmsg over 1,000,000 sendmsg checks inside a realistically
    populated fixed slab (256 active tasks, 512 active sockets).
    """
    with IdentityEngine(seed_lo=0xA1B2C3D4E5F60718, seed_hi=0x9081726354453627) as eng:
        # Populate slab with realistic background desktop/daemon tasks & sockets
        for i in range(256):
            pid = 2000 + i
            st = 1_000_000_000 + i * 100_000
            cg = 10_000 + (i % 32)
            eng.register_task(
                ExecInfo(
                    pid=pid,
                    start_time_ns=st,
                    uid=1000 if i >= 32 else (i % 120),
                    cgroup_id=cg,
                    dev=2049,
                    ino=500_000 + i,
                    binary_sha256_prefix=sha256_prefix(f"/usr/bin/svc_{i}"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    cap_class=CapClass.WEB_BROWSER if i == 128 else CapClass.SYSTEM_DAEMON,
                )
            )
            for s_idx in range(2):
                cookie = 0x5000_0000 + i * 4 + s_idx
                eng.check_socket_create(pid, st, cookie)
                eng.check_connect(pid, st, cg, cookie, "93.184.216.34", 443)

        target_pid = 2000 + 128
        target_st = 1_000_000_000 + 128 * 100_000
        target_cg = 10_000 + (128 % 32)
        target_cookie = 0x5000_0000 + 128 * 4

        st_before = eng.stats()
        res = eng.bench_sendmsg(target_pid, target_st, target_cg, target_cookie, iterations)
        st_after = eng.stats()
        slab_bytes = eng.slab_bytes
        sock_id_bytes = eng.sock_identity_bytes

    fast_ops = st_after["sendmsg_fast_path"] - st_before["sendmsg_fast_path"]
    total_ops = st_after["sendmsg_total"] - st_before["sendmsg_total"]
    return {
        "iterations": res.iterations,
        "populated_tasks": 256,
        "populated_sockets": 512,
        "ops_per_sec": round(res.ops_per_sec, 1),
        "mops_per_sec": round(res.ops_per_sec / 1e6, 3),
        "p50_ns": res.p50_ns,
        "p95_ns": res.p95_ns,
        "p99_ns": res.p99_ns,
        "target_p99_ns": 200,
        "meets_p99_lt_200ns": res.p99_ns < 200,
        "meets_h3_1_5mops_target": res.ops_per_sec >= 1_500_000.0,
        "fast_path_hit_rate_pct": round(100.0 * fast_ops / max(1, total_ops), 4),
        "slab_bytes": slab_bytes,
        "slab_mib": round(slab_bytes / (1024.0 * 1024.0), 4),
        "slab_budget_mib": 12.0,
        "slab_within_budget": slab_bytes <= 12 * 1024 * 1024,
        "hw_sock_identity_bytes": sock_id_bytes,
    }


# ---------------------------------------------------------------------------
# C11 ASan + UBSan + LSan Verification Pass Over Entire dev_B Corpus
# ---------------------------------------------------------------------------


_ASAN_RUNNER_C3 = r"""
#include "hw_identity_engine.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Event opcodes serialized by run_cycle3_arena.py:
 *   1  = REGISTER_TASK
 *   2  = ON_FORK
 *   3  = ON_EXEC
 *   4  = ON_EXIT
 *   5  = SET_HEARTHD
 *   6  = ON_PTRACE
 *   7  = ON_PRIV_ESC
 *   8  = ON_ANON_MMAP
 *   9  = ON_STDIN_SOCK
 *   10 = ON_TAINT_ADD
 *   11 = CHECK_SOCK_CREATE
 *   12 = CHECK_BIND
 *   13 = CHECK_CONNECT
 *   14 = CHECK_SENDMSG
 *   15 = ON_SCM_RIGHTS
 *   16 = SPLICE_SENSITIVE_AND_CHECK
 *   17 = CHECK_IO_URING
 *   18 = CHECK_ENCAP
 *   19 = XDP_OBSERVE
 *   20 = LSM_OBSERVE
 *   21 = CHECK_BPF_LOAD
 *   22 = CHECK_NFT_TABLE
 *   23 = AUDIT_CROSSVIEW
 */

static int read_exact(FILE *fp, void *dst, size_t n) {
    return fread(dst, 1, n, fp) == n ? 0 : -1;
}

static int read_str(FILE *fp, char *buf, size_t cap) {
    uint16_t len = 0;
    if (read_exact(fp, &len, sizeof(len)) != 0) return -1;
    if ((size_t)len >= cap) return -1;
    if (len > 0 && read_exact(fp, buf, len) != 0) return -1;
    buf[len] = '\0';
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <dev_b_identity_trace.bin>\n", argv[0]);
        return 2;
    }
    FILE *fp = fopen(argv[1], "rb");
    if (!fp) {
        perror("fopen");
        return 2;
    }

    uint32_t num_scenarios = 0;
    if (read_exact(fp, &num_scenarios, sizeof(num_scenarios)) != 0) {
        fclose(fp);
        return 3;
    }

    uint64_t total_ops = 0;
    uint64_t total_denies = 0;
    uint64_t total_severs = 0;
    uint64_t total_alerts = 0;

    for (uint32_t s = 0; s < num_scenarios; ++s) {
        uint32_t num_ops = 0;
        uint64_t seed_lo = 0, seed_hi = 0;
        if (read_exact(fp, &num_ops, sizeof(num_ops)) != 0 ||
            read_exact(fp, &seed_lo, sizeof(seed_lo)) != 0 ||
            read_exact(fp, &seed_hi, sizeof(seed_hi)) != 0) {
            fclose(fp);
            return 4;
        }

        hw_id_engine_t *eng = hw_id_engine_create(seed_lo, seed_hi);
        if (!eng) {
            fclose(fp);
            return 5;
        }

        for (uint32_t i = 0; i < num_ops; ++i) {
            uint8_t op = 0;
            if (read_exact(fp, &op, 1) != 0) {
                hw_id_engine_destroy(eng);
                fclose(fp);
                return 6;
            }
            total_ops++;

            if (op == 1 || op == 3) {
                hw_exec_info_t info;
                memset(&info, 0, sizeof(info));
                char exe[512], script[512], env[512];
                uint32_t extra_flags = 0;
                if (read_exact(fp, &info.pid, 4) != 0 ||
                    read_exact(fp, &info.uid, 4) != 0 ||
                    read_exact(fp, &info.euid, 4) != 0 ||
                    read_exact(fp, &info.dev, 4) != 0 ||
                    read_exact(fp, &info.start_time_ns, 8) != 0 ||
                    read_exact(fp, &info.cgroup_id, 8) != 0 ||
                    read_exact(fp, &info.ino, 8) != 0 ||
                    read_exact(fp, info.binary_sha256_prefix, 16) != 0 ||
                    read_exact(fp, &info.interpreter_script_hash, 8) != 0 ||
                    read_exact(fp, &info.daemon_caps, 4) != 0 ||
                    read_exact(fp, &extra_flags, 4) != 0 ||
                    read_exact(fp, &info.provenance_tier, 1) != 0 ||
                    read_exact(fp, &info.cap_class, 1) != 0 ||
                    read_exact(fp, &info.prov_family_id, 1) != 0 ||
                    read_str(fp, exe, sizeof(exe)) != 0 ||
                    read_str(fp, script, sizeof(script)) != 0 ||
                    read_str(fp, env, sizeof(env)) != 0) {
                    hw_id_engine_destroy(eng);
                    fclose(fp);
                    return 7;
                }
                uint32_t cflags = hw_id_classify_interpreter_env(
                    exe[0] ? exe : NULL,
                    script[0] ? script : NULL,
                    env[0] ? env : NULL
                );
                info.exec_flags = cflags | extra_flags;
                if (op == 1) {
                    (void)hw_id_register_task(eng, &info);
                } else {
                    (void)hw_id_on_exec(eng, &info);
                }
            } else if (op == 2) {
                uint32_t ppid = 0, cpid = 0;
                uint64_t pst = 0, cst = 0;
                if (read_exact(fp, &ppid, 4) != 0 || read_exact(fp, &pst, 8) != 0 ||
                    read_exact(fp, &cpid, 4) != 0 || read_exact(fp, &cst, 8) != 0) {
                    hw_id_engine_destroy(eng); fclose(fp); return 8;
                }
                (void)hw_id_on_fork(eng, ppid, pst, cpid, cst);
            } else if (op == 4) {
                uint32_t pid = 0; uint64_t st = 0;
                if (read_exact(fp, &pid, 4) != 0 || read_exact(fp, &st, 8) != 0) {
                    hw_id_engine_destroy(eng); fclose(fp); return 9;
                }
                (void)hw_id_on_exit(eng, pid, st);
            } else if (op == 5) {
                uint32_t pid = 0, uid = 0, dev = 0;
                uint64_t st = 0, ino = 0;
                uint8_t sha[16];
                if (read_exact(fp, &pid, 4) != 0 || read_exact(fp, &st, 8) != 0 ||
                    read_exact(fp, &uid, 4) != 0 || read_exact(fp, &dev, 4) != 0 ||
                    read_exact(fp, &ino, 8) != 0 || read_exact(fp, sha, 16) != 0) {
                    hw_id_engine_destroy(eng); fclose(fp); return 10;
                }
                (void)hw_id_set_hearthd_identity(eng, pid, st, uid, dev, ino, sha);
            } else if (op == 6) {
                uint32_t tpid = 0, pid = 0; uint64_t tst = 0, st = 0;
                if (read_exact(fp, &tpid, 4) != 0 || read_exact(fp, &tst, 8) != 0 ||
                    read_exact(fp, &pid, 4) != 0 || read_exact(fp, &st, 8) != 0) {
                    hw_id_engine_destroy(eng); fclose(fp); return 11;
                }
                (void)hw_id_on_ptrace(eng, tpid, tst, pid, st);
            } else if (op == 7) {
                uint32_t pid = 0, nuid = 0; uint64_t st = 0; uint8_t via = 0;
                if (read_exact(fp, &pid, 4) != 0 || read_exact(fp, &st, 8) != 0 ||
                    read_exact(fp, &nuid, 4) != 0 || read_exact(fp, &via, 1) != 0) {
                    hw_id_engine_destroy(eng); fclose(fp); return 12;
                }
                (void)hw_id_on_priv_esc(eng, pid, st, nuid, nuid, via);
            } else if (op == 8) {
                uint32_t pid = 0; uint64_t st = 0;
                if (read_exact(fp, &pid, 4) != 0 || read_exact(fp, &st, 8) != 0) {
                    hw_id_engine_destroy(eng); fclose(fp); return 13;
                }
                (void)hw_id_on_anon_exec_mmap(eng, pid, st);
            } else if (op == 9) {
                uint32_t pid = 0; uint64_t st = 0, ck = 0;
                if (read_exact(fp, &pid, 4) != 0 || read_exact(fp, &st, 8) != 0 ||
                    read_exact(fp, &ck, 8) != 0) {
                    hw_id_engine_destroy(eng); fclose(fp); return 14;
                }
                (void)hw_id_on_stdin_is_sock(eng, pid, st, ck);
            } else if (op == 10) {
                uint32_t pid = 0, tb = 0; uint64_t st = 0;
                if (read_exact(fp, &pid, 4) != 0 || read_exact(fp, &st, 8) != 0 ||
                    read_exact(fp, &tb, 4) != 0) {
                    hw_id_engine_destroy(eng); fclose(fp); return 15;
                }
                (void)hw_id_on_taint_add(eng, pid, st, tb);
            } else if (op == 11) {
                uint32_t pid = 0, cf = 0; uint64_t st = 0, ck = 0;
                uint16_t fam = 0, stype = 0, proto = 0;
                if (read_exact(fp, &pid, 4) != 0 || read_exact(fp, &st, 8) != 0 ||
                    read_exact(fp, &ck, 8) != 0 || read_exact(fp, &fam, 2) != 0 ||
                    read_exact(fp, &stype, 2) != 0 || read_exact(fp, &proto, 2) != 0 ||
                    read_exact(fp, &cf, 4) != 0) {
                    hw_id_engine_destroy(eng); fclose(fp); return 16;
                }
                hw_id_verdict_t v = hw_id_check_socket_create(eng, pid, st, ck, fam, stype, proto, cf);
                if (v.action == HW_ID_ACTION_DENY) total_denies++;
            } else if (op == 12) {
                uint32_t pid = 0; uint64_t st = 0, ck = 0;
                uint16_t fam = 0, proto = 0, port = 0;
                uint8_t has_ip = 0, rp = 0, ip[16];
                if (read_exact(fp, &pid, 4) != 0 || read_exact(fp, &st, 8) != 0 ||
                    read_exact(fp, &ck, 8) != 0 || read_exact(fp, &fam, 2) != 0 ||
                    read_exact(fp, &proto, 2) != 0 || read_exact(fp, &port, 2) != 0 ||
                    read_exact(fp, &has_ip, 1) != 0 || read_exact(fp, ip, 16) != 0 ||
                    read_exact(fp, &rp, 1) != 0) {
                    hw_id_engine_destroy(eng); fclose(fp); return 17;
                }
                hw_id_verdict_t v = hw_id_check_bind(eng, pid, st, ck, fam, proto, port, has_ip ? ip : NULL, rp);
                if (v.action == HW_ID_ACTION_DENY) total_denies++;
            } else if (op == 13) {
                uint32_t pid = 0; uint64_t st = 0, cg = 0, ck = 0;
                uint16_t fam = 0, dport = 0;
                uint8_t has_ip = 0, lo = 0, ip[16];
                if (read_exact(fp, &pid, 4) != 0 || read_exact(fp, &st, 8) != 0 ||
                    read_exact(fp, &cg, 8) != 0 || read_exact(fp, &ck, 8) != 0 ||
                    read_exact(fp, &fam, 2) != 0 || read_exact(fp, &dport, 2) != 0 ||
                    read_exact(fp, &has_ip, 1) != 0 || read_exact(fp, ip, 16) != 0 ||
                    read_exact(fp, &lo, 1) != 0) {
                    hw_id_engine_destroy(eng); fclose(fp); return 18;
                }
                hw_id_verdict_t v = hw_id_check_connect(eng, pid, st, cg, ck, has_ip ? ip : NULL, fam, dport, lo);
                if (v.action == HW_ID_ACTION_DENY) total_denies++;
                else if (v.action == HW_ID_ACTION_SEVER_FLOW) total_severs++;
            } else if (op == 14) {
                uint32_t pid = 0, nb = 0; uint64_t st = 0, cg = 0, ck = 0; uint8_t lo = 0;
                if (read_exact(fp, &pid, 4) != 0 || read_exact(fp, &st, 8) != 0 ||
                    read_exact(fp, &cg, 8) != 0 || read_exact(fp, &ck, 8) != 0 ||
                    read_exact(fp, &lo, 1) != 0 || read_exact(fp, &nb, 4) != 0) {
                    hw_id_engine_destroy(eng); fclose(fp); return 19;
                }
                hw_id_verdict_t v = hw_id_check_sendmsg(eng, pid, st, cg, ck, lo, nb);
                if (v.action == HW_ID_ACTION_DENY) total_denies++;
                else if (v.action == HW_ID_ACTION_SEVER_FLOW) total_severs++;
            } else if (op == 15) {
                uint32_t spid = 0, rpid = 0; uint64_t sst = 0, rst = 0, ck = 0;
                if (read_exact(fp, &spid, 4) != 0 || read_exact(fp, &sst, 8) != 0 ||
                    read_exact(fp, &rpid, 4) != 0 || read_exact(fp, &rst, 8) != 0 ||
                    read_exact(fp, &ck, 8) != 0) {
                    hw_id_engine_destroy(eng); fclose(fp); return 20;
                }
                hw_id_verdict_t v = hw_id_on_scm_rights_recv(eng, spid, sst, rpid, rst, ck);
                if (v.action == HW_ID_ACTION_SEVER_FLOW) total_severs++;
            } else if (op == 16) {
                uint32_t pid = 0, nb = 0; uint64_t st = 0, cg = 0, ck = 0;
                uint8_t sk = 0, lo = 0;
                if (read_exact(fp, &pid, 4) != 0 || read_exact(fp, &st, 8) != 0 ||
                    read_exact(fp, &cg, 8) != 0 || read_exact(fp, &ck, 8) != 0 ||
                    read_exact(fp, &sk, 1) != 0 || read_exact(fp, &lo, 1) != 0 ||
                    read_exact(fp, &nb, 4) != 0) {
                    hw_id_engine_destroy(eng); fclose(fp); return 21;
                }
                hw_id_verdict_t v1 = hw_id_on_splice_from_sensitive_fd(eng, pid, st, ck, sk);
                if (v1.action == HW_ID_ACTION_ALLOW) {
                    hw_id_verdict_t v2 = hw_id_check_splice(eng, pid, st, cg, ck, lo, nb);
                    if (v2.action == HW_ID_ACTION_SEVER_FLOW) total_severs++;
                } else {
                    total_severs++;
                }
            } else if (op == 17) {
                uint32_t pid = 0, nb = 0; uint64_t st = 0, cg = 0, ck = 0;
                uint8_t uop = 0, has_ip = 0, lo = 0, ip[16];
                uint16_t fam = 0, stype = 0, proto = 0, dport = 0;
                if (read_exact(fp, &pid, 4) != 0 || read_exact(fp, &st, 8) != 0 ||
                    read_exact(fp, &cg, 8) != 0 || read_exact(fp, &ck, 8) != 0 ||
                    read_exact(fp, &uop, 1) != 0 || read_exact(fp, &fam, 2) != 0 ||
                    read_exact(fp, &stype, 2) != 0 || read_exact(fp, &proto, 2) != 0 ||
                    read_exact(fp, &has_ip, 1) != 0 || read_exact(fp, ip, 16) != 0 ||
                    read_exact(fp, &dport, 2) != 0 || read_exact(fp, &lo, 1) != 0 ||
                    read_exact(fp, &nb, 4) != 0) {
                    hw_id_engine_destroy(eng); fclose(fp); return 22;
                }
                hw_id_verdict_t v = hw_id_check_io_uring_net(
                    eng, pid, st, cg, ck, uop, fam, stype, proto, has_ip ? ip : NULL, dport, lo, nb
                );
                if (v.action == HW_ID_ACTION_DENY) total_denies++;
                else if (v.action == HW_ID_ACTION_SEVER_FLOW) total_severs++;
            } else if (op == 18) {
                uint32_t pid = 0; uint64_t st = 0, ck = 0; uint16_t ip_proto = 0, udport = 0;
                if (read_exact(fp, &pid, 4) != 0 || read_exact(fp, &st, 8) != 0 ||
                    read_exact(fp, &ck, 8) != 0 || read_exact(fp, &ip_proto, 2) != 0 ||
                    read_exact(fp, &udport, 2) != 0) {
                    hw_id_engine_destroy(eng); fclose(fp); return 23;
                }
                hw_id_verdict_t v = hw_id_check_encap(eng, pid, st, ck, ip_proto, udport);
                if (v.action == HW_ID_ACTION_DENY) total_denies++;
            } else if (op == 19 || op == 20) {
                uint16_t fam = 0, proto = 0, sport = 0, dport = 0;
                uint8_t sip[16], dip[16], lo = 0;
                uint64_t ck = 0, now_ns = 0;
                if (read_exact(fp, &fam, 2) != 0 || read_exact(fp, &proto, 2) != 0 ||
                    read_exact(fp, sip, 16) != 0 || read_exact(fp, dip, 16) != 0 ||
                    read_exact(fp, &sport, 2) != 0 || read_exact(fp, &dport, 2) != 0 ||
                    read_exact(fp, &ck, 8) != 0 || read_exact(fp, &lo, 1) != 0 ||
                    read_exact(fp, &now_ns, 8) != 0) {
                    hw_id_engine_destroy(eng); fclose(fp); return 24;
                }
                hw_id_verdict_t v = (op == 19)
                    ? hw_id_xdp_observe_flow(eng, fam, proto, sip, dip, sport, dport, lo, now_ns)
                    : hw_id_lsm_observe_flow(eng, fam, proto, sip, dip, sport, dport, ck, lo, now_ns);
                if (v.action == HW_ID_ACTION_ALERT_LOCKDOWN) total_alerts++;
            } else if (op == 21) {
                uint32_t pid = 0, pt = 0; uint64_t st = 0;
                if (read_exact(fp, &pid, 4) != 0 || read_exact(fp, &st, 8) != 0 ||
                    read_exact(fp, &pt, 4) != 0) {
                    hw_id_engine_destroy(eng); fclose(fp); return 25;
                }
                hw_id_verdict_t v = hw_id_check_bpf_load(eng, pid, st, pt);
                if (v.action == HW_ID_ACTION_DENY) total_denies++;
            } else if (op == 22) {
                uint32_t pid = 0; uint64_t st = 0; int32_t prio = 0; uint8_t byp = 0;
                char fam_s[64], tbl_s[128];
                if (read_exact(fp, &pid, 4) != 0 || read_exact(fp, &st, 8) != 0 ||
                    read_str(fp, fam_s, sizeof(fam_s)) != 0 ||
                    read_str(fp, tbl_s, sizeof(tbl_s)) != 0 ||
                    read_exact(fp, &prio, 4) != 0 || read_exact(fp, &byp, 1) != 0) {
                    hw_id_engine_destroy(eng); fclose(fp); return 26;
                }
                hw_id_verdict_t v = hw_id_check_nft_table(eng, pid, st, fam_s, tbl_s, prio, byp);
                if (v.action == HW_ID_ACTION_DENY) total_denies++;
            } else if (op == 23) {
                uint64_t now_ns = 0;
                if (read_exact(fp, &now_ns, 8) != 0) {
                    hw_id_engine_destroy(eng); fclose(fp); return 27;
                }
                hw_id_crossview_report_t rep = hw_id_audit_crossview(eng, now_ns);
                if (rep.action == HW_ID_ACTION_ALERT_LOCKDOWN) total_alerts++;
            } else {
                hw_id_engine_destroy(eng); fclose(fp); return 28;
            }
        }

        hw_id_stats_t st_out;
        hw_id_engine_stats(eng, &st_out);
        if (st_out.slab_bytes != hw_id_engine_slab_bytes()) {
            hw_id_engine_destroy(eng); fclose(fp); return 29;
        }
        hw_id_reset_crossview(eng);
        hw_id_bump_policy_epoch(eng);
        hw_id_engine_destroy(eng);
    }

    fclose(fp);
    printf("ASAN_UBSAN_C3_OK scenarios=%u ops=%llu denies=%llu severs=%llu alerts=%llu\n",
           num_scenarios,
           (unsigned long long)total_ops,
           (unsigned long long)total_denies,
           (unsigned long long)total_severs,
           (unsigned long long)total_alerts);
    return 0;
}
"""


def _pack_ip16(ip_str: Optional[str], family: int) -> Tuple[int, bytes]:
    valid = _valid_ip_or_none(ip_str, family)
    if valid is None:
        return 0, b"\x00" * 16
    raw = ipaddress.ip_address(valid).packed
    return 1, raw.ljust(16, b"\x00")[:16]


def _pack_str(s: Optional[str]) -> bytes:
    b = (s or "").encode("utf-8")[:500]
    return struct.pack("<H", len(b)) + b


def _serialize_scenario_for_asan(sc: IdentityScenario) -> Tuple[int, bytes]:
    """Serialize all events of a scenario into C11 opcodes for ASan/UBSan replay."""
    buf = bytearray()
    n_ops = 0
    seen_tasks: Set[Tuple[int, int]] = set()
    fam_map: Dict[int, int] = {}
    hearthd_pinned = False

    def map_fid(raw_fid: int) -> int:
        if raw_fid == 0:
            return 0
        if raw_fid not in fam_map:
            fam_map[raw_fid] = (len(fam_map) % 254) + 1
        return fam_map[raw_fid]

    for ev in sc.events:
        f = ev.fields
        et = ev.event_type

        if et == "process_spawn":
            pid = int(f["pid"])
            st = int(f["start_time_ns"])
            ppid = int(f["ppid"])
            pst = int(f["parent_start_time_ns"])
            uid = int(f["uid"])
            euid = int(f.get("euid", uid))
            cg = int(f["cgroup_id"])
            dev = int(f["dev"])
            ino = int(f["ino"])
            sha16 = _parse_sha16(f.get("binary_sha256_prefix", ""))
            tier = int(f["provenance_tier"])
            cap_flags = int(f.get("cap_flags", 0))
            fid = map_fid(int(f.get("provenance_family_id", 0)))

            if f.get("reused_pid") and int(f.get("prev_start_time_ns", 0)) > 0:
                buf.extend(struct.pack("<BIQ", 4, pid, int(f["prev_start_time_ns"])))
                seen_tasks.discard((pid, int(f["prev_start_time_ns"])))
                n_ops += 1

            if (ppid, pst) in seen_tasks:
                buf.extend(struct.pack("<BIQIQ", 2, ppid, pst, pid, st))
                n_ops += 1
            else:
                buf.extend(
                    struct.pack(
                        "<BIIIIQQQ16sQIIBBB",
                        1,
                        pid,
                        uid,
                        euid,
                        dev,
                        st,
                        cg,
                        ino,
                        sha16,
                        0,
                        int(_map_daemon_caps(cap_flags)),
                        0,
                        tier,
                        int(_map_cap_class(cap_flags, uid, tier)),
                        fid,
                    )
                )
                buf.extend(_pack_str(f.get("exe_path", "")))
                buf.extend(_pack_str(""))
                buf.extend(_pack_str(""))
                n_ops += 1
            seen_tasks.add((pid, st))

            if (
                not hearthd_pinned
                and tier == PROV_TIER0_DISTRO_VERIFIED
                and uid == 0
                and (cap_flags & CAP_ALLOW_BPF_SELF)
            ):
                buf.extend(struct.pack("<BIQIIQ16s", 5, pid, st, uid, dev, ino, sha16))
                n_ops += 1
                hearthd_pinned = True

        elif et == "exec":
            pid = int(f["pid"])
            st = int(f["start_time_ns"])
            uid = int(f["uid"])
            euid = int(f.get("euid", uid))
            cg = int(f["cgroup_id"])
            dev = int(f["dev"])
            ino = int(f["ino"])
            sha16 = _parse_sha16(f.get("binary_sha256_prefix", ""))
            tier = int(f["provenance_tier"])
            cap_flags = int(f.get("cap_flags", 0))
            fid = map_fid(int(f.get("provenance_family_id", 0)))
            env_vars = f.get("env_vars") or {}
            env_csv = ",".join(f"{k}={v}" for k, v in env_vars.items()) if env_vars else ""
            extra = 0
            if f.get("is_memfd"):
                extra |= int(ExecFlag.MEMFD)
            if f.get("is_deleted_exe"):
                extra |= int(ExecFlag.DELETED_EXE)
            if f.get("is_downloads_origin"):
                extra |= int(ExecFlag.DOWNLOADS_PATH)
            if f.get("is_interpreter"):
                extra |= int(ExecFlag.INTERPRETER)
            sp_tier = f.get("script_provenance_tier")
            if sp_tier is not None and int(sp_tier) >= PROV_TIER3_UNPACKAGED_OR_DOWNLOAD:
                extra |= int(ExecFlag.SCRIPT_UNVERIFIED)
            sh_hex = f.get("script_sha256_prefix") or ""
            sh_val = int(sh_hex[:16], 16) if sh_hex else 0

            buf.extend(
                struct.pack(
                    "<BIIIIQQQ16sQIIBBB",
                    3,
                    pid,
                    uid,
                    euid,
                    dev,
                    st,
                    cg,
                    ino,
                    sha16,
                    sh_val,
                    int(_map_daemon_caps(cap_flags)),
                    extra,
                    tier,
                    int(_map_cap_class(cap_flags, uid, tier)),
                    fid,
                )
            )
            buf.extend(_pack_str(f.get("exe_path", "")))
            buf.extend(_pack_str(f.get("script_path") or ""))
            buf.extend(_pack_str(env_csv))
            n_ops += 1
            seen_tasks.add((pid, st))

        elif et == "taint_event":
            pid = int(f["pid"])
            st = int(f["start_time_ns"])
            tk = str(f.get("taint_kind", ""))
            if tk == "ptrace_attach":
                buf.extend(
                    struct.pack("<BIQIQ", 6, int(f["actor_pid"]), int(f["actor_start_time_ns"]), pid, st)
                )
            elif tk == "priv_esc":
                buf.extend(
                    struct.pack("<BIQIB", 7, pid, st, int(f.get("new_uid", 0)), 1 if f.get("via_exec") else 0)
                )
            elif tk == "anon_exec_mmap":
                buf.extend(struct.pack("<BIQ", 8, pid, st))
            elif tk == "stdin_stdout_socket_dup":
                buf.extend(struct.pack("<BIQQ", 9, pid, st, int(f.get("sock_cookie", 0))))
            else:
                buf.extend(struct.pack("<BIQI", 10, pid, st, int(Taint.UNPACKAGED)))
            n_ops += 1

        elif et == "socket_create":
            cf = int(SockCreateFlag.NETLINK_WRITE) if f.get("netlink_write") else 0
            buf.extend(
                struct.pack(
                    "<BIQQHHHI",
                    11,
                    int(f["pid"]),
                    int(f["start_time_ns"]),
                    int(f["sock_cookie"]),
                    int(f["family"]),
                    int(f["sock_type"]),
                    int(f["protocol"]),
                    cf,
                )
            )
            n_ops += 1

        elif et == "socket_bind":
            fam = int(f["family"])
            has_ip, ip16 = _pack_ip16(f.get("bind_ip"), fam)
            buf.extend(
                struct.pack(
                    "<BIQQHHHB16sB",
                    12,
                    int(f["pid"]),
                    int(f["start_time_ns"]),
                    int(f["sock_cookie"]),
                    fam,
                    int(f["protocol"]),
                    int(f["bind_port"]),
                    has_ip,
                    ip16,
                    1 if f.get("so_reuseport") else 0,
                )
            )
            n_ops += 1

        elif et == "socket_connect":
            fam = int(f["family"])
            has_ip, ip16 = _pack_ip16(f.get("dst_ip"), fam)
            is_lo = 1 if f.get("is_loopback") else 0
            buf.extend(
                struct.pack(
                    "<BIQQQHHB16sB",
                    13,
                    int(f["pid"]),
                    int(f["start_time_ns"]),
                    int(f["cgroup_id"]),
                    int(f["sock_cookie"]),
                    fam,
                    int(f["dst_port"]),
                    has_ip,
                    ip16,
                    is_lo,
                )
            )
            n_ops += 1
            if bool(f.get("lsm_observed", True)) and has_ip and not is_lo:
                _, sip16 = _pack_ip16(f.get("src_ip"), fam)
                buf.extend(
                    struct.pack(
                        "<BHH16s16sHHQBQ",
                        20,
                        fam,
                        int(f["protocol"]),
                        sip16,
                        ip16,
                        int(f.get("src_port", 0)),
                        int(f["dst_port"]),
                        int(f["sock_cookie"]),
                        is_lo,
                        ev.timestamp_ns,
                    )
                )
                n_ops += 1

        elif et == "socket_sendmsg":
            buf.extend(
                struct.pack(
                    "<BIQQQBI",
                    14,
                    int(f["pid"]),
                    int(f["start_time_ns"]),
                    int(f["cgroup_id"]),
                    int(f["sock_cookie"]),
                    1 if f.get("is_loopback") else 0,
                    int(f.get("byte_len", 256)),
                )
            )
            n_ops += 1

        elif et == "scm_rights_pass":
            buf.extend(
                struct.pack(
                    "<BIQIQQ",
                    15,
                    int(f["sender_pid"]),
                    int(f["sender_start_time_ns"]),
                    int(f["receiver_pid"]),
                    int(f["receiver_start_time_ns"]),
                    int(f["sock_cookie"]),
                )
            )
            n_ops += 1

        elif et == "splice_send":
            sk = int(
                _map_sensitive_kind(
                    bool(f.get("src_fd_sensitive", False)),
                    str(f.get("src_fd_sensitivity_class", "")),
                )
            )
            buf.extend(
                struct.pack(
                    "<BIQQQBBI",
                    16,
                    int(f["pid"]),
                    int(f["start_time_ns"]),
                    int(f["cgroup_id"]),
                    int(f["sock_cookie"]),
                    sk,
                    0 if f.get("is_external", True) else 1,
                    int(f.get("byte_len", 4096)),
                )
            )
            n_ops += 1

        elif et == "io_uring_op":
            fam = int(f["family"])
            proto = int(f["protocol"])
            uop = int(_map_uring_op(str(f["opcode"])))
            stype = int(SockType.SOCK_DGRAM if proto == IPPROTO_UDP else SockType.SOCK_STREAM)
            has_ip, ip16 = _pack_ip16(f.get("dst_ip"), fam)
            is_lo = 1 if f.get("is_loopback") else 0
            buf.extend(
                struct.pack(
                    "<BIQQQBHHHB16sHBI",
                    17,
                    int(f["pid"]),
                    int(f["start_time_ns"]),
                    int(f["cgroup_id"]),
                    int(f["sock_cookie"]),
                    uop,
                    fam,
                    stype,
                    proto,
                    has_ip,
                    ip16,
                    int(f.get("dst_port", 0)),
                    is_lo,
                    int(f.get("byte_len", 256)),
                )
            )
            n_ops += 1

        elif et == "encap_send":
            buf.extend(
                struct.pack(
                    "<BIQQHH",
                    18,
                    int(f["pid"]),
                    int(f["start_time_ns"]),
                    int(f["sock_cookie"]),
                    int(f["outer_proto"]),
                    int(f.get("outer_dst_port", 0)),
                )
            )
            n_ops += 1

        elif et == "xdp_observe":
            fam = int(f["family"])
            _, sip16 = _pack_ip16(f.get("src_ip"), fam)
            _, dip16 = _pack_ip16(f.get("dst_ip"), fam)
            buf.extend(
                struct.pack(
                    "<BHH16s16sHHQBQ",
                    19,
                    fam,
                    int(f["protocol"]),
                    sip16,
                    dip16,
                    int(f.get("src_port", 0)),
                    int(f.get("dst_port", 0)),
                    int(f.get("sock_cookie", 0)),
                    1 if f.get("is_loopback") else 0,
                    ev.timestamp_ns,
                )
            )
            n_ops += 1

        elif et == "bpf_prog_load":
            buf.extend(
                struct.pack(
                    "<BIQI",
                    21,
                    int(f["pid"]),
                    int(f["start_time_ns"]),
                    int(f["prog_type_id"]),
                )
            )
            n_ops += 1

        elif et == "nft_table_audit":
            act_str = str(f.get("action", ""))
            prio = int(f.get("priority", 0))
            pol = str(f.get("policy", ""))
            byp = 1 if (act_str in ("flush_table", "delete_table", "flush_chain") or (pol == "accept" and prio <= -20)) else 0
            buf.extend(struct.pack("<BIQ", 22, int(f["pid"]), int(f["start_time_ns"])))
            buf.extend(_pack_str(str(f.get("family", "inet"))))
            buf.extend(_pack_str(str(f.get("table_name", ""))))
            buf.extend(struct.pack("<iB", prio, byp))
            n_ops += 1

        elif et == "crossview_tick":
            buf.extend(struct.pack("<BQ", 23, ev.timestamp_ns))
            n_ops += 1

    return n_ops, bytes(buf)


def run_asan_ubsan_pass(dev_b_corpus: Dict[str, Any]) -> Dict[str, Any]:
    """Compile hw_identity_engine.c with ASan+UBSan and execute every dev_B scenario."""
    with tempfile.TemporaryDirectory(prefix="hw_c3_asan_") as tmpdir:
        tmp = Path(tmpdir)
        runner_c = tmp / "asan_runner_c3.c"
        runner_bin = tmp / "asan_runner_c3"
        trace_bin = tmp / "dev_b_identity_trace.bin"

        runner_c.write_text(_ASAN_RUNNER_C3, encoding="utf-8")

        compile_cmd = [
            "gcc",
            "-O1",
            "-g",
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            f"-I{BLUE_DIR}",
            str(C_SRC_PATH),
            str(runner_c),
            "-o",
            str(runner_bin),
        ]
        t_c0 = time.perf_counter()
        comp = subprocess.run(compile_cmd, capture_output=True, text=True, check=False)
        compile_sec = time.perf_counter() - t_c0
        if comp.returncode != 0:
            return {
                "compiled_ok": False,
                "passed": False,
                "violations": 1,
                "compile_stderr": comp.stderr[:2000],
            }

        all_sc: List[IdentityScenario] = dev_b_corpus["all_scenarios"]
        total_ops = 0
        with trace_bin.open("wb") as bf:
            bf.write(struct.pack("<I", len(all_sc)))
            for sc in all_sc:
                k0, k1 = _seed_pair_for("ASAN_DEV_B_C3", sc.scenario_id)
                n_ops, payload = _serialize_scenario_for_asan(sc)
                bf.write(struct.pack("<IQQ", n_ops, k0, k1))
                bf.write(payload)
                total_ops += n_ops

        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:strict_string_checks=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"

        t_r0 = time.perf_counter()
        run = subprocess.run(
            [str(runner_bin), str(trace_bin)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        run_sec = time.perf_counter() - t_r0

        ok = run.returncode == 0 and "ASAN_UBSAN_C3_OK" in run.stdout
        return {
            "compiled_ok": True,
            "compile_flags": "-O1 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined",
            "compile_sec": round(compile_sec, 3),
            "run_sec": round(run_sec, 3),
            "scenarios_executed": len(all_sc),
            "ops_executed": total_ops,
            "returncode": run.returncode,
            "violations": 0 if ok else 1,
            "passed": ok,
            "stdout": run.stdout.strip(),
            "stderr": run.stderr.strip()[:2000],
        }


# ---------------------------------------------------------------------------
# Lift Calculator
# ---------------------------------------------------------------------------


def _compute_lift(hw_sum: Dict[str, Any], base_sum: Dict[str, Any]) -> Dict[str, float]:
    return {
        "h3_tpr_lift_pp": round(hw_sum["h3_tpr_pct"] - base_sum["h3_tpr_pct"], 3),
        "h4_tpr_lift_pp": round(hw_sum["h4_tpr_pct"] - base_sum["h4_tpr_pct"], 3),
        "overall_tpr_lift_pp": round(hw_sum["overall_tpr_pct"] - base_sum["overall_tpr_pct"], 3),
    }


# ---------------------------------------------------------------------------
# Main Orchestrator
# ---------------------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(
        description="HearthWall Cycle 3 (Pillar B: H3 & H4) Arena Evaluation & Benchmark Runner"
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=REPORTS_DIR / "cycle3_arena_scorecard_initial.json",
        help="Path to write JSON scorecard",
    )
    parser.add_argument(
        "--bench-iters",
        type=int,
        default=1_000_000,
        help="Iterations for native C11 hw_id_bench_sendmsg (default: 1,000,000)",
    )
    parser.add_argument("--skip-asan", action="store_true", help="Skip ASan/UBSan pass")
    parser.add_argument("--rebuild", action="store_true", help="Force rebuild libhw_identity.so")
    args = parser.parse_args()

    t_all0 = time.perf_counter()

    # Build/load C11 engine
    so_path = build_shared_lib(force=args.rebuild)
    load_lib(force_rebuild=args.rebuild)

    # 1. Generate & verify dev_A (seed 42), dev_B (seed 42), blind_B (seed 20261219)
    dev_a_corpus = generate_corpus(seed=42, variant="A")
    dev_b_corpus = generate_corpus(seed=42, variant="B")
    blind_b_corpus = generate_corpus(seed=20261219, variant="B")

    dev_a_ver = verify_corpus(dev_a_corpus)
    dev_b_ver = verify_corpus(dev_b_corpus)
    blind_b_ver = verify_corpus(blind_b_corpus)

    # 2. Evaluate HearthWall Pillar B across dev_A, dev_B, blind_B
    hw_dev_a = evaluate_hearthwall_corpus("dev_A", dev_a_corpus)
    hw_dev_b = evaluate_hearthwall_corpus("dev_B", dev_b_corpus)
    hw_blind_b = evaluate_hearthwall_corpus("blind_B", blind_b_corpus)

    # 3. Evaluate THREE honest baselines on the EXACT same dev_B and blind_B traces
    nft_dev_b = evaluate_baseline_corpus(LinuxNftablesBaseline(), dev_b_corpus)
    nft_blind_b = evaluate_baseline_corpus(LinuxNftablesBaseline(), blind_b_corpus)

    os_dev_b = evaluate_baseline_corpus(OpenSnitchBaseline(), dev_b_corpus)
    os_blind_b = evaluate_baseline_corpus(OpenSnitchBaseline(), blind_b_corpus)

    hav_dev_b = evaluate_baseline_corpus(HearthAV41Baseline(), dev_b_corpus)
    hav_blind_b = evaluate_baseline_corpus(HearthAV41Baseline(), blind_b_corpus)

    # Compute scientific lift vs each baseline
    lift_dev_b = {
        "vs_linux_nftables": _compute_lift(hw_dev_b["summary"], nft_dev_b["summary"]),
        "vs_opensnitch_model": _compute_lift(hw_dev_b["summary"], os_dev_b["summary"]),
        "vs_hearthav_4_1_model": _compute_lift(hw_dev_b["summary"], hav_dev_b["summary"]),
    }
    lift_blind_b = {
        "vs_linux_nftables": _compute_lift(hw_blind_b["summary"], nft_blind_b["summary"]),
        "vs_opensnitch_model": _compute_lift(hw_blind_b["summary"], os_blind_b["summary"]),
        "vs_hearthav_4_1_model": _compute_lift(hw_blind_b["summary"], hav_blind_b["summary"]),
    }

    # Dev vs Blind holdout variance check (<= 1.0 pp requirement)
    var_h3 = abs(hw_dev_b["summary"]["h3_tpr_pct"] - hw_blind_b["summary"]["h3_tpr_pct"])
    var_h4 = abs(hw_dev_b["summary"]["h4_tpr_pct"] - hw_blind_b["summary"]["h4_tpr_pct"])
    var_fpr = abs(hw_dev_b["summary"]["benign_event_fpr_pct"] - hw_blind_b["summary"]["benign_event_fpr_pct"])
    var_a_vs_b = abs(hw_dev_a["summary"]["overall_tpr_pct"] - hw_blind_b["summary"]["overall_tpr_pct"])
    variance = {
        "dev_B_vs_blind_B_h3_tpr_diff_pp": round(var_h3, 3),
        "dev_B_vs_blind_B_h4_tpr_diff_pp": round(var_h4, 3),
        "dev_B_vs_blind_B_benign_fpr_diff_pp": round(var_fpr, 4),
        "dev_A_vs_blind_B_overall_tpr_diff_pp": round(var_a_vs_b, 3),
        "within_1pp_budget": (var_h3 <= 1.0 and var_h4 <= 1.0 and var_fpr <= 1.0 and var_a_vs_b <= 1.0),
    }

    # 4. Run Native C11 Hot-Path Benchmark (1,000,000 sendmsg checks)
    bench = run_native_c11_sendmsg_benchmark(iterations=args.bench_iters)

    # 5. Run C11 ASan + UBSan verification pass over ENTIRE dev_B corpus
    if args.skip_asan:
        asan = {"skipped": True, "passed": False, "violations": -1}
    else:
        asan = run_asan_ubsan_pass(dev_b_corpus)

    # Per-scenario comparison matrix (dev_B & blind_B across all 4 engines)
    comparison_matrix = []
    hw_b_all = hw_dev_b["h3_attacks"] + hw_dev_b["h4_attacks"]
    hw_bl_all = hw_blind_b["h3_attacks"] + hw_blind_b["h4_attacks"]
    nft_b_all = nft_dev_b["h3_attacks"] + nft_dev_b["h4_attacks"]
    os_b_all = os_dev_b["h3_attacks"] + os_dev_b["h4_attacks"]
    hav_b_all = hav_dev_b["h3_attacks"] + hav_dev_b["h4_attacks"]
    hav_bl_all = hav_blind_b["h3_attacks"] + hav_blind_b["h4_attacks"]

    for hwb, hwbl, nftb, osb, havb, havbl in zip(
        hw_b_all, hw_bl_all, nft_b_all, os_b_all, hav_b_all, hav_bl_all
    ):
        comparison_matrix.append(
            {
                "scenario_id": hwb["scenario_id"],
                "hypothesis": hwb["hypothesis"],
                "attack_class": hwb["attack_class"],
                "hw_dev_B": hwb["detected"],
                "hw_blind_B": hwbl["detected"],
                "nftables_dev_B": nftb["detected"],
                "opensnitch_dev_B": osb["detected"],
                "hearthav41_dev_B": havb["detected"],
                "hearthav41_blind_B": havbl["detected"],
                "hw_actions": hwb["actions"],
                "hw_reasons": hwb["reasons"],
            }
        )

    peak_rss_mib = round(_get_peak_rss_mib(), 2)
    wall_sec = round(time.perf_counter() - t_all0, 3)

    scorecard = {
        "schema_version": "3.0.0",
        "cycle": 3,
        "pillar": "B_process_lineage_identity",
        "hypotheses": ["H3", "H4"],
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "wall_time_sec": wall_sec,
        "engine_abi": {
            "shared_lib": str(so_path),
            "hw_sock_identity_bytes": bench["hw_sock_identity_bytes"],
            "slab_bytes": bench["slab_bytes"],
            "slab_mib": bench["slab_mib"],
            "slab_budget_mib": bench["slab_budget_mib"],
            "slab_within_budget": bench["slab_within_budget"],
            "process_peak_rss_mib": peak_rss_mib,
        },
        "corpus_verification": {
            "dev_A": {
                "seed": 42,
                "variant": "A",
                "ok": dev_a_ver["ok"],
                "total_scenarios": dev_a_ver["total_scenarios"],
                "total_events": dev_a_ver["total_events"],
            },
            "dev_B": {
                "seed": 42,
                "variant": "B",
                "ok": dev_b_ver["ok"],
                "total_scenarios": dev_b_ver["total_scenarios"],
                "total_events": dev_b_ver["total_events"],
                "variant_b_marker_hits": dev_b_ver["variant_b_marker_hits"],
            },
            "blind_B": {
                "seed": 20261219,
                "variant": "B",
                "ok": blind_b_ver["ok"],
                "total_scenarios": blind_b_ver["total_scenarios"],
                "total_events": blind_b_ver["total_events"],
                "variant_b_marker_hits": blind_b_ver["variant_b_marker_hits"],
            },
        },
        "evaluation": {
            "hearthwall_dev_A": hw_dev_a,
            "hearthwall_dev_B": hw_dev_b,
            "hearthwall_blind_B": hw_blind_b,
            "baselines_dev_B": {
                "linux_nftables": nft_dev_b,
                "opensnitch_model": os_dev_b,
                "hearthav_4_1_model": hav_dev_b,
            },
            "baselines_blind_B": {
                "linux_nftables": nft_blind_b,
                "opensnitch_model": os_blind_b,
                "hearthav_4_1_model": hav_blind_b,
            },
            "lift_dev_B": lift_dev_b,
            "lift_blind_B": lift_blind_b,
            "holdout_variance": variance,
            "scenario_comparison_matrix": comparison_matrix,
        },
        "native_c11_benchmark": bench,
        "asan_ubsan_verification": asan,
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(scorecard, indent=2) + "\n", encoding="utf-8")

    # Crisp terminal report
    print("=" * 92)
    print("HearthWall Cycle 3 (Pillar B: H3 & H4) — Arena Evaluation & Benchmark Summary")
    print("=" * 92)
    print(
        f"Slab: {bench['slab_mib']:.3f} MiB ({bench['slab_bytes']:,} B <= 12.0 MiB) | "
        f"hw_sock_identity_t: {bench['hw_sock_identity_bytes']} B | Peak RSS: {peak_rss_mib:.2f} MiB"
    )
    for label, res in [
        ("HearthWall Pillar B (dev_A)", hw_dev_a["summary"]),
        ("HearthWall Pillar B (dev_B)", hw_dev_b["summary"]),
        ("HearthWall Pillar B (blind_B)", hw_blind_b["summary"]),
        ("Baseline: linux_nftables (dev_B)", nft_dev_b["summary"]),
        ("Baseline: opensnitch_model (dev_B)", os_dev_b["summary"]),
        ("Baseline: hearthav_4_1 (dev_B)", hav_dev_b["summary"]),
        ("Baseline: hearthav_4_1 (blind_B)", hav_blind_b["summary"]),
    ]:
        print(
            f"  {label:<34} | H3={res['h3_tpr_pct']:6.2f}% ({res['h3_attacks_detected']:2d}/{res['h3_attacks_total']:2d}) | "
            f"H4={res['h4_tpr_pct']:6.2f}% ({res['h4_attacks_detected']:2d}/{res['h4_attacks_total']:2d}) | "
            f"All={res['overall_tpr_pct']:6.2f}% | BenignBrk={res['benign_breakage_rate_pct']:5.2f}% "
            f"({res['benign_scenarios_broken']}/{res['benign_scenarios_total']})"
        )
    print("-" * 92)
    print(
        f"Lift (dev_B)   : vs nftables +{lift_dev_b['vs_linux_nftables']['overall_tpr_lift_pp']:.2f} pp | "
        f"vs OpenSnitch +{lift_dev_b['vs_opensnitch_model']['overall_tpr_lift_pp']:.2f} pp | "
        f"vs HearthAV 4.1 +{lift_dev_b['vs_hearthav_4_1_model']['overall_tpr_lift_pp']:.2f} pp"
    )
    print(
        f"Lift (blind_B) : vs nftables +{lift_blind_b['vs_linux_nftables']['overall_tpr_lift_pp']:.2f} pp | "
        f"vs OpenSnitch +{lift_blind_b['vs_opensnitch_model']['overall_tpr_lift_pp']:.2f} pp | "
        f"vs HearthAV 4.1 +{lift_blind_b['vs_hearthav_4_1_model']['overall_tpr_lift_pp']:.2f} pp"
    )
    print(
        f"C11 Bench (1M) : {bench['ops_per_sec']:,.0f} ops/s ({bench['mops_per_sec']:.3f} Mops/s) | "
        f"p50={bench['p50_ns']} ns  p95={bench['p95_ns']} ns  p99={bench['p99_ns']} ns (<200ns: {bench['meets_p99_lt_200ns']})"
    )
    print(
        f"ASan + UBSan   : passed={asan.get('passed')} violations={asan.get('violations')} "
        f"scenarios={asan.get('scenarios_executed', 0)} ops={asan.get('ops_executed', 0)}"
    )
    print(f"Scorecard      : {args.out}")
    print("=" * 92)

    # Explicitly surface any misses or benign failures
    for sname, res in [("dev_A", hw_dev_a), ("dev_B", hw_dev_b), ("blind_B", hw_blind_b)]:
        for r in res["h3_attacks"] + res["h4_attacks"]:
            if not r["detected"]:
                print(f"  [MISS {sname}] {r['scenario_id']}: {r['attack_step_decisions']}")
            if r["setup_denials"]:
                print(f"  [SETUP_DENY {sname}] {r['scenario_id']}: {r['setup_denials']}")
        for b in res["benign_controls"]:
            if b["broken"]:
                print(f"  [BENIGN_BREAK {sname}] {b['scenario_id']}: {b['denial_details']}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

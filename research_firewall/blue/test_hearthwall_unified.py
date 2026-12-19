#!/usr/bin/env python3
"""
HearthWall Pillar F — Comprehensive End-to-End Integration Test Suite
for hearthwall_unified.py (H11 & H12).

Zero mocking: exercises all 5 real live engines (4 compiled C11 shared libraries +
Pillar E autonomous policy engine) across every inter-pillar seam, kill-chain narrative,
containment boundary, sanitization rule, alert-queue flood test, leak check,
canonical determinism check, and CLI execution.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List

BLUE_DIR = Path(__file__).resolve().parent
if str(BLUE_DIR) not in sys.path:
    sys.path.insert(0, str(BLUE_DIR))

import hearthwall_packet as pa
import hearthwall_identity as pb
import hearthwall_proto as pc
import hearthwall_behavior as pd
import hearthwall_autopolicy as pe
import hearthwall_unified as hu


class TestLiveFiveEnginesAndLifecycle(unittest.TestCase):
    """Verify live instantiation of all 5 real engines, zero mocking, and leak-free cleanup."""

    def test_all_five_engines_live_and_within_slab_budget(self) -> None:
        with hu.HearthWallUnifiedEngine() as eng:
            self.assertIsInstance(eng.packet_engine, pa.HearthWallPacketEngine)
            self.assertIsInstance(eng.identity_engine, pb.IdentityEngine)
            self.assertIsInstance(eng.proto_engine, pc.ProtoDPIEngine)
            self.assertIsInstance(eng.behavior_engine, pd.BehaviorEngine)
            self.assertIsInstance(eng.policy_engine, pe.AutoPolicyEngine)

            # Verify live C11 handles are allocated
            self.assertIsNotNone(eng.packet_engine._ptr)
            self.assertIsNotNone(eng.identity_engine._handle)
            self.assertIsNotNone(eng.proto_engine._eng)
            self.assertIsNotNone(eng.behavior_engine._handle)

            slab = eng.slab_summary()
            self.assertGreater(slab["pillar_a"], 0)
            self.assertGreater(slab["pillar_b"], 0)
            self.assertGreater(slab["pillar_c"], 0)
            self.assertGreater(slab["pillar_d"], 0)
            self.assertLessEqual(slab["total_mib"], 64.0)

        # After __exit__, all 4 C11 handles must be deterministically freed (None)
        self.assertIsNone(eng.packet_engine._ptr)
        self.assertIsNone(eng.identity_engine._handle)
        self.assertIsNone(eng.proto_engine._eng)
        self.assertIsNone(eng.behavior_engine._handle)
        # Idempotent close must never double-free
        eng.close()

    def test_repeated_lifecycle_no_memory_leak(self) -> None:
        # 12 full create -> run all 5 pillars -> destroy cycles
        scenario = {
            "scenario_id": "leak-check",
            "processes": [
                {"pid": 1001, "start_time_ns": 1000, "cgroup_id": 200, "binary_path": "/usr/bin/firefox", "provenance_tier": 0}
            ],
            "events": [
                {"type": "socket_create", "pid": 1001, "sock_cookie": 11, "ts_ns": 1_000_000_000},
                {"type": "socket_connect", "pid": 1001, "sock_cookie": 11, "src_ip": "10.0.0.2", "src_port": 51000, "dst_ip": "93.184.216.34", "dst_port": 443, "dst_domain": "www.example.com", "ts_ns": 1_001_000_000},
                {"type": "dns_event", "pid": 1001, "qname": "www.example.com", "is_response": True, "answers": [{"ip": "93.184.216.34"}], "ts_ns": 1_002_000_000},
                {"type": "tls_event", "pid": 1001, "dst_ip": "93.184.216.34", "dst_port": 443, "sni": "www.example.com", "ts_ns": 1_003_000_000},
                {"type": "wire_packet", "pid": 1001, "builder": "ipv4_tcp", "src_ip": "10.0.0.2", "dst_ip": "93.184.216.34", "sport": 51000, "dport": 443, "tcp_flags": "SYN", "direction": "egress", "ts_ns": 1_004_000_000},
                {"type": "behavior_flow", "pid": 1001, "dst_ip": "93.184.216.34", "dst_port": 443, "bytes_out": 200, "bytes_in": 4000, "ts_ns": 1_005_000_000},
            ],
        }
        digests = set()
        for _ in range(12):
            res = hu.run_unified_trace(scenario)
            self.assertEqual(res["summary"]["max_response_level"], "L0_PASS")
            self.assertEqual(res["engine_status"]["modal_popups_emitted"], 0)
            digests.add(res["canonical_digest"])
        self.assertEqual(len(digests), 1)


class TestLiveCrossPillarTaintSync(unittest.TestCase):
    """Pillar B -> Pillars C, D, E live taint sync revoking benign exemptions mid-session."""

    def test_mid_session_taint_revokes_firefox_curl_cloudinit_wireguard_devtool(self) -> None:
        scenario = {
            "scenario_id": "mid-session-taint-revocation",
            "processes": [
                {"pid": 201, "start_time_ns": 1000, "cgroup_id": 201, "binary_path": "/usr/bin/firefox", "provenance_tier": 0, "pkg_verified": True},
                {"pid": 202, "start_time_ns": 1000, "cgroup_id": 202, "binary_path": "/usr/bin/curl", "provenance_tier": 0, "pkg_verified": True},
                {"pid": 203, "start_time_ns": 1000, "cgroup_id": 203, "binary_path": "/usr/bin/cloud-init", "provenance_tier": 0, "pkg_verified": True, "is_cloud_agent": True},
                {"pid": 204, "start_time_ns": 1000, "cgroup_id": 204, "binary_path": "/usr/bin/wireguard", "provenance_tier": 0, "pkg_verified": True, "capability_class": "VPN_TUNNEL", "daemon_caps": ["TUNNEL_ENCAP"]},
                {"pid": 205, "start_time_ns": 1000, "cgroup_id": 205, "binary_path": "/usr/bin/python3", "provenance_tier": 0, "pkg_verified": True, "capability_class": "DEV_TOOL"},
            ],
            "events": [
                # --- Phase 1: ALL 5 clean binaries pass cleanly (L0) with their exemptions ---
                # 0: DNS seed for example.com
                {"type": "dns_event", "pid": 201, "qname": "www.example.com", "is_response": True, "answers": [{"ip": "93.184.216.34"}], "ts_ns": 1_000_000_000},
                # 1: Clean firefox TLS with ECH -> L0 PASS (browser ECH exempt)
                {"type": "tls_event", "pid": 201, "flow_id": "ff-clean", "dst_ip": "93.184.216.34", "dst_port": 443, "sni": "www.example.com", "include_ech": True, "ts_ns": 1_001_000_000},
                # 2: Clean cloud-init accessing AWS IMDS -> L0 PASS (untainted Tier-0 cloud agent)
                {"type": "topology_connect", "pid": 203, "flow_id": "ci-clean", "dst_ip": "169.254.169.254", "dst_port": 80, "ts_ns": 1_002_000_000},
                # 3: Clean wireguard bare-IP check -> L0 PASS (untainted VPN direct-IP exempt)
                {"type": "bare_ip_check", "pid": 204, "flow_id": "wg-clean", "dst_ip": "198.51.100.99", "dst_port": 51820, "l4_proto": 17, "ts_ns": 1_003_000_000},
                # 4: Clean curl socket connect + sendmsg -> L0 PASS
                {"type": "socket_create", "pid": 202, "sock_cookie": 2021, "ts_ns": 1_004_000_000},
                {"type": "socket_connect", "pid": 202, "sock_cookie": 2021, "flow_id": "curl-clean", "dst_ip": "93.184.216.34", "dst_port": 443, "dst_domain": "www.example.com", "ts_ns": 1_005_000_000},
                {"type": "socket_sendmsg", "pid": 202, "sock_cookie": 2021, "flow_id": "curl-clean", "ts_ns": 1_006_000_000},
                # 5: Clean dev_tool (python3) -> L0 PASS
                {"type": "topology_connect", "pid": 205, "flow_id": "dev-clean", "dst_ip": "93.184.216.34", "dst_port": 443, "dst_domain": "www.example.com", "ts_ns": 1_007_000_000},

                # --- Phase 2: Mid-session taint in Pillar B immediately revokes exemptions across C, D, E ---
                # Firefox gets ptrace-injected -> browser ECH/egress exemption revoked -> L4!
                {"type": "process_ptrace", "tracer_pid": 9999, "target_pid": 201, "ts_ns": 2_000_000_000},
                {"type": "tls_event", "pid": 201, "flow_id": "ff-tainted", "dst_ip": "93.184.216.34", "dst_port": 443, "sni": "www.example.com", "include_ech": True, "ts_ns": 2_001_000_000},

                # Curl gets MEMFD taint mid-session -> sendmsg epoch revoked in Pillar B + L3/L4 in Pillar E!
                {"type": "process_taint", "pid": 202, "taint": "MEMFD", "ts_ns": 2_002_000_000},
                {"type": "socket_sendmsg", "pid": 202, "sock_cookie": 2021, "flow_id": "curl-clean", "ts_ns": 2_003_000_000},

                # Cloud-init gets LD_PRELOAD taint -> IMDS exemption immediately revoked in Pillar D & E -> L4!
                {"type": "process_taint", "pid": 203, "taint": "LD_PRELOAD", "ts_ns": 2_004_000_000},
                {"type": "topology_connect", "pid": 203, "flow_id": "ci-tainted", "dst_ip": "169.254.169.254", "dst_port": 80, "ts_ns": 2_005_000_000},

                # Wireguard gets MEMFD taint -> Pillar C downgrades VPN->UNTRUSTED (DNS_BYPASS_BARE_IP) & Pillar E revokes VPN exemption -> L4!
                {"type": "process_taint", "pid": 204, "taint": "MEMFD", "ts_ns": 2_006_000_000},
                {"type": "bare_ip_check", "pid": 204, "flow_id": "wg-tainted", "dst_ip": "198.51.100.99", "dst_port": 51820, "l4_proto": 17, "ts_ns": 2_007_000_000},

                # Dev_tool (python3) gets PTRACE taint -> internal admin pivot to Docker API 2375 immediately blocked L3/L4!
                {"type": "process_taint", "pid": 205, "taint": "PTRACE", "ts_ns": 2_008_000_000},
                {"type": "topology_connect", "pid": 205, "flow_id": "dev-tainted-pivot", "dst_ip": "192.168.1.50", "dst_port": 2375, "ts_ns": 2_009_000_000},
            ],
        }
        res = hu.run_unified_trace(scenario)
        ev_by_flow = {e["flow_id"]: e for e in res["events"] if e["event_type"] not in {"process_taint", "process_ptrace", "socket_create"}}

        # Phase 1 clean checks
        self.assertEqual(ev_by_flow["ff-clean"]["level"], "L0_PASS")
        self.assertEqual(ev_by_flow["ci-clean"]["level"], "L0_PASS")
        self.assertEqual(ev_by_flow["wg-clean"]["level"], "L0_PASS")
        self.assertEqual(ev_by_flow["dev-clean"]["level"], "L0_PASS")

        # Phase 2 tainted revocation checks
        self.assertEqual(ev_by_flow["ff-tainted"]["level"], "L4_LINEAGE_CGROUP_FREEZE")
        self.assertTrue(ev_by_flow["ff-tainted"]["contained"])

        # curl-clean second event (after MEMFD taint) must take slow path (epoch invalidated) & sever with TAINT_MEMFD
        curl_send_after = [e for e in res["events"] if e["event_type"] == "socket_sendmsg" and e["flow_id"] == "curl-clean"][-1]
        self.assertTrue(curl_send_after["contained"])
        self.assertGreaterEqual(curl_send_after["level_num"], 3)
        self.assertFalse(curl_send_after["details"]["pillar_b"]["fast_path"])
        self.assertEqual(curl_send_after["details"]["pillar_b"]["reason"], "TAINT_MEMFD")

        # cloud-init tainted IMDS -> Pillar D CLOUD_METADATA_DENIED + Pillar E L4
        self.assertEqual(ev_by_flow["ci-tainted"]["details"]["pillar_d"]["reason"], "CLOUD_METADATA_DENIED")
        self.assertEqual(ev_by_flow["ci-tainted"]["level"], "L4_LINEAGE_CGROUP_FREEZE")

        # wireguard tainted bare-IP -> Pillar C downgraded to UNTRUSTED + DNS_BYPASS_BARE_IP + Pillar E L4
        self.assertEqual(ev_by_flow["wg-tainted"]["details"]["pillar_c"]["bin_profile"], "UNTRUSTED")
        self.assertEqual(ev_by_flow["wg-tainted"]["details"]["pillar_c"]["reason"], "DNS_BYPASS_BARE_IP")
        self.assertGreaterEqual(ev_by_flow["wg-tainted"]["level_num"], 3)

        # dev_tool tainted admin pivot -> contained L3+
        self.assertGreaterEqual(ev_by_flow["dev-tainted-pivot"]["level_num"], 3)
        self.assertTrue(ev_by_flow["dev-tainted-pivot"]["contained"])

    def test_fork_scm_rights_splice_and_pid_reuse_sync(self) -> None:
        scenario = {
            "scenario_id": "fork-scm-splice-pidreuse",
            "processes": [
                {"pid": 301, "start_time_ns": 1000, "cgroup_id": 301, "binary_path": "/usr/bin/curl", "provenance_tier": 0},
                {"pid": 302, "start_time_ns": 1000, "cgroup_id": 302, "binary_path": "/tmp/evil_child", "provenance_tier": 3, "pkg_verified": False},
            ],
            "events": [
                {"type": "socket_create", "pid": 301, "sock_cookie": 3010, "ts_ns": 1_000_000_000},
                {"type": "socket_connect", "pid": 301, "sock_cookie": 3010, "flow_id": "f-scm", "dst_ip": "93.184.216.34", "dst_port": 443, "dst_domain": "www.example.com", "ts_ns": 1_001_000_000},
                # Untrusted child receives FD via SCM_RIGHTS -> Pillar B severs & taints -> Pillar E L3/L4!
                {"type": "scm_rights_recv", "sender_pid": 301, "recv_pid": 302, "sock_cookie": 3010, "flow_id": "f-scm", "ts_ns": 1_002_000_000},
                # Sensitive splice from SSH_KEY -> Pillar B severs + Pillar E L4!
                {"type": "splice_sensitive_fd", "pid": 301, "sock_cookie": 3010, "sensitive_kind": "SSH_KEY", "flow_id": "f-splice", "ts_ns": 1_003_000_000},
                # PID reuse attempt: same PID 301 but DIFFERENT start_time_ns on socket_sendmsg -> Pillar B PID_REUSE_MISMATCH!
                {"type": "socket_sendmsg", "pid": 301, "start_time_ns": 999999, "sock_cookie": 3010, "flow_id": "f-pidreuse", "ts_ns": 1_004_000_000},
            ],
        }
        res = hu.run_unified_trace(scenario)
        scm_ev = [e for e in res["events"] if e["event_type"] == "scm_rights_recv"][0]
        self.assertEqual(scm_ev["details"]["pillar_b"]["reason"], "SCM_RIGHTS_UNTRUSTED")
        self.assertGreaterEqual(scm_ev["level_num"], 3)
        self.assertTrue(scm_ev["contained"])

        splice_ev = [e for e in res["events"] if e["event_type"] == "splice_sensitive_fd"][0]
        self.assertEqual(splice_ev["details"]["pillar_b"]["reason"], "SENSITIVE_SPLICE")
        self.assertGreaterEqual(splice_ev["level_num"], 3)

        reuse_ev = [e for e in res["events"] if e["flow_id"] == "f-pidreuse"][0]
        self.assertIn(reuse_ev["details"]["pillar_b"]["reason"], {"PID_REUSE_MISMATCH", "UNKNOWN_TASK", "SOCKET_REVOKED"})
        self.assertTrue(reuse_ev["contained"])


class TestPacketToFlowPipelineAndCrossView(unittest.TestCase):
    """Pillar A -> Pillar B (XDP Cross-View), Pillar C (L4 payload), and Pillar E."""

    def test_authorized_tcp_flow_passes_and_ghost_flow_triggers_l4(self) -> None:
        scenario = {
            "scenario_id": "packet-pipeline-and-ghost-flow",
            "processes": [
                {"pid": 401, "start_time_ns": 1000, "cgroup_id": 401, "binary_path": "/usr/bin/firefox", "provenance_tier": 0},
                {"pid": 402, "start_time_ns": 1000, "cgroup_id": 402, "binary_path": "/tmp/rootkit_implant", "provenance_tier": 3, "pkg_verified": False},
            ],
            "events": [
                # Authorized flow: LSM socket_connect registers 5-tuple before wire packets
                {"type": "socket_create", "pid": 401, "sock_cookie": 4010, "ts_ns": 1_000_000_000},
                {"type": "socket_connect", "pid": 401, "sock_cookie": 4010, "flow_id": "legit-tcp", "src_ip": "10.0.0.10", "src_port": 52000, "dst_ip": "93.184.216.34", "dst_port": 443, "dst_domain": "www.example.com", "ts_ns": 1_001_000_000},
                # Full 3-way handshake through Pillar A + XDP cross-view
                {"type": "wire_packet", "pid": 401, "flow_id": "legit-tcp", "builder": "ipv4_tcp", "src_ip": "10.0.0.10", "dst_ip": "93.184.216.34", "sport": 52000, "dport": 443, "seq": 1000, "ack": 0, "tcp_flags": "SYN", "direction": "egress", "ts_ns": 1_002_000_000},
                {"type": "wire_packet", "pid": 401, "flow_id": "legit-tcp", "builder": "ipv4_tcp", "src_ip": "93.184.216.34", "dst_ip": "10.0.0.10", "sport": 443, "dport": 52000, "seq": 5000, "ack": 1001, "tcp_flags": "SYN,ACK", "direction": "ingress", "ts_ns": 1_003_000_000},
                {"type": "wire_packet", "pid": 401, "flow_id": "legit-tcp", "builder": "ipv4_tcp", "src_ip": "10.0.0.10", "dst_ip": "93.184.216.34", "sport": 52000, "dport": 443, "seq": 1001, "ack": 5001, "tcp_flags": "ACK", "direction": "egress", "ts_ns": 1_004_000_000},
                # Unmatched Ghost Flow: outbound wire packet with NO LSM socket authorization!
                {"type": "wire_packet", "pid": 402, "flow_id": "ghost-tcp", "builder": "ipv4_tcp", "src_ip": "10.0.0.10", "dst_ip": "198.51.100.66", "sport": 59999, "dport": 443, "seq": 2000, "ack": 0, "tcp_flags": "SYN", "direction": "egress", "ts_ns": 1_005_000_000},
            ],
        }
        res = hu.run_unified_trace(scenario)
        legit_pkts = [e for e in res["events"] if e["flow_id"] == "legit-tcp" and e["event_type"] == "wire_packet"]
        for lp in legit_pkts:
            self.assertEqual(lp["level"], "L0_PASS")
            self.assertFalse(lp["contained"])
            self.assertEqual(lp["details"]["pillar_a"]["action"], "PASS")

        ghost = [e for e in res["events"] if e["flow_id"] == "ghost-tcp"][0]
        self.assertEqual(ghost["details"]["pillar_b_xdp"]["reason"], "CROSSVIEW_GHOST_FLOW")
        self.assertEqual(ghost["level"], "L4_LINEAGE_CGROUP_FREEZE")
        self.assertTrue(ghost["contained"])
        self.assertGreaterEqual(res["summary"]["crossview_ghost_flows"], 1)

    def test_tcp_overlap_conflict_desync_severs_flow_and_l4_handoff_to_pillar_c(self) -> None:
        # Build real SSH banner on port 443 inside established TCP payload to test A -> C handoff
        ssh_stream = pc.build_ssh_kexinit_stream()
        scenario = {
            "scenario_id": "tcp-overlap-and-a-to-c-handoff",
            "processes": [
                {"pid": 410, "start_time_ns": 1000, "cgroup_id": 410, "binary_path": "/usr/bin/curl", "provenance_tier": 0},
            ],
            "events": [
                {"type": "socket_create", "pid": 410, "sock_cookie": 4100, "ts_ns": 1_000_000_000},
                {"type": "socket_connect", "pid": 410, "sock_cookie": 4100, "flow_id": "desync-flow", "src_ip": "10.0.0.10", "src_port": 53001, "dst_ip": "198.51.100.77", "dst_port": 443, "dst_domain": "evil.example", "ts_ns": 1_001_000_000},
                # 3-way handshake
                {"type": "wire_packet", "pid": 410, "flow_id": "desync-flow", "builder": "ipv4_tcp", "src_ip": "10.0.0.10", "dst_ip": "198.51.100.77", "sport": 53001, "dport": 443, "seq": 1000, "ack": 0, "tcp_flags": "SYN", "direction": "egress", "ts_ns": 1_002_000_000},
                {"type": "wire_packet", "pid": 410, "flow_id": "desync-flow", "builder": "ipv4_tcp", "src_ip": "198.51.100.77", "dst_ip": "10.0.0.10", "sport": 443, "dport": 53001, "seq": 7000, "ack": 1001, "tcp_flags": "SYN,ACK", "direction": "ingress", "ts_ns": 1_003_000_000},
                {"type": "wire_packet", "pid": 410, "flow_id": "desync-flow", "builder": "ipv4_tcp", "src_ip": "10.0.0.10", "dst_ip": "198.51.100.77", "sport": 53001, "dport": 443, "seq": 1001, "ack": 7001, "tcp_flags": "ACK", "direction": "egress", "ts_ns": 1_004_000_000},
                # Segment 1 with SSH masquerading on port 443 -> Pillar A passes, Pillar C catches PROTO_PORT_MISMATCH!
                {"type": "wire_packet", "pid": 410, "flow_id": "desync-flow", "builder": "ipv4_tcp", "src_ip": "10.0.0.10", "dst_ip": "198.51.100.77", "sport": 53001, "dport": 443, "seq": 1001, "ack": 7001, "tcp_flags": "PSH,ACK", "payload_hex": ssh_stream.hex(), "direction": "egress", "ts_ns": 1_005_000_000},
                # Conflicting TCP retransmission at same seq 1001 with DIFFERENT bytes -> Pillar A TCP_OVERLAP_CONFLICT -> Pillar E TIER0 L3!
                {"type": "wire_packet", "pid": 410, "flow_id": "desync-flow", "builder": "ipv4_tcp", "src_ip": "10.0.0.10", "dst_ip": "198.51.100.77", "sport": 53001, "dport": 443, "seq": 1001, "ack": 7001, "tcp_flags": "PSH,ACK", "payload": "XXXX_CONFLICTING_OVERLAP_BYTES_XXXX", "direction": "egress", "ts_ns": 1_006_000_000},
            ],
        }
        res = hu.run_unified_trace(scenario)
        pkts = [e for e in res["events"] if e["event_type"] == "wire_packet"]
        # Packet index 3 (segment 1) must have Pillar C verdict PROTO_PORT_MISMATCH
        self.assertEqual(pkts[3]["details"]["pillar_c"]["reason"], "PROTO_PORT_MISMATCH")
        # Packet index 4 (overlap) must have Pillar A TCP_OVERLAP_CONFLICT and L3+ containment
        self.assertEqual(pkts[4]["details"]["pillar_a"]["reason"], "TCP_OVERLAP_CONFLICT")
        self.assertGreaterEqual(pkts[4]["level_num"], 3)
        self.assertTrue(pkts[4]["contained"])
        self.assertIn("KILLCHAIN_DESYNC_PROTO_EVASION", res["summary"]["killchain_kinds"])


class TestContainmentIsolationAndAllEightKillChains(unittest.TestCase):
    """Verify surgical containment, 0.0% collateral disruption, and all 8 Kill-Chain Narratives."""

    def test_l3_l4_containment_tracking_and_zero_collateral_disruption(self) -> None:
        scenario = {
            "scenario_id": "containment-isolation-zero-collateral",
            "processes": [
                # Attacker in cgroup 500
                {"pid": 500, "start_time_ns": 1000, "cgroup_id": 500, "binary_path": "/usr/bin/evince", "provenance_tier": 0, "capability_class": "OFFLINE_APP"},
                # Unrelated healthy Firefox in cgroup 600
                {"pid": 600, "start_time_ns": 1000, "cgroup_id": 600, "binary_path": "/usr/bin/firefox", "provenance_tier": 0, "capability_class": "WEB_BROWSER"},
                # Unrelated healthy apt in cgroup 601
                {"pid": 601, "start_time_ns": 1000, "cgroup_id": 601, "binary_path": "/usr/bin/apt", "provenance_tier": 0, "capability_class": "SYSTEM_UPDATER"},
            ],
            "events": [
                # DNS seeds for healthy workloads
                {"type": "dns_event", "pid": 600, "qname": "www.example.com", "is_response": True, "answers": [{"ip": "93.184.216.34"}], "ts_ns": 1_000_000_000},
                {"type": "dns_event", "pid": 601, "qname": "security.ubuntu.com", "is_response": True, "answers": [{"ip": "91.189.91.81"}], "ts_ns": 1_001_000_000},

                # Attacker (OFFLINE_APP) acquires taint & breaks out -> L4_LINEAGE_CGROUP_FREEZE on cgroup 500!
                {"type": "process_taint", "pid": 500, "taint": "MEMFD", "ts_ns": 1_002_000_000},
                {"type": "topology_connect", "pid": 500, "flow_id": "atk-1", "dst_ip": "198.51.100.42", "dst_port": 443, "ts_ns": 1_003_000_000},
                # Subsequent attacker event on a NEW flow in frozen cgroup 500 -> already_contained=True, contained=True!
                {"type": "behavior_flow", "pid": 500, "flow_id": "atk-2", "dst_ip": "198.51.100.43", "dst_port": 443, "bytes_out": 200, "bytes_in": 200, "ts_ns": 1_004_000_000},

                # Concurrent unrelated healthy cgroups 600 (firefox) and 601 (apt) continue passing cleanly at L0!
                {"type": "tls_event", "pid": 600, "flow_id": "healthy-ff", "dst_ip": "93.184.216.34", "dst_port": 443, "sni": "www.example.com", "ts_ns": 1_005_000_000},
                {"type": "tls_event", "pid": 601, "flow_id": "healthy-apt", "dst_ip": "91.189.91.81", "dst_port": 443, "sni": "security.ubuntu.com", "is_mirror_verified": True, "ts_ns": 1_006_000_000},
            ],
        }
        res = hu.run_unified_trace(scenario)
        by_flow = {e["flow_id"]: e for e in res["events"]}

        self.assertEqual(by_flow["atk-1"]["level"], "L4_LINEAGE_CGROUP_FREEZE")
        self.assertTrue(by_flow["atk-1"]["contained"])
        self.assertFalse(by_flow["atk-1"]["already_contained"])

        self.assertEqual(by_flow["atk-2"]["level"], "L4_LINEAGE_CGROUP_FREEZE")
        self.assertTrue(by_flow["atk-2"]["contained"])
        self.assertTrue(by_flow["atk-2"]["already_contained"])
        self.assertIn(500, res["summary"]["frozen_cgroups"])
        self.assertNotIn(600, res["summary"]["frozen_cgroups"])
        self.assertNotIn(601, res["summary"]["frozen_cgroups"])

        # 0.0% collateral disruption on unrelated healthy cgroups
        self.assertEqual(by_flow["healthy-ff"]["level"], "L0_PASS")
        self.assertFalse(by_flow["healthy-ff"]["contained"])
        self.assertEqual(by_flow["healthy-apt"]["level"], "L0_PASS")
        self.assertFalse(by_flow["healthy-apt"]["contained"])
        self.assertEqual(res["engine_status"]["modal_popups_emitted"], 0)
        self.assertTrue(res["engine_status"]["canary_healthy"])

        # Verify KILLCHAIN_OFFLINE_ENVELOPE_BREACH synthesized
        self.assertIn("KILLCHAIN_OFFLINE_ENVELOPE_BREACH", res["summary"]["killchain_kinds"])

    def test_all_remaining_killchain_narratives_and_full_spectrum_apt(self) -> None:
        # 1. Full-Spectrum Multi-Pillar APT (A + B + C + D + E):
        #    IPv6 RH0 desync (A) + memfd implant (B) + QUIC v2 spoofed SNI (C) + IMDS pivot + exfil (D) + L4 (E)
        full_apt_events: List[Dict[str, Any]] = [
            # Pillar A: IPv6 RH0 evasion drop
            {"type": "wire_packet", "pid": 700, "flow_id": "apt-pkt", "builder": "ipv6_tcp", "src_ip": "2001:db8::1", "dst_ip": "2001:db8::2", "sport": 55000, "dport": 443, "ext_headers": [(43, "0600000000000000")], "direction": "egress", "ts_ns": 1_000_000_000},
            # Pillar B: MEMFD taint
            {"type": "process_taint", "pid": 700, "taint": "MEMFD", "ts_ns": 1_001_000_000},
            # Pillar C: QUIC v2 Initial to uncached IP (SNI/DNS mismatch / bare IP)
            {"type": "quic_event", "pid": 700, "flow_id": "apt-quic", "version": 2, "dst_ip": "198.51.100.88", "dst_port": 443, "sni": "c2.evil.invalid", "ts_ns": 1_002_000_000},
            # Pillar D: Cloud IMDS pivot
            {"type": "topology_connect", "pid": 700, "flow_id": "apt-imds", "dst_ip": "169.254.169.254", "dst_port": 80, "ts_ns": 1_003_000_000},
            # Pillar D: High-PCR covert QUIC egress
            {"type": "behavior_flow", "pid": 700, "flow_id": "apt-exfil", "dst_ip": "198.51.100.88", "dst_port": 443, "l4_proto": 17, "bytes_out": 200_000, "bytes_in": 100, "quic_pad_ratio": 0.65, "ts_ns": 1_004_000_000},
        ]

        # 2. Kernel Split-View Tamper (rogue BPF_PROG_LOAD + nftables shadow bypass + ghost XDP + crossview audit)
        tamper_events: List[Dict[str, Any]] = [
            {"type": "bpf_prog_load", "pid": 701, "prog_type": "XDP", "ts_ns": 2_000_000_000},
            {"type": "nft_table_op", "pid": 701, "family_name": "inet", "table_name": "evil_bypass", "hook_priority": -500, "is_bypass_or_flush": True, "ts_ns": 2_001_000_000},
            {"type": "crossview_xdp", "pid": 701, "src_ip": "10.0.0.10", "dst_ip": "198.51.100.90", "sport": 55555, "dport": 443, "ts_ns": 2_002_000_000},
            {"type": "crossview_audit", "pid": 701, "ts_ns": 2_003_000_000},
        ]

        # 3. Poisoning Smokescreen (CUSUM drift freeze + covert DNS tunnel)
        poison_events: List[Dict[str, Any]] = []
        t_p = 3_000_000_000
        for ep in range(6):
            for _ in range(10):
                poison_events.append({
                    "type": "calibration_sample", "pid": 702, "capability_class": "DEV_TOOL",
                    "dimension": "exfil", "score": 0.95, "ts_ns": t_p,
                })
                t_p += 1000
            poison_events.append({
                "type": "calibration_epoch", "pid": 702, "capability_class": "DEV_TOOL",
                "dimension": "exfil", "ts_ns": t_p,
            })
            t_p += 1000
        # Pair with DNS tunnel queries on same cgroup 702
        for q_i in range(14):
            lbl = f"a{q_i:02d}9f8e7d6c5b4a3928172635445362718091a2b3c4d5e6f708192a3b"
            poison_events.append({
                "type": "dns_event", "pid": 702, "qname": f"{lbl}.exfil.evil.example",
                "qtype": 16, "ts_ns": t_p + q_i * 100_000,
            })

        scenario = {
            "scenario_id": "all-killchain-narratives",
            "processes": [
                {"pid": 700, "start_time_ns": 1000, "cgroup_id": 700, "binary_path": "/usr/bin/curl", "provenance_tier": 0, "campaign_id": "camp-apt-full"},
                {"pid": 701, "start_time_ns": 1000, "cgroup_id": 701, "uid": 0, "binary_path": "/tmp/rootkit", "provenance_tier": 3, "pkg_verified": False, "campaign_id": "camp-tamper"},
                {"pid": 702, "start_time_ns": 1000, "cgroup_id": 702, "binary_path": "/usr/bin/curl", "provenance_tier": 0, "pkg_verified": True, "campaign_id": "camp-poison"},
            ],
            "events": full_apt_events + tamper_events + poison_events,
        }
        res = hu.run_unified_trace(scenario)
        kinds = set(res["summary"]["killchain_kinds"])

        expected_kinds = {
            "KILLCHAIN_DESYNC_PROTO_EVASION",
            "KILLCHAIN_PROCESS_HIJACK_TO_C2",
            "KILLCHAIN_KERNEL_SPLITVIEW_TAMPER",
            "KILLCHAIN_METADATA_LATERAL_PIVOT",
            "KILLCHAIN_COVERT_QUIC_DNS_EXFIL",
            "KILLCHAIN_POISONING_SMOKESCREEN",
            "KILLCHAIN_FULL_SPECTRUM_MULTI_PILLAR",
        }
        missing = expected_kinds - kinds
        self.assertFalse(missing, f"Missing expected killchain narratives: {missing}; got {kinds}")
        self.assertGreaterEqual(res["summary"]["poisoning_freezes"], 1)
        self.assertEqual(res["summary"]["max_response_level"], "L4_LINEAGE_CGROUP_FREEZE")


class TestH12AtomicReloadsCanaryAndL2Guard(unittest.TestCase):
    """H12: 100 consecutive atomic policy reloads (0 false tamper), Canary rollback, L2 ARP spoof."""

    def test_100_atomic_reloads_zero_false_tamper_and_canary_rollback(self) -> None:
        events: List[Dict[str, Any]] = []
        t = 1_000_000_000
        for i in range(100):
            events.append({"type": "atomic_policy_reload", "ts_ns": t + i * 1_000_000})
        # Audit crossview after 100 reloads -> must remain 100% clean (0 false tamper alerts)
        events.append({"type": "crossview_audit", "pid": 800, "ts_ns": t + 200_000_000})
        # Unsafe global mutation trying to block DNS port 53 -> CanaryHealthWatchdog must roll back!
        events.append({
            "type": "global_policy_mutation", "mutation_id": "bad-dns-block",
            "block_dns_globally": True, "ts_ns": t + 201_000_000,
        })
        # Unsafe global mutation trying to freeze SSH management cgroup 1 -> CanaryHealthWatchdog must roll back!
        events.append({
            "type": "global_policy_mutation", "mutation_id": "bad-mgmt-freeze",
            "freeze_cgroups": [1], "ts_ns": t + 202_000_000,
        })
        # L2 ARP gateway pin + spoof attempt
        events.append({
            "type": "l2_event", "pid": 801, "iface_id": 1, "l2_type": "LEARN_PIN",
            "ip": "192.168.1.1", "mac": "00:11:22:33:44:55", "l2_flags": int(pd.L2EvtFlag.IS_GATEWAY),
            "ts_ns": t + 203_000_000,
        })
        events.append({
            "type": "l2_event", "pid": 801, "iface_id": 1, "l2_type": "ARP_REPLY",
            "ip": "192.168.1.1", "mac": "de:ad:be:ef:00:01", "ts_ns": t + 204_000_000,
        })

        scenario = {
            "scenario_id": "h12-atomic-reload-canary-l2",
            "processes": [
                {"pid": 800, "start_time_ns": 1000, "cgroup_id": 1, "binary_path": "/usr/sbin/sshd", "provenance_tier": 0, "is_management_critical": True},
                {"pid": 801, "start_time_ns": 1000, "cgroup_id": 801, "binary_path": "/tmp/arp_spoofer", "provenance_tier": 3, "pkg_verified": False},
            ],
            "events": events,
        }
        res = hu.run_unified_trace(scenario)
        self.assertEqual(res["summary"]["atomic_reloads"], 100)
        audit_ev = [e for e in res["events"] if e["event_type"] == "crossview_audit"][0]
        self.assertEqual(audit_ev["level"], "L0_PASS")
        self.assertFalse(audit_ev["details"]["crossview"]["lsm_unhook_detected"])
        self.assertFalse(audit_ev["details"]["crossview"]["xdp_detach_detected"])

        mut_evs = [e for e in res["events"] if e["event_type"] == "global_policy_mutation"]
        self.assertFalse(mut_evs[0]["details"]["committed"])
        self.assertIn("CANARY_ROLLBACK", mut_evs[0]["details"]["reason"])
        self.assertFalse(mut_evs[1]["details"]["committed"])
        self.assertIn("CANARY_ROLLBACK", mut_evs[1]["details"]["reason"])
        self.assertTrue(res["engine_status"]["canary_healthy"])
        self.assertEqual(res["engine_status"]["canary_rollbacks"], 2)

        l2_spoof = [e for e in res["events"] if e["event_type"] == "l2_event"][-1]
        self.assertEqual(l2_spoof["details"]["pillar_d"]["reason"], "ARP_SPOOF")
        self.assertTrue(l2_spoof["contained"])


class TestSanitizationAlertFloodDeterminismAndCLI(unittest.TestCase):
    """RFC 8259 output hygiene, non-floodable alert queue, byte-identical determinism & CLI."""

    def test_strict_output_sanitization_ansi_c0_c1_bidi(self) -> None:
        evil_sni = "\x1b[31;1mevil\x1b[0m.\u202emoc.elpmaxe\u2066\x00\x07\r\n"
        evil_qname = "\x1b]0;pwned\x07\x9b32mbad\u202dqname.test\x7f\x85"
        evil_path = "/tmp/\x1b[2Jdropper\u202eexe\x00\x01"
        evil_cmd = "sh -c '\x1b[31mcurl\x1b[0m \u202aevil\u2069\t\n'"
        evil_sid = "scen-\x1b[33mANSI\x1b[0m-\u202eBIDI-\x00\x08\x9d0;osc\x9c"

        scenario = {
            "scenario_id": evil_sid,
            "processes": [
                {
                    "pid": 900, "start_time_ns": 1000, "cgroup_id": 900,
                    "binary_path": evil_path, "cmdline": evil_cmd,
                    "provenance_tier": 3, "pkg_verified": False,
                }
            ],
            "events": [
                {"type": "dns_event", "pid": 900, "qname": "clean-wire.example.com", "ts_ns": 1_000_000_000},
                {"type": "direct_policy_eval", "pid": 900, "flow_id": "f-\x1b[31m1\x1b[0m", "dst_domain": evil_sni, "dst_ip": "198.51.100.5", "dst_port": 443, "pillar_c": {"active": True, "p_value": 1e-4, "flags": [evil_qname]}, "ts_ns": 1_001_000_000},
            ],
        }
        res = hu.run_unified_trace(scenario)
        raw_json = hu.canonical_json(res)

        # Strict RFC 8259 parse round-trip
        parsed = json.loads(raw_json)
        self.assertEqual(parsed["canonical_digest"], res["canonical_digest"])

        # ZERO raw ANSI ESC, C0/C1 control chars, or Bidi overrides anywhere in output!
        self.assertNotIn("\x1b", raw_json)
        self.assertNotIn("\\u001b", raw_json.lower())
        self.assertNotIn("\\u202e", raw_json.lower())
        self.assertNotIn("\\u202a", raw_json.lower())
        self.assertNotIn("\\u202d", raw_json.lower())
        self.assertNotIn("\\u2066", raw_json.lower())
        self.assertNotIn("\\u2069", raw_json.lower())
        self.assertNotIn("\\u0000", raw_json.lower())
        self.assertNotIn("\\u0007", raw_json.lower())
        self.assertNotIn("\\u0085", raw_json.lower())
        self.assertNotIn("\\u009b", raw_json.lower())

        def _assert_clean_strings(node: Any) -> None:
            if isinstance(node, str):
                self.assertFalse(hu.has_unsafe_control_or_bidi(node), f"Unsafe string leaked: {node!r}")
            elif isinstance(node, dict):
                for k, v in node.items():
                    _assert_clean_strings(k)
                    _assert_clean_strings(v)
            elif isinstance(node, list):
                for item in node:
                    _assert_clean_strings(item)

        _assert_clean_strings(parsed)

    def test_non_floodable_alert_queue_350_l1_cannot_evict_l3_l4(self) -> None:
        events: List[Dict[str, Any]] = []
        t = 1_000_000_000
        # 5 critical L4 / L3 alerts (crossview ghost flows & MEMFD breakouts)
        for i in range(5):
            events.append({
                "type": "crossview_xdp", "pid": 910, "flow_id": f"crit-ghost-{i}",
                "src_ip": "10.0.0.10", "dst_ip": f"198.51.100.{10 + i}",
                "sport": 40000 + i, "dport": 443, "ts_ns": t + i * 1000,
            })
        # Now flood with 350 L1 noise events from untrusted_new benign web-port lookups!
        for j in range(350):
            events.append({
                "type": "direct_policy_eval", "pid": 911, "flow_id": f"l1-noise-{j}",
                "dst_ip": "93.184.216.34", "dst_port": 443,
                "ts_ns": t + 100_000 + j * 1000,
            })

        scenario = {
            "scenario_id": "alert-queue-flood-test",
            "alert_queue_capacity": 64,
            "processes": [
                {"pid": 910, "start_time_ns": 1000, "cgroup_id": 910, "binary_path": "/tmp/crit_actor", "provenance_tier": 3, "pkg_verified": False},
                {"pid": 911, "start_time_ns": 1000, "cgroup_id": 911, "binary_path": "/tmp/noisy_l1_actor", "provenance_tier": 3, "pkg_verified": False},
            ],
            "events": events,
        }
        res = hu.run_unified_trace(scenario)
        summary = res["summary"]

        # Queue stayed strictly bounded at 64, dropped L1 noise, evicted ZERO L3/L4!
        self.assertLessEqual(summary["alerts_retained"], 64)
        self.assertGreaterEqual(summary["alerts_emitted_total"], 355)
        self.assertEqual(summary["critical_alerts_evicted"], 0)
        self.assertGreater(summary["alerts_dropped_by_level"]["L1"], 280)

        retained_flows = {a["flow_id"] for a in res["alerts"] if a["severity_rank"] >= 3}
        for i in range(5):
            self.assertIn(f"crit-ghost-{i}", retained_flows)

    def test_byte_identical_canonical_determinism_and_cli(self) -> None:
        scenario = {
            "scenario_id": "determinism-and-cli",
            "processes": [
                {"pid": 950, "start_time_ns": 1000, "cgroup_id": 950, "binary_path": "/usr/bin/firefox", "provenance_tier": 0},
                {"pid": 951, "start_time_ns": 1000, "cgroup_id": 951, "binary_path": "/usr/bin/evince", "provenance_tier": 0, "capability_class": "OFFLINE_APP"},
            ],
            "events": [
                {"type": "dns_event", "pid": 950, "qname": "www.example.com", "is_response": True, "answers": [{"ip": "93.184.216.34"}], "ts_ns": 1_000_000_000},
                {"type": "tls_event", "pid": 950, "flow_id": "f-ok", "dst_ip": "93.184.216.34", "dst_port": 443, "sni": "www.example.com", "ts_ns": 1_001_000_000},
                {"type": "process_taint", "pid": 951, "taint": "MEMFD", "ts_ns": 1_002_000_000},
                {"type": "topology_connect", "pid": 951, "flow_id": "f-bad", "dst_ip": "198.51.100.7", "dst_port": 443, "ts_ns": 1_003_000_000},
            ],
        }
        r1 = hu.run_unified_trace(scenario)
        r2 = hu.run_unified_trace(scenario)
        r3 = hu.run_unified_trace(scenario)

        j1 = hu.canonical_json(r1)
        j2 = hu.canonical_json(r2)
        j3 = hu.canonical_json(r3)
        self.assertEqual(j1, j2)
        self.assertEqual(j2, j3)
        self.assertEqual(r1["canonical_digest"], r2["canonical_digest"])

        # CLI end-to-end test: --trace FILE --json-out FILE across 2 runs
        with tempfile.TemporaryDirectory() as tmpdir:
            trace_file = Path(tmpdir) / "trace.json"
            out1 = Path(tmpdir) / "out1.json"
            out2 = Path(tmpdir) / "out2.json"
            trace_file.write_text(json.dumps(scenario), encoding="utf-8")

            for out_f in (out1, out2):
                proc = subprocess.run(
                    [sys.executable, str(BLUE_DIR / "hearthwall_unified.py"), "--trace", str(trace_file), "--json-out", str(out_f)],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(proc.returncode, 0, f"CLI failed:\n{proc.stderr}")

            b1 = out1.read_bytes()
            b2 = out2.read_bytes()
            self.assertEqual(b1, b2)
            cli_parsed = json.loads(b1.decode("utf-8"))
            self.assertEqual(cli_parsed["canonical_digest"], r1["canonical_digest"])


class TestDeepPillarCDSeamAndManagementIsolation(unittest.TestCase):
    """Deep end-to-end checks for Pillar C/D detectors, fork taint sync, L3 surgical sever & RSS stability."""

    def test_fork_taint_inheritance_and_reverse_shell_cadence_l4(self) -> None:
        # Parent python3 gets STDIN_IS_SOCK taint -> forks child -> child inherits taint -> interactive TLS reverse shell!
        events: List[Dict[str, Any]] = [
            {"type": "socket_create", "pid": 1100, "sock_cookie": 11001, "ts_ns": 1_000_000_000},
            {"type": "process_stdin_is_sock", "pid": 1100, "sock_cookie": 11001, "ts_ns": 1_001_000_000},
            {"type": "process_fork", "parent_pid": 1100, "child_pid": 1101, "child_start_ns": 1_002_000_000, "ts_ns": 1_002_000_000},
        ]
        # Interactive alternating small-command / output bursts with human think-time gaps on child 1101
        t = 2_000_000_000
        for turn in range(14):
            # Attacker command (IN -> small)
            events.append({
                "type": "shell_frame", "pid": 1101, "flow_id": "revsh-1",
                "direction": "in", "payload_len": 28, "dst_ip": "198.51.100.33", "dst_port": 443,
                "ts_ns": t,
            })
            # Victim shell output (OUT -> moderate)
            events.append({
                "type": "shell_frame", "pid": 1101, "flow_id": "revsh-1",
                "direction": "out", "payload_len": 320, "dst_ip": "198.51.100.33", "dst_port": 443,
                "ts_ns": t + 45_000_000,
            })
            # Human think gap (~850 ms)
            t += 900_000_000

        scenario = {
            "scenario_id": "fork-taint-and-reverse-shell",
            "processes": [
                {"pid": 1100, "start_time_ns": 1000, "cgroup_id": 1100, "binary_path": "/usr/bin/python3", "provenance_tier": 0},
            ],
            "events": events,
        }
        res = hu.run_unified_trace(scenario)
        fork_ev = [e for e in res["events"] if e["event_type"] == "process_fork"][0]
        self.assertTrue(fork_ev["effective_taint_mask"] & int(pb.Taint.STDIN_IS_SOCK))

        shell_evs = [e for e in res["events"] if e["event_type"] == "shell_frame"]
        self.assertTrue(any(e["level"] == "L4_LINEAGE_CGROUP_FREEZE" and e["contained"] for e in shell_evs))
        self.assertIn("KILLCHAIN_PROCESS_HIJACK_TO_C2", res["summary"]["killchain_kinds"])

    def test_pillar_c_split_tls_dissonance_doq_and_pillar_d_jittered_beacon(self) -> None:
        events: List[Dict[str, Any]] = [
            # DNS seed so IP matches SNI (isolating JA4 stack dissonance!)
            {"type": "dns_event", "pid": 1200, "qname": "cdn.example.org", "is_response": True, "answers": [{"ip": "93.184.216.50"}], "ts_ns": 1_000_000_000},
            # Split-TCP ClientHello from Firefox with TLS 1.2 + OpenSSL encrypt_then_mac (0x0016) -> Pillar C TLS_STACK_DISSONANCE!
            {
                "type": "tls_event", "pid": 1200, "flow_id": "ff-diss",
                "dst_ip": "93.184.216.50", "dst_port": 443, "sni": "cdn.example.org",
                "versions": [0x0303], "ciphers": [0xC02F, 0xC030, 0x009C, 0x009D],
                "include_nss_exts": False, "extra_exts": [(0x0016, "")],
                "tcp_split_bytes": 24, "ts_ns": 1_001_000_000,
            },
            # QUIC v1 DoQ bypass (ALPN "doq" on port 853) from untrusted binary -> Pillar C DOQ_BYPASS!
            {
                "type": "quic_event", "pid": 1201, "flow_id": "doq-1",
                "version": 1, "dst_ip": "1.1.1.1", "dst_port": 853,
                "sni": "dns.cloudflare.com", "alpns": ["doq"], "ts_ns": 1_002_000_000,
            },
        ]
        # Jittered periodic C2 beacon (~10s interval +/- 15% jitter) on pid 1201
        t = 10_000_000_000
        offsets_ms = [10000, 9200, 10800, 9600, 10400, 9800, 10200, 9500, 10500, 9900, 10100, 9700, 10300, 10000, 9400, 10600, 9800, 10200]
        for i, dt_ms in enumerate(offsets_ms):
            t += dt_ms * 1_000_000
            events.append({
                "type": "behavior_flow", "pid": 1201, "flow_id": "beacon-c2",
                "dst_ip": "198.51.100.120", "dst_port": 443,
                "bytes_out": 240, "bytes_in": 180,
                "eval_beacon": (i == len(offsets_ms) - 1),
                "ts_ns": t,
            })

        scenario = {
            "scenario_id": "split-tls-doq-jittered-beacon",
            "processes": [
                {"pid": 1200, "start_time_ns": 1000, "cgroup_id": 1200, "binary_path": "/usr/bin/firefox", "provenance_tier": 0},
                {"pid": 1201, "start_time_ns": 1000, "cgroup_id": 1201, "binary_path": "/tmp/beacon_implant", "provenance_tier": 3, "pkg_verified": False},
            ],
            "events": events,
        }
        res = hu.run_unified_trace(scenario)
        by_flow = {e["flow_id"]: e for e in res["events"]}
        self.assertEqual(by_flow["ff-diss"]["details"]["pillar_c"]["reason"], "TLS_STACK_DISSONANCE")
        self.assertGreaterEqual(by_flow["ff-diss"]["level_num"], 3)
        self.assertIn(by_flow["doq-1"]["details"]["pillar_c"]["reason"], {"DOQ_BYPASS", "DOT_DOQ_BYPASS"})

        beacon_evs = [e for e in res["events"] if e["flow_id"] == "beacon-c2"]
        self.assertTrue(any(e["details"]["pillar_d"]["reason"] in {"BEACON_PERIODIC", "BEACON_MULTI_DST", "BEACON_MARTINGALE"} for e in beacon_evs))
        self.assertIn("KILLCHAIN_COVERT_QUIC_DNS_EXFIL", res["summary"]["killchain_kinds"])

    def test_l3_surgical_flow_sever_preserves_sibling_flow_in_mgmt_cgroup(self) -> None:
        # Management sshd (cgroup 1): tainted bad-flow triggers L4 -> downgraded by management immunity to L3 surgical flow sever!
        # Subsequent event on bad-flow is already_contained=True; sibling healthy flow in cgroup 1 STILL passes L0!
        scenario = {
            "scenario_id": "mgmt-l3-surgical-sever",
            "processes": [
                {"pid": 1300, "start_time_ns": 1000, "cgroup_id": 1, "binary_path": "/usr/sbin/sshd", "provenance_tier": 0, "pkg_verified": True, "is_management_critical": True},
                {"pid": 1301, "start_time_ns": 1000, "cgroup_id": 1, "binary_path": "/usr/sbin/sshd", "provenance_tier": 0, "pkg_verified": True, "is_management_critical": True},
            ],
            "events": [
                # Compromised worker 1300 tries cloud IMDS -> L4 downgraded to L3 surgical sever on flow "bad-mgmt-flow"
                {"type": "process_taint", "pid": 1300, "taint": "MEMFD", "ts_ns": 1_000_000_000},
                {"type": "topology_connect", "pid": 1300, "flow_id": "bad-mgmt-flow", "dst_ip": "169.254.169.254", "dst_port": 80, "ts_ns": 1_001_000_000},
                # Repeat attempt on already-severed flow "bad-mgmt-flow" -> already_contained=True!
                {"type": "behavior_flow", "pid": 1300, "flow_id": "bad-mgmt-flow", "dst_ip": "169.254.169.254", "dst_port": 80, "ts_ns": 1_002_000_000},
                # Clean sibling sshd process 1301 in SAME management cgroup 1 on flow "healthy-admin-ssh" -> L0 PASS!
                {"type": "behavior_flow", "pid": 1301, "flow_id": "healthy-admin-ssh", "dst_ip": "192.168.1.20", "dst_port": 22, "is_active_ssh_mgmt": True, "ts_ns": 1_003_000_000},
            ],
        }
        res = hu.run_unified_trace(scenario)
        bad_evs = [e for e in res["events"] if e["flow_id"] == "bad-mgmt-flow"]
        self.assertEqual(bad_evs[0]["level"], "L3_SURGICAL_FLOW_SEVER")
        self.assertTrue(bad_evs[0]["management_immunity_applied"])
        self.assertTrue(bad_evs[0]["contained"])
        self.assertTrue(bad_evs[1]["already_contained"])
        self.assertTrue(bad_evs[1]["contained"])
        self.assertNotIn(1, res["summary"]["frozen_cgroups"])

        good_ev = [e for e in res["events"] if e["flow_id"] == "healthy-admin-ssh"][0]
        self.assertEqual(good_ev["level"], "L0_PASS")
        self.assertFalse(good_ev["contained"])
        self.assertTrue(res["engine_status"]["canary_healthy"])

    def test_rss_stability_across_20_full_engine_cycles(self) -> None:
        def _rss_kib() -> int:
            with open("/proc/self/statm", "r", encoding="utf-8") as fh:
                parts = fh.read().split()
            return int(parts[1]) * (os.sysconf("SC_PAGE_SIZE") // 1024)

        def _one_cycle() -> None:
            with hu.HearthWallUnifiedEngine() as eng:
                eng.register_process({"pid": 1, "start_time_ns": 100, "cgroup_id": 10, "binary_path": "/usr/bin/curl"})
                eng.packet_engine.process_packet(
                    pa.build_ipv4_tcp("10.0.0.1", "93.184.216.34", 50000, 443, 100, 0, pa.TH_SYN),
                    1_000_000_000, pa.Dir.EGRESS,
                )

        # Warm up glibc arenas & demand-zero pages
        for _ in range(3):
            _one_cycle()
        rss_before = _rss_kib()
        for _ in range(20):
            _one_cycle()
        rss_after = _rss_kib()
        # 20 cycles * 35.7 MiB = 714 MiB if leaking; with zero C11 leaks, RSS growth must stay < 4 MiB
        self.assertLess(rss_after - rss_before, 4 * 1024, f"Potential C11 leak: RSS grew by {(rss_after - rss_before)/1024:.2f} MiB")


class TestCrossPillarSeamRegressions(unittest.TestCase):
    """Dedicated Cycle 7 cross-pillar seam regression tests (WG_SEAM_01 .. WG_SEAM_05 + dual-stack/family)."""

    def test_seam01_b_to_cd_late_taint_propagation_via_flow_id_and_sock_cookie(self) -> None:
        scenario = {
            "scenario_id": "seam01-late-taint-flow-cookie",
            "processes": [
                {"pid": 2001, "start_time_ns": 1000, "cgroup_id": 2001, "binary_path": "/usr/bin/cloud-init", "provenance_tier": 0, "pkg_verified": True, "is_cloud_agent": True},
                {"pid": 2002, "start_time_ns": 1000, "cgroup_id": 2002, "binary_path": "/usr/bin/wireguard", "provenance_tier": 0, "pkg_verified": True, "capability_class": "VPN_TUNNEL", "daemon_caps": ["TUNNEL_ENCAP"]},
            ],
            "events": [
                {"type": "socket_create", "pid": 2001, "sock_cookie": 20010, "ts_ns": 1_000_000_000},
                {"type": "socket_connect", "pid": 2001, "sock_cookie": 20010, "flow_id": "ci-imds-f", "dst_ip": "169.254.169.254", "dst_port": 80, "ts_ns": 1_001_000_000},
                {"type": "socket_create", "pid": 2002, "sock_cookie": 20020, "ts_ns": 1_002_000_000},
                {"type": "socket_connect", "pid": 2002, "sock_cookie": 20020, "flow_id": "wg-bare-f", "dst_ip": "198.51.100.99", "dst_port": 51820, "protocol": 17, "ts_ns": 1_003_000_000},
                # Mid-session taint in Pillar B
                {"type": "process_ptrace", "tracer_pid": 9999, "target_pid": 2001, "ts_ns": 2_000_000_000},
                {"type": "process_taint", "pid": 2002, "taint": "LD_PRELOAD", "ts_ns": 2_001_000_000},
                # Subsequent Pillar D & C events arrive by flow_id/sock_cookie WITHOUT pid and with stale taint_mask=0!
                {"type": "topology_connect", "flow_id": "ci-imds-f", "sock_cookie": 20010, "binary_path": "/usr/bin/cloud-init", "provenance_tier": 0, "pkg_verified": True, "is_cloud_agent": True, "taint_mask": 0, "dst_ip": "169.254.169.254", "dst_port": 80, "ts_ns": 2_002_000_000},
                {"type": "bare_ip_check", "flow_id": "wg-bare-f", "sock_cookie": 20020, "binary_path": "", "provenance_tier": 0, "pkg_verified": True, "bin_profile": "VPN", "dst_ip": "198.51.100.99", "dst_port": 51820, "l4_proto": 17, "ts_ns": 2_003_000_000},
            ],
        }
        res = hu.run_unified_trace(scenario)
        imds_ev = [e for e in res["events"] if e["event_type"] == "topology_connect"][0]
        self.assertEqual(imds_ev["level"], "L4_LINEAGE_CGROUP_FREEZE")
        self.assertTrue(imds_ev["contained"])
        self.assertEqual(imds_ev["details"]["pillar_d"]["reason"], "CLOUD_METADATA_DENIED")
        self.assertNotEqual(imds_ev["effective_taint_mask"], 0)

        wg_ev = [e for e in res["events"] if e["event_type"] == "bare_ip_check"][0]
        self.assertGreaterEqual(wg_ev["level_num"], 3)
        self.assertTrue(wg_ev["contained"])
        self.assertEqual(wg_ev["details"]["pillar_c"]["bin_profile"], "UNTRUSTED")
        self.assertEqual(wg_ev["details"]["pillar_c"]["reason"], "DNS_BYPASS_BARE_IP")

    def test_seam02_a_to_bc_fragmented_l4_dpi_and_dual_stack_canonicalization(self) -> None:
        # 1. Clean 2-fragment IPv4 UDP carrying encrypted RFC 9369 QUIC v2 `doq` on port 853
        doq_ch = pc.build_tls_client_hello_handshake(sni="dns.frag.example", alpns=("doq",), include_quic_tp=True)
        with hu.HearthWallUnifiedEngine() as tmp:
            doq_pkt = pc.build_quic_initial_packet(
                doq_ch, version=pc.QUIC_VERSION_2, dcid=bytes.fromhex("8394c8f03e515708"),
                pn=1, pn_len=2, min_udp_len=1200, crypto=tmp.proto_crypto,
            )
        udp_full = pa.build_ipv4_udp("10.0.0.10", "198.51.100.77", 55555, 853, payload=doq_pkt)[20:]
        f1 = pa.build_ipv4_packet("10.0.0.10", "198.51.100.77", 17, udp_full[:640], ip_id=0x5151, mf=True, frag_off_bytes=0)
        f2 = pa.build_ipv4_packet("10.0.0.10", "198.51.100.77", 17, udp_full[640:], ip_id=0x5151, mf=False, frag_off_bytes=640)

        scenario = {
            "scenario_id": "seam02-frag-dpi-and-dualstack",
            "processes": [
                {"pid": 2101, "start_time_ns": 1000, "cgroup_id": 2101, "binary_path": "/usr/bin/curl", "provenance_tier": 0, "pkg_verified": True},
                {"pid": 2102, "start_time_ns": 1000, "cgroup_id": 2102, "binary_path": "/usr/bin/firefox", "provenance_tier": 0, "pkg_verified": True},
            ],
            "events": [
                # Authorized socket for fragmented DoQ v2 -> Pillar A passes frags, unified reassembles -> Pillar C blocks DOQ_BYPASS at L3+!
                {"type": "socket_create", "pid": 2101, "sock_cookie": 21010, "ts_ns": 1_000_000_000},
                {"type": "socket_connect", "pid": 2101, "sock_cookie": 21010, "flow_id": "frag-doq", "src_ip": "10.0.0.10", "src_port": 55555, "dst_ip": "198.51.100.77", "dst_port": 853, "protocol": 17, "ts_ns": 1_001_000_000},
                {"type": "wire_packet", "pid": 2101, "flow_id": "frag-doq", "raw_hex": f1.hex(), "direction": "egress", "inspect_l4": True, "ts_ns": 1_002_000_000},
                {"type": "wire_packet", "pid": 2101, "flow_id": "frag-doq", "raw_hex": f2.hex(), "direction": "egress", "inspect_l4": True, "ts_ns": 1_003_000_000},
                # Dual-stack AF_INET6 socket registering ::ffff:93.184.216.34 matches IPv4 wire packet cleanly (0 false ghost!)
                {"type": "crossview_lsm", "src_ip": "::ffff:10.0.0.10", "dst_ip": "::ffff:93.184.216.34", "sport": 52123, "dport": 443, "proto": 6, "sock_cookie": 21020, "ts_ns": 1_004_000_000},
                {"type": "crossview_xdp", "pid": 2102, "flow_id": "dualstack-ok", "src_ip": "10.0.0.10", "dst_ip": "93.184.216.34", "sport": 52123, "dport": 443, "proto": 6, "ts_ns": 1_005_000_000},
            ],
        }
        res = hu.run_unified_trace(scenario)
        frag_evs = [e for e in res["events"] if e["event_type"] == "wire_packet"]
        self.assertEqual(frag_evs[0]["level"], "L0_PASS")
        self.assertEqual(frag_evs[1]["details"]["pillar_c"]["action"], "BLOCK")
        self.assertIn(frag_evs[1]["details"]["pillar_c"]["reason"], {"DOQ_BYPASS", "DOT_DOQ_BYPASS"})
        self.assertGreaterEqual(frag_evs[1]["level_num"], 3)
        self.assertTrue(frag_evs[1]["contained"])

        ds_ev = [e for e in res["events"] if e["flow_id"] == "dualstack-ok"][0]
        self.assertEqual(ds_ev["level"], "L0_PASS")
        self.assertEqual(ds_ev["details"]["pillar_b_xdp"]["reason"], "OK")

    def test_seam03_split_worker_same_cgroup_soft_signal_fusion_64bit_cgroup(self) -> None:
        # Use a realistic 56-bit Variant B cgroup ID (> 0x7E00_0000) shared by 3 distinct workers!
        cg56 = (1 << 55) | 0x123456789AB
        scenario = {
            "scenario_id": "seam03-split-cgroup-fusion",
            "processes": [
                {"pid": 2201, "start_time_ns": 1000, "cgroup_id": cg56, "binary_path": "/usr/bin/curl", "provenance_tier": 0},
                {"pid": 2202, "start_time_ns": 1000, "cgroup_id": cg56, "binary_path": "/usr/bin/wget", "provenance_tier": 0},
                {"pid": 2203, "start_time_ns": 1000, "cgroup_id": cg56, "binary_path": "/usr/bin/python3", "provenance_tier": 0},
            ],
            "events": [
                {"type": "direct_policy_eval", "pid": 2201, "flow_id": "w1-a", "dst_ip": "198.51.100.20", "dst_port": 443, "pillar_a": {"score": 0.78, "p_value": 0.006, "flags": ["ttl_chaff"], "active": True}, "ts_ns": 1_000_000_000},
                {"type": "direct_policy_eval", "pid": 2202, "flow_id": "w2-c", "dst_ip": "198.51.100.20", "dst_port": 443, "pillar_c": {"score": 0.80, "p_value": 0.005, "flags": ["sni_dns_mismatch"], "active": True}, "ts_ns": 10_000_000_000},
                {"type": "direct_policy_eval", "pid": 2203, "flow_id": "w3-d", "dst_ip": "198.51.100.20", "dst_port": 443, "pillar_d": {"score": 0.82, "p_value": 0.004, "flags": ["beacon_detected"], "active": True}, "ts_ns": 20_000_000_000},
            ],
        }
        res = hu.run_unified_trace(scenario)
        by_f = {e["flow_id"]: e for e in res["events"]}
        self.assertEqual(by_f["w1-a"]["level_num"], 1)
        self.assertEqual(set(by_f["w2-c"]["active_pillars"]), {"A", "C"})
        self.assertGreaterEqual(by_f["w3-d"]["level_num"], 3)
        self.assertEqual(set(by_f["w3-d"]["active_pillars"]), {"A", "C", "D"})

    def test_seam04_nested_escaped_sanitizer_dict_collision_and_l4_self_flood_queue(self) -> None:
        # 1. Nested CSI/OSC + literal escaped \u001b/\u202e + U+2028 + dict-key collision
        nested = "\x1b[\x1b[0m31mHELLO\x1b]0;\x1b[0mTITLE\x07_\\u001b[31m_\\u202e_\u2028WORLD"
        cleaned = hu.sanitize_text(nested)
        self.assertNotIn("[31m", cleaned)
        self.assertNotIn("0;TITLE", cleaned)
        self.assertNotIn("\\u001b", cleaned.lower())
        self.assertNotIn("\\u202e", cleaned.lower())
        self.assertNotIn("\u2028", cleaned)
        self.assertFalse(hu.has_unsafe_control_or_bidi(cleaned))

        # Dict key collision preservation
        d_clean = hu.sanitize_obj({"\x1b[31mstatus\x1b[0m": "injected", "status": "legit"})
        self.assertEqual(len(d_clean), 2)
        self.assertIn("status", d_clean)
        self.assertIn("status__dup1", d_clean)

        # 2. Duplicate-L4 flood across 280 distinct flow_ids on ONE frozen cgroup must NOT evict distinct L4 target!
        events: List[Dict[str, Any]] = [
            {"type": "crossview_xdp", "pid": 2301, "flow_id": "real-crit-l4", "src_ip": "10.0.0.10", "dst_ip": "198.51.100.55", "sport": 41000, "dport": 443, "ts_ns": 1_000_000_000},
            {"type": "crossview_xdp", "pid": 2302, "flow_id": "decoy-freeze", "src_ip": "10.0.0.10", "dst_ip": "198.51.100.56", "sport": 41001, "dport": 443, "ts_ns": 1_001_000_000},
        ]
        for i in range(280):
            events.append({
                "type": "direct_policy_eval", "pid": 2302, "flow_id": f"decoy-repeat-{i}",
                "dst_ip": "198.51.100.56", "dst_port": 443, "ts_ns": 1_002_000_000 + i * 1000,
            })
        scenario = {
            "scenario_id": "seam04-l4-self-flood",
            "alert_queue_capacity": 64,
            "processes": [
                {"pid": 2301, "start_time_ns": 1000, "cgroup_id": 2301, "binary_path": "/usr/bin/curl", "provenance_tier": 0},
                {"pid": 2302, "start_time_ns": 1000, "cgroup_id": 2302, "binary_path": "/usr/bin/wget", "provenance_tier": 0},
            ],
            "events": events,
        }
        res = hu.run_unified_trace(scenario)
        self.assertEqual(res["summary"]["alerts_dropped_by_level"]["L4"], 0)
        retained_flows = {a["flow_id"] for a in res["alerts"] if a["severity_rank"] == 4}
        self.assertIn("real-crit-l4", retained_flows)

    def test_seam05_frozen_lineage_fork_exec_sub_cgroup_zombie_containment(self) -> None:
        scenario = {
            "scenario_id": "seam05-zombie-fork-exec",
            "processes": [
                {"pid": 2401, "start_time_ns": 1000, "cgroup_id": 2401, "binary_path": "/usr/bin/curl", "provenance_tier": 0, "pkg_verified": True},
            ],
            "events": [
                {"type": "crossview_xdp", "pid": 2401, "flow_id": "parent-freeze", "src_ip": "10.0.0.10", "dst_ip": "198.51.100.10", "sport": 50000, "dport": 443, "ts_ns": 1_000_000_000},
                {"type": "process_fork", "parent_pid": 2401, "child_pid": 2402, "child_start_ns": 1_001_000_000, "ts_ns": 1_001_000_000},
                {"type": "process_exec", "pid": 2402, "start_time_ns": 1_001_000_000, "cgroup_id": 2499, "binary_path": "/usr/bin/curl", "provenance_tier": 0, "pkg_verified": True, "ts_ns": 1_002_000_000},
                {"type": "behavior_flow", "pid": 2402, "flow_id": "zombie-child-flow", "dst_ip": "93.184.216.34", "dst_port": 443, "bytes_out": 200, "bytes_in": 400, "ts_ns": 1_003_000_000},
            ],
        }
        res = hu.run_unified_trace(scenario)
        exec_ev = [e for e in res["events"] if e["event_type"] == "process_exec"][0]
        self.assertEqual(exec_ev["level"], "L4_LINEAGE_CGROUP_FREEZE")
        self.assertTrue(exec_ev["contained"])
        self.assertEqual(exec_ev["details"]["pillar_b"]["reason"], "FROZEN_LINEAGE_EXEC_ESCAPE")

        zombie_ev = [e for e in res["events"] if e["flow_id"] == "zombie-child-flow"][0]
        self.assertEqual(zombie_ev["level"], "L4_LINEAGE_CGROUP_FREEZE")
        self.assertTrue(zombie_ev["contained"])
        self.assertIn(2499, res["summary"]["frozen_cgroups"])

    def test_clean_firefox_same_family_scm_rights_and_apt_mirror_after_exec(self) -> None:
        scenario = {
            "scenario_id": "clean-ff-scm-and-apt-mirror",
            "processes": [
                {"pid": 2501, "start_time_ns": 1000, "uid": 1000, "cgroup_id": 2501, "binary_path": "/usr/bin/firefox", "provenance_tier": 0, "pkg_verified": True, "prov_family_id": 42},
                {"pid": 2503, "start_time_ns": 1000, "uid": 0, "cgroup_id": 2503, "binary_path": "/usr/bin/apt", "provenance_tier": 0, "pkg_verified": True},
            ],
            "events": [
                {"type": "process_fork", "parent_pid": 2501, "child_pid": 2502, "child_start_ns": 1_000_500_000, "ts_ns": 1_000_500_000},
                {"type": "process_exec", "pid": 2502, "start_time_ns": 1_000_500_000, "uid": 1000, "cgroup_id": 2501, "binary_path": "/usr/bin/firefox", "provenance_tier": 0, "pkg_verified": True, "prov_family_id": 42, "ts_ns": 1_000_600_000},
                {"type": "socket_create", "pid": 2501, "sock_cookie": 25010, "ts_ns": 1_001_000_000},
                {"type": "scm_rights_recv", "sender_pid": 2501, "recv_pid": 2502, "sock_cookie": 25010, "flow_id": "ff-sandbox-scm", "ts_ns": 1_002_000_000},
                {"type": "dns_event", "pid": 2503, "qname": "mirror.custom-org.example", "is_response": True, "answers": [{"ip": "91.189.91.81"}], "ts_ns": 1_003_000_000},
                {"type": "tls_event", "pid": 2503, "flow_id": "apt-custom-mirror", "dst_ip": "91.189.91.81", "dst_port": 443, "sni": "mirror.custom-org.example", "ts_ns": 1_004_000_000},
            ],
        }
        res = hu.run_unified_trace(scenario)
        by_f = {e["flow_id"]: e for e in res["events"]}
        self.assertEqual(by_f["ff-sandbox-scm"]["level"], "L0_PASS")
        self.assertEqual(by_f["ff-sandbox-scm"]["details"]["pillar_b"]["action"], "ALLOW")
        self.assertEqual(by_f["apt-custom-mirror"]["level"], "L0_PASS")
        self.assertEqual(res["summary"]["max_response_level"], "L0_PASS")


if __name__ == "__main__":
    unittest.main(verbosity=2)

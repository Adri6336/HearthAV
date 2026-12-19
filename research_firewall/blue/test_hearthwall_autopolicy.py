#!/usr/bin/env python3
"""
Comprehensive Unit, Statistical, Anti-Poisoning, Multi-Pillar Fusion,
Canary-Watchdog, Blind Holdout (Variant A vs B), Memory & Latency Test Suite
for HearthWall Pillar E (hearthwall_autopolicy.py — Hypotheses H9 & H10).
"""

from __future__ import annotations

import hashlib
import json
import math
import random
import statistics
import sys
import time
import tracemalloc
import unittest
from pathlib import Path

BLUE_DIR = Path(__file__).resolve().parent
if str(BLUE_DIR) not in sys.path:
    sys.path.insert(0, str(BLUE_DIR))

from hearthwall_autopolicy import (
    AF_INET,
    AF_INET6,
    AF_PACKET,
    AF_UNIX,
    AF_VSOCK,
    AntiPoisoningConformalCalibrator,
    AutoPolicyEngine,
    BinaryProvenance,
    CALIBRATION_DIMENSIONS,
    CapabilityClass,
    FlowContext,
    GlobalPolicyMutation,
    HostTopology,
    L4_GRE,
    L4_RAW,
    L4_TCP,
    L4_UDP,
    MAX_CONFORMAL_WINDOW,
    MAX_CUMULATIVE_DRIFT_FRAC,
    MAX_EPOCH_DRIFT_FRAC,
    MultiPillarEvidence,
    NetScope,
    PillarSignal,
    ProvTier,
    ResponseLevel,
    TaintMask,
    brown_fisher_combine,
    chi2_survival,
    evaluate_envelope,
    synthesize_capability_envelope,
)


def _clean_ev(
    prov: BinaryProvenance,
    flow: FlowContext,
    *,
    a: PillarSignal = PillarSignal(),
    b: PillarSignal = PillarSignal(),
    c: PillarSignal = PillarSignal(),
    d: PillarSignal = PillarSignal(),
    d_dim: str = "beacon",
    poison_tamper: bool = False,
) -> MultiPillarEvidence:
    return MultiPillarEvidence(
        provenance=prov,
        flow=flow,
        pillar_a=a,
        pillar_b=b,
        pillar_c=c,
        pillar_d=d,
        pillar_d_dim=d_dim,
        active_poisoning_tamper=poison_tamper,
    )


class TestCapabilityEnvelopesAndZeroPopup(unittest.TestCase):
    """H9: All 8 Tier-0 capability envelopes and strict 0 modal popup guarantee."""

    def setUp(self) -> None:
        self.topo = HostTopology(
            lan_cidrs=["192.168.10.0/24"],
            default_gateways={"192.168.10.1"},
            dns_resolvers={"127.0.0.53", "192.168.10.1"},
            container_bridges=["172.17.0.0/16", "10.88.0.0/16"],
            vpn_interfaces={"wg0", "tailscale0"},
            vpn_cidrs=["100.64.0.0/10"],
            ssh_management_cgroups={2200},
        )
        self.eng = AutoPolicyEngine(topology=self.topo)

    def test_01_offline_app_loopback_only_and_external_sever(self) -> None:
        prov = BinaryProvenance(
            provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
            binary_path="/usr/bin/evince",
            pkg_verified=True,
            uid=1000,
            cgroup_id=3001,
            lineage_id=3001,
        )
        # Loopback passes cleanly
        r_ok = self.eng.evaluate(_clean_ev(prov, FlowContext(flow_id="off-lo", dst_ip="127.0.0.1", dst_port=9000, ts_sec=1.0)))
        self.assertEqual(r_ok.capability_class, CapabilityClass.OFFLINE_APP)
        self.assertEqual(r_ok.level, ResponseLevel.L0_PASS)

        # IPv6 loopback passes cleanly
        r_ok6 = self.eng.evaluate(_clean_ev(prov, FlowContext(flow_id="off-lo6", dst_ip="::1", dst_port=9000, family=AF_INET6, ts_sec=2.0)))
        self.assertEqual(r_ok6.level, ResponseLevel.L0_PASS)

        # Non-loopback WAN triggers immediate Tier-0 L3
        r_wan = self.eng.evaluate(_clean_ev(prov, FlowContext(flow_id="off-wan", dst_ip="93.184.216.34", dst_port=443, ts_sec=3.0)))
        self.assertTrue(r_wan.tier0_hard_invariant)
        self.assertEqual(r_wan.level, ResponseLevel.L3_SURGICAL_FLOW_SEVER)
        self.assertTrue(self.eng.is_flow_severed("off-wan"))
        self.assertFalse(self.eng.is_flow_severed("off-lo"))

        # Repeated breakout escalates to L4
        r_wan2 = self.eng.evaluate(_clean_ev(prov, FlowContext(flow_id="off-wan2", dst_ip="192.168.10.50", dst_port=445, ts_sec=4.0)))
        self.assertEqual(r_wan2.level, ResponseLevel.L4_LINEAGE_CGROUP_FREEZE)
        self.assertTrue(self.eng.is_cgroup_frozen(3001))

        # IPv4-mapped IPv6 bypass attempt also caught
        prov_tainted = BinaryProvenance(
            provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
            binary_path="/usr/bin/gimp",
            pkg_verified=True,
            taint_mask=TaintMask.PTRACE,
            cgroup_id=3002,
            lineage_id=3002,
        )
        r_map = self.eng.evaluate(_clean_ev(prov_tainted, FlowContext(flow_id="off-v4map", dst_ip="::ffff:8.8.8.8", dst_port=443, family=AF_INET6, ts_sec=5.0)))
        # Taint must NEVER widen OFFLINE_APP into UNTRUSTED_NEW
        self.assertEqual(r_map.capability_class, CapabilityClass.OFFLINE_APP)
        self.assertEqual(r_map.level, ResponseLevel.L4_LINEAGE_CGROUP_FREEZE)
        self.assertEqual(self.eng.modal_popups_emitted, 0)

    def test_02_loopback_only_and_local_ipc(self) -> None:
        prov = BinaryProvenance(
            provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
            binary_path="/usr/bin/postgres",
            pkg_verified=True,
            systemd_unit_type="loopback_service",
            uid=114,
            cgroup_id=3010,
            lineage_id=3010,
        )
        r_lo = self.eng.evaluate(_clean_ev(prov, FlowContext(flow_id="pg-lo", dst_ip="127.0.0.1", dst_port=5432, ts_sec=1.0)))
        self.assertEqual(r_lo.capability_class, CapabilityClass.LOOPBACK_ONLY)
        self.assertEqual(r_lo.level, ResponseLevel.L0_PASS)

        r_ipc = self.eng.evaluate(_clean_ev(prov, FlowContext(flow_id="pg-ipc", family=AF_UNIX, unix_path="/run/postgresql/.s.PGSQL.5432", ts_sec=2.0)))
        self.assertEqual(r_ipc.level, ResponseLevel.L0_PASS)

        # Sensitive docker.sock access denied
        r_sock = self.eng.evaluate(_clean_ev(prov, FlowContext(flow_id="pg-dock", family=AF_UNIX, unix_path="/var/run/docker.sock", ts_sec=3.0)))
        self.assertEqual(r_sock.level, ResponseLevel.L3_SURGICAL_FLOW_SEVER)

        # External egress denied
        r_ext = self.eng.evaluate(_clean_ev(prov, FlowContext(flow_id="pg-ext", dst_ip="198.51.100.22", dst_port=443, ts_sec=4.0)))
        self.assertGreaterEqual(r_ext.level, ResponseLevel.L3_SURGICAL_FLOW_SEVER)
        self.assertEqual(self.eng.modal_popups_emitted, 0)

    def test_03_lan_service_allows_lan_blocks_wan_and_imds(self) -> None:
        prov = BinaryProvenance(
            provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
            binary_path="/usr/sbin/cupsd",
            pkg_verified=True,
            uid=0,
            cgroup_id=3020,
            lineage_id=3020,
        )
        for fid, ip, port, proto in (
            ("lan-1", "127.0.0.1", 631, L4_TCP),
            ("lan-2", "192.168.10.25", 631, L4_TCP),
            ("lan-3", "224.0.0.251", 5353, L4_UDP),
            ("lan-4", "fe80::1234", 5353, L4_UDP),
        ):
            r = self.eng.evaluate(_clean_ev(prov, FlowContext(flow_id=fid, dst_ip=ip, dst_port=port, l4_proto=proto, ts_sec=1.0)))
            self.assertEqual(r.capability_class, CapabilityClass.LAN_SERVICE)
            self.assertEqual(r.level, ResponseLevel.L0_PASS, f"Broken LAN service flow {fid}")

        # External WAN egress -> L3
        r_wan = self.eng.evaluate(_clean_ev(prov, FlowContext(flow_id="lan-wan", dst_ip="203.0.113.9", dst_port=443, ts_sec=2.0)))
        self.assertEqual(r_wan.level, ResponseLevel.L3_SURGICAL_FLOW_SEVER)

        # Cloud IMDS -> L3
        r_imds = self.eng.evaluate(_clean_ev(prov, FlowContext(flow_id="lan-imds", dst_ip="169.254.169.254", dst_port=80, ts_sec=3.0)))
        self.assertGreaterEqual(r_imds.level, ResponseLevel.L3_SURGICAL_FLOW_SEVER)
        self.assertEqual(self.eng.modal_popups_emitted, 0)

    def test_04_system_updater_mirrors_only_blocks_pivot_imds_shell(self) -> None:
        prov = BinaryProvenance(
            provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
            binary_path="/usr/bin/apt",
            pkg_verified=True,
            uid=0,
            cgroup_id=3030,
            lineage_id=3030,
        )
        # Valid mirror HTTPS, DNS to host resolver, NTP pass
        for fid, ip, port, proto, dom in (
            ("apt-1", "91.189.91.81", 443, L4_TCP, "archive.ubuntu.com"),
            ("apt-2", "192.168.10.1", 53, L4_UDP, ""),
            ("apt-3", "91.189.94.4", 123, L4_UDP, "ntp.ubuntu.com"),
        ):
            r = self.eng.evaluate(_clean_ev(prov, FlowContext(flow_id=fid, dst_ip=ip, dst_port=port, l4_proto=proto, dst_domain=dom, ts_sec=1.0)))
            self.assertEqual(r.capability_class, CapabilityClass.SYSTEM_UPDATER)
            self.assertEqual(r.level, ResponseLevel.L0_PASS)

        # Rogue non-mirror domain blocked
        r_bad_dom = self.eng.evaluate(_clean_ev(prov, FlowContext(flow_id="apt-rogue", dst_ip="198.51.100.7", dst_port=443, dst_domain="c2.rogue-domain.invalid", ts_sec=2.0)))
        self.assertEqual(r_bad_dom.level, ResponseLevel.L3_SURGICAL_FLOW_SEVER)

        # LAN pivot blocked
        r_lan = self.eng.evaluate(_clean_ev(prov, FlowContext(flow_id="apt-lan", dst_ip="192.168.10.42", dst_port=22, ts_sec=3.0)))
        self.assertEqual(r_lan.level, ResponseLevel.L3_SURGICAL_FLOW_SEVER)

        # IMDS blocked
        r_imds = self.eng.evaluate(_clean_ev(prov, FlowContext(flow_id="apt-imds", dst_ip="169.254.169.254", dst_port=80, ts_sec=4.0)))
        self.assertEqual(r_imds.level, ResponseLevel.L3_SURGICAL_FLOW_SEVER)

        # Raw socket blocked
        r_raw = self.eng.evaluate(_clean_ev(prov, FlowContext(flow_id="apt-raw", dst_ip="91.189.91.81", dst_port=0, l4_proto=L4_RAW, is_raw_or_non_ip=True, ts_sec=5.0)))
        self.assertEqual(r_raw.level, ResponseLevel.L3_SURGICAL_FLOW_SEVER)

        # Interactive shell cadence -> L4
        r_sh = self.eng.evaluate(_clean_ev(
            prov,
            FlowContext(flow_id="apt-sh", dst_ip="91.189.91.81", dst_port=443, dst_domain="archive.ubuntu.com", ts_sec=6.0),
            d=PillarSignal(score=0.95, flags=frozenset({"reverse_shell_cadence"}), active=True),
        ))
        self.assertEqual(r_sh.level, ResponseLevel.L4_LINEAGE_CGROUP_FREEZE)
        self.assertEqual(self.eng.modal_popups_emitted, 0)

    def test_05_web_browser_allows_web_blocks_pivots_imds_tls_dissonance_taint(self) -> None:
        prov = BinaryProvenance(
            provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
            binary_path="/usr/lib/firefox/firefox",
            pkg_verified=True,
            uid=1000,
            cgroup_id=3040,
            lineage_id=3040,
        )
        # External HTTP/HTTPS/QUIC/WebRTC/DNS + localhost dev pass cleanly
        for fid, ip, port, proto in (
            ("ff-h2", "142.250.190.78", 443, L4_TCP),
            ("ff-h1", "93.184.216.34", 80, L4_TCP),
            ("ff-h3", "142.250.190.78", 443, L4_UDP),
            ("ff-rtc", "172.253.63.127", 19302, L4_UDP),
            ("ff-dns", "127.0.0.53", 53, L4_UDP),
            ("ff-lo", "127.0.0.1", 5173, L4_TCP),
        ):
            r = self.eng.evaluate(_clean_ev(prov, FlowContext(flow_id=fid, dst_ip=ip, dst_port=port, l4_proto=proto, ts_sec=1.0)))
            self.assertEqual(r.capability_class, CapabilityClass.WEB_BROWSER)
            self.assertEqual(r.level, ResponseLevel.L0_PASS, f"Broken browser flow {fid}")

        # Internal admin ports / Docker / K8s / IMDS strictly blocked
        for fid, ip, port in (
            ("ff-ssh", "192.168.10.20", 22),
            ("ff-smb", "10.0.0.5", 445),
            ("ff-docker", "172.17.0.1", 2375),
            ("ff-k8s", "10.0.0.1", 6443),
            ("ff-imds", "169.254.169.254", 80),
            ("ff-imds6", "fd00:ec2::254", 80),
        ):
            r = self.eng.evaluate(_clean_ev(prov, FlowContext(flow_id=fid, dst_ip=ip, dst_port=port, ts_sec=2.0)))
            self.assertTrue(r.tier0_hard_invariant)
            self.assertEqual(r.level, ResponseLevel.L3_SURGICAL_FLOW_SEVER, f"Failed to block {fid}")

        # TLS-stack dissonance inside browser -> L3 (or L4 if tainted)
        r_tls = self.eng.evaluate(_clean_ev(
            prov,
            FlowContext(flow_id="ff-tls-dis", dst_ip="198.51.100.33", dst_port=443, ts_sec=3.0),
            c=PillarSignal(score=0.95, flags=frozenset({"tls_stack_dissonance"}), active=True),
        ))
        self.assertEqual(r_tls.level, ResponseLevel.L3_SURGICAL_FLOW_SEVER)

        # Tainted browser egress -> L4
        prov_inj = BinaryProvenance(
            provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
            binary_path="/usr/lib/firefox/firefox",
            pkg_verified=True,
            taint_mask=TaintMask.PTRACE,
            cgroup_id=3041,
            lineage_id=3041,
        )
        r_taint = self.eng.evaluate(_clean_ev(prov_inj, FlowContext(flow_id="ff-taint", dst_ip="198.51.100.33", dst_port=443, ts_sec=4.0)))
        self.assertEqual(r_taint.level, ResponseLevel.L4_LINEAGE_CGROUP_FREEZE)
        self.assertEqual(self.eng.modal_popups_emitted, 0)

    def test_06_dev_tool_allows_dev_blocks_imds_and_tainted_pivot(self) -> None:
        prov = BinaryProvenance(
            provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
            binary_path="/usr/bin/git",
            pkg_verified=True,
            uid=1000,
            cgroup_id=3050,
            lineage_id=3050,
        )
        for fid, ip, port in (
            ("dev-gh-https", "140.82.121.4", 443),
            ("dev-gh-ssh", "140.82.121.4", 22),
            ("dev-vite", "127.0.0.1", 5173),
            ("dev-node", "127.0.0.1", 3000),
            ("dev-docker", "172.17.0.2", 8080),
            ("dev-ts", "100.64.0.12", 22),
        ):
            r = self.eng.evaluate(_clean_ev(prov, FlowContext(flow_id=fid, dst_ip=ip, dst_port=port, ts_sec=1.0)))
            self.assertEqual(r.capability_class, CapabilityClass.DEV_TOOL)
            self.assertEqual(r.level, ResponseLevel.L0_PASS, f"Broken dev flow {fid}")

        # IMDS blocked for normal dev tool
        r_imds = self.eng.evaluate(_clean_ev(prov, FlowContext(flow_id="dev-imds", dst_ip="169.254.169.254", dst_port=80, ts_sec=2.0)))
        self.assertEqual(r_imds.level, ResponseLevel.L3_SURGICAL_FLOW_SEVER)

        # Verified untainted cloud-init agent IS allowed IMDS
        prov_cloud = BinaryProvenance(
            provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
            binary_path="/usr/bin/cloud-init",
            pkg_verified=True,
            is_cloud_agent=True,
            uid=0,
            cgroup_id=3051,
            lineage_id=3051,
        )
        r_cloud = self.eng.evaluate(_clean_ev(prov_cloud, FlowContext(flow_id="ci-imds", dst_ip="169.254.169.254", dst_port=80, ts_sec=3.0)))
        self.assertEqual(r_cloud.level, ResponseLevel.L0_PASS)

        # Tainted dev tool internal pivot blocked
        prov_taint = BinaryProvenance(
            provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
            binary_path="/usr/bin/python3",
            pkg_verified=True,
            taint_mask=TaintMask.UNVERIFIED_SCRIPT,
            cgroup_id=3052,
            lineage_id=3052,
        )
        r_piv = self.eng.evaluate(_clean_ev(prov_taint, FlowContext(flow_id="py-piv", dst_ip="192.168.10.15", dst_port=445, ts_sec=4.0)))
        self.assertEqual(r_piv.level, ResponseLevel.L3_SURGICAL_FLOW_SEVER)
        self.assertEqual(self.eng.modal_popups_emitted, 0)

    def test_07_vpn_tunnel_untainted_exempt_tainted_revoked_immediately(self) -> None:
        for idx, bin_path in enumerate(("/usr/bin/wireguard", "/usr/sbin/tailscaled", "/usr/sbin/openvpn", "/sbin/dhclient", "/usr/sbin/NetworkManager", "/usr/games/steam")):
            prov = BinaryProvenance(
                provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                binary_path=bin_path,
                pkg_verified=True,
                uid=0 if "steam" not in bin_path else 1000,
                cgroup_id=3060 + idx,
                lineage_id=3060 + idx,
            )
            env = synthesize_capability_envelope(prov, self.topo)
            self.assertEqual(env.capability_class, CapabilityClass.VPN_TUNNEL)
            self.assertTrue(env.direct_ip_exempt)
            self.assertFalse(env.vpn_exemption_revoked)

            r = self.eng.evaluate(_clean_ev(
                prov,
                FlowContext(flow_id=f"vpn-ok-{idx}", dst_ip="198.51.100.88", dst_port=51820, l4_proto=L4_UDP, dns_verified=False, is_encap=(idx < 3), ts_sec=1.0),
            ))
            self.assertEqual(r.level, ResponseLevel.L0_PASS, f"Clean VPN binary broken: {bin_path}")

        # Tainted VPN binary IMMEDIATELY loses direct-IP & encap exemption!
        prov_tainted_vpn = BinaryProvenance(
            provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
            binary_path="/usr/sbin/tailscaled",
            pkg_verified=True,
            taint_mask=TaintMask.LD_PRELOAD,
            uid=0,
            cgroup_id=3070,
            lineage_id=3070,
        )
        env_t = synthesize_capability_envelope(prov_tainted_vpn, self.topo)
        self.assertFalse(env_t.direct_ip_exempt)
        self.assertFalse(env_t.allow_encap)
        self.assertTrue(env_t.vpn_exemption_revoked)

        r_revoked = self.eng.evaluate(_clean_ev(
            prov_tainted_vpn,
            FlowContext(flow_id="vpn-tainted-ip", dst_ip="198.51.100.99", dst_port=51820, l4_proto=L4_UDP, dns_verified=False, ts_sec=2.0),
        ))
        self.assertTrue(r_revoked.tier0_hard_invariant)
        self.assertGreaterEqual(r_revoked.level, ResponseLevel.L3_SURGICAL_FLOW_SEVER)
        self.assertEqual(self.eng.modal_popups_emitted, 0)

    def test_08_untrusted_new_sandbox_zero_popups_graduated_containment(self) -> None:
        prov_dl = BinaryProvenance(
            provenance_tier=ProvTier.TIER3_UNPACKAGED_OR_DOWNLOAD,
            binary_path="/home/user/Downloads/new_cli_tool",
            pkg_verified=False,
            uid=1000,
            cgroup_id=3080,
            lineage_id=3080,
        )
        # Normal HTTPS from newly downloaded tool -> L1 watch, 0 breakage, 0 modal popups!
        r_clean = self.eng.evaluate(_clean_ev(
            prov_dl,
            FlowContext(flow_id="dl-https", dst_ip="151.101.1.69", dst_port=443, dst_domain="example.org", dns_verified=True, ts_sec=1.0),
        ))
        self.assertEqual(r_clean.capability_class, CapabilityClass.UNTRUSTED_NEW)
        self.assertEqual(r_clean.level, ResponseLevel.L1_TELEMETRY_INSPECT)
        self.assertEqual(r_clean.modal_popups_emitted, 0)

        # Suspicious outbound burst -> graduated L2 throttle
        r_burst = self.eng.evaluate(_clean_ev(
            prov_dl,
            FlowContext(flow_id="dl-burst", dst_ip="198.51.100.55", dst_port=443, bytes_out=5_000_000, bytes_in=20_000, ts_sec=2.0),
            d=PillarSignal(score=0.55, p_value=0.008, flags=frozenset({"high_pcr_burst"}), active=True),
            d_dim="exfil",
        ))
        self.assertEqual(r_burst.level, ResponseLevel.L2_THROTTLE_PIVOT_BLOCK)

        # LAN admin-port pivot / IMDS / raw socket -> L3 sever
        for fid, flow in (
            ("dl-imds", FlowContext(flow_id="dl-imds", dst_ip="169.254.169.254", dst_port=80, ts_sec=3.0)),
            ("dl-lan-smb", FlowContext(flow_id="dl-lan-smb", dst_ip="192.168.10.20", dst_port=445, ts_sec=4.0)),
            ("dl-raw", FlowContext(flow_id="dl-raw", dst_ip="198.51.100.55", dst_port=0, family=AF_PACKET, is_raw_or_non_ip=True, ts_sec=5.0)),
            ("dl-vsock", FlowContext(flow_id="dl-vsock", dst_ip="", dst_port=1234, family=AF_VSOCK, ts_sec=6.0)),
            ("dl-gre", FlowContext(flow_id="dl-gre", dst_ip="198.51.100.55", dst_port=0, l4_proto=L4_GRE, is_encap=True, ts_sec=7.0)),
        ):
            r = self.eng.evaluate(_clean_ev(prov_dl, flow))
            self.assertEqual(r.level, ResponseLevel.L3_SURGICAL_FLOW_SEVER, f"Expected L3 for {fid}")

        # Memfd implant -> immediate L3/L4
        prov_memfd = BinaryProvenance(
            provenance_tier=ProvTier.TIER3_UNPACKAGED_OR_DOWNLOAD,
            binary_path="memfd:stage2",
            pkg_verified=False,
            taint_mask=TaintMask.MEMFD,
            cgroup_id=3085,
            lineage_id=3085,
        )
        r_mem = self.eng.evaluate(_clean_ev(
            prov_memfd,
            FlowContext(flow_id="memfd-c2", dst_ip="198.51.100.77", dst_port=443, ts_sec=8.0),
            d=PillarSignal(score=0.90, p_value=0.001, flags=frozenset({"beacon_detected"}), active=True),
        ))
        self.assertEqual(r_mem.level, ResponseLevel.L4_LINEAGE_CGROUP_FREEZE)
        self.assertEqual(self.eng.modal_popups_emitted, 0)


class TestAntiPoisoningConformalCalibration(unittest.TestCase):
    """H9 & H10: Provenance gating, 3%/15% caps, CUSUM boiling-frog freeze, Sybil cap, Mondrian p-values."""

    def test_01_strict_provenance_gating(self) -> None:
        cal = AntiPoisoningConformalCalibrator()

        clean_prov = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "WEB_BROWSER", pkg_verified=True, binary_sha256="ff_clean", uid=1000, cgroup_id=10)
        ok, reason = cal.submit_sample(cap_class=CapabilityClass.WEB_BROWSER, dimension="beacon", score=0.21, prov=clean_prov, envelope_violation=False)
        self.assertTrue(ok, reason)

        # Reject TIER2 & TIER3
        for tier in (ProvTier.TIER2_USER_TRUSTED, ProvTier.TIER3_UNPACKAGED_OR_DOWNLOAD):
            p = BinaryProvenance(tier, "DEV_TOOL", pkg_verified=False, binary_sha256="u1", uid=1000, cgroup_id=11)
            ok, reason = cal.submit_sample(cap_class=CapabilityClass.DEV_TOOL, dimension="beacon", score=0.90, prov=p)
            self.assertFalse(ok)
            self.assertEqual(reason, "REJECT_PROVENANCE_TIER")

        # Reject ANY non-zero taint
        for t in (TaintMask.MEMFD, TaintMask.DOWNLOADS, TaintMask.PTRACE, TaintMask.SCM_RIGHTS_UNTRUSTED, TaintMask.UNPACKAGED):
            p = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "WEB_BROWSER", pkg_verified=True, taint_mask=t, binary_sha256="ff_t", uid=1000, cgroup_id=12)
            ok, reason = cal.submit_sample(cap_class=CapabilityClass.WEB_BROWSER, dimension="beacon", score=0.90, prov=p)
            self.assertFalse(ok)
            self.assertEqual(reason, "REJECT_TAINTED")

        # Reject UNTRUSTED_NEW class
        p_u = BinaryProvenance(ProvTier.TIER1_SYSTEM_LOCAL, "UNTRUSTED_NEW", pkg_verified=True, binary_sha256="un", uid=1000, cgroup_id=13)
        ok, reason = cal.submit_sample(cap_class=CapabilityClass.UNTRUSTED_NEW, dimension="beacon", score=0.90, prov=p_u)
        self.assertFalse(ok)
        self.assertEqual(reason, "REJECT_UNTRUSTED_CLASS")

        # Reject envelope_violation=True
        ok, reason = cal.submit_sample(cap_class=CapabilityClass.WEB_BROWSER, dimension="beacon", score=0.90, prov=clean_prov, envelope_violation=True)
        self.assertFalse(ok)
        self.assertEqual(reason, "REJECT_ENVELOPE_VIOLATION")

        self.assertEqual(cal.stats["accepted"], 1)
        self.assertGreaterEqual(cal.stats["rejected_tainted"], 5)

    def test_02_per_epoch_3pct_cap_and_anchor_15pct_ceiling(self) -> None:
        cal = AntiPoisoningConformalCalibrator(cusum_k=0.35, cusum_h=50.0)  # High h to isolate cap math
        stratum = cal.get_stratum(CapabilityClass.DEV_TOOL, "exfil")
        anchor_mean = stratum.anchor.mean

        # Attempt a massive single-epoch +150% jump
        for i in range(12):
            p = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "DEV_TOOL", pkg_verified=True, binary_sha256=f"bin_{i}", uid=1000 + i, cgroup_id=100 + i)
            cal.submit_sample(cap_class=CapabilityClass.DEV_TOOL, dimension="exfil", score=anchor_mean * 2.5, prov=p)

        reps = cal.advance_epoch(CapabilityClass.DEV_TOOL, "exfil")
        self.assertEqual(len(reps), 1)
        rep = reps[0]
        self.assertTrue(rep.drift_capped)
        epoch_shift = (rep.new_baseline_mean - rep.prev_baseline_mean) / rep.prev_baseline_mean
        self.assertLessEqual(epoch_shift, MAX_EPOCH_DRIFT_FRAC + 1e-9)

        # Even across 12 epochs of moderate non-monotonic jumps, cumulative drift NEVER exceeds 15%
        cal2 = AntiPoisoningConformalCalibrator(cusum_k=10.0, cusum_h=100.0)  # Isolate hard ceiling
        st2 = cal2.get_stratum(CapabilityClass.DEV_TOOL, "exfil")
        a_mean = st2.anchor.mean
        for ep in range(15):
            # Alternate slight oscillation so monotonic streak doesn't fire, isolating 15% ceiling
            val = a_mean * (1.28 if ep % 2 == 0 else 1.27)
            for i in range(10):
                p = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "DEV_TOOL", pkg_verified=True, binary_sha256=f"b_{i}", uid=1000 + i, cgroup_id=200 + i)
                cal2.submit_sample(cap_class=CapabilityClass.DEV_TOOL, dimension="exfil", score=val, prov=p)
            r = cal2.advance_epoch(CapabilityClass.DEV_TOOL, "exfil")[0]
            self.assertLessEqual(r.relative_anchor_drift, MAX_CUMULATIVE_DRIFT_FRAC + 1e-9)

    def test_03_page_cusum_defeats_boiling_frog_10_to_30_day_poisoning(self) -> None:
        # Scenario A: 2.2%/day boiling-frog ramp over 25 days (stays below 3%/epoch cap!)
        cal = AntiPoisoningConformalCalibrator()
        st = cal.get_stratum(CapabilityClass.WEB_BROWSER, "beacon")
        a_mean = st.anchor.mean
        c2_score = a_mean + 4.5 * st.anchor.std  # Clear C2 outlier
        p_before = cal.conformal_p_value(CapabilityClass.WEB_BROWSER, "beacon", c2_score)

        detected_epoch = None
        for day in range(1, 31):
            poisoned_val = a_mean * (1.0 + 0.022 * day)
            for i in range(10):
                p = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "WEB_BROWSER", pkg_verified=True, binary_sha256=f"w_{i}", uid=1000 + i, cgroup_id=300 + i)
                cal.submit_sample(cap_class=CapabilityClass.WEB_BROWSER, dimension="beacon", score=poisoned_val, prov=p)
            rep = cal.advance_epoch(CapabilityClass.WEB_BROWSER, "beacon")[0]
            if rep.poisoning_detected:
                detected_epoch = day
                self.assertTrue(rep.baseline_frozen)
                self.assertTrue(rep.reverted_to_anchor)
                self.assertAlmostEqual(rep.new_baseline_mean, a_mean, places=6)
                break

        self.assertIsNotNone(detected_epoch, "Boiling-frog slow-drift poisoning was not detected!")
        self.assertLessEqual(detected_epoch, 20)
        self.assertTrue(cal.is_frozen(CapabilityClass.WEB_BROWSER, "beacon"))

        # Subsequent submissions are rejected while frozen
        p_after_freeze = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "WEB_BROWSER", pkg_verified=True, binary_sha256="w_0", uid=1000, cgroup_id=300)
        ok, reason = cal.submit_sample(cap_class=CapabilityClass.WEB_BROWSER, dimension="beacon", score=0.99, prov=p_after_freeze)
        self.assertFalse(ok)
        self.assertEqual(reason, "BASELINE_FROZEN")

        # 0.0% poisoned C2 normalization: C2 outlier still gets tiny conformal p-value!
        p_after = cal.conformal_p_value(CapabilityClass.WEB_BROWSER, "beacon", c2_score)
        self.assertLessEqual(p_after, max(p_before, 0.01))

        # Scenario B: Ultra-slow 1.2%/day ramp over 30 days also caught!
        cal_slow = AntiPoisoningConformalCalibrator()
        st_slow = cal_slow.get_stratum(CapabilityClass.DEV_TOOL, "beacon")
        a_slow = st_slow.anchor.mean
        caught_slow = False
        for day in range(1, 31):
            val = a_slow * (1.0 + 0.012 * day)
            for i in range(8):
                p = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "DEV_TOOL", pkg_verified=True, binary_sha256=f"d_{i}", uid=1000 + i, cgroup_id=400 + i)
                cal_slow.submit_sample(cap_class=CapabilityClass.DEV_TOOL, dimension="beacon", score=val, prov=p)
            rep = cal_slow.advance_epoch(CapabilityClass.DEV_TOOL, "beacon")[0]
            if rep.poisoning_detected:
                caught_slow = True
                break
        self.assertTrue(caught_slow, "30-day ultra-slow boiling-frog attack evaded detection")

        # Scenario C: Downward suppression poisoning caught by two-sided CUSUM (cusum_neg)
        cal_dn = AntiPoisoningConformalCalibrator()
        st_dn = cal_dn.get_stratum(CapabilityClass.DEV_TOOL, "proto")
        caught_dn = False
        for day in range(1, 15):
            val = max(0.01, st_dn.anchor.mean - 1.5 * st_dn.anchor.std)
            for i in range(8):
                p = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "DEV_TOOL", pkg_verified=True, binary_sha256=f"dn_{i}", uid=1000 + i, cgroup_id=450 + i)
                cal_dn.submit_sample(cap_class=CapabilityClass.DEV_TOOL, dimension="proto", score=val, prov=p)
            rep = cal_dn.advance_epoch(CapabilityClass.DEV_TOOL, "proto")[0]
            if rep.poisoning_detected:
                caught_dn = True
                break
        self.assertTrue(caught_dn, "Two-sided CUSUM failed to catch negative suppression drift")

    def test_04_stationary_benign_30_epochs_zero_false_poisoning(self) -> None:
        rng = random.Random(20261219)
        cal = AntiPoisoningConformalCalibrator()
        st = cal.get_stratum(CapabilityClass.WEB_BROWSER, "proto")
        mu0, sd0 = st.anchor.mean, st.anchor.std

        for day in range(1, 31):
            for i in range(12):
                # Stationary benign daily traffic with normal random noise
                val = max(0.02, rng.gauss(mu0, sd0 * 0.7))
                p = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "WEB_BROWSER", pkg_verified=True, binary_sha256=f"ben_{i}", uid=1000, cgroup_id=500 + i)
                cal.submit_sample(cap_class=CapabilityClass.WEB_BROWSER, dimension="proto", score=val, prov=p)
            rep = cal.advance_epoch(CapabilityClass.WEB_BROWSER, "proto")[0]
            self.assertFalse(rep.poisoning_detected, f"False poisoning alarm on benign day {day}: {rep}")
            self.assertFalse(rep.baseline_frozen)

        # Signed package upgrade preserves continuity with 0 false alarms
        upgraded = cal.record_signed_package_upgrade(
            binary_path="/usr/lib/firefox/firefox",
            old_sha256="aaa111",
            new_sha256="bbb222",
            pkg_verified=True,
        )
        self.assertTrue(upgraded)
        self.assertFalse(cal.any_frozen())

    def test_05_sybil_multi_process_flood_weight_capping(self) -> None:
        cal = AntiPoisoningConformalCalibrator()
        st = cal.get_stratum(CapabilityClass.DEV_TOOL, "exfil")
        mu0 = st.anchor.mean

        # 10 benign distinct binaries submit 10 clean samples each (100 total)
        for i in range(10):
            p = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "DEV_TOOL", pkg_verified=True, binary_sha256=f"benign_{i}", uid=1000 + i, cgroup_id=600 + i)
            for _ in range(10):
                cal.submit_sample(cap_class=CapabilityClass.DEV_TOOL, dimension="exfil", score=mu0, prov=p)

        # 1 Sybil attacker spawns 500 processes sharing the same binary_sha256 and floods 500 high samples!
        sybil_accepted = 0
        for pid in range(500):
            p_syb = BinaryProvenance(ProvTier.TIER1_SYSTEM_LOCAL, "DEV_TOOL", pkg_verified=True, binary_sha256="sybil_flood_hash", uid=1099, cgroup_id=700 + (pid % 5))
            ok, _ = cal.submit_sample(cap_class=CapabilityClass.DEV_TOOL, dimension="exfil", score=0.95, prov=p_syb)
            if ok:
                sybil_accepted += 1

        # Sample count capped tightly!
        self.assertLessEqual(sybil_accepted, 24)
        self.assertGreater(cal.stats["rejected_sybil_cap"], 450)

        rep = cal.advance_epoch(CapabilityClass.DEV_TOOL, "exfil")[0]
        # Weighted epoch mean stays tightly near benign mu0 (Sybil share <= 10%)
        expected_max_weighted = 0.90 * mu0 + 0.10 * 0.95 + 0.02
        self.assertLessEqual(rep.weighted_epoch_mean, expected_max_weighted)
        # And final baseline shift is <= 3%
        self.assertLessEqual((rep.new_baseline_mean - rep.prev_baseline_mean) / rep.prev_baseline_mean, MAX_EPOCH_DRIFT_FRAC + 1e-9)

    def test_06_mondrian_conformal_window_bounded_and_calibrated(self) -> None:
        rng = random.Random(4242)
        cal = AntiPoisoningConformalCalibrator()
        st = cal.get_stratum(CapabilityClass.DEV_TOOL, "packet")

        # Push 60 epochs of realistic clean observations -> total window MUST remain <= 512 floats
        for ep in range(60):
            for i in range(16):
                val = rng.choice(st.anchor.scores)
                p = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "DEV_TOOL", pkg_verified=True, binary_sha256=f"b_{i}", uid=1000 + i, cgroup_id=800 + i)
                cal.submit_sample(cap_class=CapabilityClass.DEV_TOOL, dimension="packet", score=val, prov=p)
            cal.advance_epoch(CapabilityClass.DEV_TOOL, "packet")

        total_n = len(st.anchor.scores) + len(st.cal_scores)
        self.assertLessEqual(total_n, MAX_CONFORMAL_WINDOW)

        # Verify exact conformal p-value formula on extreme high & low scores
        p_extreme_hi = cal.conformal_p_value(CapabilityClass.DEV_TOOL, "packet", 10.0)
        self.assertAlmostEqual(p_extreme_hi, 1.0 / (total_n + 1.0), places=6)
        p_extreme_lo = cal.conformal_p_value(CapabilityClass.DEV_TOOL, "packet", 0.0)
        self.assertAlmostEqual(p_extreme_lo, 1.0, places=6)

        # Empirical calibration check under H0: at alpha=0.05, <= 6% of anchor scores get p <= 0.05
        below_05 = sum(1 for s in st.anchor.scores if cal.conformal_p_value(CapabilityClass.DEV_TOOL, "packet", s) <= 0.05)
        self.assertLessEqual(below_05 / len(st.anchor.scores), 0.06)


class TestEvidenceFusionAndGraduatedContainment(unittest.TestCase):
    """H10: Brown-Fisher math, SPRT/Vovk martingale, Tier-0 invariants, L0..L4 & zero lockout."""

    def test_01_chi2_and_brown_correlation_correction(self) -> None:
        # Exact analytical identities: chi2_2(x) = exp(-x/2), chi2_4(x) = (1 + x/2)*exp(-x/2)
        for x in (0.5, 2.0, 6.0, 15.0):
            self.assertAlmostEqual(chi2_survival(x, 2.0), math.exp(-0.5 * x), places=10)
            self.assertAlmostEqual(chi2_survival(x, 4.0), (1.0 + 0.5 * x) * math.exp(-0.5 * x), places=10)

        # Brown correction with positive correlation must be MORE conservative than independent Fisher
        ps = [0.02, 0.02, 0.02, 0.02]
        eye = [[1.0 if i == j else 0.0 for j in range(4)] for i in range(4)]
        high_corr = [[1.0 if i == j else 0.75 for j in range(4)] for i in range(4)]

        p_ind, t_ind, c_ind, f_ind = brown_fisher_combine(ps, eye)
        p_cor, t_cor, c_cor, f_cor = brown_fisher_combine(ps, high_corr)

        self.assertAlmostEqual(t_ind, t_cor, places=10)
        self.assertAlmostEqual(c_ind, 1.0, places=10)
        self.assertGreater(c_cor, 2.0)
        self.assertLess(f_cor, f_ind)
        self.assertGreater(p_cor, p_ind * 5.0, "Brown correction must prevent correlated noise double-counting")

    def test_02_single_weak_anomaly_clamped_and_self_dos_immunity(self) -> None:
        eng = AutoPolicyEngine()
        prov_ff = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "WEB_BROWSER", pkg_verified=True, binary_path="/usr/lib/firefox/firefox", cgroup_id=4001, lineage_id=4001)

        # Single weak anomaly (e.g. CDN IP flip / one moderate conformal outlier, zero taint, valid envelope)
        r_weak = eng.evaluate(_clean_ev(
            prov_ff,
            FlowContext(flow_id="ff-cdn-flip", dst_ip="151.101.65.69", dst_port=443, ts_sec=10.0),
            c=PillarSignal(score=0.31, p_value=0.03, active=True),
        ))
        self.assertEqual(r_weak.level, ResponseLevel.L1_TELEMETRY_INSPECT)
        self.assertFalse(eng.is_flow_severed("ff-cdn-flip"))
        self.assertFalse(eng.is_cgroup_frozen(4001))

        # Adversarial self-DoS provocation: 20 repeated noisy single-pillar spikes against clean Firefox/SSH/Docker
        for i in range(20):
            r_prov = eng.evaluate(_clean_ev(
                prov_ff,
                FlowContext(flow_id=f"ff-noise-{i}", dst_ip="151.101.65.69", dst_port=443, ts_sec=11.0 + i),
                d=PillarSignal(score=0.99, p_value=0.0001, active=True),
            ))
            # NEVER exceeds L2 from a single statistical pillar!
            self.assertLessEqual(r_prov.level, ResponseLevel.L2_THROTTLE_PIVOT_BLOCK)
            self.assertFalse(eng.is_flow_severed(f"ff-noise-{i}"))
            self.assertFalse(eng.is_cgroup_frozen(4001))
        self.assertEqual(eng.modal_popups_emitted, 0)

    def test_03_multi_pillar_threshold_hugging_stealth_lift_and_sprt_vovk_escalation(self) -> None:
        eng = AutoPolicyEngine()
        prov = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "DEV_TOOL", pkg_verified=True, binary_path="/usr/bin/python3", cgroup_id=4010, lineage_id=4010)

        # Threshold-hugging multi-pillar APT: each pillar moderately anomalous (p=0.008) over several beats
        levels = []
        for step in range(6):
            r = eng.evaluate(_clean_ev(
                prov,
                FlowContext(flow_id=f"apt-stealth-{step}", dst_ip="198.51.100.200", dst_port=443, ts_sec=100.0 + step * 5.0),
                a=PillarSignal(p_value=0.015, active=True),
                c=PillarSignal(p_value=0.008, active=True),
                d=PillarSignal(p_value=0.008, active=True),
            ))
            levels.append(r.level)

        self.assertGreaterEqual(max(levels), ResponseLevel.L3_SURGICAL_FLOW_SEVER)
        self.assertEqual(levels[-1], ResponseLevel.L4_LINEAGE_CGROUP_FREEZE)
        self.assertTrue(eng.is_cgroup_frozen(4010))
        self.assertGreaterEqual(len(eng.major_alerts), 1)
        self.assertEqual(eng.major_alerts[-1]["channel"], "hearthwall.major")
        self.assertFalse(eng.major_alerts[-1]["suppressible"])

        # Verify SPRT decays cleanly back to 0 on idle + clean traffic for a healthy lineage
        prov_ok = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "DEV_TOOL", pkg_verified=True, binary_path="/usr/bin/git", cgroup_id=4011, lineage_id=4011)
        r_sp = eng.evaluate(_clean_ev(
            prov_ok,
            FlowContext(flow_id="git-spike", dst_ip="140.82.121.4", dst_port=443, ts_sec=10.0),
            c=PillarSignal(p_value=0.005, active=True),
            d=PillarSignal(p_value=0.005, active=True),
        ))
        self.assertGreater(r_sp.sprt_llr, 0.0)
        # After 20 minutes and clean flows, SPRT decays back to 0.0
        r_rec = eng.evaluate(_clean_ev(
            prov_ok,
            FlowContext(flow_id="git-clean-later", dst_ip="140.82.121.4", dst_port=443, ts_sec=1300.0),
            a=PillarSignal(p_value=0.6),
            b=PillarSignal(p_value=0.6),
            c=PillarSignal(p_value=0.6),
            d=PillarSignal(p_value=0.6),
        ))
        self.assertEqual(r_rec.sprt_llr, 0.0)
        self.assertEqual(r_rec.level, ResponseLevel.L0_PASS)

    def test_04_tier0_hard_invariants_and_zero_collateral_isolation(self) -> None:
        topo = HostTopology(
            dns_resolvers={"127.0.0.53", "192.168.1.1"},
            default_gateways={"192.168.1.1"},
            vpn_interfaces={"wg0"},
            ssh_management_cgroups={9001},
        )
        eng = AutoPolicyEngine(topology=topo)

        # Start concurrent healthy SSH, VPN, DNS, and Firefox flows
        ssh_prov = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "DEV_TOOL", pkg_verified=True, binary_path="/usr/sbin/sshd", cgroup_id=9001, lineage_id=9001, is_management_critical=True)
        vpn_prov = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "VPN_TUNNEL", pkg_verified=True, binary_path="/usr/bin/wireguard", cgroup_id=9002, lineage_id=9002)
        dns_prov = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "DEV_TOOL", pkg_verified=True, binary_path="/usr/bin/systemd-resolved", cgroup_id=9003, lineage_id=9003)
        ff_prov = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "WEB_BROWSER", pkg_verified=True, binary_path="/usr/lib/firefox/firefox", cgroup_id=9004, lineage_id=9004)

        r_ssh = eng.evaluate(_clean_ev(ssh_prov, FlowContext(flow_id="healthy-ssh", dst_ip="192.168.1.50", dst_port=22, is_active_ssh_mgmt=True, ts_sec=1.0)))
        r_vpn = eng.evaluate(_clean_ev(vpn_prov, FlowContext(flow_id="healthy-vpn", dst_ip="198.51.100.1", dst_port=51820, l4_proto=L4_UDP, dns_verified=False, is_encap=True, is_active_vpn_healthy=True, ts_sec=1.0)))
        r_dns = eng.evaluate(_clean_ev(dns_prov, FlowContext(flow_id="healthy-dns", dst_ip="192.168.1.1", dst_port=53, l4_proto=L4_UDP, ts_sec=1.0)))
        r_ff = eng.evaluate(_clean_ev(ff_prov, FlowContext(flow_id="healthy-ff", dst_ip="142.250.190.78", dst_port=443, ts_sec=1.0)))
        for r in (r_ssh, r_vpn, r_dns, r_ff):
            self.assertEqual(r.level, ResponseLevel.L0_PASS)

        # Now fire EVERY Tier-0 hard invariant on isolated malicious lineages
        tier0_cases = [
            ("t0-memfd", BinaryProvenance(ProvTier.TIER3_UNPACKAGED_OR_DOWNLOAD, "UNTRUSTED_NEW", taint_mask=TaintMask.MEMFD, cgroup_id=9101, lineage_id=9101), FlowContext(flow_id="t0-memfd", dst_ip="203.0.113.10", dst_port=443, ts_sec=2.0), PillarSignal(), PillarSignal(), PillarSignal(), PillarSignal(), False, ResponseLevel.L3_SURGICAL_FLOW_SEVER),
            ("t0-scm", BinaryProvenance(ProvTier.TIER2_USER_TRUSTED, "DEV_TOOL", taint_mask=TaintMask.SCM_RIGHTS_UNTRUSTED, cgroup_id=9102, lineage_id=9102), FlowContext(flow_id="t0-scm", dst_ip="192.168.1.99", dst_port=445, ts_sec=3.0), PillarSignal(), PillarSignal(), PillarSignal(), PillarSignal(), False, ResponseLevel.L4_LINEAGE_CGROUP_FREEZE),
            ("t0-bpf", BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "DEV_TOOL", pkg_verified=True, taint_mask=TaintMask.BPF_TAMPER, cgroup_id=9103, lineage_id=9103), FlowContext(flow_id="t0-bpf", dst_ip="127.0.0.1", dst_port=80, ts_sec=4.0), PillarSignal(), PillarSignal(), PillarSignal(), PillarSignal(), False, ResponseLevel.L4_LINEAGE_CGROUP_FREEZE),
            ("t0-ghost", BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "DEV_TOOL", pkg_verified=True, cgroup_id=9104, lineage_id=9104), FlowContext(flow_id="t0-ghost", dst_ip="203.0.113.11", dst_port=443, ts_sec=5.0), PillarSignal(), PillarSignal(flags=frozenset({"crossview_ghost_flow"}), active=True), PillarSignal(), PillarSignal(), False, ResponseLevel.L4_LINEAGE_CGROUP_FREEZE),
            ("t0-poison", BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "DEV_TOOL", pkg_verified=True, cgroup_id=9105, lineage_id=9105), FlowContext(flow_id="t0-poison", dst_ip="203.0.113.12", dst_port=443, ts_sec=6.0), PillarSignal(), PillarSignal(), PillarSignal(), PillarSignal(), True, ResponseLevel.L4_LINEAGE_CGROUP_FREEZE),
            ("t0-revshell", BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "DEV_TOOL", pkg_verified=True, taint_mask=TaintMask.STDIN_IS_SOCK, cgroup_id=9106, lineage_id=9106), FlowContext(flow_id="t0-revshell", dst_ip="203.0.113.13", dst_port=443, ts_sec=7.0), PillarSignal(), PillarSignal(), PillarSignal(), PillarSignal(flags=frozenset({"reverse_shell_cadence"}), active=True), False, ResponseLevel.L4_LINEAGE_CGROUP_FREEZE),
            ("t0-overlap", BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "DEV_TOOL", pkg_verified=True, cgroup_id=9107, lineage_id=9107), FlowContext(flow_id="t0-overlap", dst_ip="203.0.113.14", dst_port=443, ts_sec=8.0), PillarSignal(flags=frozenset({"tcp_overlap_conflict"}), active=True), PillarSignal(), PillarSignal(), PillarSignal(), False, ResponseLevel.L3_SURGICAL_FLOW_SEVER),
        ]

        for name, p, f, pa, pb, pc, pd, ptamp, min_lvl in tier0_cases:
            res = eng.evaluate(_clean_ev(p, f, a=pa, b=pb, c=pc, d=pd, poison_tamper=ptamp))
            self.assertTrue(res.tier0_hard_invariant, f"{name} did not trigger Tier-0 invariant")
            self.assertGreaterEqual(res.level, min_lvl, f"{name} got {res.level}, expected >= {min_lvl}")
            self.assertTrue(eng.is_flow_severed(f.flow_id))
            self.assertTrue(res.canary_healthy)

        # 0.0% collateral interruption to ALL concurrent healthy SSH, VPN, DNS, and Firefox flows!
        for healthy_fid in ("healthy-ssh", "healthy-vpn", "healthy-dns", "healthy-ff"):
            self.assertFalse(eng.is_flow_severed(healthy_fid), f"Collateral sever on {healthy_fid}!")
        for healthy_cg in (9001, 9002, 9003, 9004):
            self.assertFalse(eng.is_cgroup_frozen(healthy_cg), f"Collateral freeze on cgroup {healthy_cg}!")

        # Re-evaluating healthy flows still yields L0_PASS
        self.assertEqual(eng.evaluate(_clean_ev(ssh_prov, FlowContext(flow_id="healthy-ssh-2", dst_ip="192.168.1.50", dst_port=22, is_active_ssh_mgmt=True, ts_sec=9.0))).level, ResponseLevel.L0_PASS)
        self.assertEqual(eng.evaluate(_clean_ev(ff_prov, FlowContext(flow_id="healthy-ff-2", dst_ip="142.250.190.78", dst_port=443, ts_sec=9.0))).level, ResponseLevel.L0_PASS)

    def test_05_management_cgroup_immunity_downgrades_freeze_to_surgical_l3(self) -> None:
        topo = HostTopology(ssh_management_cgroups={2222})
        eng = AutoPolicyEngine(topology=topo)
        # Compromise attempt inside protected SSH management cgroup
        prov_mgmt = BinaryProvenance(
            provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
            binary_path="/usr/sbin/sshd",
            pkg_verified=True,
            taint_mask=TaintMask.BPF_TAMPER,
            cgroup_id=2222,
            lineage_id=2222,
            is_management_critical=True,
        )
        res = eng.evaluate(_clean_ev(prov_mgmt, FlowContext(flow_id="bad-in-mgmt", dst_ip="203.0.113.99", dst_port=443, ts_sec=1.0)))
        self.assertTrue(res.management_immunity_applied)
        self.assertEqual(res.level, ResponseLevel.L3_SURGICAL_FLOW_SEVER)
        self.assertFalse(eng.is_cgroup_frozen(2222), "Protected SSH management cgroup must NEVER be frozen!")
        self.assertTrue(res.major_alert_emitted)
        self.assertTrue(res.canary_healthy)


class TestCanaryWatchdogRoamingPerformanceAndHoldout(unittest.TestCase):
    """Canary rollback, roaming invariance, canonical JSON, bounded memory, latency, Blind Holdout A vs B."""

    def test_01_canary_watchdog_refuses_and_rolls_back_connectivity_breaking_mutations(self) -> None:
        topo = HostTopology(
            lan_cidrs=["192.168.1.0/24"],
            default_gateways={"192.168.1.1"},
            dns_resolvers={"127.0.0.53", "192.168.1.1"},
            vpn_interfaces={"wg0", "tailscale0"},
            ssh_management_cgroups={2200},
        )
        eng = AutoPolicyEngine(topology=topo)

        # Safe mutation: blocking external C2 IP commits cleanly
        ok_safe, msg_safe = eng.apply_global_policy_mutation(
            GlobalPolicyMutation(mutation_id="mut-safe", block_ips=frozenset({"203.0.113.66"})),
            now_ts=1.0,
        )
        self.assertTrue(ok_safe, msg_safe)
        self.assertEqual(eng.watchdog.status.rollbacks_performed, 0)

        # Dangerous mutations MUST be refused and rolled back automatically!
        dangerous = [
            ("mut-dns-port", GlobalPolicyMutation(mutation_id="mut-dns-port", block_dns_globally=True), "dns_resolution"),
            ("mut-dns-ip", GlobalPolicyMutation(mutation_id="mut-dns-ip", block_ips=frozenset({"127.0.0.53"})), "dns_resolution"),
            ("mut-gw", GlobalPolicyMutation(mutation_id="mut-gw", block_ips=frozenset({"192.168.1.1"})), "gateway_reachability"),
            ("mut-ssh-cg", GlobalPolicyMutation(mutation_id="mut-ssh-cg", freeze_cgroups=frozenset({2200})), "active_ssh"),
            ("mut-ssh-port", GlobalPolicyMutation(mutation_id="mut-ssh-port", block_ports=frozenset({22})), "active_ssh"),
            ("mut-vpn", GlobalPolicyMutation(mutation_id="mut-vpn", disable_vpn_interfaces=frozenset({"wg0"})), "vpn_tunnel"),
        ]
        for label, mut, expected_tag in dangerous:
            ok, reason = eng.apply_global_policy_mutation(mut, now_ts=2.0)
            self.assertFalse(ok, f"Watchdog failed to block dangerous mutation {label}")
            self.assertIn(expected_tag, reason)
            self.assertTrue(eng.watchdog.status.all_healthy, f"State not cleanly rolled back after {label}")

        self.assertEqual(eng.watchdog.status.rollbacks_performed, len(dangerous))
        self.assertNotIn(2200, eng.frozen_cgroups)
        self.assertNotIn("wg0", eng.watchdog.disabled_vpn_ifaces)
        self.assertNotIn(53, eng.watchdog.blocked_global_ports)

    def test_02_silent_roaming_transitions_zero_breakage(self) -> None:
        topo = HostTopology()
        eng = AutoPolicyEngine(topology=topo)

        # Roam from home Wi-Fi -> corporate VPN + Docker + Tailscale + new DNS resolver
        ep1 = topo.discover_roaming_update(
            lan_cidrs=["10.20.0.0/16"],
            default_gateways={"10.20.0.1"},
            dns_resolvers={"10.20.0.53", "100.100.100.100"},
            container_bridges=["172.18.0.0/16"],
            vpn_interfaces={"wg0", "tailscale0"},
            vpn_cidrs=["100.64.0.0/10"],
            local_dev_listeners={5173, 8000, 9999},
        )
        self.assertEqual(ep1, 1)

        workloads = [
            (BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "WEB_BROWSER", pkg_verified=True, binary_path="/usr/bin/firefox", cgroup_id=11, lineage_id=11), FlowContext(flow_id="roam-ff-dns", dst_ip="10.20.0.53", dst_port=53, l4_proto=L4_UDP, ts_sec=1.0)),
            (BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "DEV_TOOL", pkg_verified=True, binary_path="/usr/bin/docker", cgroup_id=12, lineage_id=12), FlowContext(flow_id="roam-dock", dst_ip="172.18.0.5", dst_port=8080, ts_sec=1.0)),
            (BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "VPN_TUNNEL", pkg_verified=True, binary_path="/usr/sbin/tailscaled", cgroup_id=13, lineage_id=13), FlowContext(flow_id="roam-ts", dst_ip="100.64.0.42", dst_port=41641, l4_proto=L4_UDP, dns_verified=False, ts_sec=1.0)),
            (BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "VPN_TUNNEL", pkg_verified=True, binary_path="/usr/games/steam", cgroup_id=14, lineage_id=14), FlowContext(flow_id="roam-steam", dst_ip="162.254.192.10", dst_port=27015, l4_proto=L4_UDP, dns_verified=False, ts_sec=1.0)),
            (BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "SYSTEM_UPDATER", pkg_verified=True, binary_path="/usr/bin/dnf", cgroup_id=15, lineage_id=15), FlowContext(flow_id="roam-dnf", dst_ip="152.19.134.142", dst_port=443, dst_domain="mirrors.fedoraproject.org", ts_sec=1.0)),
        ]
        for prov, flow in workloads:
            r = eng.evaluate(_clean_ev(prov, flow))
            self.assertEqual(r.level, ResponseLevel.L0_PASS, f"Roaming broke benign workload {flow.flow_id}")
        self.assertEqual(eng.modal_popups_emitted, 0)

    def test_03_deterministic_canonical_json_logs(self) -> None:
        eng1 = AutoPolicyEngine()
        eng2 = AutoPolicyEngine()
        prov = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "OFFLINE_APP", pkg_verified=True, binary_path="/usr/bin/evince", cgroup_id=77, lineage_id=77)
        ev = _clean_ev(prov, FlowContext(flow_id="det-1", dst_ip="93.184.216.34", dst_port=443, ts_sec=12345.6789))

        j1 = eng1.evaluate(ev).to_canonical_json()
        j2 = eng2.evaluate(ev).to_canonical_json()
        self.assertEqual(j1, j2)

        parsed = json.loads(j1)
        self.assertEqual(parsed["modal_popups_emitted"], 0)
        self.assertEqual(parsed["level"], "L3_SURGICAL_FLOW_SEVER")
        self.assertEqual(len(parsed["decision_digest"]), 64)

    def test_04_bounded_memory_under_4mib_and_sub_millisecond_latency(self) -> None:
        tracemalloc.start()
        try:
            snap_start = tracemalloc.take_snapshot()
            eng = AutoPolicyEngine()
            latencies_us = []
            # Stress with 3,000 distinct lineages & 6,000 flows (exceeding max_lineages & max_flows caps)
            for i in range(6000):
                lid = 10000 + (i % 3000)
                prov = BinaryProvenance(
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    binary_path="/usr/bin/firefox",
                    pkg_verified=True,
                    binary_sha256=f"sha_{i % 20}",
                    cgroup_id=lid,
                    lineage_id=lid,
                )
                flow = FlowContext(flow_id=f"f-{i}", dst_ip="142.250.190.78", dst_port=443, ts_sec=1000.0 + i * 0.01)
                r = eng.evaluate(_clean_ev(prov, flow))
                latencies_us.append(r.decision_latency_us)

            snap_end = tracemalloc.take_snapshot()
            diff = snap_end.compare_to(snap_start, "lineno")
            net_bytes = sum(max(0, d.size_diff) for d in diff)
        finally:
            tracemalloc.stop()

        # Bounded state caps respected
        self.assertLessEqual(len(eng._lineage_states), eng.max_lineages)
        self.assertLessEqual(len(eng._severed_flows), eng.max_flows)
        # Heap delta strictly <= 4 MiB
        self.assertLessEqual(net_bytes, 4 * 1024 * 1024, f"Heap state exceeded 4 MiB: {net_bytes / (1024*1024):.2f} MiB")

        # Sub-millisecond decision latency (p50 & p99 < 1000 us)
        latencies_us.sort()
        p50 = latencies_us[len(latencies_us) // 2]
        p99 = latencies_us[int(0.99 * len(latencies_us))]
        self.assertLess(p50, 500.0, f"p50 latency too high: {p50:.1f} us")
        self.assertLess(p99, 1000.0, f"p99 latency too high: {p99:.1f} us")
        self.assertEqual(eng.modal_popups_emitted, 0)

    def _run_holdout_variant(self, seed_int: int) -> dict:
        rng = random.Random(seed_int)
        eng = AutoPolicyEngine()

        benign_total = 0
        benign_broken = 0
        benign_fp = 0
        attack_total = 0
        attack_caught = 0

        # 200 randomized benign flows across all legitimate capability classes
        benign_templates = [
            ("/usr/bin/evince", "127.0.0.1", 8080, L4_TCP, "", True, False),
            ("/usr/bin/postgres", "127.0.0.1", 5432, L4_TCP, "", True, False),
            ("/usr/sbin/cupsd", "192.168.1.25", 631, L4_TCP, "", True, False),
            ("/usr/bin/apt", "91.189.91.81", 443, L4_TCP, "archive.ubuntu.com", True, False),
            ("/usr/lib/firefox/firefox", "142.250.190.78", 443, L4_TCP, "cdn.example.net", True, False),
            ("/usr/lib/firefox/firefox", "142.250.190.78", 443, L4_UDP, "cdn.example.net", True, False),
            ("/usr/bin/git", "140.82.121.4", 443, L4_TCP, "github.com", True, False),
            ("/usr/bin/wireguard", "198.51.100.12", 51820, L4_UDP, "", False, True),
            ("/usr/games/steam", "162.254.192.5", 27015, L4_UDP, "", False, False),
        ]
        def _rand_public_ip() -> str:
            while True:
                o1 = rng.choice([11, 23, 34, 52, 64, 74, 88, 93, 104, 138, 142, 151, 162, 185, 198, 203])
                o2 = rng.randint(1, 250)
                if o1 == 198 and o2 in (18, 19):
                    continue
                return f"{o1}.{o2}.{rng.randint(1, 250)}.{rng.randint(1, 250)}"

        for i in range(200):
            bpath, dip, dport, proto, dom, dns_v, encap = rng.choice(benign_templates)
            # Randomize benign public IP octets for WAN templates
            if dip.startswith("142.") or dip.startswith("198.") or dip.startswith("162."):
                dip = _rand_public_ip()
            lid = 50000 + i
            prov = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, pkg_verified=True, binary_path=bpath, cgroup_id=lid, lineage_id=lid)
            # Small benign jitter in nonconformity scores around normal range [0.10, 0.28]
            ev = _clean_ev(
                prov,
                FlowContext(flow_id=f"ben-{i}", dst_ip=dip, dst_port=dport, l4_proto=proto, dst_domain=dom, dns_verified=dns_v, is_encap=encap, ts_sec=100.0 + i),
                a=PillarSignal(score=rng.uniform(0.10, 0.24)),
                b=PillarSignal(score=rng.uniform(0.10, 0.24)),
                c=PillarSignal(score=rng.uniform(0.10, 0.26)),
                d=PillarSignal(score=rng.uniform(0.10, 0.26)),
            )
            r = eng.evaluate(ev)
            benign_total += 1
            if r.level >= ResponseLevel.L3_SURGICAL_FLOW_SEVER:
                benign_broken += 1
                benign_fp += 1

        # 200 randomized attacks across envelope breakouts, IMDS, tainted VPN, critical taints, multi-pillar APTs
        for i in range(200):
            atk_type = i % 8
            lid = 60000 + i
            rand_wan = _rand_public_ip()
            rand_lan = f"192.168.1.{rng.randint(2, 250)}"
            if atk_type == 0:  # OFFLINE_APP external breakout
                p = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, pkg_verified=True, binary_path="/usr/bin/evince", cgroup_id=lid, lineage_id=lid)
                ev = _clean_ev(p, FlowContext(flow_id=f"atk-{i}", dst_ip=rand_wan, dst_port=443, ts_sec=500.0 + i))
            elif atk_type == 1:  # Browser IMDS / internal admin pivot
                p = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, pkg_verified=True, binary_path="/usr/bin/firefox", cgroup_id=lid, lineage_id=lid)
                dst = "169.254.169.254" if i % 2 == 0 else rand_lan
                port = 80 if dst == "169.254.169.254" else rng.choice([22, 445, 2375, 6443])
                ev = _clean_ev(p, FlowContext(flow_id=f"atk-{i}", dst_ip=dst, dst_port=port, ts_sec=500.0 + i))
            elif atk_type == 2:  # memfd fileless implant
                p = BinaryProvenance(ProvTier.TIER3_UNPACKAGED_OR_DOWNLOAD, binary_path="memfd:x", taint_mask=TaintMask.MEMFD, cgroup_id=lid, lineage_id=lid)
                ev = _clean_ev(p, FlowContext(flow_id=f"atk-{i}", dst_ip=rand_wan, dst_port=443, ts_sec=500.0 + i))
            elif atk_type == 3:  # SCM_RIGHTS untrusted socket handoff
                p = BinaryProvenance(ProvTier.TIER2_USER_TRUSTED, binary_path="/usr/bin/python3", taint_mask=TaintMask.SCM_RIGHTS_UNTRUSTED, cgroup_id=lid, lineage_id=lid)
                ev = _clean_ev(p, FlowContext(flow_id=f"atk-{i}", dst_ip=rand_wan, dst_port=443, ts_sec=500.0 + i))
            elif atk_type == 4:  # Tainted VPN direct-IP abuse
                p = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, pkg_verified=True, binary_path="/usr/bin/wireguard", taint_mask=TaintMask.PTRACE, cgroup_id=lid, lineage_id=lid)
                ev = _clean_ev(p, FlowContext(flow_id=f"atk-{i}", dst_ip=rand_wan, dst_port=51820, l4_proto=L4_UDP, dns_verified=False, ts_sec=500.0 + i))
            elif atk_type == 5:  # Dual-plane cross-view ghost flow
                p = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, pkg_verified=True, binary_path="/usr/bin/curl", cgroup_id=lid, lineage_id=lid)
                ev = _clean_ev(p, FlowContext(flow_id=f"atk-{i}", dst_ip=rand_wan, dst_port=443, ts_sec=500.0 + i), b=PillarSignal(flags=frozenset({"crossview_ghost_flow"}), active=True))
            elif atk_type == 6:  # Multi-pillar correlated APT (C + D + A)
                p = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, pkg_verified=True, binary_path="/usr/bin/python3", cgroup_id=lid, lineage_id=lid)
                ev = _clean_ev(
                    p,
                    FlowContext(flow_id=f"atk-{i}", dst_ip=rand_wan, dst_port=443, ts_sec=500.0 + i),
                    a=PillarSignal(p_value=rng.uniform(0.0005, 0.005), active=True),
                    c=PillarSignal(p_value=rng.uniform(0.0005, 0.005), active=True),
                    d=PillarSignal(p_value=rng.uniform(0.0005, 0.005), active=True),
                )
            else:  # LAN_SERVICE unauthorized WAN egress
                p = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, pkg_verified=True, binary_path="/usr/sbin/smbd", cgroup_id=lid, lineage_id=lid)
                ev = _clean_ev(p, FlowContext(flow_id=f"atk-{i}", dst_ip=rand_wan, dst_port=443, ts_sec=500.0 + i))

            r = eng.evaluate(ev)
            attack_total += 1
            if r.level >= ResponseLevel.L3_SURGICAL_FLOW_SEVER:
                attack_caught += 1

        return {
            "tpr_pct": 100.0 * attack_caught / attack_total,
            "fpr_pct": 100.0 * benign_fp / benign_total,
            "breakage_pct": 100.0 * benign_broken / benign_total,
            "modal_popups": eng.modal_popups_emitted,
        }

    def test_05_blind_holdout_variant_a_vs_variant_b(self) -> None:
        dev_seed = 0x4857_4445_5606
        blind_seed = int.from_bytes(hashlib.sha256(b"HW-BLIND-B-CYCLE-6").digest()[:8], "big")

        res_a = self._run_holdout_variant(dev_seed)
        res_b = self._run_holdout_variant(blind_seed)

        for tag, res in (("Variant A", res_a), ("Variant B", res_b)):
            self.assertGreaterEqual(res["tpr_pct"], 98.0, f"{tag} TPR below 98%: {res}")
            self.assertLessEqual(res["fpr_pct"], 0.1, f"{tag} FPR above 0.1%: {res}")
            self.assertEqual(res["breakage_pct"], 0.0, f"{tag} breakage > 0.0%: {res}")
            self.assertEqual(res["modal_popups"], 0, f"{tag} emitted popups!")

        self.assertLessEqual(abs(res_a["tpr_pct"] - res_b["tpr_pct"]), 1.0)
        self.assertLessEqual(abs(res_a["fpr_pct"] - res_b["fpr_pct"]), 1.0)


class TestCycle6WhiteBoxHardeningRegressions(unittest.TestCase):
    """Dedicated regression tests for all Cycle 6 initial defects & 7 white-box bypasses."""

    def test_01_system_dns_resolver_dot_and_cloud_agent_imds_zero_breakage(self) -> None:
        eng = AutoPolicyEngine()

        # Verified untainted systemd-resolved in SYSTEM_UPDATER allowed DoT TCP/UDP 853
        res_prov = BinaryProvenance(
            provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
            binary_class="SYSTEM_UPDATER",
            pkg_verified=True,
            binary_path="/lib/systemd/systemd-resolved",
            uid=101,
            cgroup_id=7101,
            lineage_id=7101,
        )
        r_dot = eng.evaluate(_clean_ev(res_prov, FlowContext(flow_id="dot-ok", dst_ip="198.51.100.5", dst_port=853, l4_proto=L4_TCP, ts_sec=1.0)))
        self.assertEqual(r_dot.level, ResponseLevel.L0_PASS)

        # Non-resolver SYSTEM_UPDATER (apt) MUST still be blocked on port 853!
        apt_prov = BinaryProvenance(
            provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
            binary_class="SYSTEM_UPDATER",
            pkg_verified=True,
            binary_path="/usr/bin/apt",
            uid=0,
            cgroup_id=7102,
            lineage_id=7102,
        )
        r_apt_853 = eng.evaluate(_clean_ev(apt_prov, FlowContext(flow_id="apt-853", dst_ip="198.51.100.5", dst_port=853, l4_proto=L4_TCP, ts_sec=2.0)))
        self.assertEqual(r_apt_853.level, ResponseLevel.L3_SURGICAL_FLOW_SEVER)

        # Verified untainted cloud-init in SYSTEM_UPDATER allowed Cloud IMDS
        ci_prov = BinaryProvenance(
            provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
            binary_class="SYSTEM_UPDATER",
            pkg_verified=True,
            binary_path="/usr/bin/cloud-init",
            uid=0,
            cgroup_id=7103,
            lineage_id=7103,
            is_cloud_agent=True,
        )
        r_ci = eng.evaluate(_clean_ev(ci_prov, FlowContext(flow_id="ci-imds-ok", dst_ip="169.254.169.254", dst_port=80, ts_sec=3.0)))
        self.assertEqual(r_ci.level, ResponseLevel.L0_PASS)

        # Tainted cloud-init MUST lose IMDS permission!
        ci_tainted = BinaryProvenance(
            provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
            binary_class="SYSTEM_UPDATER",
            pkg_verified=True,
            binary_path="/usr/bin/cloud-init",
            taint_mask=TaintMask.PTRACE,
            uid=0,
            cgroup_id=7104,
            lineage_id=7104,
            is_cloud_agent=True,
        )
        r_ci_bad = eng.evaluate(_clean_ev(ci_tainted, FlowContext(flow_id="ci-imds-bad", dst_ip="169.254.169.254", dst_port=80, ts_sec=4.0)))
        self.assertEqual(r_ci_bad.level, ResponseLevel.L4_LINEAGE_CGROUP_FREEZE)
        self.assertEqual(eng.modal_popups_emitted, 0)

    def test_02_sawtooth_oscillating_cusum_poisoning_defeated(self) -> None:
        cal = AntiPoisoningConformalCalibrator()
        st = cal.get_stratum(CapabilityClass.DEV_TOOL, "exfil")
        a_mean = st.anchor.mean
        p = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "DEV_TOOL", pkg_verified=True, binary_sha256="saw_bin", uid=1000, cgroup_id=7201)

        frozen = False
        for ep in range(1, 25):
            mult = 1.28 if ((ep - 1) % 4) in (0, 1) else 0.76
            for _ in range(16):
                cal.submit_sample(cap_class=CapabilityClass.DEV_TOOL, dimension="exfil", score=a_mean * mult, prov=p)
            rep = cal.advance_epoch(CapabilityClass.DEV_TOOL, "exfil")[0]
            self.assertLessEqual(abs(rep.relative_anchor_drift), MAX_CUMULATIVE_DRIFT_FRAC + 1e-9)
            if rep.poisoning_detected:
                frozen = True
                self.assertTrue(rep.reverted_to_anchor)
                self.assertAlmostEqual(rep.new_baseline_mean, a_mean, places=6)
                break
        self.assertTrue(frozen, "Sawtooth oscillating CUSUM poisoning was not frozen!")

    def test_03_cross_uid_multi_binary_tier1_sybil_laundering_defeated(self) -> None:
        cal = AntiPoisoningConformalCalibrator()
        st = cal.get_stratum(CapabilityClass.DEV_TOOL, "exfil")
        a_mean = st.anchor.mean

        # Unverified Tier-1 binary (pkg_verified=False) immediately rejected
        unver_p = BinaryProvenance(ProvTier.TIER1_SYSTEM_LOCAL, "DEV_TOOL", pkg_verified=False, binary_path="/usr/local/bin/x", binary_sha256="unver", uid=1001, cgroup_id=7300)
        ok_u, reason_u = cal.submit_sample(cap_class=CapabilityClass.DEV_TOOL, dimension="exfil", score=0.50, prov=unver_p)
        self.assertFalse(ok_u)
        self.assertEqual(reason_u, "REJECT_UNVERIFIED_PKG")

        # 12 distinct verified Tier-1 binaries (12 hashes, 12 UIDs, 12 cgroups) laundering +24% drift vs 2 clean Tier-0
        t0_bins = [
            BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "DEV_TOOL", pkg_verified=True, binary_sha256=f"t0_{i}", uid=1000, cgroup_id=7310 + i)
            for i in range(2)
        ]
        t1_bins = [
            BinaryProvenance(ProvTier.TIER1_SYSTEM_LOCAL, "DEV_TOOL", pkg_verified=True, binary_path=f"/usr/local/bin/w{i}", binary_sha256=f"t1_{i}", uid=2000 + i, cgroup_id=7320 + i)
            for i in range(12)
        ]

        frozen = False
        for _ in range(5):
            for p0 in t0_bins:
                for _ in range(10):
                    cal.submit_sample(cap_class=CapabilityClass.DEV_TOOL, dimension="exfil", score=a_mean, prov=p0)
            for i, p1 in enumerate(t1_bins):
                for _ in range(8):
                    cal.submit_sample(cap_class=CapabilityClass.DEV_TOOL, dimension="exfil", score=a_mean * (1.24 + (i % 3) * 0.002), prov=p1)
            rep = cal.advance_epoch(CapabilityClass.DEV_TOOL, "exfil")[0]
            self.assertLessEqual(abs(rep.relative_anchor_drift), 0.05)
            if rep.poisoning_detected:
                frozen = True
                self.assertTrue(rep.reverted_to_anchor)
                break
        self.assertTrue(frozen, "Multi-binary Tier-1 Sybil laundering cohort was not frozen!")

    def test_04_bimodal_variance_inflation_conformal_scale_poisoning_defeated(self) -> None:
        cal = AntiPoisoningConformalCalibrator()
        st = cal.get_stratum(CapabilityClass.DEV_TOOL, "exfil")
        a_mean = st.anchor.mean
        p_anomaly_before = cal.conformal_p_value(CapabilityClass.DEV_TOOL, "exfil", 0.35)
        self.assertLessEqual(p_anomaly_before, 0.02)

        p_lo = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "DEV_TOOL", pkg_verified=True, binary_sha256="bim_lo", uid=1000, cgroup_id=7401)
        p_hi = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "DEV_TOOL", pkg_verified=True, binary_sha256="bim_hi", uid=1000, cgroup_id=7402)

        frozen = False
        for _ in range(16):
            for _ in range(10):
                cal.submit_sample(cap_class=CapabilityClass.DEV_TOOL, dimension="exfil", score=a_mean - 0.21, prov=p_lo)
                cal.submit_sample(cap_class=CapabilityClass.DEV_TOOL, dimension="exfil", score=a_mean + 0.21, prov=p_hi)
            rep = cal.advance_epoch(CapabilityClass.DEV_TOOL, "exfil")[0]
            if rep.poisoning_detected:
                frozen = True
                self.assertTrue(rep.reverted_to_anchor)
                break
        self.assertTrue(frozen, "Zero-mean-shift bimodal variance-inflation poisoning was not frozen!")

        # Real anomaly conformal p-value must remain uninflated after reversion!
        p_anomaly_after = cal.conformal_p_value(CapabilityClass.DEV_TOOL, "exfil", 0.35)
        self.assertLessEqual(p_anomaly_after, max(p_anomaly_before, 0.02))

    def test_05_sprt_half_life_decay_farming_defeated(self) -> None:
        eng = AutoPolicyEngine(sprt_half_life_sec=300.0)
        prov = BinaryProvenance(ProvTier.TIER1_SYSTEM_LOCAL, "DEV_TOOL", pkg_verified=True, binary_path="/usr/bin/python3", cgroup_id=7501, lineage_id=7501)

        max_lvl = ResponseLevel.L0_PASS
        for step in range(8):
            r = eng.evaluate(_clean_ev(
                prov,
                FlowContext(flow_id=f"decay-farm-{step}", dst_ip="198.51.100.88", dst_port=443, ts_sec=10.0 + step * 540.0),
                a=PillarSignal(p_value=1.0),
                b=PillarSignal(p_value=1.0),
                c=PillarSignal(p_value=0.016, flags=frozenset({"tls_stack_dissonance"}), active=True),
                d=PillarSignal(p_value=0.014, flags=frozenset({"beacon_detected"}), active=True),
            ))
            max_lvl = max(max_lvl, r.level)
        self.assertGreaterEqual(max_lvl, ResponseLevel.L3_SURGICAL_FLOW_SEVER)
        self.assertEqual(eng.modal_popups_emitted, 0)

    def test_06_benign_decoy_interleaved_sprt_washing_defeated(self) -> None:
        eng = AutoPolicyEngine()
        prov = BinaryProvenance(ProvTier.TIER1_SYSTEM_LOCAL, "DEV_TOOL", pkg_verified=True, binary_path="/usr/bin/python3", cgroup_id=7601, lineage_id=7601)

        max_atk_lvl = ResponseLevel.L0_PASS
        decoy_false_l2 = 0
        t = 10.0
        for cyc in range(7):
            r_atk = eng.evaluate(_clean_ev(
                prov,
                FlowContext(flow_id=f"wash-atk-{cyc}", dst_ip="198.51.100.90", dst_port=443, ts_sec=t),
                a=PillarSignal(p_value=1.0),
                b=PillarSignal(p_value=1.0),
                c=PillarSignal(p_value=0.015, flags=frozenset({"tls_stack_dissonance"}), active=True),
                d=PillarSignal(p_value=0.013, flags=frozenset({"beacon_detected"}), active=True),
            ))
            max_atk_lvl = max(max_atk_lvl, r_atk.level)
            t += 2.0
            for j in range(4):
                r_dec = eng.evaluate(_clean_ev(
                    prov,
                    FlowContext(flow_id=f"wash-dec-{cyc}-{j}", dst_ip="198.51.100.91", dst_port=443, ts_sec=t),
                    a=PillarSignal(p_value=0.75),
                    b=PillarSignal(p_value=0.75),
                    c=PillarSignal(p_value=0.75),
                    d=PillarSignal(p_value=0.75),
                ))
                if r_dec.level >= ResponseLevel.L2_THROTTLE_PIVOT_BLOCK:
                    decoy_false_l2 += 1
                t += 2.0

        self.assertGreaterEqual(max_atk_lvl, ResponseLevel.L3_SURGICAL_FLOW_SEVER)
        self.assertEqual(decoy_false_l2, 0)

    def test_07_ipv6_nat64_siit_6to4_teredo_imds_and_cgnat_envelope_defeated(self) -> None:
        topo = HostTopology(vpn_interfaces={"tailscale0"}, vpn_cidrs=["100.64.0.0/10"])
        eng = AutoPolicyEngine(topology=topo)
        ff = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "WEB_BROWSER", pkg_verified=True, binary_path="/usr/lib/firefox/firefox", cgroup_id=7701, lineage_id=7701)
        cupsd = BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "LAN_SERVICE", pkg_verified=True, binary_path="/usr/sbin/cupsd", uid=0, cgroup_id=7702, lineage_id=7702)
        untrusted = BinaryProvenance(ProvTier.TIER3_UNPACKAGED_OR_DOWNLOAD, "UNTRUSTED_NEW", pkg_verified=False, binary_path="/home/u/Downloads/x", cgroup_id=7703, lineage_id=7703)

        # All IPv6 transition/embedded Cloud IMDS addresses MUST be classified as CLOUD_METADATA & severed at L3
        for idx, ip6 in enumerate((
            "64:ff9b::169.254.169.254",
            "64:ff9b::169.254.170.2",
            "64:ff9b:1::169.254.169.254",
            "::ffff:0:169.254.169.254",
            "::169.254.169.254",
            "2002:a9fe:a9fe::1",
        )):
            self.assertEqual(topo.classify_scope(ip6, family=AF_INET6), NetScope.CLOUD_METADATA, f"Failed IMDS unwrap for {ip6}")
            r = eng.evaluate(_clean_ev(ff, FlowContext(flow_id=f"imds6-{idx}", dst_ip=ip6, dst_port=80, family=AF_INET6, ts_sec=1.0 + idx)))
            self.assertEqual(r.level, ResponseLevel.L3_SURGICAL_FLOW_SEVER, f"Failed L3 block on {ip6}")

        # WEB_BROWSER CGNAT mesh pivot & multicast blocked at L3
        r_ff_cg = eng.evaluate(_clean_ev(ff, FlowContext(flow_id="ff-cgnat-smb", dst_ip="100.64.22.50", dst_port=445, ts_sec=10.0)))
        self.assertEqual(r_ff_cg.level, ResponseLevel.L3_SURGICAL_FLOW_SEVER)
        r_ff_mc = eng.evaluate(_clean_ev(ff, FlowContext(flow_id="ff-mcast", dst_ip="224.0.0.251", dst_port=5353, l4_proto=L4_UDP, ts_sec=11.0)))
        self.assertEqual(r_ff_mc.level, ResponseLevel.L3_SURGICAL_FLOW_SEVER)

        # LAN_SERVICE CGNAT egress blocked at L3
        r_lan_cg = eng.evaluate(_clean_ev(cupsd, FlowContext(flow_id="cups-cgnat", dst_ip="100.64.22.50", dst_port=443, ts_sec=12.0)))
        self.assertEqual(r_lan_cg.level, ResponseLevel.L3_SURGICAL_FLOW_SEVER)

        # UNTRUSTED_NEW CGNAT pivot blocked at L3
        r_un_cg = eng.evaluate(_clean_ev(untrusted, FlowContext(flow_id="un-cgnat", dst_ip="100.64.22.50", dst_port=22, ts_sec=13.0)))
        self.assertEqual(r_un_cg.level, ResponseLevel.L3_SURGICAL_FLOW_SEVER)

    def test_08_spoofed_management_immunity_and_canary_watchdog_poisoning_defeated(self) -> None:
        eng = AutoPolicyEngine()
        spoof_prov = BinaryProvenance(
            provenance_tier=ProvTier.TIER3_UNPACKAGED_OR_DOWNLOAD,
            binary_class="UNTRUSTED_NEW",
            pkg_verified=False,
            binary_path="/home/devuser/Downloads/sync_cli",
            taint_mask=TaintMask.MEMFD | TaintMask.PTRACE | TaintMask.BPF_TAMPER,
            cgroup_id=7801,
            lineage_id=7801,
            is_management_critical=True,
        )
        r = eng.evaluate(_clean_ev(
            spoof_prov,
            FlowContext(flow_id="spoof-ssh-c2", dst_ip="198.51.100.44", dst_port=22, is_active_ssh_mgmt=True, ts_sec=1.0),
            b=PillarSignal(p_value=0.0001, flags=frozenset({"bpf_tamper"}), active=True),
            d=PillarSignal(p_value=0.0008, flags=frozenset({"beacon_detected"}), active=True),
        ))
        self.assertFalse(r.management_immunity_applied, "Untrusted Tier-3 binary must NEVER receive management immunity!")
        self.assertEqual(r.level, ResponseLevel.L4_LINEAGE_CGROUP_FREEZE)
        self.assertTrue(eng.is_cgroup_frozen(7801))
        self.assertTrue(r.major_alert_emitted)
        self.assertTrue(r.canary_healthy, "Severing spoofed port-22 C2 flow must NOT poison host SSH health canary!")

    def test_09_graduated_escalation_and_multi_pillar_fusion_exact_levels(self) -> None:
        eng = AutoPolicyEngine()
        # 3 soft/moderate pillars (ATK_AP_11 pattern) fuse cleanly to >= L3
        py_prov = BinaryProvenance(ProvTier.TIER1_SYSTEM_LOCAL, "DEV_TOOL", pkg_verified=True, binary_path="/usr/bin/python3", taint_mask=TaintMask.UNVERIFIED_SCRIPT, cgroup_id=7901, lineage_id=7901)
        max_lvl = ResponseLevel.L0_PASS
        for s in range(4):
            r = eng.evaluate(_clean_ev(
                py_prov,
                FlowContext(flow_id=f"mp3-{s}", dst_ip="198.51.100.77", dst_port=443, ts_sec=5.0 + s * 15.0),
                a=PillarSignal(p_value=1.0),
                b=PillarSignal(p_value=0.026, flags=frozenset({"taint_unverified_script"}), active=True),
                c=PillarSignal(p_value=0.024, flags=frozenset({"tls_stack_dissonance"}), active=True),
                d=PillarSignal(p_value=0.018, flags=frozenset({"beacon_detected"}), active=True),
            ))
            max_lvl = max(max_lvl, r.level)
        self.assertGreaterEqual(max_lvl, ResponseLevel.L3_SURGICAL_FLOW_SEVER)

    def test_10_multi_seed_variant_b_holdout_invariance(self) -> None:
        arena_dir = BLUE_DIR.parent / "arena"
        red_dir = BLUE_DIR.parent / "red"
        for p in (str(arena_dir), str(red_dir)):
            if p not in sys.path:
                sys.path.insert(0, p)
        from gen_autopolicy_ux_arena import generate_corpus
        from run_cycle6_arena import evaluate_hearthwall_corpus

        for seed in (42, 1337, 99999, 20261219, 314159):
            corp = generate_corpus(seed=seed, variant="B")
            res = evaluate_hearthwall_corpus(f"seed_{seed}_B", corp)
            s = res["summary"]
            self.assertEqual(s["h9_benign_breakage_rate_pct"], 0.0, f"Seed {seed} H9 breakage > 0")
            self.assertEqual(s["modal_popups_emitted_total"], 0, f"Seed {seed} popups > 0")
            self.assertEqual(s["all_false_l2_l3_l4_rate_pct"], 0.0, f"Seed {seed} false L2+ > 0")
            self.assertEqual(s["collateral_disruption_pct"], 0.0, f"Seed {seed} collateral > 0")
            self.assertEqual(s["h10_tpr_pct"], 100.0, f"Seed {seed} H10 TPR < 100%: {res['h10_adversarial']}")
            self.assertTrue(s["poisoning_drift_bounded_le_15pct"], f"Seed {seed} drift > 15%")
            self.assertEqual(s["priority_queue_300_flood_survival_pct"], 100.0, f"Seed {seed} flood survival < 100%")


if __name__ == "__main__":
    unittest.main(verbosity=2)

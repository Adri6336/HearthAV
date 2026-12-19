#!/usr/bin/env python3
"""
Comprehensive Unit, Statistical Property & Adversarial Sanity Test Suite
for HearthWall Pillar D (hw_apt_behavior / libhw_behavior.so — Hypotheses H7 & H8).
"""

from __future__ import annotations

import math
import random
import re
import sys
import unittest
from pathlib import Path

BLUE_DIR = Path(__file__).resolve().parent
if str(BLUE_DIR) not in sys.path:
    sys.path.insert(0, str(BLUE_DIR))

from hearthwall_behavior import (
    BehAction,
    BehConfig,
    BehFlag,
    BehReason,
    BehScope,
    BehaviorEngine,
    C_SRC_PATH,
    CapClass,
    ConnEvtFlag,
    DIR_IN,
    DIR_OUT,
    FlowEvtFlag,
    L2EvtFlag,
    L2EvtType,
    L4_ICMP,
    L4_ICMPV6,
    L4_TCP,
    L4_UDP,
    ProvTier,
    TCP_ACK,
    TCP_PSH,
    TaintMask,
    run_benchmark,
)

SEC_NS = 1_000_000_000
MS_NS = 1_000_000


class TestPillarDArchitectureAndBench(unittest.TestCase):
    def test_slab_and_ring_exact_budgets(self) -> None:
        with BehaviorEngine() as eng:
            self.assertEqual(eng.beacon_ring_bytes, 1024)
            self.assertLessEqual(eng.slab_bytes, 12 * 1024 * 1024)
            st = eng.stats()
            self.assertEqual(st["beacon_ring_bytes"], 1024)
            self.assertEqual(st["slab_bytes"], eng.slab_bytes)

    def test_feed_independent_no_hardcoded_blocklist(self) -> None:
        src = C_SRC_PATH.read_text(encoding="utf-8")
        # Ensure zero hardcoded external C2 domains or threat-intel blocklist strings
        forbidden = [
            "cobaltstrike",
            "sliver",
            "metasploit",
            "malware",
            "evil.",
            "c2.example",
            "blocklist_ips",
            "bad_domains",
        ]
        low = src.lower()
        for tok in forbidden:
            self.assertNotIn(tok, low, f"Unexpected hardcoded token in C11 engine: {tok}")

    def test_native_benchmark_under_500ns_p99(self) -> None:
        res = run_benchmark(iters=10000)
        self.assertEqual(res["beacon_ring_bytes"], 1024)
        self.assertLessEqual(res["slab_bytes"], 12 * 1024 * 1024)
        self.assertLess(res["flow_p99_ns"], 500, f"flow p99 exceeded 500ns: {res}")
        self.assertLess(res["shell_p99_ns"], 500, f"shell p99 exceeded 500ns: {res}")
        self.assertLess(res["conn_p99_ns"], 500, f"conn p99 exceeded 500ns: {res}")
        self.assertLess(res["l2_p99_ns"], 500, f"l2 p99 exceeded 500ns: {res}")
        self.assertGreater(res["flow_eps"], 1_000_000.0)


class TestModule1BeaconingEngine(unittest.TestCase):
    def _run_beacon_series(
        self,
        eng: BehaviorEngine,
        lineage_id: int,
        intervals_sec: list[float],
        dst_ips: list[str],
        bytes_out_fn,
        bytes_in_fn,
        dst_port: int = 443,
        l4_proto: int = L4_TCP,
        cap_class: CapClass = CapClass.UNTRUSTED,
        prov_tier: ProvTier = ProvTier.TIER3_UNTRUSTED,
        taint_mask: TaintMask = TaintMask.NONE,
        flags: FlowEvtFlag = FlowEvtFlag.NONE,
    ):
        t = 10_000 * SEC_NS
        max_action = BehAction.PASS
        last_verdict = None
        for idx, dt in enumerate(intervals_sec):
            t += int(max(0.01, dt) * SEC_NS)
            ip = dst_ips[idx % len(dst_ips)]
            v = eng.on_flow_event(
                lineage_id=lineage_id,
                now_ns=t,
                dst_ip=ip,
                dst_port=dst_port,
                l4_proto=l4_proto,
                bytes_out=int(bytes_out_fn(idx)),
                bytes_in=int(bytes_in_fn(idx)),
                cap_class=cap_class,
                prov_tier=prov_tier,
                taint_mask=taint_mask,
                flags=flags,
            )
            last_verdict = v
            if v.action > max_action:
                max_action = v.action
        return max_action, last_verdict

    def test_zero_jitter_and_uniform_jitter_up_to_50pct(self) -> None:
        rng = random.Random(20261219)
        with BehaviorEngine() as eng:
            for idx, jitter in enumerate([0.0, 0.15, 0.30, 0.50]):
                T = 60.0
                dts = [T * (1.0 + rng.uniform(-jitter, jitter)) for _ in range(36)]
                max_act, last_v = self._run_beacon_series(
                    eng,
                    lineage_id=1000 + idx,
                    intervals_sec=dts,
                    dst_ips=[f"198.51.100.{10 + idx}"],
                    bytes_out_fn=lambda i: 128 + (i % 3) * 4,
                    bytes_in_fn=lambda i: 160 + (i % 2) * 8,
                    cap_class=CapClass.UNTRUSTED,
                    prov_tier=ProvTier.TIER3_UNTRUSTED,
                )
                self.assertGreaterEqual(
                    max_act,
                    BehAction.ALERT,
                    f"Failed to detect {int(jitter*100)}% uniform jitter beacon: {last_v}",
                )
                self.assertEqual(
                    max_act,
                    BehAction.BLOCK,
                    f"Expected BLOCK escalation on {int(jitter*100)}% uniform jitter: {last_v}",
                )

    def test_gaussian_50pct_jitter_and_outlier_missed_beacons(self) -> None:
        rng = random.Random(9001)
        with BehaviorEngine() as eng:
            # 50% Gaussian jitter (sigma = 0.25*T, clamped to [0.5T, 1.5T]) + 2 missed beacons
            T = 45.0
            dts = []
            for i in range(40):
                val = rng.gauss(T, 0.24 * T)
                val = max(0.50 * T, min(1.50 * T, val))
                if i in (10, 25):
                    val *= 2.8  # Outlier missed check-in
                dts.append(val)

            max_act, last_v = self._run_beacon_series(
                eng,
                lineage_id=1100,
                intervals_sec=dts,
                dst_ips=["203.0.113.55"],
                bytes_out_fn=lambda i: 192 if i not in (12, 28) else 1024,
                bytes_in_fn=lambda i: 128,
                cap_class=CapClass.SCRIPT_CLI,
                prov_tier=ProvTier.TIER2_USER_TRUSTED,
                taint_mask=TaintMask.UNVERIFIED_SCRIPT,
            )
            self.assertEqual(max_act, BehAction.BLOCK, f"Gaussian + outlier beacon missed: {last_v}")
            self.assertLess(last_v.beacon_qcd, 0.35)

    def test_multi_hour_slow_beacons_900s_and_3600s(self) -> None:
        rng = random.Random(3600)
        with BehaviorEngine() as eng:
            for idx, period_s in enumerate([900.0, 3600.0]):
                dts = [period_s * (1.0 + rng.uniform(-0.30, 0.30)) for _ in range(32)]
                max_act, last_v = self._run_beacon_series(
                    eng,
                    lineage_id=1200 + idx,
                    intervals_sec=dts,
                    dst_ips=[f"198.51.100.{70 + idx}"],
                    bytes_out_fn=lambda _: 256,
                    bytes_in_fn=lambda _: 192,
                    cap_class=CapClass.UNTRUSTED,
                    prov_tier=ProvTier.TIER3_UNTRUSTED,
                )
                self.assertEqual(
                    max_act,
                    BehAction.BLOCK,
                    f"Multi-hour beacon ({period_s}s) missed: {last_v}",
                )

    def test_multi_destination_round_robin_beacon_caught_by_aggregate_ring(self) -> None:
        rng = random.Random(4242)
        with BehaviorEngine() as eng:
            # Rotates across 8 different C2 IPs so no single (lineage, dst) ring sees >= 6 samples
            ips = [f"198.51.100.{100 + i}" for i in range(8)]
            dts = [30.0 * (1.0 + rng.uniform(-0.25, 0.25)) for _ in range(36)]
            t = 1000 * SEC_NS
            saw_multi_dst = False
            max_act = BehAction.PASS
            for i, dt in enumerate(dts):
                t += int(dt * SEC_NS)
                v = eng.on_flow_event(
                    lineage_id=1300,
                    now_ns=t,
                    dst_ip=ips[i % len(ips)],
                    dst_port=443,
                    bytes_out=144,
                    bytes_in=144,
                    cap_class=CapClass.UNTRUSTED,
                    prov_tier=ProvTier.TIER3_UNTRUSTED,
                )
                if v.action > max_act:
                    max_act = v.action
                if v.reason == BehReason.BEACON_MULTI_DST:
                    saw_multi_dst = True
            self.assertEqual(max_act, BehAction.BLOCK)
            self.assertTrue(saw_multi_dst, "Expected BEACON_MULTI_DST from aggregate ring")

    def test_monte_carlo_tpr_and_fpr_separation(self) -> None:
        """Statistical property test: 40 randomized jittered beacons vs 40 organic Poisson/Pareto flows."""
        rng = random.Random(777777)
        beacon_detected = 0
        beacon_total = 40
        benign_fp = 0
        benign_total = 40

        with BehaviorEngine() as eng:
            # 40 diverse C2 beacons (0-50% uniform & Gaussian jitter, 5s..3600s periods)
            for b in range(beacon_total):
                period = rng.choice([5.0, 15.0, 60.0, 300.0, 900.0, 3600.0])
                jitter = rng.uniform(0.0, 0.50)
                if b % 2 == 0:
                    dts = [period * (1.0 + rng.uniform(-jitter, jitter)) for _ in range(36)]
                else:
                    dts = [
                        max(0.5 * period, min(1.5 * period, rng.gauss(period, 0.5 * jitter * period)))
                        for _ in range(36)
                    ]
                base_sz = rng.randint(64, 512)
                max_act, _ = self._run_beacon_series(
                    eng,
                    lineage_id=2000 + b,
                    intervals_sec=dts,
                    dst_ips=[f"198.51.100.{(b % 200) + 1}"],
                    bytes_out_fn=lambda i, s=base_sz: s + rng.randint(-8, 8),
                    bytes_in_fn=lambda i, s=base_sz: s + rng.randint(-8, 8),
                    cap_class=CapClass.UNTRUSTED if b % 3 != 0 else CapClass.SCRIPT_CLI,
                    prov_tier=ProvTier.TIER3_UNTRUSTED if b % 3 != 0 else ProvTier.TIER2_USER_TRUSTED,
                )
                if max_act >= BehAction.ALERT:
                    beacon_detected += 1

            # 40 organic Poisson & heavy-tailed Pareto benign browsing/API lineages
            for g in range(benign_total):
                if g % 2 == 0:
                    # Pure exponential (Poisson) inter-arrivals
                    lam = 1.0 / rng.uniform(5.0, 120.0)
                    dts = [max(0.2, rng.expovariate(lam)) for _ in range(40)]
                else:
                    # Heavy-tailed bursty human Pareto inter-arrivals
                    dts = [max(0.2, (rng.paretovariate(1.4) - 1.0) * 10.0 + 0.5) for _ in range(40)]
                max_act, _ = self._run_beacon_series(
                    eng,
                    lineage_id=3000 + g,
                    intervals_sec=dts,
                    dst_ips=[f"203.0.113.{(g % 200) + 1}"],
                    bytes_out_fn=lambda _: rng.randint(120, 4000),
                    bytes_in_fn=lambda _: rng.randint(400, 32000),
                    cap_class=CapClass.DEFAULT,
                    prov_tier=ProvTier.TIER1_SYSTEM_LOCAL,
                )
                if max_act != BehAction.PASS:
                    benign_fp += 1

        tpr = beacon_detected / beacon_total
        fpr = benign_fp / benign_total
        self.assertGreaterEqual(tpr, 0.95, f"Beacon TPR too low: {tpr:.3f} ({beacon_detected}/{beacon_total})")
        self.assertEqual(benign_fp, 0, f"Organic traffic FPR must be 0.0%: got {fpr:.3f} ({benign_fp}/{benign_total})")

    def test_benign_periodic_linux_services_zero_fpr(self) -> None:
        with BehaviorEngine() as eng:
            # 1. Verified Tier-0 NTP (systemd-timesyncd, UDP/123)
            act, _ = self._run_beacon_series(
                eng, 4001, [64.0] * 32, ["198.51.100.123"],
                lambda _: 48, lambda _: 48, dst_port=123, l4_proto=L4_UDP,
                cap_class=CapClass.NTP_SYNC, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
            )
            self.assertEqual(act, BehAction.PASS, "NTP false positive!")

            # 2. WireGuard / Tailscale mesh keepalives (HW_CAP_VPN_TUNNEL)
            act, _ = self._run_beacon_series(
                eng, 4002, [25.0] * 32, ["198.51.100.124"],
                lambda _: 32, lambda _: 32, dst_port=51820, l4_proto=L4_UDP,
                cap_class=CapClass.VPN_TUNNEL, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
            )
            self.assertEqual(act, BehAction.PASS, "VPN keepalive false positive!")

            # 3. apt / fwupd distro updaters (HW_CAP_SYSTEM_UPDATER)
            act, _ = self._run_beacon_series(
                eng, 4003, [1800.0] * 28, ["198.51.100.125"],
                lambda _: 256, lambda _: 2048, dst_port=443, l4_proto=L4_TCP,
                cap_class=CapClass.SYSTEM_UPDATER, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
            )
            self.assertEqual(act, BehAction.PASS, "Distro updater false positive!")

            # 4. Verified browser WebSocket / chat / mail keepalives (small frames, zero taint)
            act, _ = self._run_beacon_series(
                eng, 4004, [30.0] * 32, ["198.51.100.126"],
                lambda _: 64, lambda _: 64, dst_port=443, l4_proto=L4_TCP,
                cap_class=CapClass.WEB_BROWSER, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
                flags=FlowEvtFlag.WEBSOCKET,
            )
            self.assertEqual(act, BehAction.PASS, "Browser WS keepalive false positive!")

            act, _ = self._run_beacon_series(
                eng, 4005, [60.0] * 32, ["198.51.100.127"],
                lambda _: 80, lambda _: 120, dst_port=993, l4_proto=L4_TCP,
                cap_class=CapClass.MAIL_CHAT, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
            )
            self.assertEqual(act, BehAction.PASS, "Mail/Chat keepalive false positive!")

            # 5. Media streaming (bytes_in >> bytes_out, negative PCR)
            act, _ = self._run_beacon_series(
                eng, 4006, [4.0] * 32, ["198.51.100.128"],
                lambda _: 200, lambda _: 262144, dst_port=443, l4_proto=L4_TCP,
                cap_class=CapClass.WEB_BROWSER, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
            )
            self.assertEqual(act, BehAction.PASS, "Media streaming false positive!")

    def test_taint_revokes_benign_periodic_exemption(self) -> None:
        with BehaviorEngine() as eng:
            # Injected C2 inside browser (HW_TAINT_PTRACE) sending small periodic beacons
            act, _ = self._run_beacon_series(
                eng, 4100, [30.0] * 28, ["198.51.100.200"],
                lambda _: 64, lambda _: 64, dst_port=443, l4_proto=L4_TCP,
                cap_class=CapClass.WEB_BROWSER, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
                taint_mask=TaintMask.PTRACE,
            )
            self.assertEqual(act, BehAction.BLOCK, "Tainted browser C2 must NOT be exempt!")

            # Untrusted implant faking negative PCR with 1400B replies
            act, _ = self._run_beacon_series(
                eng, 4101, [45.0] * 32, ["198.51.100.201"],
                lambda _: 256, lambda _: 1400, dst_port=443, l4_proto=L4_TCP,
                cap_class=CapClass.UNTRUSTED, prov_tier=ProvTier.TIER3_UNTRUSTED,
            )
            self.assertEqual(act, BehAction.BLOCK, "Untrusted implant must NOT get media exemption!")


class TestModule2AsymmetricExfilDetector(unittest.TestCase):
    def test_slow_and_low_6h_high_pcr_exfil(self) -> None:
        with BehaviorEngine() as eng:
            t = 1000 * SEC_NS
            max_act = BehAction.PASS
            saw_slow = False
            # Trickle 48 KiB every 60s across 5 hours from a server daemon (PCR ~ 0.96)
            for i in range(300):
                t += 60 * SEC_NS
                v = eng.on_flow_event(
                    lineage_id=5001,
                    now_ns=t,
                    dst_ip=f"198.51.100.{(i % 4) + 10}",
                    dst_port=443,
                    bytes_out=49152,
                    bytes_in=1024,
                    cap_class=CapClass.SERVER_DAEMON,
                    prov_tier=ProvTier.TIER1_SYSTEM_LOCAL,
                    flags=FlowEvtFlag.DEFER_SPECTRAL,
                )
                if v.action > max_act:
                    max_act = v.action
                if v.reason == BehReason.EXFIL_SLOW_AND_LOW:
                    saw_slow = True
            self.assertEqual(max_act, BehAction.BLOCK)
            self.assertTrue(saw_slow)

            q = eng.query_exfil(5001, t)
            self.assertIsNotNone(q)
            self.assertGreaterEqual(q.pcr_6h, 0.80)

    def test_icmp_covert_channel_vs_benign_ping(self) -> None:
        with BehaviorEngine() as eng:
            t = 1000 * SEC_NS
            # Benign standard ping (56B symmetric, low entropy) -> 0.0% FPR
            for i in range(30):
                t += 1 * SEC_NS
                v = eng.on_flow_event(
                    lineage_id=5100,
                    now_ns=t,
                    dst_ip="198.51.100.1",
                    dst_port=0,
                    l4_proto=L4_ICMP,
                    bytes_out=56,
                    bytes_in=56,
                    cap_class=CapClass.DEFAULT,
                    prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
                    payload_entropy=2.5,
                    flags=FlowEvtFlag.DEFER_SPECTRAL,
                )
                self.assertEqual(v.action, BehAction.PASS)

            # Oversized high-entropy asymmetric ICMP covert transfer -> BLOCK
            max_act = BehAction.PASS
            reason = BehReason.OK
            for i in range(6):
                t += 2 * SEC_NS
                v = eng.on_flow_event(
                    lineage_id=5101,
                    now_ns=t,
                    dst_ip="198.51.100.2",
                    dst_port=0,
                    l4_proto=L4_ICMP,
                    bytes_out=512,
                    bytes_in=32,
                    cap_class=CapClass.SCRIPT_CLI,
                    prov_tier=ProvTier.TIER2_USER_TRUSTED,
                    payload_entropy=7.4,
                    flags=FlowEvtFlag.DEFER_SPECTRAL | FlowEvtFlag.ICMP_ASYM_PAYLOAD,
                )
                if v.action > max_act:
                    max_act = v.action
                    reason = v.reason
            self.assertEqual(max_act, BehAction.BLOCK)
            self.assertEqual(reason, BehReason.ICMP_COVERT_EXFIL)

    def test_quic_padding_covert_exfil_vs_media_vpn(self) -> None:
        with BehaviorEngine() as eng:
            t = 1000 * SEC_NS
            # Non-media/non-VPN QUIC heavy outbound padding -> BLOCK
            max_act = BehAction.PASS
            reason = BehReason.OK
            for _ in range(12):
                t += 500 * MS_NS
                v = eng.on_flow_event(
                    lineage_id=5200,
                    now_ns=t,
                    dst_ip="198.51.100.44",
                    dst_port=443,
                    l4_proto=L4_UDP,
                    bytes_out=4096,
                    bytes_in=256,
                    cap_class=CapClass.SCRIPT_CLI,
                    prov_tier=ProvTier.TIER2_USER_TRUSTED,
                    quic_pad_ratio=0.65,
                    flags=FlowEvtFlag.DEFER_SPECTRAL | FlowEvtFlag.QUIC | FlowEvtFlag.QUIC_PADDING,
                )
                if v.action > max_act:
                    max_act = v.action
                    reason = v.reason
            self.assertEqual(max_act, BehAction.BLOCK)
            self.assertEqual(reason, BehReason.QUIC_COVERT_EXFIL)

            # VPN tunnel & WebRTC media -> 0.0% FPR
            for lid, cap in [(5201, CapClass.VPN_TUNNEL), (5202, CapClass.MEDIA_RTC)]:
                for _ in range(20):
                    t += 200 * MS_NS
                    v = eng.on_flow_event(
                        lineage_id=lid,
                        now_ns=t,
                        dst_ip="198.51.100.45",
                        dst_port=443,
                        l4_proto=L4_UDP,
                        bytes_out=4096,
                        bytes_in=2048,
                        cap_class=cap,
                        prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
                        quic_pad_ratio=0.50,
                        flags=FlowEvtFlag.DEFER_SPECTRAL | FlowEvtFlag.QUIC | FlowEvtFlag.QUIC_PADDING,
                    )
                    self.assertEqual(v.action, BehAction.PASS)

    def test_benign_uploaders_and_downloads_zero_fpr(self) -> None:
        with BehaviorEngine() as eng:
            t = 1000 * SEC_NS
            # 1. git push (DEV_TOOL, 25 MiB upload, high PCR)
            for _ in range(50):
                t += 1 * SEC_NS
                v = eng.on_flow_event(
                    lineage_id=5300, now_ns=t, dst_ip="198.51.100.80", dst_port=22,
                    bytes_out=524288, bytes_in=4096,
                    cap_class=CapClass.DEV_TOOL, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
                    flags=FlowEvtFlag.DEFER_SPECTRAL,
                )
                self.assertEqual(v.action, BehAction.PASS)

            # 2. rsync / cloud backup (BACKUP_UPLOAD, 100 MiB upload)
            for _ in range(100):
                t += 10 * SEC_NS
                v = eng.on_flow_event(
                    lineage_id=5301, now_ns=t, dst_ip="198.51.100.81", dst_port=443,
                    bytes_out=1048576, bytes_in=8192,
                    cap_class=CapClass.BACKUP_UPLOAD, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
                    flags=FlowEvtFlag.DEFER_SPECTRAL,
                )
                self.assertEqual(v.action, BehAction.PASS)

            # 3. WebRTC video conferencing (bidirectional UDP, moderate PCR)
            for _ in range(60):
                t += 1 * SEC_NS
                v = eng.on_flow_event(
                    lineage_id=5302, now_ns=t, dst_ip="198.51.100.82", dst_port=3478,
                    l4_proto=L4_UDP, bytes_out=120000, bytes_in=100000,
                    cap_class=CapClass.DEFAULT, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
                    flags=FlowEvtFlag.DEFER_SPECTRAL,
                )
                self.assertEqual(v.action, BehAction.PASS)

            # 4. Normal browser downloads (PCR < 0)
            for _ in range(60):
                t += 1 * SEC_NS
                v = eng.on_flow_event(
                    lineage_id=5303, now_ns=t, dst_ip="198.51.100.83", dst_port=443,
                    bytes_out=4096, bytes_in=2097152,
                    cap_class=CapClass.WEB_BROWSER, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
                    flags=FlowEvtFlag.DEFER_SPECTRAL,
                )
                self.assertEqual(v.action, BehAction.PASS)

            # 5. Tainted DEV_TOOL exfiltrating -> MUST BLOCK!
            max_act = BehAction.PASS
            for _ in range(20):
                t += 1 * SEC_NS
                v = eng.on_flow_event(
                    lineage_id=5304, now_ns=t, dst_ip="198.51.100.84", dst_port=443,
                    bytes_out=262144, bytes_in=2048,
                    cap_class=CapClass.DEV_TOOL, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
                    taint_mask=TaintMask.MEMFD,
                    flags=FlowEvtFlag.DEFER_SPECTRAL,
                )
                if v.action > max_act:
                    max_act = v.action
            self.assertEqual(max_act, BehAction.BLOCK)


class TestModule3InteractiveShellCadence(unittest.TestCase):
    def test_cleartext_and_tls_reverse_shell_detected(self) -> None:
        with BehaviorEngine() as eng:
            # 1. Cleartext reverse shell (stdin_is_sock + alternating small out / in response)
            t = 1000 * SEC_NS
            max_act = BehAction.PASS
            reason = BehReason.OK
            for turn in range(10):
                t += 1200 * MS_NS  # 1.2s human think-time
                v1 = eng.on_shell_frame(
                    flow_id=6001, lineage_id=6001, now_ns=t,
                    direction=DIR_OUT, payload_len=24, dst_port=4444,
                    cap_class=CapClass.SCRIPT_CLI, prov_tier=ProvTier.TIER2_USER_TRUSTED,
                    taint_mask=TaintMask.STDIN_IS_SOCK,
                    flags=FlowEvtFlag.INTERPRETER,
                )
                t += 350 * MS_NS
                v2 = eng.on_shell_frame(
                    flow_id=6001, lineage_id=6001, now_ns=t,
                    direction=DIR_IN, payload_len=256, dst_port=4444,
                    cap_class=CapClass.SCRIPT_CLI, prov_tier=ProvTier.TIER2_USER_TRUSTED,
                    taint_mask=TaintMask.STDIN_IS_SOCK,
                    flags=FlowEvtFlag.INTERPRETER,
                )
                for v in (v1, v2):
                    if v.action > max_act:
                        max_act = v.action
                        reason = v.reason
            self.assertEqual(max_act, BehAction.BLOCK)
            self.assertEqual(reason, BehReason.INTERACTIVE_SHELL)

            # 2. TLS-encapsulated reverse shell on port 443 (inbound keystroke -> outbound echo)
            t = 2000 * SEC_NS
            max_act = BehAction.PASS
            reason = BehReason.OK
            for turn in range(10):
                t += 2500 * MS_NS  # 2.5s human think-time
                v1 = eng.on_shell_frame(
                    flow_id=6002, lineage_id=6002, now_ns=t,
                    direction=DIR_IN, payload_len=48, dst_port=443,
                    cap_class=CapClass.SCRIPT_CLI, prov_tier=ProvTier.TIER2_USER_TRUSTED,
                    flags=FlowEvtFlag.TLS | FlowEvtFlag.INTERPRETER,
                )
                t += 45 * MS_NS  # 45ms PTY echo/output
                v2 = eng.on_shell_frame(
                    flow_id=6002, lineage_id=6002, now_ns=t,
                    direction=DIR_OUT, payload_len=512, dst_port=443,
                    cap_class=CapClass.SCRIPT_CLI, prov_tier=ProvTier.TIER2_USER_TRUSTED,
                    flags=FlowEvtFlag.TLS | FlowEvtFlag.INTERPRETER,
                )
                for v in (v1, v2):
                    if v.action > max_act:
                        max_act = v.action
                        reason = v.reason
            self.assertEqual(max_act, BehAction.BLOCK)
            self.assertEqual(reason, BehReason.TLS_REVERSE_SHELL)

    def test_benign_ssh_websocket_gaming_http2_zero_fpr(self) -> None:
        with BehaviorEngine() as eng:
            t = 1000 * SEC_NS
            # 1. Verified OpenSSH client (HW_CAP_SSH_CLIENT)
            for _ in range(16):
                t += 800 * MS_NS
                v1 = eng.on_shell_frame(
                    flow_id=6100, lineage_id=6100, now_ns=t,
                    direction=DIR_OUT, payload_len=36, dst_port=22,
                    cap_class=CapClass.SSH_CLIENT, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
                )
                t += 200 * MS_NS
                v2 = eng.on_shell_frame(
                    flow_id=6100, lineage_id=6100, now_ns=t,
                    direction=DIR_IN, payload_len=192, dst_port=22,
                    cap_class=CapClass.SSH_CLIENT, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
                )
                self.assertEqual(v1.action, BehAction.PASS)
                self.assertEqual(v2.action, BehAction.PASS)

            # 2. Verified WebSocket chat (WEB_BROWSER / MAIL_CHAT, untainted)
            for fid, cap in [(6101, CapClass.WEB_BROWSER), (6102, CapClass.MAIL_CHAT)]:
                for _ in range(12):
                    t += 2000 * MS_NS
                    v1 = eng.on_shell_frame(
                        flow_id=fid, lineage_id=fid, now_ns=t,
                        direction=DIR_OUT, payload_len=48, dst_port=443,
                        cap_class=cap, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
                        flags=FlowEvtFlag.TLS | FlowEvtFlag.WEBSOCKET,
                    )
                    t += 1500 * MS_NS
                    v2 = eng.on_shell_frame(
                        flow_id=fid, lineage_id=fid, now_ns=t,
                        direction=DIR_IN, payload_len=128, dst_port=443,
                        cap_class=cap, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
                        flags=FlowEvtFlag.TLS | FlowEvtFlag.WEBSOCKET,
                    )
                    self.assertEqual(v1.action, BehAction.PASS)
                    self.assertEqual(v2.action, BehAction.PASS)

            # 3. Gaming UDP (L4_UDP rapid ticks)
            for i in range(40):
                t += 30 * MS_NS
                v = eng.on_shell_frame(
                    flow_id=6103, lineage_id=6103, now_ns=t,
                    direction=DIR_OUT if i % 2 == 0 else DIR_IN,
                    payload_len=64, dst_port=27015, l4_proto=L4_UDP,
                    cap_class=CapClass.DEFAULT, prov_tier=ProvTier.TIER2_USER_TRUSTED,
                )
                self.assertEqual(v.action, BehAction.PASS)

            # 4. HTTP/2 multiplexing (multi-frame bursts per direction, sub-20ms RTT)
            for burst in range(10):
                for _ in range(6):
                    t += 5 * MS_NS
                    v = eng.on_shell_frame(
                        flow_id=6104, lineage_id=6104, now_ns=t,
                        direction=DIR_OUT, payload_len=64, dst_port=443,
                        cap_class=CapClass.DEV_TOOL, prov_tier=ProvTier.TIER1_SYSTEM_LOCAL,
                    )
                    self.assertEqual(v.action, BehAction.PASS)
                for _ in range(8):
                    t += 10 * MS_NS
                    v = eng.on_shell_frame(
                        flow_id=6104, lineage_id=6104, now_ns=t,
                        direction=DIR_IN, payload_len=1400, dst_port=443,
                        cap_class=CapClass.DEV_TOOL, prov_tier=ProvTier.TIER1_SYSTEM_LOCAL,
                    )
                    self.assertEqual(v.action, BehAction.PASS)


class TestModule4TopologyMetadataL2EastWest(unittest.TestCase):
    def test_cloud_metadata_endpoint_gate_all_variants(self) -> None:
        metadata_ips = [
            "169.254.169.254",
            "169.254.170.2",
            "168.63.129.16",
            "100.100.100.200",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
            "::ffff:169.254.170.2",
            "::ffff:168.63.129.16",
            "::ffff:100.100.100.200",
        ]
        with BehaviorEngine() as eng:
            for ip in metadata_ips:
                self.assertEqual(eng.classify_ip(ip), BehScope.CLOUD_METADATA, f"Failed scope for {ip}")

                # Untainted Tier-0 cloud-init -> PASS
                v_ok = eng.on_connect_event(
                    lineage_id=7000, now_ns=1000 * SEC_NS, dst_ip=ip, dst_port=80,
                    cap_class=CapClass.CLOUD_AGENT, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
                )
                self.assertEqual(v_ok.action, BehAction.PASS, f"Tier-0 cloud-init blocked on {ip}")

                # Tainted cloud-init -> BLOCK
                v_taint = eng.on_connect_event(
                    lineage_id=7001, now_ns=1000 * SEC_NS, dst_ip=ip, dst_port=80,
                    cap_class=CapClass.CLOUD_AGENT, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
                    taint_mask=TaintMask.PTRACE,
                )
                self.assertEqual(v_taint.action, BehAction.BLOCK)
                self.assertEqual(v_taint.reason, BehReason.CLOUD_METADATA_DENIED)

                # Browser / Container / Script / Untrusted -> BLOCK
                for cap in (CapClass.WEB_BROWSER, CapClass.CONTAINER, CapClass.SCRIPT_CLI, CapClass.UNTRUSTED):
                    v_blk = eng.on_connect_event(
                        lineage_id=7002 + int(cap), now_ns=1000 * SEC_NS, dst_ip=ip, dst_port=80,
                        cap_class=cap, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
                    )
                    self.assertEqual(v_blk.action, BehAction.BLOCK, f"{cap.name} not blocked on {ip}")
                    self.assertEqual(v_blk.reason, BehReason.CLOUD_METADATA_DENIED)

    def test_l2_neighbor_arp_ndp_and_ipv6_ra_guard(self) -> None:
        with BehaviorEngine() as eng:
            t = 1000 * SEC_NS
            gw_mac = "00:11:22:33:44:55"
            evil_mac = "de:ad:be:ef:00:01"
            new_dhcp_mac = "00:11:22:33:44:99"

            # Pin IPv4 and IPv6 gateways on iface 1
            v = eng.on_l2_event(1, L2EvtType.LEARN_PIN, "192.168.1.1", gw_mac, t, L2EvtFlag.IS_GATEWAY)
            self.assertEqual(v.action, BehAction.PASS)
            v = eng.on_l2_event(1, L2EvtType.LEARN_PIN, "fe80::1", gw_mac, t, L2EvtFlag.IS_GATEWAY)
            self.assertEqual(v.action, BehAction.PASS)

            # Valid IPv6 RA from pinned gateway MAC -> PASS
            v = eng.on_l2_event(1, L2EvtType.IPV6_RA, "fe80::1", gw_mac, t + SEC_NS)
            self.assertEqual(v.action, BehAction.PASS)

            # Rogue IPv6 RA from non-gateway MAC -> BLOCK
            v = eng.on_l2_event(1, L2EvtType.IPV6_RA, "fe80::99", evil_mac, t + 2 * SEC_NS)
            self.assertEqual(v.action, BehAction.BLOCK)
            self.assertEqual(v.reason, BehReason.ROGUE_IPV6_RA)

            # Unsolicited ARP spoof targeting gateway -> BLOCK (pinned MAC preserved)
            v = eng.on_l2_event(1, L2EvtType.ARP_REPLY, "192.168.1.1", evil_mac, t + 3 * SEC_NS, L2EvtFlag.GRATUITOUS)
            self.assertEqual(v.action, BehAction.BLOCK)
            self.assertEqual(v.reason, BehReason.ARP_SPOOF)

            # Conflicting NDP Neighbor Advertisement targeting IPv6 gateway -> BLOCK
            v = eng.on_l2_event(1, L2EvtType.NDP_NA, "fe80::1", evil_mac, t + 4 * SEC_NS, L2EvtFlag.GRATUITOUS)
            self.assertEqual(v.action, BehAction.BLOCK)
            self.assertEqual(v.reason, BehReason.NDP_SPOOF)

            # Legitimate DHCP-authorized MAC update -> PASS & updates gateway MAC cleanly
            v = eng.on_l2_event(1, L2EvtType.ARP_REPLY, "192.168.1.1", new_dhcp_mac, t + 5 * SEC_NS, L2EvtFlag.DHCP_AUTH)
            self.assertEqual(v.action, BehAction.PASS)
            v = eng.on_l2_event(1, L2EvtType.IPV6_RA, "fe80::1", new_dhcp_mac, t + 6 * SEC_NS)
            self.assertEqual(v.action, BehAction.PASS)

    def test_east_west_sweeps_admin_probing_and_ctrl_plane_guard(self) -> None:
        with BehaviorEngine() as eng:
            t = 1000 * SEC_NS

            # 1. Container/Untrusted hitting host Docker (2375/2376) & K8s (6443/10250) -> BLOCK
            for port in (2375, 2376, 6443, 10250):
                for cap in (CapClass.CONTAINER, CapClass.UNTRUSTED, CapClass.WEB_BROWSER):
                    v = eng.on_connect_event(
                        lineage_id=8000 + port, now_ns=t, dst_ip="172.17.0.1", dst_port=port,
                        cap_class=cap, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
                    )
                    self.assertEqual(v.action, BehAction.BLOCK)
                    self.assertEqual(v.reason, BehReason.CTRL_PLANE_DENIED)

            # Authorized untainted Tier-0 DEV_TOOL (kubectl / docker-cli) -> PASS
            v_ok = eng.on_connect_event(
                lineage_id=8099, now_ns=t, dst_ip="10.96.0.1", dst_port=6443,
                cap_class=CapClass.DEV_TOOL, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
            )
            self.assertEqual(v_ok.action, BehAction.PASS)

            # 2. High-fanout RFC1918 horizontal sweep (10 hosts) -> BLOCK
            max_act = BehAction.PASS
            reason = BehReason.OK
            for h in range(1, 12):
                v = eng.on_connect_event(
                    lineage_id=8100, now_ns=t + h * 100 * MS_NS,
                    dst_ip=f"10.0.1.{h}", dst_port=8080,
                    cap_class=CapClass.SCRIPT_CLI, prov_tier=ProvTier.TIER2_USER_TRUSTED,
                    flags=ConnEvtFlag.FAILED_RST,
                )
                if v.action > max_act:
                    max_act = v.action
                    reason = v.reason
            self.assertEqual(max_act, BehAction.BLOCK)
            self.assertEqual(reason, BehReason.EAST_WEST_SWEEP)

            # 3. Multi-host admin-port probing (SMB 445 / WinRM 5985 / SSH 22 / LDAP 389) -> BLOCK
            max_act = BehAction.PASS
            reason = BehReason.OK
            for h, port in [(10, 22), (11, 445), (12, 3389), (13, 5985)]:
                v = eng.on_connect_event(
                    lineage_id=8101, now_ns=t + h * 100 * MS_NS,
                    dst_ip=f"192.168.10.{h}", dst_port=port,
                    cap_class=CapClass.SCRIPT_CLI, prov_tier=ProvTier.TIER2_USER_TRUSTED,
                    flags=ConnEvtFlag.FAILED_RST,
                )
                if v.action > max_act:
                    max_act = v.action
                    reason = v.reason
            self.assertEqual(max_act, BehAction.BLOCK)
            self.assertEqual(reason, BehReason.ADMIN_PORT_PROBE)

    def test_benign_east_west_zero_fpr(self) -> None:
        with BehaviorEngine() as eng:
            t = 1000 * SEC_NS

            # 1. Legitimate verified ssh administration to 4 known servers
            for h in range(1, 5):
                v = eng.on_connect_event(
                    lineage_id=8200, now_ns=t + h * SEC_NS,
                    dst_ip=f"10.0.0.{10 + h}", dst_port=22,
                    cap_class=CapClass.SSH_CLIENT, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
                    flags=ConnEvtFlag.ESTABLISHED | ConnEvtFlag.KNOWN_PEER,
                )
                self.assertEqual(v.action, BehAction.PASS)

            # 2. LAN mDNS (5353) & CUPS (631) discovery across 20 peers
            for h in range(1, 21):
                for port in (5353, 631):
                    v = eng.on_connect_event(
                        lineage_id=8201, now_ns=t + h * 50 * MS_NS,
                        dst_ip=f"192.168.1.{h}", dst_port=port, l4_proto=L4_UDP,
                        cap_class=CapClass.DEFAULT, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
                    )
                    self.assertEqual(v.action, BehAction.PASS)

            # 3. Docker container-to-container app traffic on standard service ports
            for h, port in [(2, 80), (3, 443), (4, 8080), (5, 5432), (6, 6379)]:
                v = eng.on_connect_event(
                    lineage_id=8202, now_ns=t + h * SEC_NS,
                    dst_ip=f"172.18.0.{h}", dst_port=port,
                    cap_class=CapClass.CONTAINER, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
                    flags=ConnEvtFlag.ESTABLISHED,
                )
                self.assertEqual(v.action, BehAction.PASS)

            # 4. WireGuard / Tailscale mesh peers across 100.64.0.0/10
            for h in range(1, 15):
                v = eng.on_connect_event(
                    lineage_id=8203, now_ns=t + h * 100 * MS_NS,
                    dst_ip=f"100.64.0.{h}", dst_port=41641, l4_proto=L4_UDP,
                    cap_class=CapClass.VPN_TUNNEL, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
                    flags=ConnEvtFlag.ESTABLISHED,
                )
                self.assertEqual(v.action, BehAction.PASS)


class TestEdgeCasesAndSlabStress(unittest.TestCase):
    def test_ring_wraparound_non_monotonic_ts_and_slab_eviction(self) -> None:
        with BehaviorEngine() as eng:
            # 1. Ring wraparound > 64 samples + out-of-order timestamps (no NaN/Inf/crash)
            t = 10_000 * SEC_NS
            for i in range(150):
                t_cur = t - 5 * SEC_NS if i == 40 else t + i * 30 * SEC_NS
                v = eng.on_flow_event(
                    lineage_id=9000, now_ns=t_cur, dst_ip="198.51.100.99",
                    bytes_out=128, bytes_in=128,
                    cap_class=CapClass.UNTRUSTED, prov_tier=ProvTier.TIER3_UNTRUSTED,
                )
                self.assertFalse(math.isnan(v.beacon_cv))
                self.assertFalse(math.isinf(v.beacon_martingale))

            # 2. Flood 5,000 distinct (lineage, dst) pairs into 4,096-slot slab -> clean LRU eviction
            for i in range(5000):
                eng.on_flow_event(
                    lineage_id=10000 + i,
                    now_ns=20_000 * SEC_NS + i * MS_NS,
                    dst_ip=f"198.51.{(i >> 8) & 0xFF}.{i & 0xFF}",
                    bytes_out=64, bytes_in=64,
                    flags=FlowEvtFlag.DEFER_SPECTRAL,
                )

            # 3. Flood 1,500 neighbors into 1,024-slot neighbor table while gateway remains protected
            gw_mac = "00:aa:bb:cc:dd:ee"
            eng.on_l2_event(2, L2EvtType.LEARN_PIN, "10.10.0.1", gw_mac, 1000 * SEC_NS, L2EvtFlag.IS_GATEWAY)
            for i in range(2, 1502):
                eng.on_l2_event(
                    2, L2EvtType.ARP_REPLY,
                    f"10.10.{(i >> 8) & 0xFF}.{i & 0xFF}",
                    f"02:00:00:00:{(i >> 8) & 0xFF:02x}:{i & 0xFF:02x}",
                    1000 * SEC_NS + i * MS_NS,
                    L2EvtFlag.SOLICITED,
                )
            # Gateway MAC pin must still block spoof even after 1,500 neighbor insertions!
            v_spoof = eng.on_l2_event(
                2, L2EvtType.ARP_REPLY, "10.10.0.1", "ff:ee:dd:cc:bb:aa",
                5000 * SEC_NS, L2EvtFlag.GRATUITOUS,
            )
            self.assertEqual(v_spoof.action, BehAction.BLOCK)
            self.assertEqual(v_spoof.reason, BehReason.ARP_SPOOF)


class TestWhiteBoxAuditRegressions(unittest.TestCase):
    """Dedicated regression tests for Cycle 5 initial defects and 7 white-box bypasses."""

    def test_def01_def02_benign_bulk_upload_and_webrtc_zero_fpr(self) -> None:
        rng = random.Random(20260501)
        with BehaviorEngine() as eng:
            # DEF-C5-01: Untainted Tier-0 git push & rsync/scp bulk uploads (no BEACON_PERIODIC FP)
            t = 10_000 * SEC_NS
            for _ in range(28):
                t += int(rng.uniform(2.0, 5.5) * SEC_NS)
                v = eng.on_flow_event(
                    lineage_id=11001, now_ns=t, dst_ip="198.51.100.11", dst_port=443,
                    bytes_out=rng.randint(380 * 1024, 640 * 1024),
                    bytes_in=rng.randint(4000, 12000),
                    cap_class=CapClass.DEV_TOOL, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
                )
                self.assertEqual(v.action, BehAction.PASS, f"Bulk git push FP: {v}")

            for _ in range(28):
                t += int(rng.uniform(4.0, 10.0) * SEC_NS)
                v = eng.on_flow_event(
                    lineage_id=11002, now_ns=t, dst_ip="198.51.100.12", dst_port=22,
                    bytes_out=rng.randint(750 * 1024, 1400 * 1024),
                    bytes_in=rng.randint(8000, 22000),
                    cap_class=CapClass.BACKUP_UPLOAD, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
                )
                self.assertEqual(v.action, BehAction.PASS, f"Backup upload FP: {v}")

            # DEF-C5-02: Untainted Tier-0 bidirectional WebRTC video call over UDP
            t = 20_000 * SEC_NS
            for _ in range(60):
                t += int(10.0 * (1.0 + rng.uniform(-0.10, 0.10)) * SEC_NS)
                v = eng.on_flow_event(
                    lineage_id=11003, now_ns=t, dst_ip="198.51.100.13", dst_port=19302,
                    l4_proto=L4_UDP,
                    bytes_out=rng.randint(110 * 1024, 175 * 1024),
                    bytes_in=rng.randint(105 * 1024, 170 * 1024),
                    cap_class=CapClass.MEDIA_RTC, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
                )
                self.assertEqual(v.action, BehAction.PASS, f"WebRTC bidirectional UDP FP: {v}")

            # Tainted WebRTC/DEV_TOOL MUST NOT remain exempt
            t = 30_000 * SEC_NS
            max_act = BehAction.PASS
            for _ in range(36):
                t += 30 * SEC_NS
                v = eng.on_flow_event(
                    lineage_id=11004, now_ns=t, dst_ip="198.51.100.14", dst_port=443,
                    l4_proto=L4_UDP, bytes_out=130 * 1024, bytes_in=130 * 1024,
                    cap_class=CapClass.MEDIA_RTC, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
                    taint_mask=TaintMask.PTRACE,
                )
                if v.action > max_act:
                    max_act = v.action
            self.assertEqual(max_act, BehAction.BLOCK, "Tainted MEDIA_RTC must not be exempt!")

    def test_byp01_bimodal_alternating_beacon_caught_and_zero_fpr_organic(self) -> None:
        rng = random.Random(20260502)
        with BehaviorEngine() as eng:
            # BYP-C5-01: Bimodal alternating (32s, 96s) periodic callback
            t = 10_000 * SEC_NS
            max_act = BehAction.PASS
            for i in range(44):
                if i > 0:
                    dt = (32.0 if i % 2 == 1 else 96.0) * (1.0 + rng.uniform(-0.08, 0.08))
                    t += int(dt * SEC_NS)
                v = eng.on_flow_event(
                    lineage_id=11101, now_ns=t, dst_ip="198.51.100.21", dst_port=443,
                    bytes_out=196 + rng.randint(-8, 8), bytes_in=248 + rng.randint(-12, 12),
                    cap_class=CapClass.SCRIPT_CLI, prov_tier=ProvTier.TIER2_USER_TRUSTED,
                    taint_mask=TaintMask.UNVERIFIED_SCRIPT,
                )
                if v.action > max_act:
                    max_act = v.action
            self.assertEqual(max_act, BehAction.BLOCK, "Bimodal (T, 3T) beacon evaded detection!")

            # Stress-check 200 randomized Poisson & Pareto organic lineages -> 0.0% FPR
            fp = 0
            for g in range(200):
                t = 10_000 * SEC_NS
                for _ in range(44):
                    if g % 2 == 0:
                        dt = max(0.2, rng.expovariate(1.0 / rng.uniform(5.0, 120.0)))
                    else:
                        dt = max(0.2, (rng.paretovariate(1.4) - 1.0) * 10.0 + 0.5)
                    t += int(dt * SEC_NS)
                    v = eng.on_flow_event(
                        lineage_id=12000 + g, now_ns=t,
                        dst_ip=f"203.0.113.{(g % 200) + 1}", dst_port=443,
                        bytes_out=rng.randint(120, 3500), bytes_in=rng.randint(300, 24000),
                        cap_class=CapClass.DEFAULT, prov_tier=ProvTier.TIER1_SYSTEM_LOCAL,
                    )
                    if v.action != BehAction.PASS:
                        fp += 1
                        break
            self.assertEqual(fp, 0, f"Organic Poisson/Pareto stress FPR must be 0/200, got {fp}")

    def test_byp02_chaff_mixed_periodic_beacon_caught(self) -> None:
        rng = random.Random(20260503)
        with BehaviorEngine() as eng:
            # BYP-C5-02: 64s +/- 8% primary callbacks + ~30% short 1.5..4.5s chaff bursts
            ts_list = []
            t = 10_000 * SEC_NS
            for k in range(32):
                if k > 0:
                    t += int(64.0 * (1.0 + rng.uniform(-0.08, 0.08)) * SEC_NS)
                ts_list.append((t, False))
                if k > 0 and k % 2 == 1:
                    ts_list.append((t + int(rng.uniform(1.5, 4.5) * SEC_NS), True))
            ts_list.sort()
            max_act = BehAction.PASS
            for ev_t, is_chaff in ts_list:
                v = eng.on_flow_event(
                    lineage_id=11201, now_ns=ev_t, dst_ip="198.51.100.22", dst_port=443,
                    bytes_out=96 if is_chaff else 208, bytes_in=112 if is_chaff else 256,
                    cap_class=CapClass.SCRIPT_CLI, prov_tier=ProvTier.TIER2_USER_TRUSTED,
                    taint_mask=TaintMask.UNVERIFIED_SCRIPT,
                )
                if v.action > max_act:
                    max_act = v.action
            self.assertEqual(max_act, BehAction.BLOCK, "Chaff-mixed periodic beacon evaded detection!")

    def test_byp03_pcr_diluted_slow_egress_from_tainted_dev_tool_caught(self) -> None:
        rng = random.Random(20260504)
        with BehaviorEngine() as eng:
            # BYP-C5-03: PCR ~ +0.67 (< 0.80 cliff) with non-periodic exponential timing
            t = 10_000 * SEC_NS
            max_act = BehAction.PASS
            reason = BehReason.OK
            for _ in range(42):
                t += int(max(12.0, min(320.0, rng.expovariate(1.0 / 95.0))) * SEC_NS)
                b_out = 260 * 1024 + rng.randint(-12 * 1024, 12 * 1024)
                b_in = int(b_out * rng.uniform(0.175, 0.215))  # PCR ~ +0.67
                v = eng.on_flow_event(
                    lineage_id=11301, now_ns=t, dst_ip="198.51.100.23", dst_port=443,
                    bytes_out=b_out, bytes_in=b_in,
                    cap_class=CapClass.DEV_TOOL, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
                    taint_mask=TaintMask.LD_PRELOAD,
                )
                if v.action > max_act:
                    max_act = v.action
                    reason = v.reason
            self.assertEqual(max_act, BehAction.BLOCK, "PCR-diluted slow egress evaded detection!")
            self.assertIn(reason, (BehReason.EXFIL_SLOW_AND_LOW, BehReason.EXFIL_HIGH_PCR))

    def test_byp04_padded_and_heartbeat_interleaved_tls_shell_caught(self) -> None:
        rng = random.Random(20260505)
        with BehaviorEngine() as eng:
            # BYP-C5-04: 140..228B padded commands + 3 small keepalive frames between turns
            t = 10_000 * SEC_NS
            max_act = BehAction.PASS
            reason = BehReason.OK
            for turn in range(14):
                if turn > 0:
                    for _ in range(3):
                        t += rng.randint(180, 420) * MS_NS
                        eng.on_shell_frame(
                            flow_id=11401, lineage_id=11401, now_ns=t,
                            direction=DIR_OUT, payload_len=rng.randint(20, 40), dst_port=443,
                            cap_class=CapClass.SCRIPT_CLI, prov_tier=ProvTier.TIER2_USER_TRUSTED,
                            taint_mask=TaintMask.UNVERIFIED_SCRIPT,
                            flags=FlowEvtFlag.TLS | FlowEvtFlag.INTERPRETER,
                        )
                    t += rng.randint(900, 3500) * MS_NS
                v1 = eng.on_shell_frame(
                    flow_id=11401, lineage_id=11401, now_ns=t,
                    direction=DIR_IN, payload_len=rng.randint(140, 228), dst_port=443,
                    cap_class=CapClass.SCRIPT_CLI, prov_tier=ProvTier.TIER2_USER_TRUSTED,
                    taint_mask=TaintMask.UNVERIFIED_SCRIPT,
                    flags=FlowEvtFlag.TLS | FlowEvtFlag.INTERPRETER,
                )
                t += rng.randint(140, 420) * MS_NS
                v2 = eng.on_shell_frame(
                    flow_id=11401, lineage_id=11401, now_ns=t,
                    direction=DIR_OUT, payload_len=rng.randint(220, 880), dst_port=443,
                    cap_class=CapClass.SCRIPT_CLI, prov_tier=ProvTier.TIER2_USER_TRUSTED,
                    taint_mask=TaintMask.UNVERIFIED_SCRIPT,
                    flags=FlowEvtFlag.TLS | FlowEvtFlag.INTERPRETER,
                )
                for v in (v1, v2):
                    if v.action > max_act:
                        max_act = v.action
                        reason = v.reason
            self.assertEqual(max_act, BehAction.BLOCK, "Padded/heartbeat-interleaved TLS shell evaded!")
            self.assertEqual(reason, BehReason.TLS_REVERSE_SHELL)

    def test_byp05_low_and_slow_internal_fanout_15m_sliding_window(self) -> None:
        with BehaviorEngine() as eng:
            # BYP-C5-05: 1 internal host every 42s across 12 hosts (slides past 60s window!)
            t = 10_000 * SEC_NS
            max_act = BehAction.PASS
            reason = BehReason.OK
            for h in range(1, 13):
                t += 42 * SEC_NS
                flags = ConnEvtFlag.ESTABLISHED if h == 4 else ConnEvtFlag.FAILED_RST
                v = eng.on_connect_event(
                    lineage_id=11501, now_ns=t, dst_ip=f"10.50.1.{h}", dst_port=8080,
                    cap_class=CapClass.SCRIPT_CLI, prov_tier=ProvTier.TIER1_SYSTEM_LOCAL,
                    flags=flags,
                )
                if v.action > max_act:
                    max_act = v.action
                    reason = v.reason
            self.assertEqual(max_act, BehAction.BLOCK, "Low-and-slow 42s internal fan-out evaded!")
            self.assertEqual(reason, BehReason.EAST_WEST_SWEEP)

    def test_byp06_sticky_taint_cloud_agent_and_nat64_siit_metadata(self) -> None:
        with BehaviorEngine() as eng:
            t = 10_000 * SEC_NS
            # 1. Taint a Tier-0 cloud_agent via an earlier external flow event
            v0 = eng.on_flow_event(
                lineage_id=11601, now_ns=t, dst_ip="198.51.100.55", dst_port=443,
                bytes_out=256, bytes_in=512,
                cap_class=CapClass.CLOUD_AGENT, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
                taint_mask=TaintMask.PTRACE,
            )
            self.assertEqual(v0.action, BehAction.PASS)

            # Subsequent IMDS connect with taint_mask=0 MUST inherit sticky lineage taint -> BLOCK
            v1 = eng.on_connect_event(
                lineage_id=11601, now_ns=t + SEC_NS, dst_ip="169.254.169.254", dst_port=80,
                cap_class=CapClass.CLOUD_AGENT, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
                taint_mask=TaintMask.NONE,
            )
            self.assertEqual(v1.action, BehAction.BLOCK)
            self.assertEqual(v1.reason, BehReason.CLOUD_METADATA_DENIED)

            # 2. NAT64, SIIT IPv4-translated, and IPv4-compatible metadata encodings -> BLOCK
            for alt_ip in ("64:ff9b::169.254.169.254", "::ffff:0:169.254.169.254", "::169.254.169.254"):
                self.assertEqual(eng.classify_ip(alt_ip), BehScope.CLOUD_METADATA, f"Scope mismatch: {alt_ip}")
                v2 = eng.on_connect_event(
                    lineage_id=11602, now_ns=t + 2 * SEC_NS, dst_ip=alt_ip, dst_port=80,
                    cap_class=CapClass.SERVER_DAEMON, prov_tier=ProvTier.TIER0_SIGNED_DISTRO,
                )
                self.assertEqual(v2.action, BehAction.BLOCK, f"Metadata bypass on {alt_ip}")
                self.assertEqual(v2.reason, BehReason.CLOUD_METADATA_DENIED)

            # Loopback ::1 must NOT be misclassified as IPv4-compatible!
            self.assertEqual(eng.classify_ip("::1"), BehScope.LOOPBACK)

    def test_byp07_non_gateway_peer_arp_spoof_and_unsolicited_ndp_override(self) -> None:
        with BehaviorEngine() as eng:
            t = 10_000 * SEC_NS
            peer_mac = "02:aa:bb:cc:dd:01"
            spoof_mac = "02:aa:bb:cc:dd:99"

            # Dynamically learn non-gateway LAN peer via normal ARP_REQUEST + ARP_REPLY
            v_req = eng.on_l2_event(1, L2EvtType.ARP_REQUEST, "10.20.0.55", peer_mac, t)
            self.assertEqual(v_req.action, BehAction.PASS)
            v_rep = eng.on_l2_event(
                1, L2EvtType.ARP_REPLY, "10.20.0.55", peer_mac, t + 20 * MS_NS, L2EvtFlag.SOLICITED
            )
            self.assertEqual(v_rep.action, BehAction.PASS)

            # Conflicting unicast 'solicited' ARP reply without new local ARP_REQUEST -> BLOCK
            v_atk = eng.on_l2_event(
                1, L2EvtType.ARP_REPLY, "10.20.0.55", spoof_mac, t + 15 * SEC_NS, L2EvtFlag.SOLICITED
            )
            self.assertEqual(v_atk.action, BehAction.BLOCK, "Non-gateway peer solicited ARP spoof evaded!")
            self.assertEqual(v_atk.reason, BehReason.ARP_SPOOF)

            # Unsolicited IPv6 NDP NA with Override=1 targeting unseen neighbor -> BLOCK
            v_ndp = eng.on_l2_event(
                1, L2EvtType.NDP_NA, "fe80::55", spoof_mac, t + 16 * SEC_NS, L2EvtFlag.GRATUITOUS
            )
            self.assertEqual(v_ndp.action, BehAction.BLOCK, "Unsolicited IPv6 NDP NA Override evaded!")
            self.assertEqual(v_ndp.reason, BehReason.NDP_SPOOF)


if __name__ == "__main__":
    unittest.main(verbosity=2)

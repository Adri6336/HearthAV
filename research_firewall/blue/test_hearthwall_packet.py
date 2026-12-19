#!/usr/bin/env python3
"""
Comprehensive Unit & Security Test Suite for HearthWall Pillar A (H1 & H2):
  - hw_stateful_core.c / libhw_stateful.so / hearthwall_packet.py
"""

from __future__ import annotations

import ipaddress
import struct
import unittest

from hearthwall_packet import (
    Action,
    Config,
    Dir,
    HearthWallPacketEngine,
    Prio,
    Reason,
    TH_ACK,
    TH_FIN,
    TH_PSH,
    TH_RST,
    TH_SYN,
    TH_URG,
    TcpState,
    VFlag,
    build_icmpv4,
    build_icmpv6,
    build_ipv4_packet,
    build_ipv4_tcp,
    build_ipv4_udp,
    build_ipv6_packet,
    build_ipv6_tcp,
    build_ipv6_udp,
    build_tcp_options,
    build_tcp_segment,
    build_udp_datagram,
)


def _handshake_v4(
    eng: HearthWallPacketEngine,
    cip: str = "10.0.0.10",
    sip: str = "198.51.100.20",
    cp: int = 44000,
    sp: int = 443,
    c_isn: int = 1000,
    s_isn: int = 5000,
    c_opts: bytes = b"",
    s_opts: bytes = b"",
    c_ack_opts: bytes = b"",
    t0: int = 1_000_000_000,
    pin: int = Prio.SYN_UNVERIFIED,
    ttl: int = 64,
):
    v1 = eng.process_packet(
        build_ipv4_tcp(cip, sip, cp, sp, c_isn, 0, TH_SYN, options=c_opts, ttl=ttl),
        t0,
        Dir.EGRESS,
        pin,
    )
    v2 = eng.process_packet(
        build_ipv4_tcp(sip, cip, sp, cp, s_isn, c_isn + 1, TH_SYN | TH_ACK, options=s_opts, ttl=ttl),
        t0 + 1000,
        Dir.INGRESS,
        pin,
    )
    v3 = eng.process_packet(
        build_ipv4_tcp(cip, sip, cp, sp, c_isn + 1, s_isn + 1, TH_ACK, options=c_ack_opts, ttl=ttl),
        t0 + 2000,
        Dir.EGRESS,
        pin,
    )
    return v1, v2, v3


class TestSlabAndCrypto(unittest.TestCase):
    def test_slab_budget_and_entry_size(self):
        slab = HearthWallPacketEngine.slab_bytes()
        entry = HearthWallPacketEngine.flow_entry_bytes()
        self.assertLessEqual(slab, 16 * 1024 * 1024, f"Slab {slab} exceeds 16 MiB")
        self.assertLessEqual(entry, 192, f"Flow entry {entry} exceeds 192 B")

    def test_siphash24_official_vector(self):
        # Official Aumasson & Bernstein SipHash-2-4 test vector:
        # key = 00 01 02 ... 0f (little-endian k0, k1), msg = 00 01 ... 0e (15 bytes)
        key = bytes(range(16))
        k0, k1 = struct.unpack("<QQ", key)
        msg = bytes(range(15))
        digest = HearthWallPacketEngine.siphash24(k0, k1, msg)
        self.assertEqual(digest, 0xA129CA6149BE45E5)

    def test_distinct_keys_produce_distinct_flow_hashes(self):
        pkt = build_ipv4_tcp("10.1.1.1", "10.2.2.2", 12345, 443, 100, 0, TH_SYN)
        with HearthWallPacketEngine(0x1111, 0x2222) as e1, HearthWallPacketEngine(0x3333, 0x4444) as e2:
            v1 = e1.process_packet(pkt, 1_000_000, Dir.EGRESS)
            v2 = e2.process_packet(pkt, 1_000_000, Dir.EGRESS)
            self.assertTrue(v1.passed and v2.passed)
            self.assertNotEqual(v1.flow_hash, v2.flow_hash)


class TestIPv4IPv6AndFragmentation(unittest.TestCase):
    def test_ipv4_header_validation_and_trailer_padding(self):
        with HearthWallPacketEngine(1, 2) as eng:
            # Truncated IP
            self.assertEqual(eng.process_packet(b"\x45\x00\x00", 1000).reason, Reason.IP_TRUNCATED)
            # Bad IHL (< 5)
            bad_ihl = bytearray(build_ipv4_udp("10.0.0.1", "10.0.0.2", 5000, 53, b"hello"))
            bad_ihl[0] = 0x43
            self.assertEqual(eng.process_packet(bytes(bad_ihl), 1000).reason, Reason.IP_BAD_IHL)
            # Total len > captured len
            bad_len = bytearray(build_ipv4_udp("10.0.0.1", "10.0.0.2", 5000, 53, b"hello"))
            bad_len[2:4] = struct.pack("!H", len(bad_len) + 20)
            self.assertEqual(eng.process_packet(bytes(bad_len), 1000).reason, Reason.IP_BAD_LEN)
            # Bad IPv4 checksum chaff
            bad_csum = build_ipv4_udp("10.0.0.1", "10.0.0.2", 5000, 53, b"hello")
            bad_csum_pkt = build_ipv4_packet("10.0.0.1", "10.0.0.2", 17, bad_csum[20:], bad_ip_csum=True)
            self.assertEqual(eng.process_packet(bad_csum_pkt, 1000).reason, Reason.IP_BAD_CHECKSUM)
            # TTL == 0
            zero_ttl = build_ipv4_udp("10.0.0.1", "10.0.0.2", 5000, 53, b"hello", ttl=0)
            self.assertEqual(eng.process_packet(zero_ttl, 1000).reason, Reason.IP_BAD_TTL)
            # Valid packet with Ethernet trailer padding (cap_len > total_len) -> PASS
            padded = build_ipv4_udp("10.0.0.1", "10.0.0.2", 5000, 53, b"hi") + b"\x00" * 18
            v = eng.process_packet(padded, 1000)
            self.assertTrue(v.passed)
            # Ethernet L2 + VLAN 802.1Q frame -> PASS
            eth_vlan = b"\xaa\xbb\xcc\xdd\xee\xff\x11\x22\x33\x44\x55\x66\x81\x00\x00\x0a\x08\x00" + build_ipv4_udp(
                "10.0.0.3", "10.0.0.4", 5001, 53, b"vlan"
            )
            v_eth = eng.process_packet(eth_vlan, 1000, Dir.INGRESS | Dir.FLAG_ETHERNET)
            self.assertTrue(v_eth.passed)

    def test_ipv4_mapped_ipv6_normalization(self):
        # Default RFC 4038 wire posture: ALL IPv4-mapped IPv6 on wire MUST be dropped!
        with HearthWallPacketEngine(10, 20) as eng_strict:
            p_both = build_ipv6_udp("::ffff:10.1.2.3", "::ffff:198.51.100.9", 5555, 53, b"dnsq")
            p_src_only = build_ipv6_udp("::ffff:10.1.2.3", "2001:db8::9", 5555, 53, b"dnsq")
            p_dst_only = build_ipv6_udp("2001:db8::1", "::ffff:198.51.100.9", 5555, 53, b"dnsq")
            for p in (p_both, p_src_only, p_dst_only):
                v = eng_strict.process_packet(p, 1000, Dir.EGRESS)
                self.assertTrue(v.dropped)
                self.assertEqual(v.reason, Reason.IPV6_V4MAPPED)

        # Opt-in dual-stack socket mode (DROP_V4MAPPED_V6 cleared): symmetric normalizes, asymmetric still drops!
        with HearthWallPacketEngine(10, 20, config=Config.DEFAULT & ~Config.DROP_V4MAPPED_V6) as eng:
            p_v6 = build_ipv6_udp("::ffff:10.1.2.3", "::ffff:198.51.100.9", 5555, 53, b"dnsq")
            v6 = eng.process_packet(p_v6, 1000, Dir.EGRESS)
            self.assertTrue(v6.passed)
            self.assertTrue(bool(v6.vflags & VFlag.IPV4_MAPPED_V6))

            # Reply as native IPv4 hits the EXACT SAME canonical flow slot & promotes to ESTABLISHED!
            p_v4 = build_ipv4_udp("198.51.100.9", "10.1.2.3", 53, 5555, b"dnsr")
            v4 = eng.process_packet(p_v4, 2000, Dir.INGRESS)
            self.assertTrue(v4.passed)
            self.assertEqual(v4.flow_idx, v6.flow_idx)
            self.assertEqual(v4.prio_tier, Prio.ESTABLISHED)

            # Asymmetric ::ffff: <-> real IPv6 is ALWAYS dropped even when DROP_V4MAPPED_V6 is cleared!
            p_asym = build_ipv6_udp("::ffff:10.1.2.3", "2001:db8::9", 5556, 53, b"bad")
            self.assertEqual(eng.process_packet(p_asym, 3000, Dir.EGRESS).reason, Reason.IPV6_V4MAPPED)

    def test_benign_ipv4_fragment_reassembly_and_smuggled_attack_catch(self):
        with HearthWallPacketEngine(3, 4) as eng:
            # Clean 3-fragment out-of-order UDP datagram (256 bytes payload)
            udp_full = build_udp_datagram("10.0.0.1", "10.0.0.2", 51820, 51820, b"W" * 248)
            f0 = build_ipv4_packet("10.0.0.1", "10.0.0.2", 17, udp_full[:96], ip_id=42, df=False, mf=True, frag_off_bytes=0)
            f1 = build_ipv4_packet("10.0.0.1", "10.0.0.2", 17, udp_full[96:192], ip_id=42, df=False, mf=True, frag_off_bytes=96)
            f2 = build_ipv4_packet("10.0.0.1", "10.0.0.2", 17, udp_full[192:], ip_id=42, df=False, mf=False, frag_off_bytes=192)

            # Deliver out of order: f2, f0, f1
            v2 = eng.process_packet(f2, 1000)
            self.assertTrue(v2.passed and v2.reason == Reason.FRAG_BUFFERED)
            v0 = eng.process_packet(f0, 2000)
            self.assertTrue(v0.passed and v0.reason == Reason.FRAG_BUFFERED)
            v1 = eng.process_packet(f1, 3000)
            self.assertTrue(v1.passed)
            self.assertTrue(bool(v1.vflags & VFlag.REASSEMBLED))
            self.assertEqual(eng.stats()["frags_reassembled"], 1)

            # Malicious SYN|FIN TCP packet smuggled across clean IPv4 fragments -> MUST DROP after reassembly!
            bad_tcp = build_tcp_segment("10.0.0.1", "10.0.0.2", 1234, 80, 1, 0, TH_SYN | TH_FIN, payload=b"X" * 120)
            tf0 = build_ipv4_packet("10.0.0.1", "10.0.0.2", 6, bad_tcp[:72], ip_id=99, df=False, mf=True, frag_off_bytes=0)
            tf1 = build_ipv4_packet("10.0.0.1", "10.0.0.2", 6, bad_tcp[72:], ip_id=99, df=False, mf=False, frag_off_bytes=72)
            self.assertEqual(eng.process_packet(tf0, 4000).reason, Reason.FRAG_BUFFERED)
            vr = eng.process_packet(tf1, 5000)
            self.assertTrue(vr.dropped)
            self.assertEqual(vr.reason, Reason.TCP_BAD_FLAGS)

    def test_ipv4_fragment_attacks_tiny_offset1_overlap_toomany(self):
        with HearthWallPacketEngine(5, 6) as eng:
            # Tiny non-final fragment (< 60B)
            tiny = build_ipv4_packet("10.0.0.1", "10.0.0.2", 6, b"\x00" * 24, ip_id=1, df=False, mf=True, frag_off_bytes=0)
            self.assertEqual(eng.process_packet(tiny, 1000).reason, Reason.FRAG_TINY)

            # RFC 1858 offset == 1 (8 bytes) TCP flag overwrite
            off1 = build_ipv4_packet("10.0.0.1", "10.0.0.2", 6, b"\x00" * 64, ip_id=2, df=False, mf=False, frag_off_bytes=8)
            self.assertEqual(eng.process_packet(off1, 1000).reason, Reason.FRAG_TINY)

            # Overlapping fragments -> DROP + poison subsequent fragments
            udp = build_udp_datagram("10.0.0.1", "10.0.0.2", 1111, 2222, b"A" * 200)
            g0 = build_ipv4_packet("10.0.0.1", "10.0.0.2", 17, udp[:80], ip_id=3, df=False, mf=True, frag_off_bytes=0)
            g1_ovl = build_ipv4_packet("10.0.0.1", "10.0.0.2", 17, b"B" * 80, ip_id=3, df=False, mf=True, frag_off_bytes=64)
            g2_late = build_ipv4_packet("10.0.0.1", "10.0.0.2", 17, udp[144:], ip_id=3, df=False, mf=False, frag_off_bytes=144)
            self.assertEqual(eng.process_packet(g0, 1000).reason, Reason.FRAG_BUFFERED)
            self.assertEqual(eng.process_packet(g1_ovl, 2000).reason, Reason.FRAG_OVERLAP)
            self.assertEqual(eng.process_packet(g2_late, 3000).reason, Reason.FRAG_POISONED)

            # > 16 fragments cap
            for i in range(17):
                fr = build_ipv4_packet(
                    "10.0.0.1",
                    "10.0.0.2",
                    17,
                    b"\x11" * 64,
                    ip_id=77,
                    df=False,
                    mf=True,
                    frag_off_bytes=i * 64,
                )
                v = eng.process_packet(fr, 10_000 + i)
                if i < 16:
                    self.assertEqual(v.reason, Reason.FRAG_BUFFERED)
                else:
                    self.assertEqual(v.reason, Reason.FRAG_TOO_MANY)

    def test_ipv6_extension_headers_rh0_atomic_and_rfc5722_overlap(self):
        with HearthWallPacketEngine(7, 8) as eng:
            # Benign Hop-by-Hop + DestOpt (within max 4 ext headers, valid PadN <= 7)
            hop = bytes([0, 0, 1, 4, 0, 0, 0, 0])  # 8B Hop-by-Hop with PadN(4) -> 6B pad <= 7
            dst = bytes([0, 0, 1, 4, 0, 0, 0, 0])
            ok_v6 = build_ipv6_udp("2001:db8::1", "2001:db8::2", 5000, 53, b"ok", ext_headers=[(0, hop), (60, dst)])
            self.assertTrue(eng.process_packet(ok_v6, 1000).passed)

            # Routing Header Type 0 (RH0) -> HARD DROP
            rh0 = bytes([0, 0, 0, 1, 0, 0, 0, 0])  # routing_type=0, segs_left=1
            p_rh0 = build_ipv6_udp("2001:db8::1", "2001:db8::2", 5000, 53, b"rh0", ext_headers=[(43, rh0)])
            self.assertEqual(eng.process_packet(p_rh0, 1000).reason, Reason.IPV6_RH0)

            # Duplicate DestOpt without Routing -> LOOP DROP
            p_dup = build_ipv6_udp("2001:db8::1", "2001:db8::2", 5000, 53, b"dup", ext_headers=[(60, dst), (60, dst)])
            self.assertEqual(eng.process_packet(p_dup, 1000).reason, Reason.IPV6_EXT_LOOP)

            # Hop-by-Hop not first -> ORDER DROP
            p_ord = build_ipv6_udp("2001:db8::1", "2001:db8::2", 5000, 53, b"ord", ext_headers=[(60, dst), (0, hop)])
            self.assertEqual(eng.process_packet(p_ord, 1000).reason, Reason.IPV6_EXT_ORDER)

            # Chain > 4 ext headers -> TOO DEEP DROP (Hop + Dest1 + Route(type 2) + Dest2 + AH = 5)
            rt2 = bytes([0, 0, 2, 0, 0, 0, 0, 0])  # routing_type=2, segs_left=0
            ah = bytes([0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1])  # 12B AH
            p_deep = build_ipv6_udp(
                "2001:db8::1",
                "2001:db8::2",
                5000,
                53,
                b"deep",
                ext_headers=[(0, hop), (60, dst), (43, rt2), (60, dst), (51, ah)],
            )
            self.assertEqual(eng.process_packet(p_deep, 1000).reason, Reason.IPV6_EXT_TOO_DEEP)

            # Covert PadN > 7 bytes -> PAD_ABUSE DROP
            pad_abuse = bytes([0, 1, 1, 12]) + b"\x00" * 12  # 16B ext hdr with PadN(12)
            p_pad = build_ipv6_udp("2001:db8::1", "2001:db8::2", 5000, 53, b"pad", ext_headers=[(0, pad_abuse)])
            self.assertEqual(eng.process_packet(p_pad, 1000).reason, Reason.IPV6_PAD_ABUSE)

            # Benign IPv6 2-fragment reassembly + RFC 6946 atomic fragment isolation
            udp6 = build_udp_datagram("2001:db8::1", "2001:db8::2", 51820, 51820, b"V" * 160)
            fh0 = struct.pack("!BBHI", 17, 0, 0x0001, 0x12345678)  # off=0, M=1
            fh1 = struct.pack("!BBHI", 17, 0, 96, 0x12345678)      # off=96, M=0
            fh_atom = struct.pack("!BBHI", 17, 0, 0, 0x12345678)   # atomic (off=0, M=0), SAME frag_id!

            pf0 = build_ipv6_packet("2001:db8::1", "2001:db8::2", 44, fh0 + udp6[:96])
            pf_atom = build_ipv6_packet("2001:db8::1", "2001:db8::2", 44, fh_atom + udp6)
            pf1 = build_ipv6_packet("2001:db8::1", "2001:db8::2", 44, fh1 + udp6[96:])

            self.assertEqual(eng.process_packet(pf0, 1000).reason, Reason.FRAG_BUFFERED)
            # Atomic fragment MUST be dropped AND MUST NOT poison the active frag_id train!
            self.assertEqual(eng.process_packet(pf_atom, 1500).reason, Reason.IPV6_ATOMIC_FRAG)
            vr6 = eng.process_packet(pf1, 2000)
            self.assertTrue(vr6.passed)
            self.assertTrue(bool(vr6.vflags & VFlag.REASSEMBLED))

            # RFC 5722 overlapping IPv6 fragments -> HARD DROP & poison train
            of0 = build_ipv6_packet("2001:db8::1", "2001:db8::2", 44, struct.pack("!BBHI", 17, 0, 0x0001, 0x99) + udp6[:96])
            of1 = build_ipv6_packet("2001:db8::1", "2001:db8::2", 44, struct.pack("!BBHI", 17, 0, 64, 0x99) + udp6[64:])
            self.assertEqual(eng.process_packet(of0, 3000).reason, Reason.FRAG_BUFFERED)
            self.assertEqual(eng.process_packet(of1, 4000).reason, Reason.FRAG_OVERLAP)


class TestTcpFsmAndAntiDesync(unittest.TestCase):
    def test_full_11_state_fsm_and_wscale_paws(self):
        with HearthWallPacketEngine(11, 22) as eng:
            c_opts = build_tcp_options(mss=1460, wscale=7, sack_perm=True, ts=(1000, 0))
            s_opts = build_tcp_options(mss=1460, wscale=7, sack_perm=True, ts=(2000, 1000))
            ack_opts = build_tcp_options(ts=(1010, 2000))

            v1, v2, v3 = _handshake_v4(eng, c_opts=c_opts, s_opts=s_opts, c_ack_opts=ack_opts)
            self.assertEqual(v1.tcp_state, TcpState.SYN_SENT)
            self.assertEqual(v2.tcp_state, TcpState.SYN_RECV)
            self.assertEqual(v3.tcp_state, TcpState.ESTABLISHED)
            self.assertEqual(v3.prio_tier, Prio.ESTABLISHED)

            # Data transfer with scaled window (win=2000 << 7 = 256,000) & PAWS
            d1 = build_ipv4_tcp(
                "10.0.0.10", "198.51.100.20", 44000, 443, 1001, 5001, TH_ACK | TH_PSH,
                window=2000, payload=b"GET / HTTP/1.1\r\n\r\n", options=build_tcp_options(ts=(1020, 2000))
            )
            vd1 = eng.process_packet(d1, 5000, Dir.EGRESS)
            self.assertTrue(vd1.passed)

            # Stale PAWS timestamp -> DROP
            stale = build_ipv4_tcp(
                "10.0.0.10", "198.51.100.20", 44000, 443, 1019, 5001, TH_ACK | TH_PSH,
                window=2000, payload=b"stale", options=build_tcp_options(ts=(999, 2000))
            )
            self.assertEqual(eng.process_packet(stale, 6000, Dir.EGRESS).reason, Reason.TCP_PAWS_FAIL)

            # 4-way active teardown: ESTABLISHED -> FIN_WAIT_1 -> FIN_WAIT_2 -> TIME_WAIT
            fin1 = build_ipv4_tcp("10.0.0.10", "198.51.100.20", 44000, 443, 1019, 5001, TH_FIN | TH_ACK, options=build_tcp_options(ts=(1030, 2000)))
            self.assertEqual(eng.process_packet(fin1, 7000, Dir.EGRESS).tcp_state, TcpState.FIN_WAIT_1)
            ack_f1 = build_ipv4_tcp("198.51.100.20", "10.0.0.10", 443, 44000, 5001, 1020, TH_ACK, options=build_tcp_options(ts=(2010, 1030)))
            self.assertEqual(eng.process_packet(ack_f1, 8000, Dir.INGRESS).tcp_state, TcpState.FIN_WAIT_2)
            fin2 = build_ipv4_tcp("198.51.100.20", "10.0.0.10", 443, 44000, 5001, 1020, TH_FIN | TH_ACK, options=build_tcp_options(ts=(2020, 1030)))
            self.assertEqual(eng.process_packet(fin2, 9000, Dir.INGRESS).tcp_state, TcpState.TIME_WAIT)

            # Passive close flow: ESTABLISHED -> CLOSE_WAIT -> LAST_ACK -> CLOSED
            _handshake_v4(eng, cp=44001, c_isn=2000, s_isn=6000)
            p_fin = build_ipv4_tcp("198.51.100.20", "10.0.0.10", 443, 44001, 6001, 2001, TH_FIN | TH_ACK)
            self.assertEqual(eng.process_packet(p_fin, 10_000, Dir.INGRESS).tcp_state, TcpState.CLOSE_WAIT)
            c_fin = build_ipv4_tcp("10.0.0.10", "198.51.100.20", 44001, 443, 2001, 6002, TH_FIN | TH_ACK)
            self.assertEqual(eng.process_packet(c_fin, 11_000, Dir.EGRESS).tcp_state, TcpState.LAST_ACK)
            s_ack = build_ipv4_tcp("198.51.100.20", "10.0.0.10", 443, 44001, 6002, 2002, TH_ACK)
            self.assertEqual(eng.process_packet(s_ack, 12_000, Dir.INGRESS).tcp_state, TcpState.CLOSED)

            # Simultaneous close: ESTABLISHED -> FIN_WAIT_1 -> CLOSING -> TIME_WAIT
            _handshake_v4(eng, cp=44002, c_isn=3000, s_isn=7000)
            sf1 = build_ipv4_tcp("10.0.0.10", "198.51.100.20", 44002, 443, 3001, 7001, TH_FIN | TH_ACK)
            self.assertEqual(eng.process_packet(sf1, 13_000, Dir.EGRESS).tcp_state, TcpState.FIN_WAIT_1)
            sf2 = build_ipv4_tcp("198.51.100.20", "10.0.0.10", 443, 44002, 7001, 3001, TH_FIN | TH_ACK)
            self.assertEqual(eng.process_packet(sf2, 14_000, Dir.INGRESS).tcp_state, TcpState.CLOSING)
            sa = build_ipv4_tcp("10.0.0.10", "198.51.100.20", 44002, 443, 3002, 7002, TH_ACK)
            self.assertEqual(eng.process_packet(sa, 15_000, Dir.EGRESS).tcp_state, TcpState.TIME_WAIT)

            # Simultaneous Open: SYN <-> SYN -> SYN_RECV -> SYN+ACK -> ESTABLISHED
            so1 = build_ipv4_tcp("10.0.0.10", "198.51.100.20", 44003, 443, 4000, 0, TH_SYN)
            so2 = build_ipv4_tcp("198.51.100.20", "10.0.0.10", 443, 44003, 8000, 0, TH_SYN)
            so3 = build_ipv4_tcp("10.0.0.10", "198.51.100.20", 44003, 443, 4000, 8001, TH_SYN | TH_ACK)
            self.assertEqual(eng.process_packet(so1, 16_000, Dir.EGRESS).tcp_state, TcpState.SYN_SENT)
            self.assertEqual(eng.process_packet(so2, 17_000, Dir.INGRESS).tcp_state, TcpState.SYN_RECV)
            self.assertEqual(eng.process_packet(so3, 18_000, Dir.EGRESS).tcp_state, TcpState.ESTABLISHED)

    def test_illegal_flags_bad_csum_chaff_md5_ttl_geneva(self):
        with HearthWallPacketEngine(13, 14) as eng:
            # Illegal flag matrix
            for bad_f in [0, TH_SYN | TH_FIN, TH_SYN | TH_RST, TH_FIN | TH_RST, TH_FIN, TH_FIN | TH_PSH | TH_URG, TH_PSH, TH_URG]:
                p = build_ipv4_tcp("10.0.0.1", "10.0.0.2", 5000, 80, 100, 0, bad_f)
                self.assertEqual(eng.process_packet(p, 1000).reason, Reason.TCP_BAD_FLAGS)

            # Geneva SYN with unexpected data (no TFO)
            syn_data = build_ipv4_tcp("10.0.0.1", "10.0.0.2", 5001, 80, 100, 0, TH_SYN, payload=b"EVIL")
            self.assertEqual(eng.process_packet(syn_data, 1000).reason, Reason.TCP_SYN_DATA)

            # Establish clean flow (TTL=64)
            _handshake_v4(eng, cp=45000, c_isn=1000, s_isn=5000, ttl=64)

            # Ptacek-Newsham bad TCP checksum chaff -> DROP, flow stays ESTABLISHED!
            bad_csum = build_ipv4_tcp("10.0.0.10", "198.51.100.20", 45000, 443, 1001, 5001, TH_RST | TH_ACK, bad_tcp_csum=True)
            self.assertEqual(eng.process_packet(bad_csum, 5000, Dir.EGRESS).reason, Reason.TCP_BAD_CHECKSUM)

            # TTL-manipulation chaff (fake RST with TTL=2 and fake payload with TTL=30 when baseline=64) -> DROP!
            ttl_rst = build_ipv4_tcp("10.0.0.10", "198.51.100.20", 45000, 443, 1001, 5001, TH_RST | TH_ACK, ttl=2)
            self.assertEqual(eng.process_packet(ttl_rst, 6000, Dir.EGRESS).reason, Reason.TTL_CHAFF)
            ttl_drop = build_ipv4_tcp("10.0.0.10", "198.51.100.20", 45000, 443, 1001, 5001, TH_ACK | TH_PSH, payload=b"FAKE", ttl=30)
            self.assertEqual(eng.process_packet(ttl_drop, 6500, Dir.EGRESS).reason, Reason.TTL_CHAFF)

            # Benign 5-hop internet route shift (TTL 64 -> 59) -> PASS!
            route_ok = build_ipv4_tcp("10.0.0.10", "198.51.100.20", 45000, 443, 1001, 5001, TH_ACK | TH_PSH, payload=b"GOOD", ttl=59)
            self.assertTrue(eng.process_packet(route_ok, 7000, Dir.EGRESS).passed)

            # Geneva TCP-MD5 option chaff injected mid-flow -> DROP!
            md5_chaff = build_ipv4_tcp(
                "10.0.0.10", "198.51.100.20", 45000, 443, 1005, 5001, TH_RST | TH_ACK,
                options=build_tcp_options(md5_sig=b"\xde\xad\xbe\xef" * 4), ttl=64
            )
            self.assertEqual(eng.process_packet(md5_chaff, 8000, Dir.EGRESS).reason, Reason.TCP_MD5_CHAFF)

            # Verify flow is STILL ESTABLISHED after all chaff attacks!
            still_ok = build_ipv4_tcp("10.0.0.10", "198.51.100.20", 45000, 443, 1005, 5001, TH_ACK | TH_PSH, payload=b"ALIVE", ttl=64)
            vs = eng.process_packet(still_ok, 9000, Dir.EGRESS)
            self.assertTrue(vs.passed and vs.tcp_state == TcpState.ESTABLISHED)

    def test_tcp_overlap_trap_identical_retrans_vs_conflicting_desync(self):
        with HearthWallPacketEngine(15, 16) as eng:
            _handshake_v4(eng, cp=46000, c_isn=1000, s_isn=5000)

            # Out-of-order legitimate segments: seg2 [1010..1020) then seg1 [1000..1010)
            seg2 = build_ipv4_tcp("10.0.0.10", "198.51.100.20", 46000, 443, 1011, 5001, TH_ACK | TH_PSH, payload=b"0123456789")
            seg1 = build_ipv4_tcp("10.0.0.10", "198.51.100.20", 46000, 443, 1001, 5001, TH_ACK | TH_PSH, payload=b"ABCDEFGHIJ")
            self.assertTrue(eng.process_packet(seg2, 5000, Dir.EGRESS).passed)
            self.assertTrue(eng.process_packet(seg1, 6000, Dir.EGRESS).passed)

            # Identical exact retransmission of seg1 -> PASS + BENIGN_RETRANS (0% FPR!)
            retrans = eng.process_packet(seg1, 7000, Dir.EGRESS)
            self.assertTrue(retrans.passed)
            self.assertEqual(retrans.reason, Reason.BENIGN_RETRANS)

            # Identical coalesced partial overlap [1006..1026) ("FGHIJ0123456789NEW!!") -> PASS!
            coalesced = build_ipv4_tcp(
                "10.0.0.10", "198.51.100.20", 46000, 443, 1006, 5001, TH_ACK | TH_PSH,
                payload=b"FGHIJ0123456789NEW!!"
            )
            self.assertTrue(eng.process_packet(coalesced, 8000, Dir.EGRESS).passed)

            # Conflicting partial overlap [1004..1014) (mutated 1 byte 'E' -> 'X') -> HARD DROP!
            conflict = build_ipv4_tcp(
                "10.0.0.10", "198.51.100.20", 46000, 443, 1004, 5001, TH_ACK | TH_PSH,
                payload=b"DXFGHIJ012"
            )
            vc = eng.process_packet(conflict, 9000, Dir.EGRESS)
            self.assertTrue(vc.dropped)
            self.assertEqual(vc.reason, Reason.TCP_OVERLAP_CONFLICT)

            # Conflicting retransmission beyond 4 KiB exact byte ring (caught by 16-seg 64 KiB SipHash ring!)
            seq = 1026
            for i in range(6):
                chunk = bytes([65 + i]) * 1000
                p = build_ipv4_tcp("10.0.0.10", "198.51.100.20", 46000, 443, seq, 5001, TH_ACK | TH_PSH, payload=chunk)
                self.assertTrue(eng.process_packet(p, 10_000 + i * 100, Dir.EGRESS).passed)
                seq += 1000
            # Exact benign retransmission of the first 1000B chunk (now slid past 4096B exact ring) -> PASS!
            old_ok = build_ipv4_tcp("10.0.0.10", "198.51.100.20", 46000, 443, 1026, 5001, TH_ACK | TH_PSH, payload=b"A" * 1000)
            self.assertEqual(eng.process_packet(old_ok, 20_000, Dir.EGRESS).reason, Reason.BENIGN_RETRANS)
            # Conflicting retransmission of that same chunk -> HARD DROP!
            old_evil = build_ipv4_tcp("10.0.0.10", "198.51.100.20", 46000, 443, 1026, 5001, TH_ACK | TH_PSH, payload=b"A" * 999 + b"Z")
            self.assertEqual(eng.process_packet(old_evil, 21_000, Dir.EGRESS).reason, Reason.TCP_OVERLAP_CONFLICT)

    def test_rfc5961_blind_rst_syn_ack_zwp_and_seq_wraparound(self):
        with HearthWallPacketEngine(17, 18) as eng:
            # Start near 32-bit wraparound boundary!
            _handshake_v4(eng, cp=47000, c_isn=0xFFFFFFF0, s_isn=0x7FFFFFF0)

            # In-window non-exact Blind RST -> DROP RFC5961_RST_INJECT, flow stays ESTABLISHED!
            blind_rst = build_ipv4_tcp("10.0.0.10", "198.51.100.20", 47000, 443, 0xFFFFFFF0 + 50, 0x7FFFFFF1, TH_RST | TH_ACK)
            self.assertEqual(eng.process_packet(blind_rst, 5000, Dir.EGRESS).reason, Reason.RFC5961_RST_INJECT)

            # In-window Blind SYN on established flow -> DROP RFC5961_SYN_INJECT!
            blind_syn = build_ipv4_tcp("10.0.0.10", "198.51.100.20", 47000, 443, 0xFFFFFFF1, 0, TH_SYN)
            self.assertEqual(eng.process_packet(blind_syn, 6000, Dir.EGRESS).reason, Reason.RFC5961_SYN_INJECT)

            # Valid data crossing 0xFFFFFFFF -> 0x00000010 wraparound -> PASS!
            wrap_pay = b"W" * 32
            p_wrap = build_ipv4_tcp("10.0.0.10", "198.51.100.20", 47000, 443, 0xFFFFFFF1, 0x7FFFFFF1, TH_ACK | TH_PSH, payload=wrap_pay)
            vw = eng.process_packet(p_wrap, 7000, Dir.EGRESS)
            self.assertTrue(vw.passed and vw.tcp_state == TcpState.ESTABLISHED)

            # Server advertises zero window -> test ZWP abuse guard
            zw = build_ipv4_tcp("198.51.100.20", "10.0.0.10", 443, 47000, 0x7FFFFFF1, 0x00000011, TH_ACK, window=0)
            self.assertTrue(eng.process_packet(zw, 8000, Dir.INGRESS).passed)
            # Multi-byte send into zero window -> DROP ZWP_ABUSE
            zwp_big = build_ipv4_tcp("10.0.0.10", "198.51.100.20", 47000, 443, 0x00000011, 0x7FFFFFF1, TH_ACK | TH_PSH, payload=b"AB")
            self.assertEqual(eng.process_packet(zwp_big, 9000, Dir.EGRESS).reason, Reason.TCP_ZWP_ABUSE)

            # Exact-match RST -> PASS and transitions cleanly to CLOSED
            exact_rst = build_ipv4_tcp("10.0.0.10", "198.51.100.20", 47000, 443, 0x00000011, 0x7FFFFFF1, TH_RST | TH_ACK)
            vr = eng.process_packet(exact_rst, 10_000, Dir.EGRESS)
            self.assertTrue(vr.passed and vr.tcp_state == TcpState.CLOSED)


class TestUdpAndIcmp(unittest.TestCase):
    def test_udp_bidirectional_promotion_and_v6_csum(self):
        with HearthWallPacketEngine(19, 20) as eng:
            # DNS query (unidirectional -> NEW_UDP) -> reply promotes to ESTABLISHED
            q = build_ipv4_udp("10.0.0.5", "1.1.1.1", 53000, 53, b"\x12\x34query")
            r = build_ipv4_udp("1.1.1.1", "10.0.0.5", 53, 53000, b"\x12\x34reply")
            vq = eng.process_packet(q, 1000, Dir.EGRESS)
            vr = eng.process_packet(r, 2000, Dir.INGRESS)
            self.assertEqual(vq.prio_tier, Prio.NEW_UDP)
            self.assertEqual(vr.prio_tier, Prio.ESTABLISHED)

            # IPv4 UDP checksum == 0 allowed (RFC 768)
            v4_z = build_ipv4_udp("10.0.0.5", "1.1.1.1", 53001, 123, b"ntp", zero_csum=True)
            self.assertTrue(eng.process_packet(v4_z, 3000, Dir.EGRESS).passed)

            # IPv6 UDP checksum == 0 illegal (RFC 8200) -> DROP
            v6_z = build_ipv6_udp("2001:db8::1", "2001:db8::2", 53001, 443, b"quic", zero_csum=True)
            self.assertEqual(eng.process_packet(v6_z, 4000, Dir.EGRESS).reason, Reason.UDP_BAD_CHECKSUM)

    def test_icmp_coherence_redirects_oversized_and_ndp(self):
        with HearthWallPacketEngine(21, 22) as eng:
            # Unsolicited ICMP Echo Reply -> DROP
            unsol_rep = build_icmpv4("8.8.8.8", "10.0.0.5", 0, 0, struct.pack("!HH", 42, 1), b"ping")
            self.assertEqual(eng.process_packet(unsol_rep, 1000, Dir.INGRESS).reason, Reason.ICMP_UNSOLICITED_ERR)

            # Valid Echo Request -> Echo Reply -> PASS
            req = build_icmpv4("10.0.0.5", "8.8.8.8", 8, 0, struct.pack("!HH", 42, 1), b"ping")
            self.assertTrue(eng.process_packet(req, 2000, Dir.EGRESS).passed)
            self.assertTrue(eng.process_packet(unsol_rep, 3000, Dir.INGRESS).passed)

            # ICMPv4 & ICMPv6 Redirects -> HARD DROP
            redir4 = build_icmpv4("10.0.0.1", "10.0.0.5", 5, 1, b"\x0a\x00\x00\x09", b"\x00" * 28)
            self.assertEqual(eng.process_packet(redir4, 4000, Dir.INGRESS).reason, Reason.ICMP_REDIRECT)
            redir6 = build_icmpv6("fe80::1", "fe80::2", 137, 0, b"\x00\x00\x00\x00", b"\x00" * 32, hop_limit=255)
            self.assertEqual(eng.process_packet(redir6, 4500, Dir.INGRESS).reason, Reason.ICMP_REDIRECT)

            # Oversized covert ICMP (> 1280B RFC 8200 min MTU ceiling) -> DROP
            big = build_icmpv4("10.0.0.5", "8.8.8.8", 8, 0, struct.pack("!HH", 99, 1), b"X" * 1300)
            self.assertEqual(eng.process_packet(big, 5000, Dir.EGRESS).reason, Reason.ICMP_OVERSIZED)
            # Legitimate 1124B fragmented/jumbo ICMP Echo (<= 1280B) -> PASS
            ok_big = build_icmpv4("10.0.0.5", "8.8.8.8", 8, 0, struct.pack("!HH", 100, 1), b"Y" * 1116)
            self.assertTrue(eng.process_packet(ok_big, 5500, Dir.EGRESS).passed)

            # ICMP Error coherence tied to active TCP flow (RFC 5927)
            _handshake_v4(eng, cip="10.0.0.5", sip="198.51.100.7", cp=50000, sp=443, c_isn=1000, s_isn=5000)
            valid_inner = build_ipv4_tcp("10.0.0.5", "198.51.100.7", 50000, 443, 1001, 5001, TH_ACK)[:28]
            err_ok = build_icmpv4("198.51.100.1", "10.0.0.5", 3, 4, struct.pack("!HH", 0, 1400), valid_inner)
            self.assertTrue(eng.process_packet(err_ok, 6000, Dir.INGRESS).passed)

            # Spoofed ICMP error with bogus TCP seq -> DROP
            bad_inner = build_ipv4_tcp("10.0.0.5", "198.51.100.7", 50000, 443, 999999, 5001, TH_ACK)[:28]
            err_bad = build_icmpv4("198.51.100.1", "10.0.0.5", 3, 4, struct.pack("!HH", 0, 1400), bad_inner)
            self.assertEqual(eng.process_packet(err_bad, 7000, Dir.INGRESS).reason, Reason.ICMP_UNSOLICITED_ERR)

            # RFC 4890 ICMPv6 NDP hop_limit == 255 check
            ndp_ok = build_icmpv6("fe80::1", "ff02::1", 135, 0, b"\x00\x00\x00\x00", b"\x00" * 16, hop_limit=255)
            ndp_bad = build_icmpv6("fe80::1", "ff02::1", 135, 0, b"\x00\x00\x00\x00", b"\x00" * 16, hop_limit=64)
            self.assertTrue(eng.process_packet(ndp_ok, 8000, Dir.INGRESS).passed)
            self.assertEqual(eng.process_packet(ndp_bad, 9000, Dir.INGRESS).reason, Reason.ICMP_INVALID)


class TestPriorityEvictionAndSynCookieShield(unittest.TestCase):
    def test_targeted_bucket_pin_protection(self):
        with HearthWallPacketEngine(0xCAFEBABE, 0xDEADBEEF) as eng:
            # Find 8 TCP tuples that map to the EXACT SAME 4-way bucket (bucket = flow_hash & 0x3FFF)
            by_bucket = {}
            same_bucket_ports = []
            # Probe hashes directly via hw_siphash24 on canonical 38B tuple (super fast!)
            ip_a = ipaddress.IPv4Address("10.1.0.1").packed + b"\x00" * 12
            ip_b = ipaddress.IPv4Address("10.2.0.1").packed + b"\x00" * 12
            for p in range(1024, 65535):
                buf = ip_a + ip_b + struct.pack("!HHBB", p, 443, 2, 6)
                h = HearthWallPacketEngine.siphash24(0xCAFEBABE, 0xDEADBEEF, buf)
                b = h & 0x3FFF
                lst = by_bucket.setdefault(b, [])
                lst.append(p)
                if len(lst) >= 8:
                    same_bucket_ports = lst
                    break

            self.assertGreaterEqual(len(same_bucket_ports), 6)
            protected = same_bucket_ports[:4]
            attackers = same_bucket_ports[4:]

            # Establish 2 at tier 2 (ESTABLISHED) and 2 at tier 3 (PINNED) in the same 4-way bucket
            for idx, port in enumerate(protected):
                pin = Prio.PINNED if idx >= 2 else Prio.SYN_UNVERIFIED
                _, _, v3 = _handshake_v4(eng, cip="10.1.0.1", sip="10.2.0.1", cp=port, sp=443, pin=pin)
                self.assertEqual(v3.tcp_state, TcpState.ESTABLISHED)
                self.assertGreaterEqual(v3.prio_tier, Prio.ESTABLISHED)

            # Now hammer that EXACT same bucket with low-prio SYNs
            for ap in attackers:
                vs = eng.process_packet(build_ipv4_tcp("10.1.0.1", "10.2.0.1", ap, 443, 500, 0, TH_SYN), 5000, Dir.INGRESS)
                self.assertEqual(vs.action, Action.SYN_COOKIE_CHALLENGE)

            # Also find a low-prio UDP tuple colliding with the EXACT same bucket -> MUST DROP TABLE_PRESSURE!
            target_bucket = HearthWallPacketEngine.siphash24(
                0xCAFEBABE, 0xDEADBEEF, ip_a + ip_b + struct.pack("!HHBB", protected[0], 443, 2, 6)
            ) & 0x3FFF
            udp_collider = None
            for up in range(1024, 65535):
                ubuf = ip_a + ip_b + struct.pack("!HHBB", up, 53, 2, 17)
                if (HearthWallPacketEngine.siphash24(0xCAFEBABE, 0xDEADBEEF, ubuf) & 0x3FFF) == target_bucket:
                    udp_collider = up
                    break
            self.assertIsNotNone(udp_collider)
            vu = eng.process_packet(build_ipv4_udp("10.1.0.1", "10.2.0.1", udp_collider, 53, b"flood"), 6000, Dir.INGRESS)
            self.assertTrue(vu.dropped)
            self.assertEqual(vu.reason, Reason.TABLE_PRESSURE)

            # Verify ZERO high-priority evictions & all 4 protected flows STILL pass data!
            self.assertEqual(eng.stats()["flows_evicted_high_prio"], 0)
            for port in protected:
                d = build_ipv4_tcp("10.1.0.1", "10.2.0.1", port, 443, 1001, 5001, TH_ACK | TH_PSH, payload=b"SAFE")
                vd = eng.process_packet(d, 10_000, Dir.EGRESS)
                self.assertTrue(vd.passed and vd.tcp_state == TcpState.ESTABLISHED)

    def test_100k_syn_flood_and_stateless_syncookie_handshake_preservation(self):
        with HearthWallPacketEngine(0x0123456789ABCDEF, 0xFEDCBA9876543210) as eng:
            t = 60_000_000_000  # Epoch 1

            # 1. Establish 32 normal + 32 pinned flows BEFORE the 100,000-SYN flood
            protected_flows = []
            for i in range(64):
                cip = f"10.10.0.{i + 1}"
                sip = "198.51.100.50"
                cp = 30000 + i
                pin = Prio.PINNED if i < 32 else Prio.SYN_UNVERIFIED
                _, _, v3 = _handshake_v4(eng, cip=cip, sip=sip, cp=cp, sp=443, t0=t, pin=pin)
                self.assertEqual(v3.tcp_state, TcpState.ESTABLISHED)
                protected_flows.append((cip, sip, cp, 443))

            # 2. Launch a 100,000-SYN flood via native batch (fast!) while keeping 0 high-prio evictions
            flood_n = 100_000
            template = bytearray(build_ipv4_tcp("192.0.2.1", "198.51.100.50", 1024, 443, 12345, 0, TH_SYN))
            # Disable checksum ONLY during flood packet synthesis? No — generate fast valid packets
            # by reusing a pre-built pool or computing valid packets in a loop (~0.4s for 100k? Let's test!)
            # Even better: 100,000 distinct spoofed SYNs with valid IP+TCP checksums using incremental checksum!
            eng.set_config(Config.DEFAULT)
            # Generate 100,000 distinct valid spoofed SYNs cleanly via incremental 16-bit checksum update!
            base_pkt = build_ipv4_tcp("192.0.2.0", "198.51.100.50", 10000, 443, 0x10000, 0, TH_SYN)
            base_ip_csum = struct.unpack("!H", base_pkt[10:12])[0]
            base_tcp_csum = struct.unpack("!H", base_pkt[36:38])[0]

            def _inc_csum(old_csum: int, old_w: int, new_w: int) -> int:
                s = (~old_csum & 0xFFFF) + (~old_w & 0xFFFF) + new_w
                while s >> 16:
                    s = (s & 0xFFFF) + (s >> 16)
                return (~s) & 0xFFFF

            pkts = []
            dirs = [Dir.INGRESS] * flood_n
            # Vary bytes 14..15 (low 16 bits of src IP) and bytes 20..21 (sport)
            base_src_lo = struct.unpack("!H", base_pkt[14:16])[0]
            base_sport = 10000
            for k in range(flood_n):
                new_src_lo = ((k >> 10) & 0xFFFF) | 1
                new_sport = 1024 + (k & 0x3FFF)
                ic = _inc_csum(base_ip_csum, base_src_lo, new_src_lo)
                tc = _inc_csum(base_tcp_csum, base_src_lo, new_src_lo)
                tc = _inc_csum(tc, base_sport, new_sport)
                p = (
                    base_pkt[:10]
                    + struct.pack("!H", ic)
                    + base_pkt[12:14]
                    + struct.pack("!H", new_src_lo)
                    + base_pkt[16:20]
                    + struct.pack("!H", new_sport)
                    + base_pkt[22:36]
                    + struct.pack("!H", tc)
                    + base_pkt[38:]
                )
                pkts.append(p)

            bench = eng.bench_batch(pkts, dirs)
            st = eng.stats()
            self.assertGreater(bench.mpps, 1.0, f"Flood throughput too low: {bench.mpps:.2f} Mpps")
            self.assertGreater(st["syncookies_issued"], 90_000, "SYN-cookie shield did not engage on 100k flood")
            self.assertEqual(st["flows_evicted_high_prio"], 0, "Flood evicted high-priority flows!")
            self.assertLessEqual(st["syn_unverified_active"], 8192, "Unverified SYN count exceeded watermark!")

            # 3. Legitimate clients arriving DURING active flood: 100% SYN-cookie handshake preservation!
            # Use a timestamp inside the current epoch from bench_batch (~1_000_000_000_000 + 100ms)
            t_live = 1_000_100_000_000
            legit_ok = 0
            for i in range(100):
                cip = f"172.16.{i // 256}.{i % 256 + 1}"
                sip = "198.51.100.50"
                cp = 50000 + i
                isn = 0x20000 + i * 17
                syn_p = build_ipv4_tcp(cip, sip, cp, 443, isn, 0, TH_SYN, options=build_tcp_options(mss=1460, wscale=6, sack_perm=True))
                vs = eng.process_packet(syn_p, t_live + i * 1000, Dir.INGRESS)
                self.assertEqual(vs.action, Action.SYN_COOKIE_CHALLENGE)

                # Client replies with ACK(seq=isn+1, ack=cookie_seq+1)
                ack_p = build_ipv4_tcp(cip, sip, cp, 443, isn + 1, (vs.cookie_seq + 1) & 0xFFFFFFFF, TH_ACK)
                va = eng.process_packet(ack_p, t_live + i * 1000 + 500, Dir.INGRESS)
                self.assertTrue(va.passed)
                self.assertEqual(va.reason, Reason.SYNCOOKIE_PROMOTED)
                self.assertEqual(va.tcp_state, TcpState.ESTABLISHED)
                self.assertEqual(va.prio_tier, Prio.ESTABLISHED)

                # Subsequent data exchange succeeds cleanly
                dat_p = build_ipv4_tcp(cip, sip, cp, 443, isn + 1, (vs.cookie_seq + 1) & 0xFFFFFFFF, TH_ACK | TH_PSH, payload=b"HELLO_COOKIE")
                vd = eng.process_packet(dat_p, t_live + i * 1000 + 900, Dir.INGRESS)
                self.assertTrue(vd.passed and vd.tcp_state == TcpState.ESTABLISHED)
                legit_ok += 1

            self.assertEqual(legit_ok, 100)

            # 4. Forged SYN-cookie ACK -> HARD DROP SYNCOOKIE_INVALID
            forged = build_ipv4_tcp("172.16.9.9", "198.51.100.50", 59999, 443, 1001, 0xDEADBEEF, TH_ACK)
            self.assertEqual(eng.process_packet(forged, t_live + 500_000, Dir.INGRESS).reason, Reason.SYNCOOKIE_INVALID)

            # 5. All 64 pre-flood protected flows STILL alive & passing traffic (0% eviction!)
            for cip, sip, cp, sp in protected_flows:
                keep = build_ipv4_tcp(cip, sip, cp, sp, 1001, 5001, TH_ACK | TH_PSH, payload=b"STILL_ALIVE")
                vk = eng.process_packet(keep, t_live + 600_000, Dir.EGRESS)
                self.assertTrue(vk.passed and vk.tcp_state == TcpState.ESTABLISHED)

    def test_wire_speed_benchmark_meets_h1_h2_sla(self):
        with HearthWallPacketEngine(0xAAAABBBB, 0xCCCCDDDD) as eng:
            n_flows = 32
            seqs = [1000] * n_flows
            acks = [5000] * n_flows
            for i in range(n_flows):
                _handshake_v4(eng, cip=f"10.5.0.{i + 1}", sip="198.51.100.1", cp=40000 + i, sp=443)
                seqs[i] = 1001
                acks[i] = 5001

            pkts = []
            dirs = []
            pay = b"B" * 32
            for k in range(50_000):
                i = k & (n_flows - 1)
                cip = f"10.5.0.{i + 1}"
                sip = "198.51.100.1"
                cp = 40000 + i
                if (k & 1) == 0:
                    pkts.append(build_ipv4_tcp(cip, sip, cp, 443, seqs[i], acks[i], TH_ACK | TH_PSH, payload=pay))
                    dirs.append(Dir.EGRESS)
                    seqs[i] += len(pay)
                else:
                    pkts.append(build_ipv4_tcp(sip, cip, 443, cp, acks[i], seqs[i], TH_ACK))
                    dirs.append(Dir.INGRESS)

            res = eng.bench_batch(pkts, dirs)
            self.assertGreaterEqual(res.mpps, 1.0, f"Expected >= 1.0 Mpps, got {res.mpps:.3f}")
            self.assertLessEqual(res.p50_ns, 500, f"Expected p50 <= 500 ns, got {res.p50_ns} ns")
            self.assertLessEqual(res.p99_ns, 2500, f"Expected p99 <= 2500 ns, got {res.p99_ns} ns")


class TestCycle2RedTeamBypassesDefeated(unittest.TestCase):
    def test_byp01_overlap_4k_slide_subseg_and_keepalive_alias(self):
        with HearthWallPacketEngine(101, 202) as eng:
            _handshake_v4(eng, cp=51001, c_isn=1000, s_isn=5000)
            # Send 100B seg0 + 5x1000B unacked to slide 4 KiB exact ring past seg0
            self.assertTrue(
                eng.process_packet(
                    build_ipv4_tcp("10.0.0.10", "198.51.100.20", 51001, 443, 1001, 5001, TH_ACK | TH_PSH, payload=b"A" * 100),
                    5000, Dir.EGRESS,
                ).passed
            )
            seq = 1101
            for i in range(5):
                self.assertTrue(
                    eng.process_packet(
                        build_ipv4_tcp("10.0.0.10", "198.51.100.20", 51001, 443, seq, 5001, TH_ACK | TH_PSH, payload=bytes([66 + i]) * 1000),
                        6000 + i * 100, Dir.EGRESS,
                    ).passed
                )
                seq += 1000

            # Shifted/shortened conflicting overlap [1009..1097) -> DROP TCP_OVERLAP_CONFLICT!
            sub_ovl = build_ipv4_tcp("10.0.0.10", "198.51.100.20", 51001, 443, 1009, 5001, TH_ACK | TH_PSH, payload=b"Z" * 88)
            self.assertEqual(eng.process_packet(sub_ovl, 9000, Dir.EGRESS).reason, Reason.TCP_OVERLAP_CONFLICT)

            # 1-byte conflicting overwrite at seq = seq_nxt - 1 (keepalive alias) -> DROP TCP_OVERLAP_CONFLICT!
            ka_alias = build_ipv4_tcp("10.0.0.10", "198.51.100.20", 51001, 443, seq - 1, 5001, TH_ACK | TH_PSH, payload=b"!")
            self.assertEqual(eng.process_packet(ka_alias, 9500, Dir.EGRESS).reason, Reason.TCP_OVERLAP_CONFLICT)

    def test_byp02_low_ttl_syn_baseline_poisoning(self):
        with HearthWallPacketEngine(103, 204) as eng:
            # Open with SYN TTL=18, then send normal TTL=64 packets, then inject TTL=1 chaff
            self.assertTrue(eng.process_packet(build_ipv4_tcp("10.0.0.10", "198.51.100.20", 51002, 443, 1000, 0, TH_SYN, ttl=18), 1000, Dir.EGRESS).passed)
            self.assertTrue(eng.process_packet(build_ipv4_tcp("198.51.100.20", "10.0.0.10", 443, 51002, 5000, 1001, TH_SYN | TH_ACK, ttl=64), 2000, Dir.INGRESS).passed)
            self.assertTrue(eng.process_packet(build_ipv4_tcp("10.0.0.10", "198.51.100.20", 51002, 443, 1001, 5001, TH_ACK, ttl=64), 3000, Dir.EGRESS).passed)
            self.assertEqual(
                eng.process_packet(build_ipv4_tcp("10.0.0.10", "198.51.100.20", 51002, 443, 1001, 5001, TH_RST | TH_ACK, ttl=1), 4000, Dir.EGRESS).reason,
                Reason.TTL_CHAFF,
            )

    def test_byp03_paws_ts_stripping_and_duplicate_ts(self):
        with HearthWallPacketEngine(105, 206) as eng:
            c_opts = build_tcp_options(mss=1460, ts=(1000, 0))
            s_opts = build_tcp_options(mss=1460, ts=(2000, 1000))
            ack_opts = build_tcp_options(ts=(1010, 2000))
            _handshake_v4(eng, cp=51003, c_opts=c_opts, s_opts=s_opts, c_ack_opts=ack_opts)

            # Stripped TS option on TS-negotiated flow -> DROP TCP_PAWS_FAIL!
            stripped = build_ipv4_tcp("10.0.0.10", "198.51.100.20", 51003, 443, 1001, 5001, TH_ACK | TH_PSH, payload=b"NO_TS")
            self.assertEqual(eng.process_packet(stripped, 5000, Dir.EGRESS).reason, Reason.TCP_PAWS_FAIL)

            # Duplicate Kind-8 TS options [stale, fresh] -> DROP TCP_BAD_OPTIONS!
            dup_opts = struct.pack("!BBII", 8, 10, 500, 2000) + struct.pack("!BBII", 8, 10, 1050, 2000)
            dup_pkt = build_ipv4_tcp("10.0.0.10", "198.51.100.20", 51003, 443, 1001, 5001, TH_ACK | TH_PSH, payload=b"DUPTS", options=dup_opts)
            self.assertEqual(eng.process_packet(dup_pkt, 6000, Dir.EGRESS).reason, Reason.TCP_BAD_OPTIONS)

    def test_byp04_window_straddle_urg_oob_and_post_fin_data(self):
        with HearthWallPacketEngine(107, 208) as eng:
            _handshake_v4(eng, cp=51004, c_isn=1000, s_isn=5000)
            # Server advertises 128-byte window
            self.assertTrue(eng.process_packet(build_ipv4_tcp("198.51.100.20", "10.0.0.10", 443, 51004, 5001, 1001, TH_ACK, window=128), 4000, Dir.INGRESS).passed)
            # 300B segment starting at +64 straddles past +128 right edge -> DROP TCP_OUT_OF_WINDOW!
            straddle = build_ipv4_tcp("10.0.0.10", "198.51.100.20", 51004, 443, 1065, 5001, TH_ACK | TH_PSH, payload=b"X" * 300)
            self.assertEqual(eng.process_packet(straddle, 5000, Dir.EGRESS).reason, Reason.TCP_OUT_OF_WINDOW)

            # Reopen window, send FIN, then try post-FIN data -> DROP TCP_STATE_VIOLATION!
            self.assertTrue(eng.process_packet(build_ipv4_tcp("198.51.100.20", "10.0.0.10", 443, 51004, 5001, 1001, TH_ACK, window=65535), 6000, Dir.INGRESS).passed)
            self.assertEqual(eng.process_packet(build_ipv4_tcp("10.0.0.10", "198.51.100.20", 51004, 443, 1001, 5001, TH_FIN | TH_ACK), 7000, Dir.EGRESS).tcp_state, TcpState.FIN_WAIT_1)
            post_fin = build_ipv4_tcp("10.0.0.10", "198.51.100.20", 51004, 443, 1002, 5001, TH_ACK | TH_PSH, payload=b"AFTER_FIN")
            self.assertEqual(eng.process_packet(post_fin, 8000, Dir.EGRESS).reason, Reason.TCP_STATE_VIOLATION)

    def test_byp05_ipv6_padn_reset_offset8_and_ah_before_frag(self):
        with HearthWallPacketEngine(109, 210) as eng:
            # Non-zero PadN + dummy skip option resetting pad_run -> DROP IPV6_PAD_ABUSE
            body = bytes([1, 5, 1, 2, 3, 4, 5, 0x1E, 0]) * 6 + bytes([1, 4, 1, 2, 3, 4, 0x1E, 0])
            dest = struct.pack("!BB", 17, 7) + body
            p_pad = build_ipv6_udp("2001:db8::1", "2001:db8::2", 5000, 53, b"hi", ext_headers=[(60, dest)])
            self.assertEqual(eng.process_packet(p_pad, 1000).reason, Reason.IPV6_PAD_ABUSE)

            # IPv6 offset=8 TCP split -> DROP FRAG_TINY
            fh_off8 = struct.pack("!BBHI", 6, 0, 8, 0x11223344)
            p_off8 = build_ipv6_packet("2001:db8::1", "2001:db8::2", 44, fh_off8 + b"\x00" * 32)
            self.assertEqual(eng.process_packet(p_off8, 2000).reason, Reason.FRAG_TINY)

            # IPv6 AH before Fragment -> DROP IPV6_EXT_ORDER
            ah = struct.pack("!BBHII", 44, 1, 0, 1, 1)
            fh = struct.pack("!BBHI", 6, 0, 1, 0x55667788)
            p_ord = build_ipv6_packet("2001:db8::1", "2001:db8::2", 51, ah + fh + b"\x00" * 72)
            self.assertEqual(eng.process_packet(p_ord, 3000).reason, Reason.IPV6_EXT_ORDER)

    def test_byp06_post_synack_bogus_rst_and_udp_trailing_bytes(self):
        with HearthWallPacketEngine(111, 212) as eng:
            self.assertTrue(eng.process_packet(build_ipv4_tcp("10.0.0.10", "198.51.100.20", 51006, 443, 1000, 0, TH_SYN), 1000, Dir.EGRESS).passed)
            self.assertTrue(eng.process_packet(build_ipv4_tcp("198.51.100.20", "10.0.0.10", 443, 51006, 5000, 1001, TH_SYN | TH_ACK), 2000, Dir.INGRESS).passed)
            # Responder RST|ACK with bogus seq != 5001 after SYN-ACK -> DROP RFC5961_RST_INJECT!
            bogus_rst = build_ipv4_tcp("198.51.100.20", "10.0.0.10", 443, 51006, 99999, 1001, TH_RST | TH_ACK)
            self.assertEqual(eng.process_packet(bogus_rst, 3000, Dir.INGRESS).reason, Reason.RFC5961_RST_INJECT)

            # UDP trailing unchecksummed bytes (ip payload > udp length) -> DROP UDP_BAD_LEN!
            udp_ok = build_udp_datagram("10.0.0.1", "10.0.0.2", 5000, 53, b"dnsq")
            udp_trail = build_ipv4_packet("10.0.0.1", "10.0.0.2", 17, udp_ok + b"COVERT_TRAILER_BYTES")
            self.assertEqual(eng.process_packet(udp_trail, 4000, Dir.EGRESS).reason, Reason.UDP_BAD_LEN)

    def test_byp07_syncookie_epoch_wraparound_replay_and_tfo_synack_data(self):
        # 1. SYN-cookie 5-bit epoch wraparound replay at +32 minutes -> MUST REJECT!
        with HearthWallPacketEngine(0x11223344, 0x55667788, config=Config.DEFAULT | Config.FORCE_SYNCOOKIE) as eng:
            t0 = 60_000_000_000  # epoch 1
            syn = build_ipv4_tcp("172.16.1.1", "198.51.100.50", 52000, 443, 0x10000, 0, TH_SYN)
            vs = eng.process_packet(syn, t0, Dir.INGRESS)
            self.assertEqual(vs.action, Action.SYN_COOKIE_CHALLENGE)

            # Replay exact cookie 32 epochs (32 minutes) later when 5-bit epoch wraps back to 1!
            t_wrap = t0 + 32 * 60_000_000_000
            replay_ack = build_ipv4_tcp("172.16.1.1", "198.51.100.50", 52000, 443, 0x10001, (vs.cookie_seq + 1) & 0xFFFFFFFF, TH_ACK)
            vr = eng.process_packet(replay_ack, t_wrap, Dir.INGRESS)
            self.assertTrue(vr.dropped)
            self.assertEqual(vr.reason, Reason.SYNCOOKIE_INVALID)

        # 2. RFC 7413 TCP Fast Open: SYN+cookie+data -> SYN-ACK+data (no TFO opt echoed) -> ACK -> PASS!
        with HearthWallPacketEngine(0x2233, 0x4455) as eng:
            tfo_opts = build_tcp_options(mss=1460, tfo_cookie=b"\x01\x02\x03\x04\x05\x06\x07\x08")
            s1 = build_ipv4_tcp("10.0.0.10", "198.51.100.20", 53000, 443, 1000, 0, TH_SYN, payload=b"TFO_REQ", options=tfo_opts)
            s2 = build_ipv4_tcp("198.51.100.20", "10.0.0.10", 443, 53000, 5000, 1008, TH_SYN | TH_ACK, payload=b"TFO_RESP")
            s3 = build_ipv4_tcp("10.0.0.10", "198.51.100.20", 53000, 443, 1008, 5009, TH_ACK)
            self.assertTrue(eng.process_packet(s1, 1000, Dir.EGRESS).passed)
            self.assertTrue(eng.process_packet(s2, 2000, Dir.INGRESS).passed)
            v3 = eng.process_packet(s3, 3000, Dir.EGRESS)
            self.assertTrue(v3.passed and v3.tcp_state == TcpState.ESTABLISHED)


if __name__ == "__main__":
    unittest.main(verbosity=2)

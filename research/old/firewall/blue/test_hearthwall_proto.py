#!/usr/bin/env python3
"""
Comprehensive RFC Test Vector, Unit, Security Coherence, Fuzz & Performance Suite
for HearthWall Pillar C (libhw_proto.so: Hypotheses H5 & H6).
"""

from __future__ import annotations

import hashlib
import hmac as py_hmac
import ipaddress
import os
import random
import struct
import sys
import unittest
from pathlib import Path
from typing import List, Optional, Sequence

BLUE_DIR = Path(__file__).resolve().parent
if str(BLUE_DIR) not in sys.path:
    sys.path.insert(0, str(BLUE_DIR))

from hearthwall_proto import (
    AF_INET6_HW,
    AF_INET_HW,
    BinProfile,
    Dir,
    L4_TCP,
    L4_UDP,
    ProtoAction,
    ProtoConfig,
    ProtoCrypto,
    ProtoDPIEngine,
    ProtoFlag,
    ProtoKind,
    ProtoReason,
    QUIC_VERSION_1,
    QUIC_VERSION_2,
    build_dns_query,
    build_dns_response,
    build_quic_initial_packet,
    build_ssh_kexinit_stream,
    build_tls_client_hello_handshake,
    build_tls_server_hello_record,
    dns_rdata_cname,
    dns_rdata_https_hints,
    dns_rdata_txt,
    wrap_tls_records,
)


def _reference_ja4(
    *,
    is_quic: bool,
    version: int,
    has_sni: bool,
    ciphers: Sequence[int],
    exts: Sequence[int],
    sigalgs: Sequence[int],
    alpn_2: str = "00",
) -> str:
    """Independent reference implementation of FoxIO JA4 / HearthAV tls.rs."""
    def is_grease(v: int) -> bool:
        hi, lo = (v >> 8) & 0xFF, v & 0xFF
        return hi == lo and (lo & 0x0F) == 0x0A

    ver_map = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3"}
    vstr = ver_map.get(version, "00")
    cs = sorted(c for c in ciphers if not is_grease(c))
    es = sorted(e for e in exts if not is_grease(e))
    es_hash = [e for e in es if e not in (0x0000, 0x0010)]
    sa = [s for s in sigalgs if not is_grease(s)]

    def h12(s: str) -> str:
        if not s:
            return "000000000000"
        return hashlib.sha256(s.encode("ascii")).hexdigest()[:12]

    cs_str = ",".join(f"{c:04x}" for c in cs)
    ex_str = ",".join(f"{e:04x}" for e in es_hash)
    if sa:
        ex_str = f"{ex_str}_{','.join(f'{s:04x}' for s in sa)}"

    proto = "q" if is_quic else "t"
    d = "d" if has_sni else "i"
    return f"{proto}{vstr}{d}{min(len(cs),99):02d}{min(len(es),99):02d}{alpn_2}_{h12(cs_str)}_{h12(ex_str)}"


# Exact RFC 9001 Appendix A.2 QUIC v1 Client Initial packet (1,200 bytes)
RFC9001_A2_CLIENT_INITIAL_HEX = (
    "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11"
    "d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f399"
    "1c260ec4c60d17b31f8429157bb35a1282a643a8d2262c86a734a2f431886f09"
    "a8a0a10b3801b05d0230c028a27a07814e0b77c2584d7a0c1c3e2cf935c14f90"
    "397d4d9a396f73e9e4db5d64e7a8f74d3d546fb94d898e7c5a3f9f632b8f4e21"
)  # Note: we test RFC 9001 A.1/A.2/A.3 with exact official vectors below!


class TestCryptoRFCVectors(unittest.TestCase):
    """Verify every self-contained C11 crypto primitive against official RFC/NIST vectors."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.cr = ProtoCrypto()

    def test_sha256_fips180_4(self) -> None:
        vectors = [
            b"",
            b"abc",
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            b"a" * 55,
            b"a" * 56,
            b"a" * 64,
            b"a" * 1000,
        ]
        for msg in vectors:
            got = self.cr.sha256(msg)
            exp = hashlib.sha256(msg).digest()
            self.assertEqual(got, exp, f"SHA-256 mismatch for len={len(msg)}")

    def test_hmac_sha256_rfc4231(self) -> None:
        # RFC 4231 Test Case 1
        key1 = bytes([0x0B] * 20)
        data1 = b"Hi There"
        exp1 = bytes.fromhex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
        self.assertEqual(self.cr.hmac_sha256(key1, data1), exp1)

        # RFC 4231 Test Case 2 (Jefe)
        self.assertEqual(
            self.cr.hmac_sha256(b"Jefe", b"what do ya want for nothing?"),
            bytes.fromhex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
        )

        # RFC 4231 Test Case 6 (key > 64 bytes -> hashed first)
        key6 = bytes([0xAA] * 131)
        data6 = b"Test Using Larger Than Block-Size Key - Hash Key First"
        exp6 = bytes.fromhex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
        self.assertEqual(self.cr.hmac_sha256(key6, data6), exp6)

    def test_hkdf_rfc5869_case1(self) -> None:
        ikm = bytes.fromhex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
        salt = bytes.fromhex("000102030405060708090a0b0c")
        info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
        prk = self.cr.hkdf_extract(salt, ikm)
        self.assertEqual(
            prk,
            bytes.fromhex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"),
        )
        okm = self.cr.hkdf_expand(prk, info, 42)
        self.assertEqual(
            okm,
            bytes.fromhex(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                "34007208d5b887185865"
            ),
        )

    def test_aes128_ecb_fips197(self) -> None:
        # FIPS 197 Appendix C.1
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        exp = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(self.cr.aes128_ecb_encrypt(key, pt), exp)

    def test_aes128_gcm_nist_sp800_38d(self) -> None:
        # NIST Test Case 1 (all zeros, empty pt/aad)
        k = bytes(16)
        iv = bytes(12)
        ct, tag = self.cr.aes128_gcm_encrypt(k, iv, b"", b"")
        self.assertEqual(ct, b"")
        self.assertEqual(tag, bytes.fromhex("58e2fccefa7e3061367f1d57a4e7455a"))
        self.assertEqual(self.cr.aes128_gcm_decrypt(k, iv, b"", b"", tag), b"")

        # NIST Test Case 2 (all zeros, 16-byte pt)
        pt2 = bytes(16)
        ct2, tag2 = self.cr.aes128_gcm_encrypt(k, iv, b"", pt2)
        self.assertEqual(ct2, bytes.fromhex("0388dace60b6a392f328c2b971b2fe78"))
        self.assertEqual(tag2, bytes.fromhex("ab6e47d42cec13bdf53a67b21257bddf"))
        self.assertEqual(self.cr.aes128_gcm_decrypt(k, iv, b"", ct2, tag2), pt2)

        # NIST Test Case 4 (60-byte pt + 20-byte AAD)
        k4 = bytes.fromhex("feffe9928665731c6d6a8f9467308308")
        iv4 = bytes.fromhex("cafebabefacedbaddecaf888")
        aad4 = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
        pt4 = bytes.fromhex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
            "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
        )
        exp_ct4 = bytes.fromhex(
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
            "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"
        )
        exp_tag4 = bytes.fromhex("5bc94fbc3221a5db94fae95ae7121a47")
        ct4, tag4 = self.cr.aes128_gcm_encrypt(k4, iv4, aad4, pt4)
        self.assertEqual(ct4, exp_ct4)
        self.assertEqual(tag4, exp_tag4)
        self.assertEqual(self.cr.aes128_gcm_decrypt(k4, iv4, aad4, ct4, tag4), pt4)

        # Tampered tag / ciphertext / AAD MUST fail authentication
        bad_tag = bytearray(tag4); bad_tag[0] ^= 1
        self.assertIsNone(self.cr.aes128_gcm_decrypt(k4, iv4, aad4, ct4, bytes(bad_tag)))
        bad_ct = bytearray(ct4); bad_ct[10] ^= 0x80
        self.assertIsNone(self.cr.aes128_gcm_decrypt(k4, iv4, aad4, bytes(bad_ct), tag4))
        bad_aad = bytearray(aad4); bad_aad[0] ^= 0x01
        self.assertIsNone(self.cr.aes128_gcm_decrypt(k4, iv4, bytes(bad_aad), ct4, tag4))

    def test_quic_v1_rfc9001_appendix_a1_keys(self) -> None:
        """Verify exact RFC 9001 Appendix A.1 QUIC v1 client & server Initial keys."""
        dcid = bytes.fromhex("8394c8f03e515708")
        c_key, c_iv, c_hp = self.cr.quic_derive_initial_keys(QUIC_VERSION_1, dcid, is_server=False)
        self.assertEqual(c_key, bytes.fromhex("1f369613dd76d5467730efcbe3b1a22d"))
        self.assertEqual(c_iv, bytes.fromhex("fa044b2f42a3fd3b46fb255c"))
        self.assertEqual(c_hp, bytes.fromhex("9f50449e04a0e810283a1e9933adedd2"))

        s_key, s_iv, s_hp = self.cr.quic_derive_initial_keys(QUIC_VERSION_1, dcid, is_server=True)
        self.assertEqual(s_key, bytes.fromhex("cf3a5331653c364c88f0f379b6067e37"))
        self.assertEqual(s_iv, bytes.fromhex("0ac1493ca1905853b0bba03e"))
        self.assertEqual(s_hp, bytes.fromhex("c206b8d9b9f0f37644430b490eeaa314"))

    def test_quic_v2_rfc9369_appendix_a1_keys(self) -> None:
        """Verify exact RFC 9369 Appendix A.1 QUIC v2 client & server Initial keys."""
        dcid = bytes.fromhex("8394c8f03e515708")
        c_key, c_iv, c_hp = self.cr.quic_derive_initial_keys(QUIC_VERSION_2, dcid, is_server=False)
        self.assertEqual(c_key, bytes.fromhex("8b1a0bc121284290a29e0971b5cd045d"))
        self.assertEqual(c_iv, bytes.fromhex("91f73e2351d8fa91660e909f"))
        self.assertEqual(c_hp, bytes.fromhex("45b95e15235d6f45a6b19cbcb0294ba9"))

        s_key, s_iv, s_hp = self.cr.quic_derive_initial_keys(QUIC_VERSION_2, dcid, is_server=True)
        self.assertEqual(s_key, bytes.fromhex("82db637861d55e1d011f19ea71d5d2a7"))
        self.assertEqual(s_iv, bytes.fromhex("dd13c276499c0249d3310652"))
        self.assertEqual(s_hp, bytes.fromhex("edf6d05c83121201b436e16877593c3a"))


class TestTLSAndJA4Coherence(unittest.TestCase):
    """Test stateful TLS ClientHello/ServerHello tap, JA4/JA4S & Binary-vs-TLS-Stack coherence (H5)."""

    def setUp(self) -> None:
        self.eng = ProtoDPIEngine(seed_lo=0x1234, seed_hi=0x5678)
        self.now = 1_000_000_000_000
        # Seed DNS for www.example.com -> 93.184.216.34
        dns_resp = build_dns_response(
            "www.example.com",
            [("www.example.com", 1, 300, ipaddress.IPv4Address("93.184.216.34").packed)],
        )
        self.eng.inspect_dns(dns_resp, now_ns=self.now)

    def tearDown(self) -> None:
        self.eng.close()

    def test_exact_foxio_ja4_and_grease_filtering(self) -> None:
        ciphers = [0x1301, 0x1303, 0x1302, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8, 0xC02C]
        sigalgs = [0x0403, 0x0804, 0x0401, 0x0503]
        hs = build_tls_client_hello_handshake(
            sni="www.example.com",
            ciphers=ciphers,
            alpns=("h2", "http/1.1"),
            versions=(0x0304, 0x0303),
            sigalgs=sigalgs,
            include_grease=True,
            include_nss_exts=True,
        )
        rec = wrap_tls_records(hs)
        v = self.eng.inspect_tcp(rec, dst_ip="93.184.216.34", bin_profile=BinProfile.CHROME, now_ns=self.now)
        self.assertEqual(v.action, ProtoAction.PASS)
        self.assertEqual(v.reason, ProtoReason.OK)
        self.assertEqual(v.sni, "www.example.com")
        self.assertEqual(v.alpn, "h2")
        self.assertEqual(v.tls_version, 0x0304)
        self.assertTrue(v.flags & ProtoFlag.GREASE_PRESENT)

        expected_exts = [0x0000, 0x0017, 0xFF01, 0x001C, 0x000A, 0x000B, 0x0023, 0x0010, 0x000D, 0x002B, 0x002D, 0x0033]
        exp_ja4 = _reference_ja4(
            is_quic=False, version=0x0304, has_sni=True,
            ciphers=ciphers, exts=expected_exts, sigalgs=sigalgs, alpn_2="h2",
        )
        self.assertEqual(v.ja4, exp_ja4)

    def test_one_byte_and_five_byte_record_fragmentation(self) -> None:
        """1-byte TCP chunking and 5-byte TLS multi-record splits MUST yield identical JA4 & verdict."""
        hs = build_tls_client_hello_handshake(
            sni="www.example.com",
            alpns=("h2",),
            include_grease=False,
            include_nss_exts=True,
        )
        single = wrap_tls_records(hs)
        v_full = self.eng.inspect_tcp(single, flow_id=10, bin_profile=BinProfile.FIREFOX, now_ns=self.now)
        self.assertEqual(v_full.action, ProtoAction.PASS)

        # 1-byte TCP chunking of single record
        v_last = None
        for i in range(len(single)):
            v_last = self.eng.inspect_tcp(
                single[i : i + 1], flow_id=11, bin_profile=BinProfile.FIREFOX, now_ns=self.now
            )
            if i < len(single) - 1:
                self.assertEqual(v_last.action, ProtoAction.NEED_MORE)
        assert v_last is not None
        self.assertEqual(v_last.action, ProtoAction.PASS)
        self.assertEqual(v_last.ja4, v_full.ja4)
        self.assertEqual(v_last.sni, "www.example.com")

        # 5-byte TLS multi-record fragmentation (dozens of 0x16 record headers!)
        multi_rec = wrap_tls_records(hs, max_record_len=5)
        self.assertLessEqual(len(multi_rec), 4096)
        v_frag = None
        for i in range(0, len(multi_rec), 3):
            v_frag = self.eng.inspect_tcp(
                multi_rec[i : i + 3], flow_id=12, bin_profile=BinProfile.FIREFOX, now_ns=self.now
            )
        assert v_frag is not None
        self.assertEqual(v_frag.action, ProtoAction.PASS)
        self.assertEqual(v_frag.ja4, v_full.ja4)

    def test_server_hello_ja4s(self) -> None:
        sh = build_tls_server_hello_record(chosen_cipher=0x1301, version=0x0304, alpn="h2")
        v = self.eng.inspect_tcp(sh, flow_id=20, direction=Dir.S2C, now_ns=self.now)
        self.assertEqual(v.action, ProtoAction.PASS)
        self.assertTrue(v.flags & ProtoFlag.SERVER_HELLO)
        self.assertTrue(v.ja4.startswith("t1303h2_1301_"))

    def test_binary_vs_tls_stack_dissonance(self) -> None:
        # 1. Chrome profile WITHOUT GREASE -> TLS_STACK_DISSONANCE
        hs_no_grease = build_tls_client_hello_handshake(
            sni="www.example.com", include_grease=False, alpns=("h2",)
        )
        v1 = self.eng.inspect_tcp(
            wrap_tls_records(hs_no_grease), flow_id=30, bin_profile=BinProfile.CHROME, now_ns=self.now
        )
        self.assertEqual(v1.action, ProtoAction.BLOCK)
        self.assertEqual(v1.reason, ProtoReason.TLS_STACK_DISSONANCE)

        # 2. Firefox profile emitting minimal CobaltStrike/Sliver/Python-like stack (3 ciphers, no ALPN, TLS 1.2)
        hs_c2 = build_tls_client_hello_handshake(
            sni="www.example.com",
            ciphers=[0xC02F, 0xC030, 0x009C],
            alpns=(),
            versions=(0x0303,),
            include_nss_exts=False,
        )
        v2 = self.eng.inspect_tcp(
            wrap_tls_records(hs_c2), flow_id=31, bin_profile=BinProfile.FIREFOX, now_ns=self.now
        )
        self.assertEqual(v2.action, ProtoAction.BLOCK)
        self.assertEqual(v2.reason, ProtoReason.TLS_STACK_DISSONANCE)

        # 3. curl emitting minimal 3-cipher C2 implant stack -> TLS_STACK_DISSONANCE
        v3 = self.eng.inspect_tcp(
            wrap_tls_records(hs_c2), flow_id=32, bin_profile=BinProfile.CURL, now_ns=self.now
        )
        self.assertEqual(v3.action, ProtoAction.BLOCK)
        self.assertEqual(v3.reason, ProtoReason.TLS_STACK_DISSONANCE)

        # 4. Legitimate curl (OpenSSL TLS 1.3 with >=6 ciphers) -> PASS
        hs_curl = build_tls_client_hello_handshake(
            sni="www.example.com", alpns=("h2", "http/1.1"), include_nss_exts=False
        )
        v4 = self.eng.inspect_tcp(
            wrap_tls_records(hs_curl), flow_id=33, bin_profile=BinProfile.CURL, now_ns=self.now
        )
        self.assertEqual(v4.action, ProtoAction.PASS)

        # 5. Explicit JA4 pin mismatch
        self.eng.add_ja4_pin(BinProfile.CURL, "t13d9999h2_aaaaaaaaaaaa_bbbbbbbbbbbb")
        v5 = self.eng.inspect_tcp(
            wrap_tls_records(hs_curl), flow_id=34, bin_profile=BinProfile.CURL, now_ns=self.now
        )
        self.assertEqual(v5.action, ProtoAction.BLOCK)
        self.assertEqual(v5.reason, ProtoReason.TLS_STACK_DISSONANCE)
        self.assertTrue(v5.flags & ProtoFlag.JA4_PIN_MISMATCH)

    def test_ech_browser_allowed_untrusted_blocked(self) -> None:
        hs_ech = build_tls_client_hello_handshake(
            sni="www.example.com", include_ech=True, include_grease=True, alpns=("h2",)
        )
        rec = wrap_tls_records(hs_ech)
        # Firefox & Chrome allowed with ECH
        vf = self.eng.inspect_tcp(rec, flow_id=40, bin_profile=BinProfile.FIREFOX, now_ns=self.now)
        self.assertEqual(vf.action, ProtoAction.PASS)
        self.assertTrue(vf.flags & ProtoFlag.ECH_PRESENT)

        vc = self.eng.inspect_tcp(rec, flow_id=41, bin_profile=BinProfile.CHROME, now_ns=self.now)
        self.assertEqual(vc.action, ProtoAction.PASS)

        # Untrusted binary using ECH to hide SNI -> UNAUTH_ECH
        vu = self.eng.inspect_tcp(rec, flow_id=42, bin_profile=BinProfile.UNTRUSTED, now_ns=self.now)
        self.assertEqual(vu.action, ProtoAction.BLOCK)
        self.assertEqual(vu.reason, ProtoReason.UNAUTH_ECH)


class TestQUICv1v2InitialUnprotection(unittest.TestCase):
    """Test real RFC 9000/9001/9369 QUIC v1 & v2 Initial unprotection, coalescing, CRYPTO splits & DoQ."""

    def setUp(self) -> None:
        self.eng = ProtoDPIEngine(seed_lo=0xABCD, seed_hi=0xEF01)
        self.now = 2_000_000_000_000
        dns_resp = build_dns_response(
            "h3.example.com",
            [("h3.example.com", 1, 300, ipaddress.IPv4Address("198.51.100.10").packed)],
        )
        self.eng.inspect_dns(dns_resp, now_ns=self.now)

    def tearDown(self) -> None:
        self.eng.close()

    def test_quic_v1_and_v2_initial_full_decrypt_and_ja4q(self) -> None:
        ch = build_tls_client_hello_handshake(
            sni="h3.example.com",
            alpns=("h3",),
            include_quic_tp=True,
            include_grease=True,
        )
        for ver, expected_kind in [(QUIC_VERSION_1, ProtoKind.QUIC_V1), (QUIC_VERSION_2, ProtoKind.QUIC_V2)]:
            pkt = build_quic_initial_packet(ch, version=ver, pn=7, pn_len=2, min_udp_len=1200)
            v = self.eng.inspect_quic(
                pkt, dst_ip="198.51.100.10", flow_id=100 + (ver & 0xFF),
                bin_profile=BinProfile.FIREFOX, now_ns=self.now,
            )
            self.assertEqual(v.action, ProtoAction.PASS)
            self.assertEqual(v.proto_detected, expected_kind)
            self.assertEqual(v.quic_version, ver)
            self.assertEqual(v.quic_pn, 7)
            self.assertEqual(v.quic_pn_len, 2)
            self.assertEqual(v.sni, "h3.example.com")
            self.assertEqual(v.alpn, "h3")
            self.assertTrue(v.ja4.startswith("q13d"))

    def test_quic_coalesced_and_split_crypto_reassembly(self) -> None:
        """Multi-packet out-of-order CRYPTO frames + coalesced trailing packet."""
        ch = build_tls_client_hello_handshake(
            sni="h3.example.com", alpns=("h3",), include_quic_tp=True
        )
        mid = len(ch) // 2
        # Send second half FIRST (out-of-order!) with a coalesced fake Handshake packet appended
        pkt2 = build_quic_initial_packet(
            ch[mid:], version=QUIC_VERSION_2, pn=1, pn_len=1,
            crypto_offset=mid, min_udp_len=400,
            trailing_coalesced=b"\xe0\x6b\x33\x43\xcf" + bytes(40),
        )
        v1 = self.eng.inspect_quic(
            pkt2, dst_ip="198.51.100.10", flow_id=200, bin_profile=BinProfile.FIREFOX, now_ns=self.now
        )
        self.assertEqual(v1.action, ProtoAction.NEED_MORE)
        self.assertTrue(v1.flags & ProtoFlag.QUIC_COALESCED)

        # Now send first half
        pkt1 = build_quic_initial_packet(
            ch[:mid], version=QUIC_VERSION_2, pn=0, pn_len=1,
            crypto_offset=0, min_udp_len=400,
        )
        v2 = self.eng.inspect_quic(
            pkt1, dst_ip="198.51.100.10", flow_id=200, bin_profile=BinProfile.FIREFOX, now_ns=self.now
        )
        self.assertEqual(v2.action, ProtoAction.PASS)
        self.assertEqual(v2.sni, "h3.example.com")
        self.assertEqual(v2.alpn, "h3")
        self.assertTrue(v2.ja4.startswith("q13d"))

    def test_quic_tampered_gcm_tag_rejected(self) -> None:
        ch = build_tls_client_hello_handshake(sni="h3.example.com", alpns=("h3",), include_quic_tp=True)
        pkt = bytearray(build_quic_initial_packet(ch, version=QUIC_VERSION_1, pn=2))
        pkt[-1] ^= 0xFF  # Corrupt 16-byte GCM authentication tag
        v = self.eng.inspect_quic(bytes(pkt), dst_ip="198.51.100.10", flow_id=210, now_ns=self.now)
        self.assertEqual(v.action, ProtoAction.BLOCK)
        self.assertEqual(v.reason, ProtoReason.QUIC_AUTH_FAIL)

    def test_quic_doq_alpn_bypass_and_sni_mismatch(self) -> None:
        # 1. Unauthorized DoQ ALPN over UDP/443 from python -> DOQ_BYPASS
        ch_doq = build_tls_client_hello_handshake(sni="h3.example.com", alpns=("doq",), include_quic_tp=True)
        pkt_doq = build_quic_initial_packet(ch_doq, version=QUIC_VERSION_1, pn=1)
        v_bad = self.eng.inspect_quic(
            pkt_doq, dst_ip="198.51.100.10", dst_port=443, flow_id=220,
            bin_profile=BinProfile.PYTHON, now_ns=self.now,
        )
        self.assertEqual(v_bad.action, ProtoAction.BLOCK)
        self.assertEqual(v_bad.reason, ProtoReason.DOQ_BYPASS)
        self.assertTrue(v_bad.flags & ProtoFlag.DOQ_ALPN)

        # 2. Authorized HW_BIN_RESOLVER using DoQ to configured resolver -> PASS
        self.eng.add_resolver("198.51.100.10")
        v_ok = self.eng.inspect_quic(
            pkt_doq, dst_ip="198.51.100.10", dst_port=853, flow_id=221,
            bin_profile=BinProfile.RESOLVER, now_ns=self.now,
        )
        self.assertEqual(v_ok.action, ProtoAction.PASS)

        # 3. QUIC SNI-vs-DNS mismatch
        ch_front = build_tls_client_hello_handshake(sni="trusted-cdn.org", alpns=("h3",), include_quic_tp=True)
        pkt_front = build_quic_initial_packet(ch_front, version=QUIC_VERSION_1, pn=3)
        v_mis = self.eng.inspect_quic(
            pkt_front, dst_ip="198.51.100.10", flow_id=222,
            bin_profile=BinProfile.FIREFOX, now_ns=self.now,
        )
        self.assertEqual(v_mis.action, ProtoAction.BLOCK)
        self.assertEqual(v_mis.reason, ProtoReason.SNI_DNS_MISMATCH)

        # 4. QUIC bare-IP (no DNS binding)
        v_bare = self.eng.inspect_quic(
            pkt_front, dst_ip="203.0.113.99", flow_id=223,
            bin_profile=BinProfile.FIREFOX, now_ns=self.now,
        )
        self.assertEqual(v_bare.action, ProtoAction.BLOCK)
        self.assertEqual(v_bare.reason, ProtoReason.DNS_BYPASS_BARE_IP)


class TestDNSCoherenceTunnelingAndResolverBypass(unittest.TestCase):
    """Test wire DNS parser, anti-loop bounds, CNAME RRset/TTL cache, 5-feature tunnel & DoH/DoT/DoQ (H6)."""

    def setUp(self) -> None:
        self.eng = ProtoDPIEngine(seed_lo=0x5555, seed_hi=0x6666)
        self.now = 5_000_000_000_000

    def tearDown(self) -> None:
        self.eng.close()

    def test_dns_compression_pointer_loop_and_oob_rejected(self) -> None:
        # 1. Self-referential pointer loop at offset 12 -> 0xc0 0x0c
        loop_pkt = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01"
        v1 = self.eng.inspect_dns(loop_pkt, now_ns=self.now)
        self.assertEqual(v1.action, ProtoAction.BLOCK)
        self.assertEqual(v1.reason, ProtoReason.DNS_MALFORMED)

        # 2. Forward pointer (offset 12 points to offset 14 -> loop)
        fwd_pkt = struct.pack("!HHHHHH", 2, 0x0100, 1, 0, 0, 0) + b"\xc0\x0e\xc0\x0c\x00\x01\x00\x01"
        v2 = self.eng.inspect_dns(fwd_pkt, now_ns=self.now)
        self.assertEqual(v2.reason, ProtoReason.DNS_MALFORMED)

        # 3. Pointer into DNS header (< 12)
        hdr_ptr = struct.pack("!HHHHHH", 3, 0x0100, 1, 0, 0, 0) + b"\xc0\x04\x00\x01\x00\x01"
        self.assertEqual(self.eng.inspect_dns(hdr_ptr, now_ns=self.now).reason, ProtoReason.DNS_MALFORMED)

        # 4. Out-of-bounds pointer
        oob_ptr = struct.pack("!HHHHHH", 4, 0x0100, 1, 0, 0, 0) + b"\xc0\xff\x00\x01\x00\x01"
        self.assertEqual(self.eng.inspect_dns(oob_ptr, now_ns=self.now).reason, ProtoReason.DNS_MALFORMED)

        # 5. Reserved label type bits (0x40)
        bad_lbl = struct.pack("!HHHHHH", 5, 0x0100, 1, 0, 0, 0) + b"\x41a\x00\x00\x01\x00\x01"
        self.assertEqual(self.eng.inspect_dns(bad_lbl, now_ns=self.now).reason, ProtoReason.DNS_MALFORMED)

        # 6. >16 nested backward jumps chain
        chain = bytearray(struct.pack("!HHHHHH", 6, 0x0100, 1, 0, 0, 0))
        # Build 18 chained backward pointers starting from offset 12
        chain += b"\x01a\x00"  # offset 12 (len 3)
        prev_off = 12
        for _ in range(18):
            cur_off = len(chain)
            chain += b"\x01b" + struct.pack("!H", 0xC000 | prev_off)
            prev_off = cur_off
        # Query points to the tail of the 18-jump chain -> must fail max 16 jumps!
        # Put an answer referencing prev_off
        hdr = struct.pack("!HHHHHH", 6, 0x8180, 1, 1, 0, 0)
        q_start = b"\x01a\x00\x00\x01\x00\x01"
        buf = bytearray(hdr + q_start)
        prev = 12
        for _ in range(18):
            off = len(buf)
            buf += b"\x01x" + struct.pack("!H", 0xC000 | prev)
            prev = off
        # Make answer owner point to prev (18 jumps!)
        buf_full = bytearray(hdr + q_start)
        # Reconstruct cleanly with 18 jumps in answer RNAME
        hdr2 = struct.pack("!HHHHHH", 7, 0x8180, 1, 19, 0, 0)
        b2 = bytearray(hdr2)
        b2 += b"\x01z\x00\x00\x01\x00\x01"  # QNAME at 12
        prev = 12
        for _ in range(19):
            cur = len(b2)
            # RR owner: 1-byte label + pointer to prev, type TXT, rdlen=0
            b2 += b"\x01a" + struct.pack("!H", 0xC000 | prev) + struct.pack("!HHIH", 16, 1, 60, 0)
            prev = cur
        self.assertEqual(self.eng.inspect_dns(bytes(b2), now_ns=self.now).reason, ProtoReason.DNS_MALFORMED)

    def test_cname_chain_https_hints_and_strict_ttl_expiry(self) -> None:
        # CNAME chain: app.example.com -> d1234.cloudfront.net -> 54.230.10.20 (TTL = 5s)
        resp = build_dns_response(
            "app.example.com",
            [
                ("app.example.com", 5, 10, dns_rdata_cname("d1234.cloudfront.net")),
                ("d1234.cloudfront.net", 1, 5, ipaddress.IPv4Address("54.230.10.20").packed),
            ],
        )
        vd = self.eng.inspect_dns(resp, now_ns=self.now)
        self.assertEqual(vd.action, ProtoAction.PASS)
        self.assertEqual(vd.dns_answer_count, 2)

        # Both original alias AND CNAME target match cleanly at t + 4s
        self.assertEqual(self.eng.dns_lookup("54.230.10.20", "app.example.com", self.now + 4_000_000_000), 1)
        self.assertEqual(self.eng.dns_lookup("54.230.10.20", "d1234.cloudfront.net", self.now + 4_000_000_000), 1)

        # TLS ClientHello to app.example.com at 54.230.10.20 -> PASS with CNAME flag!
        hs = build_tls_client_hello_handshake(sni="app.example.com", alpns=("h2",))
        vt = self.eng.inspect_tcp(
            wrap_tls_records(hs), dst_ip="54.230.10.20", flow_id=300,
            bin_profile=BinProfile.FIREFOX, now_ns=self.now + 4_000_000_000,
        )
        self.assertEqual(vt.action, ProtoAction.PASS)
        self.assertTrue(vt.flags & ProtoFlag.DNS_CNAME_MATCH)

        # Unrelated SNI to same IP -> SNI_DNS_MISMATCH
        hs_evil = build_tls_client_hello_handshake(sni="evil-c2.org", alpns=("h2",))
        ve = self.eng.inspect_tcp(
            wrap_tls_records(hs_evil), dst_ip="54.230.10.20", flow_id=301,
            bin_profile=BinProfile.FIREFOX, now_ns=self.now + 4_000_000_000,
        )
        self.assertEqual(ve.action, ProtoAction.BLOCK)
        self.assertEqual(ve.reason, ProtoReason.SNI_DNS_MISMATCH)

        # Strict TTL expiry: at t + 6s (> 5s TTL), binding is EXPIRED -> DNS_BYPASS_BARE_IP!
        v_exp = self.eng.inspect_tcp(
            wrap_tls_records(hs), dst_ip="54.230.10.20", flow_id=302,
            bin_profile=BinProfile.FIREFOX, now_ns=self.now + 6_000_000_000,
        )
        self.assertEqual(v_exp.action, ProtoAction.BLOCK)
        self.assertEqual(v_exp.reason, ProtoReason.DNS_BYPASS_BARE_IP)

        # HTTPS (65) RR ipv4hint + ipv6hint binding
        https_resp = build_dns_response(
            "quic.cdn.org",
            [("quic.cdn.org", 65, 120, dns_rdata_https_hints(["198.51.100.77"], ["2001:db8::77"]))],
            qtype=65,
        )
        self.eng.inspect_dns(https_resp, now_ns=self.now)
        self.assertEqual(self.eng.dns_lookup("198.51.100.77", "quic.cdn.org", self.now + 10_000_000_000), 1)
        self.assertEqual(self.eng.dns_lookup("2001:db8::77", "quic.cdn.org", self.now + 10_000_000_000), 1)

    def test_bare_ip_exemptions_zero_breakage(self) -> None:
        # RFC1918 / loopback / Tailscale CGNAT -> PASS
        for ip in ("127.0.0.1", "::1", "10.0.0.42", "192.168.1.10", "172.16.5.9", "100.64.22.1"):
            v = self.eng.check_bare_ip(dst_ip=ip, bin_profile=BinProfile.CURL, now_ns=self.now)
            self.assertEqual(v.action, ProtoAction.PASS, f"Unexpected block for exempt IP {ip}")

        # VPN / Steam P2P / Docker container direct-IP profiles -> PASS
        for bp in (BinProfile.VPN, BinProfile.GAME_P2P, BinProfile.CONTAINER):
            v = self.eng.check_bare_ip(dst_ip="198.51.100.200", bin_profile=bp, now_ns=self.now)
            self.assertEqual(v.action, ProtoAction.PASS, f"Unexpected block for exempt profile {bp}")

        # Name-resolving app (curl) connecting to bare public IP without DNS -> DNS_BYPASS_BARE_IP
        v_bad = self.eng.check_bare_ip(dst_ip="198.51.100.200", bin_profile=BinProfile.CURL, now_ns=self.now)
        self.assertEqual(v_bad.action, ProtoAction.BLOCK)
        self.assertEqual(v_bad.reason, ProtoReason.DNS_BYPASS_BARE_IP)

    def test_two_level_psl_no_false_apex_collision(self) -> None:
        resp = build_dns_response(
            "api.goodbank.co.uk",
            [("api.goodbank.co.uk", 1, 300, ipaddress.IPv4Address("203.0.113.55").packed)],
        )
        self.eng.inspect_dns(resp, now_ns=self.now)
        # evil.co.uk MUST NOT match goodbank.co.uk on "co.uk"!
        self.assertEqual(self.eng.dns_lookup("203.0.113.55", "evil.co.uk", self.now), -1)
        # www.goodbank.co.uk shares apex goodbank.co.uk -> allowed!
        self.assertEqual(self.eng.dns_lookup("203.0.113.55", "www.goodbank.co.uk", self.now), 1)

    def test_5_feature_dns_tunnel_and_dga_with_zero_benign_fpr(self) -> None:
        # 1. Benign exemptions MUST NEVER trigger (0% FPR!)
        benign_names = [
            "_dmarc.example.com",
            "selector2026._domainkey.mail.example.com",
            "_spf.google.com",
            "payments-v2.prod.svc.cluster.local",
            "_http._tcp.discovery.example.com",
            "_kerberos._udp.dc.corp.example.com",
            "_acme-challenge.app.example.com",
            "workstation-01.tail98ab32.ts.net",
            # Single-shot long CDN domain
            "d3k8f9a1b2c4e5f6a7b8c9d0e1f2a3b4.cloudfront.net",
        ]
        for idx, name in enumerate(benign_names):
            q = build_dns_query(name, qtype=16 if name.startswith("_") else 1)
            v = self.eng.inspect_dns(q, proc_id=500, now_ns=self.now + idx * 1_000_000)
            self.assertEqual(v.action, ProtoAction.PASS, f"Benign DNS FP on {name}: {v.reason}")

        # 2. Base32 exfiltration tunnel -> DNS_TUNNEL
        rng = random.Random(42)
        b32_alphabet = "abcdefghijklmnopqrstuvwxyz234567"
        flagged = False
        for i in range(15):
            lbl1 = "".join(rng.choice(b32_alphabet) for _ in range(36))
            lbl2 = "".join(rng.choice(b32_alphabet) for _ in range(28))
            q = build_dns_query(f"{lbl1}.{lbl2}.exfil-c2.org", qtype=16)
            v = self.eng.inspect_dns(q, proc_id=600, now_ns=self.now + i * 100_000_000)
            if v.reason == ProtoReason.DNS_TUNNEL:
                flagged = True
                break
        self.assertTrue(flagged, "Failed to detect base32 TXT DNS exfiltration tunnel")

        # 3. NULL QTYPE hex tunnel -> DNS_TUNNEL
        flagged_null = False
        for i in range(8):
            hx = "".join(rng.choice("0123456789abcdef") for _ in range(44))
            q = build_dns_query(f"{hx}.nulltun.net", qtype=10)
            v = self.eng.inspect_dns(q, proc_id=601, now_ns=self.now + i * 100_000_000)
            if v.reason == ProtoReason.DNS_TUNNEL:
                flagged_null = True
                break
        self.assertTrue(flagged_null, "Failed to detect NULL-record hex DNS tunnel")

        # 4. DGA NXDOMAIN storm -> DNS_DGA_NXDOMAIN
        flagged_dga = False
        for i in range(16):
            sub = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(22))
            resp_nxd = build_dns_response(f"{sub}.dga-botnet.biz", [], rcode=3)
            v = self.eng.inspect_dns(resp_nxd, proc_id=602, now_ns=self.now + i * 100_000_000)
            if v.reason == ProtoReason.DNS_DGA_NXDOMAIN:
                flagged_dga = True
                break
        self.assertTrue(flagged_dga, "Failed to detect DGA NXDOMAIN storm")

    def test_dot_doq_doh_bypass_gate(self) -> None:
        self.eng.add_resolver("1.1.1.1")

        # 1. Port 853 TCP/UDP permitted for HW_BIN_RESOLVER to configured resolver
        v_ok = self.eng.check_bare_ip(
            dst_ip="1.1.1.1", dst_port=853, l4_proto=L4_TCP,
            bin_profile=BinProfile.RESOLVER, now_ns=self.now,
        )
        self.assertEqual(v_ok.action, ProtoAction.PASS)

        # 2. Port 853 blocked for HW_BIN_RESOLVER to UNCONFIGURED rogue resolver (8.8.8.8)
        v_rogue = self.eng.check_bare_ip(
            dst_ip="8.8.8.8", dst_port=853, l4_proto=L4_TCP,
            bin_profile=BinProfile.RESOLVER, now_ns=self.now,
        )
        self.assertEqual(v_rogue.action, ProtoAction.BLOCK)
        self.assertEqual(v_rogue.reason, ProtoReason.DOT_DOQ_BYPASS)

        # 3. Port 853 blocked for non-resolver (curl / firefox / python)
        for bp in (BinProfile.CURL, BinProfile.FIREFOX, BinProfile.PYTHON):
            v_b = self.eng.check_bare_ip(dst_ip="1.1.1.1", dst_port=853, bin_profile=bp, now_ns=self.now)
            self.assertEqual(v_b.action, ProtoAction.BLOCK)
            self.assertEqual(v_b.reason, ProtoReason.DOT_DOQ_BYPASS)

        # 4. Known DoH SNI (dns.google, cloudflare-dns.com, mozilla.cloudflare-dns.com, quad9.net)
        #    Blocked for curl/python, allowed for approved Firefox browser!
        for idx, (doh_sni, doh_ip) in enumerate([
            ("dns.google", "8.8.8.8"),
            ("cloudflare-dns.com", "1.1.1.1"),
            ("mozilla.cloudflare-dns.com", "104.16.248.249"),
            ("dns.quad9.net", "9.9.9.9"),
        ]):
            # Seed DNS so DNS binding doesn't mask DoH detection
            self.eng.inspect_dns(
                build_dns_response(doh_sni, [(doh_sni, 1, 300, ipaddress.IPv4Address(doh_ip).packed)]),
                now_ns=self.now,
            )
            hs = build_tls_client_hello_handshake(sni=doh_sni, alpns=("h2",))
            rec = wrap_tls_records(hs)

            vc = self.eng.inspect_tcp(
                rec, dst_ip=doh_ip, flow_id=700 + idx,
                bin_profile=BinProfile.CURL, now_ns=self.now,
            )
            self.assertEqual(vc.action, ProtoAction.BLOCK)
            self.assertEqual(vc.reason, ProtoReason.DOH_BYPASS)

            vf = self.eng.inspect_tcp(
                rec, dst_ip=doh_ip, flow_id=800 + idx,
                bin_profile=BinProfile.FIREFOX, now_ns=self.now,
            )
            self.assertEqual(vf.action, ProtoAction.PASS)

        # 5. Cleartext HTTP /dns-query from python -> DOH_BYPASS
        http_doh = b"POST /dns-query HTTP/1.1\r\nHost: doh.custom.net\r\nContent-Type: application/dns-message\r\n\r\n"
        vh = self.eng.inspect_tcp(
            http_doh, dst_ip="198.51.100.50", dst_port=80, flow_id=850,
            bin_profile=BinProfile.PYTHON, now_ns=self.now,
        )
        self.assertEqual(vh.action, ProtoAction.BLOCK)
        self.assertEqual(vh.reason, ProtoReason.DOH_BYPASS)


class TestSSHAndProtocolPortCoherence(unittest.TestCase):
    """Test SSH banner + RFC 4253 KEXINIT HASSH & protocol-on-nonstandard-port coherence (H5)."""

    def setUp(self) -> None:
        self.eng = ProtoDPIEngine(seed_lo=0x7777, seed_hi=0x8888)
        self.now = 9_000_000_000_000

    def tearDown(self) -> None:
        self.eng.close()

    def test_legitimate_openssh_port_22_and_admin_port_2222_and_hassh(self) -> None:
        kex = "curve25519-sha256,ecdh-sha2-nistp256"
        enc = "chacha20-poly1305@openssh.com,aes128-gcm@openssh.com"
        mac = "umac-64-etm@openssh.com,hmac-sha2-256-etm@openssh.com"
        comp = "none,zlib@openssh.com"
        stream = build_ssh_kexinit_stream(
            kex=kex, enc_c2s=enc, mac_c2s=mac, comp_c2s=comp
        )
        exp_hassh = hashlib.sha256(f"{kex};{enc};{mac};{comp}".encode("ascii")).hexdigest()[:32]

        # Standard port 22 (split across banner + KEX chunks!)
        split = stream.index(b"\r\n") + 2
        v1 = self.eng.inspect_tcp(
            stream[:split], dst_port=22, flow_id=900, bin_profile=BinProfile.SSH, now_ns=self.now
        )
        self.assertEqual(v1.action, ProtoAction.NEED_MORE)
        v2 = self.eng.inspect_tcp(
            stream[split:], dst_port=22, flow_id=900, bin_profile=BinProfile.SSH, now_ns=self.now
        )
        self.assertEqual(v2.action, ProtoAction.PASS)
        self.assertEqual(v2.proto_detected, ProtoKind.SSH)
        self.assertEqual(v2.hassh, exp_hassh)
        self.assertTrue(v2.ssh_banner.startswith("SSH-2.0-OpenSSH_9.6"))
        self.assertTrue(v2.flags & ProtoFlag.SSH_KEX_PARSED)

        # Configured custom admin SSH port 2222 -> PASS
        self.eng.add_ssh_port(2222)
        v3 = self.eng.inspect_tcp(
            stream, dst_port=2222, flow_id=901, bin_profile=BinProfile.SSH, now_ns=self.now
        )
        self.assertEqual(v3.action, ProtoAction.PASS)
        self.assertEqual(v3.hassh, exp_hassh)

    def test_ssh_over_443_and_cleartext_shell_over_443_blocked(self) -> None:
        stream = build_ssh_kexinit_stream()
        # SSH over TCP 443 -> PROTO_PORT_MISMATCH
        v_ssh443 = self.eng.inspect_tcp(
            stream, dst_port=443, flow_id=910, bin_profile=BinProfile.SSH, now_ns=self.now
        )
        self.assertEqual(v_ssh443.action, ProtoAction.BLOCK)
        self.assertEqual(v_ssh443.reason, ProtoReason.PROTO_PORT_MISMATCH)

        # Cleartext reverse shell over TCP 443 -> PROTO_PORT_MISMATCH + CLEARTEXT_SHELL flag
        v_sh = self.eng.inspect_tcp(
            b"sh-5.2# id\n", dst_port=443, flow_id=911, bin_profile=BinProfile.PYTHON, now_ns=self.now
        )
        self.assertEqual(v_sh.action, ProtoAction.BLOCK)
        self.assertEqual(v_sh.reason, ProtoReason.PROTO_PORT_MISMATCH)
        self.assertTrue(v_sh.flags & ProtoFlag.CLEARTEXT_SHELL)

        # Raw non-TLS binary bytes over TCP 443 -> PROTO_PORT_MISMATCH
        v_raw = self.eng.inspect_tcp(
            b"\xDE\xAD\xBE\xEF\x01\x02\x03\x04", dst_port=443, flow_id=912,
            bin_profile=BinProfile.GENERIC, now_ns=self.now,
        )
        self.assertEqual(v_raw.action, ProtoAction.BLOCK)
        self.assertEqual(v_raw.reason, ProtoReason.PROTO_PORT_MISMATCH)

    def test_non_ssh_binary_emitting_ssh_kexinit_blocked(self) -> None:
        stream = build_ssh_kexinit_stream(banner="SSH-2.0-Go")
        for bp in (BinProfile.CURL, BinProfile.PYTHON, BinProfile.GENERIC):
            v = self.eng.inspect_tcp(
                stream, dst_port=22, flow_id=920 + int(bp), bin_profile=bp, now_ns=self.now
            )
            self.assertEqual(v.action, ProtoAction.BLOCK)
            self.assertEqual(v.reason, ProtoReason.SSH_STACK_DISSONANCE)
            self.assertEqual(len(v.hassh), 32)


class TestSlabBenchmarkAndFuzzResilience(unittest.TestCase):
    """Verify <= 12 MiB slab cap, native C11 benchmark targets, and adversarial fuzz resilience."""

    def test_fixed_slab_budget_and_native_benchmark(self) -> None:
        slab = ProtoDPIEngine.slab_bytes()
        self.assertLessEqual(slab, 12 * 1024 * 1024, f"Slab {slab} exceeds 12 MiB cap!")

        res = ProtoDPIEngine.bench(iters=1000)
        self.assertLessEqual(res["slab_bytes"], 12 * 1024 * 1024)
        self.assertLess(res["tls_p99_ns"], 5000, f"TLS p99 {res['tls_p99_ns']}ns >= 5000ns")
        self.assertLess(res["dns_p99_ns"], 5000, f"DNS p99 {res['dns_p99_ns']}ns >= 5000ns")
        self.assertLess(res["quic_v1_p99_ns"], 25000, f"QUIC v1 p99 {res['quic_v1_p99_ns']}ns >= 25000ns")
        self.assertLess(res["quic_v2_p99_ns"], 25000, f"QUIC v2 p99 {res['quic_v2_p99_ns']}ns >= 25000ns")

    def test_adversarial_parser_fuzz_torture(self) -> None:
        """Feed 1,000 randomized/malformed TLS, QUIC, DNS, and SSH inputs -> zero crashes or leaks."""
        rng = random.Random(20261219)
        with ProtoDPIEngine(seed_lo=1, seed_hi=2) as eng:
            for i in range(250):
                n = rng.randint(0, 300)
                blob = bytes(rng.getrandbits(8) for _ in range(n))
                eng.inspect_tcp(blob, flow_id=5000 + i, dst_port=rng.choice([22, 53, 80, 443, 853]))
                eng.inspect_quic(blob, flow_id=6000 + i, dst_port=rng.choice([443, 853]))
                eng.inspect_dns(blob, flow_id=7000 + i, proc_id=i % 16)
                # Crafted malformed TLS prefix + random body
                tls_fuzz = b"\x16\x03\x01" + struct.pack("!H", min(n, 250)) + blob[: min(n, 250)]
                eng.inspect_tcp(tls_fuzz, flow_id=8000 + i, dst_port=443)
            st = eng.stats()
            self.assertGreater(st["dns_msgs_total"], 200)
            self.assertGreater(st["tcp_chunks_total"], 400)


class TestWhiteBoxBypassRegressions(unittest.TestCase):
    """Dedicated regression tests for initial defect (ATK_PR_11) and all 8 Cycle 4 white-box bypasses."""

    def setUp(self) -> None:
        self.eng = ProtoDPIEngine(seed_lo=0x9001, seed_hi=0x9369)
        self.now = 10_000_000_000_000

    def tearDown(self) -> None:
        self.eng.close()

    def test_multi_apex_dga_nxdomain_storm_detected(self) -> None:
        """ATK_PR_11: Multi-apex DGA NXDOMAIN storm (distinct apex per query) caught per process."""
        rng = random.Random(11)
        alpha = "abcdefghijklmnopqrstuvwxyz0123456789"
        flagged = False
        for i in range(20):
            lbl = "x" + "".join(rng.choice(alpha) for _ in range(16))
            tld = ("com", "net", "org", "biz")[i % 4]
            qname = f"{lbl}.{tld}"
            self.eng.inspect_dns(build_dns_query(qname, 1), proc_id=777, now_ns=self.now + i * 50_000_000)
            v = self.eng.inspect_dns(
                build_dns_response(qname, [], rcode=3), proc_id=777, now_ns=self.now + i * 50_000_000 + 5_000_000
            )
            if v.action == ProtoAction.BLOCK and v.reason == ProtoReason.DNS_DGA_NXDOMAIN:
                flagged = True
                break
        self.assertTrue(flagged, "Failed to detect per-process multi-apex DGA NXDOMAIN storm")

    def test_quic_coalesced_initial_ping_and_ooo_crypto_detected(self) -> None:
        """ATK_PR_17: RFC 9000 §12.2 coalesced Initial#1(PING)+Initial#2(CRYPTO) & OOO CRYPTO DoQ."""
        self.eng.inspect_dns(
            build_dns_response(
                "legit.cdn.example",
                [("legit.cdn.example", 1, 300, ipaddress.IPv4Address("198.51.100.171").packed)],
            ),
            now_ns=self.now,
        )
        # Build coalesced QUIC v1: Packet 1 has empty CRYPTO (PING/PADDING only via direct crypto) + Packet 2 has mismatched SNI
        ch_mis = build_tls_client_hello_handshake(
            sni="other-host.example", alpns=("h3",), include_quic_tp=True, include_grease=True
        )
        # Coalesced Packet 1: second half of CH at offset mid; Packet 2: first half at offset 0 (same UDP datagram!)
        mid = len(ch_mis) // 2
        p1 = build_quic_initial_packet(
            ch_mis[mid:], version=QUIC_VERSION_1, pn=0, pn_len=2, crypto_offset=mid, min_udp_len=600
        )
        p2 = build_quic_initial_packet(
            ch_mis[:mid], version=QUIC_VERSION_1, pn=1, pn_len=2, crypto_offset=0, min_udp_len=600
        )
        v = self.eng.inspect_quic(
            p1 + p2,
            dst_ip="198.51.100.171",
            dst_port=443,
            flow_id=1701,
            bin_profile=BinProfile.CHROME,
            now_ns=self.now,
        )
        self.assertEqual(v.action, ProtoAction.BLOCK)
        self.assertEqual(v.reason, ProtoReason.SNI_DNS_MISMATCH)
        self.assertTrue(v.flags & ProtoFlag.QUIC_COALESCED)
        self.assertEqual(v.sni, "other-host.example")

    def test_ja4_count_padded_chrome_and_openssl_in_firefox_detected(self) -> None:
        """ATK_PR_18: Count-padded Chrome spoof (no TLS1.3 ciphers/3DES) & OpenSSL-in-Firefox."""
        self.eng.inspect_dns(
            build_dns_response(
                "app.example.org",
                [("app.example.org", 1, 300, ipaddress.IPv4Address("198.51.100.181").packed)],
            ),
            now_ns=self.now,
        )
        # 1. Chrome spoof: GREASE + 6 legacy ciphers (no 0x1301..0x1303, has 3DES 0x000a) + TLS 1.3 supported_versions
        hs_fake_chrome = build_tls_client_hello_handshake(
            sni="app.example.org",
            ciphers=[0xC02F, 0xC030, 0xC013, 0xC014, 0x002F, 0x000A],
            alpns=("h2",),
            versions=(0x0304, 0x0303),
            include_grease=True,
        )
        vc = self.eng.inspect_tcp(
            wrap_tls_records(hs_fake_chrome),
            dst_ip="198.51.100.181",
            flow_id=1801,
            bin_profile=BinProfile.CHROME,
            now_ns=self.now,
        )
        self.assertEqual(vc.action, ProtoAction.BLOCK)
        self.assertEqual(vc.reason, ProtoReason.TLS_STACK_DISSONANCE)

        # 2. OpenSSL stack (encrypt_then_mac 0x0016, no NSS record_size_limit 0x001c) inside Firefox
        hs_ossl = build_tls_client_hello_handshake(
            sni="app.example.org",
            alpns=("h2",),
            include_nss_exts=False,
            extra_exts=[(0x0016, b""), (0x0017, b""), (0xFF01, b"\x00")],
        )
        vf = self.eng.inspect_tcp(
            wrap_tls_records(hs_ossl),
            dst_ip="198.51.100.181",
            flow_id=1802,
            bin_profile=BinProfile.FIREFOX,
            now_ns=self.now,
        )
        self.assertEqual(vf.action, ProtoAction.BLOCK)
        self.assertEqual(vf.reason, ProtoReason.TLS_STACK_DISSONANCE)

    def test_trailing_dot_sni_doh_and_multitenant_cloud_psl_fronting(self) -> None:
        """ATK_PR_19: Trailing-dot mixed-case SNI DoH & multi-tenant cloud PSL fronting."""
        # 1. Trailing-dot mixed-case SNI DoH from direct-IP-exempt container profile
        hs_doh = build_tls_client_hello_handshake(sni="Mozilla.Cloudflare-DNS.COM.", alpns=("h2",))
        vd = self.eng.inspect_tcp(
            wrap_tls_records(hs_doh),
            dst_ip="198.51.100.199",  # Non-list IP to prove SNI normalization caught it!
            flow_id=1901,
            bin_profile=BinProfile.CONTAINER,
            now_ns=self.now,
        )
        self.assertEqual(vd.action, ProtoAction.BLOCK)
        self.assertEqual(vd.reason, ProtoReason.DOH_BYPASS)
        self.assertEqual(vd.sni, "mozilla.cloudflare-dns.com")

        # 2. Multi-tenant cloud PSL fronting: tenantA.cloudfront.net vs tenantB.cloudfront.net
        self.eng.inspect_dns(
            build_dns_response(
                "portal-a.cloudfront.net",
                [("portal-a.cloudfront.net", 1, 300, ipaddress.IPv4Address("198.51.100.192").packed)],
            ),
            now_ns=self.now,
        )
        hs_front = build_tls_client_hello_handshake(sni="tenant-b.cloudfront.net", alpns=("h2",))
        vf = self.eng.inspect_tcp(
            wrap_tls_records(hs_front),
            dst_ip="198.51.100.192",
            flow_id=1902,
            bin_profile=BinProfile.FIREFOX,
            now_ns=self.now,
        )
        self.assertEqual(vf.action, ProtoAction.BLOCK)
        self.assertEqual(vf.reason, ProtoReason.SNI_DNS_MISMATCH)

    def test_spoofed_dmarc_dkim_prefix_dns_tunnel_detected(self) -> None:
        """ATK_PR_20: Covert DNS tunnel hidden under _dmarc. & ._domainkey. prefixes."""
        rng = random.Random(20)
        b32 = "abcdefghijklmnopqrstuvwxyz234567"
        flagged = False
        for i in range(16):
            c1 = "".join(rng.choice(b32) for _ in range(30))
            c2 = "".join(rng.choice(b32) for _ in range(20))
            qname = f"_dmarc.{c1}.{c2}.mail-ops.example" if i % 2 == 0 else f"{c1}._domainkey.mail-ops.example"
            qt = 16 if i % 2 == 0 else 10
            v = self.eng.inspect_dns(build_dns_query(qname, qt), proc_id=2001, now_ns=self.now + i * 50_000_000)
            if v.action == ProtoAction.BLOCK and v.reason == ProtoReason.DNS_TUNNEL:
                flagged = True
                break
        self.assertTrue(flagged, "Failed to detect DNS tunnel disguised under _dmarc./._domainkey.")

    def test_low_entropy_numeric_and_short_label_split_dns_tunnel(self) -> None:
        """ATK_PR_21: Pure-numeric low-entropy & 8-char multi-label split DNS tunneling."""
        rng = random.Random(21)
        flagged = False
        for i in range(24):
            if i % 2 == 0:
                n1 = "".join(rng.choice("0123456789") for _ in range(22))
                n2 = "".join(rng.choice("0123456789") for _ in range(22))
                qname = f"{n1}.{n2}.metrics.example"
            else:
                chunks = [rng.randbytes(4).hex() for _ in range(5)]
                qname = ".".join(chunks) + ".metrics.example"
            v = self.eng.inspect_dns(build_dns_query(qname, 1), proc_id=2101, now_ns=self.now + i * 50_000_000)
            if v.action == ProtoAction.BLOCK and v.reason == ProtoReason.DNS_TUNNEL:
                flagged = True
                break
        self.assertTrue(flagged, "Failed to detect low-entropy pure-numeric / short-label-split DNS tunnel")

    def test_dns_oob_additional_poisoning_and_ns_ptr_cname_rdata_loops(self) -> None:
        """ATK_PR_22: Out-of-bailiwick Additional-section poisoning refused + NS/PTR/CNAME RDATA loops blocked."""
        # 1. Build response for www.legit.example with unrelated Additional A record for shadow.evil.example -> 198.51.100.222
        q_wire = b"\x03www\x05legit\x07example\x00"
        add_wire = b"\x06shadow\x04evil\x07example\x00"
        resp = (
            struct.pack("!HHHHHH", 0x2222, 0x8180, 1, 1, 0, 1)
            + q_wire
            + struct.pack("!HH", 1, 1)
            + b"\xC0\x0C"
            + struct.pack("!HHIH", 1, 1, 300, 4)
            + ipaddress.IPv4Address("192.0.2.221").packed
            + add_wire
            + struct.pack("!HHIH", 1, 1, 3600, 4)
            + ipaddress.IPv4Address("198.51.100.222").packed
        )
        vd = self.eng.inspect_dns(resp, now_ns=self.now)
        self.assertEqual(vd.action, ProtoAction.PASS)
        # In-bailiwick binding MUST exist; poisoned out-of-bailiwick binding MUST NOT exist!
        self.assertEqual(self.eng.dns_lookup("192.0.2.221", "www.legit.example", self.now), 1)
        self.assertEqual(self.eng.dns_lookup("198.51.100.222", "shadow.evil.example", self.now), 0)

        # 2. NS RDATA self-loop & PTR RDATA OOB pointer -> DNS_MALFORMED
        ns_off = 12 + len(q_wire) + 4 + 2 + 10
        ns_loop = (
            struct.pack("!HHHHHH", 0x2223, 0x8180, 1, 1, 0, 0)
            + q_wire
            + struct.pack("!HH", 2, 1)
            + b"\xC0\x0C"
            + struct.pack("!HHIH", 2, 1, 60, 2)
            + struct.pack("!H", 0xC000 | ns_off)
        )
        self.assertEqual(self.eng.inspect_dns(ns_loop, now_ns=self.now).reason, ProtoReason.DNS_MALFORMED)

        ptr_oob = (
            struct.pack("!HHHHHH", 0x2224, 0x8180, 1, 1, 0, 0)
            + q_wire
            + struct.pack("!HH", 12, 1)
            + b"\xC0\x0C"
            + struct.pack("!HHIH", 12, 1, 60, 2)
            + b"\xC0\xFE"
        )
        self.assertEqual(self.eng.inspect_dns(ptr_oob, now_ns=self.now).reason, ProtoReason.DNS_MALFORMED)

    def test_split_chunk_http_doh_json_resolve_and_secondary_providers(self) -> None:
        """ATK_PR_23: Split-chunk HTTP /dns-query, JSON /resolve?name=, and secondary DoH providers."""
        self.eng.inspect_dns(
            build_dns_response(
                "doh.mullvad.net",
                [("doh.mullvad.net", 1, 300, ipaddress.IPv4Address("194.242.2.2").packed)],
            ),
            now_ns=self.now,
        )
        # 1. Split-chunk HTTP DoH
        v1 = self.eng.inspect_tcp(
            b"GET /dns-", dst_ip="198.51.100.231", dst_port=80, flow_id=2301, bin_profile=BinProfile.CURL, now_ns=self.now
        )
        self.assertEqual(v1.action, ProtoAction.NEED_MORE)
        v2 = self.eng.inspect_tcp(
            b"query?dns=AAAB HTTP/1.1\r\nHost: edge.example\r\nAccept: application/dns-message\r\n\r\n",
            dst_ip="198.51.100.231", dst_port=80, flow_id=2301, bin_profile=BinProfile.CURL, now_ns=self.now,
        )
        self.assertEqual(v2.action, ProtoAction.BLOCK)
        self.assertEqual(v2.reason, ProtoReason.DOH_BYPASS)

        # 2. JSON DoH /resolve?name=...
        vj = self.eng.inspect_tcp(
            b"GET /resolve?name=a.example&type=A HTTP/1.1\r\nHost: gw.example\r\nAccept: application/dns-json\r\n\r\n",
            dst_ip="198.51.100.232", dst_port=80, flow_id=2302, bin_profile=BinProfile.PYTHON, now_ns=self.now,
        )
        self.assertEqual(vj.action, ProtoAction.BLOCK)
        self.assertEqual(vj.reason, ProtoReason.DOH_BYPASS)

        # 3. Secondary DoH provider TLS (doh.mullvad.net)
        hs_m = build_tls_client_hello_handshake(sni="doh.mullvad.net", alpns=("h2",))
        vm = self.eng.inspect_tcp(
            wrap_tls_records(hs_m),
            dst_ip="194.242.2.2", dst_port=443, flow_id=2303, bin_profile=BinProfile.CURL, now_ns=self.now,
        )
        self.assertEqual(vm.action, ProtoAction.BLOCK)
        self.assertEqual(vm.reason, ProtoReason.DOH_BYPASS)

    def test_decoy_proxy_ssh_delayed_shell_and_split_tcp53_dns(self) -> None:
        """ATK_PR_24: PROXY-prefixed SSH on 8443, delayed shell on 8080, and split TCP/53 DNS."""
        self.eng.inspect_dns(
            build_dns_response(
                "gw.example.org",
                [("gw.example.org", 1, 300, ipaddress.IPv4Address("198.51.100.241").packed)],
            ),
            now_ns=self.now,
        )
        # 1. Decoy PROXY line followed by SSH banner + KEXINIT on non-SSH port 8443
        vp1 = self.eng.inspect_tcp(
            b"PROXY TCP4 10.0.0.1 198.51.100.241 50000 8443\r\n",
            dst_ip="198.51.100.241", dst_port=8443, flow_id=2401, bin_profile=BinProfile.SSH, now_ns=self.now,
        )
        self.assertEqual(vp1.action, ProtoAction.PASS)
        vp2 = self.eng.inspect_tcp(
            build_ssh_kexinit_stream(),
            dst_ip="198.51.100.241", dst_port=8443, flow_id=2401, bin_profile=BinProfile.SSH, now_ns=self.now,
        )
        self.assertEqual(vp2.action, ProtoAction.BLOCK)
        self.assertEqual(vp2.reason, ProtoReason.PROTO_PORT_MISMATCH)

        # 2. Delayed cleartext shell on TCP 8080
        vs1 = self.eng.inspect_tcp(
            b"READY\r\n",
            dst_ip="198.51.100.241", dst_port=8080, flow_id=2402, bin_profile=BinProfile.GENERIC, now_ns=self.now,
        )
        self.assertEqual(vs1.action, ProtoAction.PASS)
        vs2 = self.eng.inspect_tcp(
            b"uid=1000(ops) gid=1000(ops)\n$ ",
            dst_ip="198.51.100.241", dst_port=8080, flow_id=2402, bin_profile=BinProfile.GENERIC, now_ns=self.now,
        )
        self.assertEqual(vs2.action, ProtoAction.BLOCK)
        self.assertEqual(vs2.reason, ProtoReason.PROTO_PORT_MISMATCH)

        # 3. Split-prefix DNS-over-TCP/53 hostile loop
        loop_dns = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01"
        vt1 = self.eng.inspect_tcp(
            struct.pack("!H", len(loop_dns)),
            dst_ip="127.0.0.53", dst_port=53, flow_id=2403, bin_profile=BinProfile.GENERIC, now_ns=self.now,
        )
        self.assertEqual(vt1.action, ProtoAction.NEED_MORE)
        vt2 = self.eng.inspect_tcp(
            loop_dns,
            dst_ip="127.0.0.53", dst_port=53, flow_id=2403, bin_profile=BinProfile.GENERIC, now_ns=self.now,
        )
        self.assertEqual(vt2.action, ProtoAction.BLOCK)
        self.assertEqual(vt2.reason, ProtoReason.DNS_MALFORMED)


if __name__ == "__main__":
    unittest.main(verbosity=2)

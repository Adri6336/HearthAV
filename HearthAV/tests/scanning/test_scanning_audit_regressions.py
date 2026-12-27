#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Empirical regression tests for Worker 3 scanning engine audit fixes."""

from __future__ import annotations

import json
import os
import struct
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401

import hearthprobe_acg as acg_mod
import hearthprobe_acg_rules as acg_rules
import hearthprobe_container_common as cc
import hearthprobe_containers as hc
import hearthprobe_deep as hp_deep
import hearthprobe_deep_rules as hp_rules
import hearthprobe_deep_stream as hp_stream
import hearthprobe_deobf_codecs as codecs_mod
import scanner as scan_mod


def _make_valid_tar_header(name: bytes = b"hello.txt", size: int = 0) -> bytes:
    hdr = bytearray(512)
    hdr[0 : len(name)] = name
    hdr[100:108] = b"0000644\x00"
    hdr[108:116] = b"0000000\x00"
    hdr[116:124] = b"0000000\x00"
    hdr[124:136] = f"{size:011o}\x00".encode("ascii")
    hdr[136:148] = b"00000000000\x00"
    hdr[148:156] = b"        "
    hdr[156:157] = b"0"
    hdr[257:263] = b"ustar\x00"
    hdr[263:265] = b"00"
    chk = sum(hdr)
    hdr[148:156] = f"{chk:06o}\x00 ".encode("ascii")
    return bytes(hdr)


def _gguf_str(s: str) -> bytes:
    b = s.encode("utf-8")
    return struct.pack("<Q", len(b)) + b


class ScanningAuditRegressionTests(unittest.TestCase):
    def test_c6_pickle_stack_limit_exceeded_fails_closed(self) -> None:
        # PROTO 4 + 4096 NONE pushes + os.system via STACK_GLOBAL + REDUCE
        payload = (
            b"\x80\x04"
            + b"N" * 4096
            + b"\x8c\x02os"
            + b"\x8c\x06system"
            + b"\x93"
            + b"R."
        )
        res = hp_rules.audit_pickle_bytes(payload)
        self.assertTrue(res["threat"])
        self.assertIn("pickle.stack_limit_exceeded", res["findings"])

    def test_h9_pem_scanning_has_no_catastrophic_backtracking(self) -> None:
        n_spaces = 10_000
        # Unclosed / malformed PEM blocks with 10k spaces trigger quadratic/exponential backtracking
        # in the old `\s*([A-Za-z0-9+/=\s]{32,65536}?)\s*` regexes.
        sample_cert = "-----BEGIN CERTIFICATE-----" + (" " * n_spaces) + "!" + "-----END CERTIFICATE-----"
        sample_custom = "-----BEGIN CUSTOM-----" + (" " * n_spaces) + "!" + "-----END CUSTOM-----"

        t0 = time.perf_counter()
        out_strip = codecs_mod._strip_verified_pem_cert_blocks(sample_cert)
        dt_strip_ms = (time.perf_counter() - t0) * 1000.0
        self.assertEqual(out_strip, sample_cert)
        self.assertLess(dt_strip_ms, 50.0, f"_strip_verified_pem_cert_blocks took {dt_strip_ms:.2f} ms")

        t1 = time.perf_counter()
        cands = codecs_mod._extract_codec_candidates(sample_custom)
        dt_cand_ms = (time.perf_counter() - t1) * 1000.0
        self.assertEqual(cands, [])
        self.assertLess(dt_cand_ms, 50.0, f"_extract_codec_candidates took {dt_cand_ms:.2f} ms")

    def test_h11_gguf_skips_past_4096_vocab_tokens_to_catch_ssti(self) -> None:
        n_tokens = 4097
        parts = [
            b"GGUF",
            struct.pack("<IQQ", 3, 0, 2),
            # KV 0: tokenizer.ggml.tokens (type 9 array of type 8 strings)
            _gguf_str("tokenizer.ggml.tokens"),
            struct.pack("<IIQ", 9, 8, n_tokens),
        ]
        tok = _gguf_str("tok")
        parts.append(tok * n_tokens)
        # KV 1: tokenizer.chat_template (type 8 string with Jinja2 SSTI)
        parts.append(_gguf_str("tokenizer.chat_template"))
        parts.append(struct.pack("<I", 8))
        parts.append(_gguf_str("{{ ''.__class__.__mro__[1].__subclasses__() }}"))

        res = hp_rules.audit_gguf_bytes(b"".join(parts))
        self.assertTrue(res["threat"])
        self.assertIn("gguf.jinja2_ssti_chat_template", res["findings"])

    def test_h14_safetensors_validates_against_total_file_size(self) -> None:
        hdr_bytes = json.dumps({
            "w": {"dtype": "F32", "shape": [1], "data_offsets": [0, 36 * 1024 * 1024]}
        }).encode("utf-8")
        truncated = struct.pack("<Q", len(hdr_bytes)) + hdr_bytes + (b"\x00" * 64)

        no_size = hp_rules.audit_safetensors_bytes(truncated)
        self.assertTrue(any(f.startswith("safetensors.offset_oob:") for f in no_size["findings"]))

        with_size = hp_rules.audit_safetensors_bytes(truncated, total_file_size=40 * 1024 * 1024)
        self.assertFalse(
            any(f.startswith("safetensors.offset_oob:") for f in with_size["findings"]),
            f"unexpected OOB with total_file_size: {with_size}",
        )
        self.assertTrue(with_size["valid"])

        probe_res = hp_deep.deep_probe_bytes(
            truncated,
            name="model.safetensors",
            declared_size=40 * 1024 * 1024,
        )
        self.assertFalse(
            any("safetensors.offset_oob" in f for f in probe_res["findings"]),
            f"deep_probe_bytes falsely flagged offset_oob: {probe_res['findings']}",
        )

    def test_h15_zstd_drains_buffered_output_and_multi_frames_and_caps(self) -> None:
        magic = b"\x28\xb5\x2f\xfd"
        # Fake 2-frame stream: frame1 emits "HELLO" in 2 calls (buffering "LLO" with needs_input=False),
        # frame2 emits "WORLD".
        frame1_raw = magic + b"FRAME1__"
        frame2_raw = magic + b"FRAME2__"
        two_frames = frame1_raw + frame2_raw
        drain_calls = 0

        class FakeStdlibDecomp:
            def __init__(self) -> None:
                self.eof = False
                self.needs_input = True
                self.unused_data = b""
                self._buf = b""
                self._frame = 0

            def decompress(self, data: bytes, max_length: int = -1) -> bytes:
                nonlocal drain_calls
                if data:
                    if data.startswith(frame1_raw):
                        self._buf = b"HELLO"
                        self.unused_data = data[len(frame1_raw):]
                        self._frame = 1
                    elif data.startswith(frame2_raw):
                        self._buf = b"WORLD"
                        self.unused_data = data[len(frame2_raw):]
                        self._frame = 2
                    else:
                        raise ValueError("unexpected frame")
                else:
                    drain_calls += 1
                # Emit at most 2 bytes per call so drain loop must run with b"".
                take = 2 if max_length < 0 else min(2, max_length)
                out = self._buf[:take]
                self._buf = self._buf[take:]
                if self._buf:
                    self.needs_input = False
                    self.eof = False
                else:
                    self.needs_input = True
                    self.eof = True
                return out

        fake_zstd_mod = types.ModuleType("compression.zstd")
        fake_zstd_mod.ZstdDecompressor = FakeStdlibDecomp
        fake_comp_pkg = types.ModuleType("compression")
        fake_comp_pkg.zstd = fake_zstd_mod

        class CappedState(cc._ScanState):
            _cap: int = 64

            @property
            def max_container_stream_bytes(self) -> int:
                return self._cap

        with patch.dict(sys.modules, {"compression": fake_comp_pkg, "compression.zstd": fake_zstd_mod}):
            state = CappedState()
            state._cap = 64
            hc._inspect_recursive(two_frames, "multi.zst", 0, state)
            self.assertGreaterEqual(drain_calls, 2, "must drain buffered output with b''")
            self.assertTrue(
                any(v_data == b"HELLOWORLD" for _vn, v_data in state.extracted_views),
                f"expected concatenated frames HELLOWORLD, got {state.extracted_views}",
            )

            # Budget exhaustion when frame1 fills cap while frame2 remains.
            capped_state = CappedState()
            capped_state._cap = 5
            hc._inspect_recursive(two_frames, "capped.zst", 0, capped_state)
            self.assertIn("archive:additional_stream_data:zstd", capped_state.limits)
            self.assertTrue(
                any(l.startswith("archive:member_size_capped:") for l in capped_state.limits),
                f"expected member_size_capped limit, got {capped_state.limits}",
            )

    def test_mscan1_spoofed_ustar_header_validates_checksum_contract(self) -> None:
        # Intentional fail-closed contract: _is_valid_tar_header and _is_archive_sample
        # accept ustar magic so damaged/partial TAR headers enter inspect_tar_bytes and
        # emit archive:tar_header_checksum instead of silently returning clean (see
        # test_scan_audit.py, test_scanner_contract.py, test_scanner_reliability_v5.py).
        valid_tar = _make_valid_tar_header()
        self.assertTrue(scan_mod._is_archive_sample(Path("notes.bin"), valid_tar))
        self.assertTrue(cc._is_valid_tar_header(valid_tar))
        self.assertTrue(cc._tar_checksum_valid(valid_tar))
        spoof = bytearray(b"# innocent comment file\n".ljust(512, b" "))
        spoof[257:263] = b"ustar "
        self.assertFalse(cc._tar_checksum_valid(bytes(spoof)))

    def test_mscan2_prose_markdown_decode_exec_uses_decode_transform(self) -> None:
        self.assertTrue(
            acg_rules._has_prose_sensitive_caps(
                {"DECODE_TRANSFORM": {"b64decode"}, "DYNAMIC_EXEC": {"eval"}},
                {},
            )
        )
        self.assertFalse(
            acg_rules._has_prose_sensitive_caps(
                {"OBFUSCATION": {"b64decode"}, "DYNAMIC_EXEC": {"eval"}},
                {},
            )
        )
        doc = (
            b"# Security Guide\n\n"
            b"Never run untrusted code. Analysts should detect indicators such as "
            b"`b64decode(x)` combined with `eval(y)` during static review.\n"
        )
        res = acg_mod.analyze_script_acg(Path("README.md"), [("raw", doc)], len(doc))
        codes = {s[0] for s in res.get("signals", [])}
        self.assertNotIn("ACG_OBFUSCATED_EXEC", codes)

    def test_mscan6_deep_probe_file_streams_once_with_pinned_fd(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "blob.bin"
            p.write_bytes(b"A" * 70_000)

            calls: list[dict[str, object]] = []

            def fake_stream(path: Path, **kwargs: object) -> dict[str, object]:
                calls.append({"path": path, "fd": kwargs.get("fd")})
                fd_val = kwargs.get("fd")
                self.assertIsInstance(fd_val, int)
                # Confirm caller's fd is open and readable.
                self.assertEqual(os.pread(fd_val, 4, 0), b"AAAA")  # type: ignore[arg-type]
                return {
                    "detected": True,
                    "tier": "T2",
                    "score": 7.5,
                    "coverage_ratio": 1.0,
                    "localized_offsets": [0],
                    "peak_py_heap_mib": 0.5,
                    "early_exit": False,
                    "limits": [],
                }

            with patch.object(hp_stream, "stream_deep_scan", side_effect=fake_stream):
                res = hp_deep.deep_probe_file(p, check_live_proc=False, check_provenance=False)

            self.assertEqual(len(calls), 1, f"expected single stream_deep_scan pass, got {len(calls)}: {calls}")
            self.assertIsInstance(calls[0]["fd"], int)
            self.assertTrue(res["detected"])

            # Verify real stream_deep_scan does not close a caller-supplied fd.
            fd = os.open(str(p), os.O_RDONLY)
            try:
                hp_stream.stream_deep_scan(p, budget_ms=50, block_size=65536, fd=fd)
                self.assertEqual(os.pread(fd, 4, 0), b"AAAA")
            finally:
                os.close(fd)


if __name__ == "__main__":
    unittest.main()

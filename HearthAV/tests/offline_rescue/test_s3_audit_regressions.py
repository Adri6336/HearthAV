# SPDX-License-Identifier: GPL-2.0-only
"""Regression tests for HDRAP-v1 Stream S3 offline rescue security fixes."""

from __future__ import annotations

import gzip
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

OFFLINE_DIR = str(Path(__file__).resolve().parents[2] / "src" / "offline_rescue")
if OFFLINE_DIR not in sys.path:
    sys.path.insert(0, OFFLINE_DIR)

import crossview_snap  # noqa: E402
import rescue_pipeline  # noqa: E402
import rescue_power_therm  # noqa: E402
import rescue_provenance  # noqa: E402


class TestS3OfflineRescueRegressions(unittest.TestCase):
    """Deterministic unit tests for S3 security and robustness repairs."""

    def test_gzip_bounded_rejects_corrupt_and_truncated_streams(self) -> None:
        with self.assertRaises(ValueError):
            rescue_provenance._decompress_gzip_bounded(b"\x1f\x8b\x08\x00not-valid-deflate", max_bytes=1024)
        valid = gzip.compress(b"hello world" * 10)
        with self.assertRaises(ValueError):
            rescue_provenance._decompress_gzip_bounded(valid[:-8], max_bytes=1024)
        self.assertEqual(rescue_provenance._decompress_gzip_bounded(valid, max_bytes=1024), b"hello world" * 10)

    def test_initramfs_corrupt_xz_fails_closed_without_crash(self) -> None:
        res = rescue_pipeline.scan_initramfs_bytes(b"\xfd7zXZ\x00corrupt-xz-payload")
        self.assertEqual(res["format"], "bomb_or_corrupt_xz")
        self.assertTrue(res["detected"])
        self.assertEqual(res["reasons"], ["bomb_or_corrupt_xz"])

    def test_luks2_unicode_digits_rejected_in_pipeline_and_crossview(self) -> None:
        hdr = bytearray(4096)
        hdr[:6] = b"LUKS\xba\xbe"
        struct.pack_into(">H", hdr, 6, 2)
        struct.pack_into(">Q", hdr, 0x08, 16384)
        meta = json.dumps({"keyslots": {"\u0661": {}, "\u00b2": {}, "0": {}, "2": {}}}).encode("utf-8")
        full = bytearray(16384)
        full[:4096] = hdr
        full[4096 : 4096 + len(meta)] = meta
        self.assertEqual(rescue_pipeline.parse_luks_active_keyslots(bytes(hdr), bytes(full)), [0, 2])
        self.assertEqual(crossview_snap._parse_luks_header_keyslots(bytes(hdr), lambda n: bytes(full[:n])), [0, 2])

    def test_finding_queue_ignores_bool_limit(self) -> None:
        q = rescue_pipeline.NonFloodableFindingQueue({"CRITICAL": True})  # type: ignore[dict-item]
        self.assertTrue(q.push({"severity": "CRITICAL", "reason": "a"}))
        self.assertTrue(q.push({"severity": "CRITICAL", "reason": "b"}))
        self.assertEqual(q.stats()["counts"]["CRITICAL"], 2)

    def test_usb_ac_supply_malformed_brackets_returns_false(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "usb_type").write_text("] [\n", encoding="ascii")
            self.assertFalse(rescue_power_therm._is_usb_ac_supply(d))

    def test_governor_rejects_bool_or_nan_ceilings(self) -> None:
        gov = rescue_power_therm.TriDomainGovernor()
        therm = rescue_power_therm.ThermalSnapshot(
            cpu_temp_c=45.0, nvme_temp_c=38.0, cpu_ceil_c=True, sampled_monotonic_s=1.0,  # type: ignore[arg-type]
        )
        dec = gov.step(therm, rescue_power_therm.BatterySnapshot(on_ac=True), now_monotonic=1.0)
        self.assertTrue(dec.sensor_degraded)
        self.assertEqual(dec.workers, 1)
        therm_nan = rescue_power_therm.ThermalSnapshot(
            cpu_temp_c=45.0, nvme_temp_c=38.0, nvme_ceil_c=float("nan"), sampled_monotonic_s=2.0,
        )
        dec_nan = gov.step(therm_nan, rescue_power_therm.BatterySnapshot(on_ac=True), now_monotonic=2.0)
        self.assertTrue(dec_nan.sensor_degraded)
        self.assertEqual(dec_nan.workers, 1)

    def test_verify_live_snapshot_rejects_whitespace_sig_and_surrogate_str(self) -> None:
        key = b"k" * 32
        body = {
            "schema": crossview_snap.SNAPSHOT_SCHEMA,
            "snap_seq": 1,
            "prev_snap_sha256": "0" * 64,
            "utc_epoch_ns": 1_700_000_000_000_000_000,
            "quiesced": True,
            "live_claims": {"efi_secure_boot": 1},
            "tier_a_inventory": [],
        }
        signed = crossview_snap.sign_live_snapshot(body, key)
        ok = crossview_snap.verify_live_snapshot(signed, verify_key=key)
        self.assertTrue(ok["valid"])

        padded = json.loads(json.dumps(signed))
        sig_hex = padded["signature"]["sig_hex"]
        padded["signature"]["sig_hex"] = f" {sig_hex[:32]} {sig_hex[32:]} "
        bad = crossview_snap.verify_live_snapshot(padded, verify_key=key)
        self.assertFalse(bad["valid"])
        self.assertEqual(bad["findings"][0]["code"], "CV_SNAPSHOT_SIG_INVALID")

        surrogate = '{"schema":"hearthboot-live-snap-v1","x":"\ud800"}'
        bad_sur = crossview_snap.verify_live_snapshot(surrogate, verify_key=key)
        self.assertFalse(bad_sur["valid"])
        self.assertEqual(bad_sur["findings"][0]["code"], "CV_SNAPSHOT_MALFORMED")


if __name__ == "__main__":
    unittest.main()

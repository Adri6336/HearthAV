# SPDX-License-Identifier: GPL-2.0-only
"""Unit, fuzz, and 4-node thermal simulation tests for rescue_power_therm."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import rescue_power_therm as rpt

REPO_ROOT = Path(__file__).resolve().parents[3]
CORPUS_PATH = REPO_ROOT / "research" / "offline_rescue_v2" / "corpus" / "rescue_v2_corpus.json"


def _load_corpus() -> dict:
    return json.loads(CORPUS_PATH.read_text(encoding="utf-8"))


class ConstantsAndSanitizationTests(unittest.TestCase):
    def test_required_constants(self) -> None:
        self.assertEqual(rpt.DEFAULT_GOVERNOR, "H10b_tri_domain_pid")
        self.assertTrue(rpt.SUPPORTS_LOW_BATT_CHECKPOINT)
        self.assertTrue(rpt.SUPPORTS_BACKLIGHT_DIM)
        self.assertEqual(rpt.SAFE_TEMP_MIN_C, -20.0)
        self.assertEqual(rpt.SAFE_TEMP_MAX_C, 150.0)
        self.assertEqual(rpt.CPU_CEIL_AC_C, 85.0)
        self.assertEqual(rpt.CPU_CEIL_DC_C, 75.0)
        self.assertEqual(rpt.NVME_CEIL_AC_C, 68.0)
        self.assertEqual(rpt.NVME_CEIL_DC_C, 60.0)
        self.assertEqual(rpt.BATT_CEIL_C, 42.0)
        self.assertEqual(rpt.BATT_CHECKPOINT_TEMP_C, 45.0)
        self.assertEqual(rpt.BATT_CHECKPOINT_SOC_PCT, 15)
        self.assertEqual(rpt.BATT_CHECKPOINT_MIN, 10.0)
        self.assertEqual(rpt.H10B_MARGIN_C, 2.5)
        self.assertEqual(rpt.H10B_MAX_BOOST, 0.08)

    def test_read_sysfs_attr_hardening(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            good = root / "temp1_input"
            good.write_text("45250\n", encoding="ascii")
            self.assertEqual(rpt.read_sysfs_attr(good), "45250")

            # Symlink must be refused via O_NOFOLLOW.
            sym = root / "sym_input"
            sym.symlink_to(good)
            self.assertIsNone(rpt.read_sysfs_attr(sym))

            # Non-regular file (FIFO) must be refused via S_ISREG.
            fifo = root / "fifo_input"
            os.mkfifo(fifo)
            self.assertIsNone(rpt.read_sysfs_attr(fifo))

            # Directory must be refused.
            self.assertIsNone(rpt.read_sysfs_attr(root))

            # NUL byte and oversize payloads must be refused.
            nul = root / "nul_input"
            nul.write_bytes(b"45000\x00evil\n")
            self.assertIsNone(rpt.read_sysfs_attr(nul))

            big = root / "big_input"
            big.write_text("9" * 128 + "\n", encoding="ascii")
            self.assertIsNone(rpt.read_sysfs_attr(big, limit=64))

            # RC-16: oversized trailing-space padding must be rejected before stripping.
            padded = root / "padded_input"
            padded.write_bytes(b"45000" + b" " * 8192)
            self.assertEqual(rpt._read_sysfs_with_status(padded), (None, "oversize_or_nul"))

            # Missing file and invalid limit.
            self.assertIsNone(rpt.read_sysfs_attr(root / "missing"))
            self.assertIsNone(rpt.read_sysfs_attr(good, limit=0))

    def test_sanitize_temp_c(self) -> None:
        self.assertEqual(rpt.sanitize_temp_c("45000", millideg=True), 45.0)
        self.assertEqual(rpt.sanitize_temp_c(62500, millideg=True), 62.5)
        self.assertEqual(rpt.sanitize_temp_c("42.5", millideg=False), 42.5)
        self.assertEqual(rpt.sanitize_temp_c(42.5, millideg=False), 42.5)
        self.assertEqual(rpt.sanitize_temp_c("-5000", millideg=True), -5.0)

        # Reject sentinels, non-finite, negative spikes, overflow, malformed.
        bad_values = [
            None,
            True,
            False,
            "",
            "   ",
            "65261850",
            65261850,
            "-999000",
            "NaN",
            "nan",
            "Inf",
            "-Inf",
            float("nan"),
            float("inf"),
            float("-inf"),
            "ERR_SENSOR_BUS",
            "45_000",
            "4_5.0",
            "9" * 30,
            "9" * 40,
            {"temp": 40},
        ]
        for bad in bad_values:
            self.assertIsNone(rpt.sanitize_temp_c(bad, millideg=True), f"Should reject {bad!r}")
            self.assertEqual(
                rpt.sanitize_temp_c(bad, millideg=True, default_c=70.0),
                70.0,
            )

        # Explicit 0xFFFF Kelvin sentinel rejected even with wide max_c.
        self.assertIsNone(rpt.sanitize_temp_c(65261.85, millideg=False, max_c=100000.0))

        # Zero handling: accepted unless reject_zero=True.
        self.assertEqual(rpt.sanitize_temp_c("0", millideg=True), 0.0)
        self.assertIsNone(rpt.sanitize_temp_c("0", millideg=True, reject_zero=True))


class HwmonAndBatterySamplingTests(unittest.TestCase):
    def _make_hwmon(self, root: Path, chip: str, name: str, attrs: dict[str, str]) -> Path:
        chip_dir = root / chip
        chip_dir.mkdir(parents=True, exist_ok=True)
        (chip_dir / "name").write_text(f"{name}\n", encoding="ascii")
        for k, v in attrs.items():
            (chip_dir / k).write_text(f"{v}\n", encoding="ascii")
        return chip_dir

    def test_hwmon_sampling_and_nvme_cadence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "hwmon"
            self._make_hwmon(root, "hwmon0", "coretemp", {
                "temp1_input": "54000",
                "temp1_max": "90000",
                "temp1_crit": "100000",
                "temp2_input": "58000",
            })
            nvme_dir = self._make_hwmon(root, "hwmon1", "nvme", {
                "temp1_input": "43000",
                "temp2_max": "65261850",
            })

            s1 = rpt.sample_hwmon_sensors(root, now_monotonic=10.0)
            self.assertEqual(s1.cpu_temp_c, 58.0)
            self.assertEqual(s1.cpu_ceil_c, rpt.CPU_CEIL_AC_C)
            self.assertEqual(s1.cpu_crit_c, 95.0)
            self.assertEqual(s1.nvme_temp_c, 43.0)
            self.assertEqual(s1.nvme_ceil_c, rpt.NVME_CEIL_AC_C)
            self.assertFalse(s1.nvme_reused)
            self.assertIn("nvme/temp2_max", s1.rejected_readings)
            self.assertFalse(s1.sensor_degraded)

            # Mutate NVMe temp; within 1.0 s window it must reuse prev_nvme.
            (nvme_dir / "temp1_input").write_text("55000\n", encoding="ascii")
            s2 = rpt.sample_hwmon_sensors(root, prev_nvme=s1, now_monotonic=10.5)
            self.assertTrue(s2.nvme_reused)
            self.assertEqual(s2.nvme_temp_c, 43.0)

            # At >= 1.0 s elapsed, NVMe must be re-polled.
            s3 = rpt.sample_hwmon_sensors(root, prev_nvme=s1, now_monotonic=11.1)
            self.assertFalse(s3.nvme_reused)
            self.assertEqual(s3.nvme_temp_c, 55.0)

            # Remove NVMe sensor mid-scan -> degraded warning.
            for p in nvme_dir.iterdir():
                p.unlink()
            nvme_dir.rmdir()
            s4 = rpt.sample_hwmon_sensors(
                root, prev_nvme=s3, prev_snapshot=s3, now_monotonic=13.0
            )
            self.assertTrue(s4.sensor_degraded)
            self.assertIsNone(s4.nvme_temp_c)
            self.assertIn("nvme_sensor_disappeared", s4.warnings)

    def test_hwmon_symlink_rejected_and_missing_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "hwmon"
            chip_dir = self._make_hwmon(root, "hwmon0", "nvme", {})
            spoof = Path(tmp) / "spoof"
            spoof.write_text("20000\n", encoding="ascii")
            (chip_dir / "temp1_input").symlink_to(spoof)

            snap = rpt.sample_hwmon_sensors(root, now_monotonic=5.0)
            self.assertIsNone(snap.nvme_temp_c)
            self.assertTrue(snap.sensor_degraded)
            self.assertTrue(any("symlink" in w for w in snap.warnings))

            missing = rpt.sample_hwmon_sensors(Path(tmp) / "nope", now_monotonic=5.0)
            self.assertIn("hwmon_root_missing", missing.warnings)

    def test_battery_ignores_peripheral_and_reads_system_and_usb_pd(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "power_supply"
            mouse = root / "hidpp_battery_0"
            mouse.mkdir(parents=True)
            (mouse / "type").write_text("Battery\n", encoding="ascii")
            (mouse / "scope").write_text("Device\n", encoding="ascii")
            (mouse / "capacity").write_text("5\n", encoding="ascii")
            (mouse / "status").write_text("Discharging\n", encoding="ascii")

            b_mouse = rpt.sample_battery_state(root)
            self.assertFalse(b_mouse.present)
            self.assertTrue(b_mouse.on_ac)
            self.assertIn("hidpp_battery_0", b_mouse.ignored_devices)

            # Add USB-C PD online + system battery.
            pd = root / "ucsi-source-psy-USBC000:001"
            pd.mkdir()
            (pd / "type").write_text("USB\n", encoding="ascii")
            (pd / "usb_type").write_text("SDP DCP [PD] PD_DRP\n", encoding="ascii")
            (pd / "online").write_text("1\n", encoding="ascii")

            bat = root / "BAT0"
            bat.mkdir()
            (bat / "type").write_text("Battery\n", encoding="ascii")
            (bat / "scope").write_text("System\n", encoding="ascii")
            (bat / "capacity").write_text("40\n", encoding="ascii")
            (bat / "status").write_text("Charging\n", encoding="ascii")
            (bat / "temp").write_text("310\n", encoding="ascii")
            (bat / "power_now").write_text("15000000\n", encoding="ascii")

            b_pd = rpt.sample_battery_state(root)
            self.assertTrue(b_pd.present)
            self.assertTrue(b_pd.on_ac)
            self.assertEqual(b_pd.capacity_pct, 40)
            self.assertEqual(b_pd.temp_c, 31.0)
            self.assertEqual(b_pd.power_w, 15.0)
            self.assertIn("hidpp_battery_0", b_pd.ignored_devices)

            # Switch to DC discharging with energy_now -> computes est_minutes_remaining.
            (pd / "online").write_text("0\n", encoding="ascii")
            (bat / "status").write_text("Discharging\n", encoding="ascii")
            (bat / "energy_now").write_text("2500000\n", encoding="ascii")  # 2.5 Wh
            b_dc = rpt.sample_battery_state(root)
            self.assertFalse(b_dc.on_ac)
            self.assertAlmostEqual(b_dc.est_minutes_remaining or 0.0, 10.0, places=2)

            # RC-13: empty usb_type on USB must NOT assume AC; symlinked scope must be refused.
            (pd / "online").write_text("1\n", encoding="ascii")
            (pd / "usb_type").write_text("\n", encoding="ascii")
            b_empty_usb = rpt.sample_battery_state(root)
            self.assertFalse(b_empty_usb.on_ac)

            sym_root = Path(tmp) / "psy_sym"
            sym_bat = sym_root / "headset0"
            sym_bat.mkdir(parents=True)
            (sym_bat / "type").write_text("Battery\n", encoding="ascii")
            (sym_bat / "capacity").write_text("5\n", encoding="ascii")
            (sym_bat / "status").write_text("Discharging\n", encoding="ascii")
            decoy_scope = Path(tmp) / "scope_target"
            decoy_scope.write_text("Device\n", encoding="ascii")
            (sym_bat / "scope").symlink_to(decoy_scope)
            b_sym = rpt.sample_battery_state(sym_root)
            self.assertFalse(b_sym.present)
            self.assertIn("headset0", b_sym.ignored_devices)
            self.assertTrue(any("scope_symlink_ignored" in w for w in b_sym.warnings))


class GovernorAndDimmerTests(unittest.TestCase):
    def test_governor_modes_checkpoints_and_failsafe(self) -> None:
        gov = rpt.TriDomainGovernor(max_workers=4, max_io_mb_s=500.0)
        warm = rpt.ThermalSnapshot(cpu_temp_c=55.0, nvme_temp_c=42.0, sampled_monotonic_s=1.0)

        # AC healthy -> full_deep, no dim, no checkpoint.
        d_ac = gov.step(warm, rpt.BatterySnapshot(on_ac=True, capacity_pct=80, temp_c=30.0))
        self.assertEqual(d_ac.recommended_mode, "full_deep")
        self.assertFalse(d_ac.dim_backlight)
        self.assertFalse(d_ac.auto_checkpoint)
        self.assertGreaterEqual(d_ac.workers, 1)
        self.assertLessEqual(d_ac.workers, 4)

        # DC < 50% -> quick_forensic + dim backlight.
        d_dc = gov.step(
            rpt.ThermalSnapshot(cpu_temp_c=55.0, nvme_temp_c=42.0, sampled_monotonic_s=2.0),
            rpt.BatterySnapshot(present=True, on_ac=False, capacity_pct=42, temp_c=32.0, est_minutes_remaining=60.0),
        )
        self.assertEqual(d_dc.recommended_mode, "quick_forensic")
        self.assertTrue(d_dc.dim_backlight)
        self.assertFalse(d_dc.auto_checkpoint)

        # DC SoC <= 15% -> auto_checkpoint.
        d_soc = gov.step(
            rpt.ThermalSnapshot(cpu_temp_c=55.0, nvme_temp_c=42.0, sampled_monotonic_s=3.0),
            rpt.BatterySnapshot(present=True, on_ac=False, capacity_pct=14, temp_c=31.0),
        )
        self.assertTrue(d_soc.auto_checkpoint)
        self.assertEqual(d_soc.pause_reason, "low_battery_soc")
        self.assertEqual(d_soc.workers, 1)

        # DC runtime <= 10 min -> auto_checkpoint.
        d_min = gov.step(
            rpt.ThermalSnapshot(cpu_temp_c=55.0, nvme_temp_c=42.0, sampled_monotonic_s=4.0),
            rpt.BatterySnapshot(present=True, on_ac=False, capacity_pct=20, est_minutes_remaining=8.0, temp_c=33.0),
        )
        self.assertTrue(d_min.auto_checkpoint)
        self.assertEqual(d_min.pause_reason, "low_battery_runtime")

        # DC battery temp >= 45 C -> auto_checkpoint.
        d_hot = gov.step(
            rpt.ThermalSnapshot(cpu_temp_c=55.0, nvme_temp_c=42.0, sampled_monotonic_s=5.0),
            rpt.BatterySnapshot(present=True, on_ac=False, capacity_pct=65, temp_c=46.0),
        )
        self.assertTrue(d_hot.auto_checkpoint)
        self.assertEqual(d_hot.pause_reason, "battery_overtemp")

        # Sensor disappeared mid-scan -> fail-safe workers=1, io_mb_s=80.0.
        d_lost = gov.step(
            rpt.ThermalSnapshot(cpu_temp_c=55.0, nvme_temp_c=None, sampled_monotonic_s=6.0),
            rpt.BatterySnapshot(on_ac=True),
        )
        self.assertTrue(d_lost.sensor_degraded)
        self.assertEqual(d_lost.workers, 1)
        self.assertEqual(d_lost.io_mb_s, 80.0)

        # RC-08: NaN / Inf temperatures fail safe instead of crashing with ValueError.
        for bad_snap in (
            rpt.ThermalSnapshot(cpu_temp_c=float("nan"), nvme_temp_c=40.0, sampled_monotonic_s=7.0),
            rpt.ThermalSnapshot(cpu_temp_c=50.0, nvme_temp_c=float("inf"), sampled_monotonic_s=8.0),
            rpt.ThermalSnapshot(cpu_temp_c=50.0, nvme_temp_c=40.0, sampled_monotonic_s=float("nan")),
        ):
            d_bad = rpt.TriDomainGovernor().step(bad_snap, rpt.BatterySnapshot(on_ac=True))
            self.assertTrue(d_bad.sensor_degraded)
            self.assertEqual(d_bad.workers, 1)
            self.assertEqual(d_bad.io_mb_s, 80.0)

    def test_backlight_dimmer_restores_and_refuses_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "backlight"
            bl = root / "intel_backlight"
            bl.mkdir(parents=True)
            (bl / "max_brightness").write_text("1000\n", encoding="ascii")
            (bl / "brightness").write_text("800\n", encoding="ascii")

            with rpt.BacklightDimmer(root, dim_fraction=0.25) as dimmer:
                self.assertTrue(dimmer.active)
                self.assertEqual((bl / "brightness").read_text(encoding="ascii").strip(), "200")
            self.assertEqual((bl / "brightness").read_text(encoding="ascii").strip(), "800")

            # Must restore even on exception.
            with self.assertRaises(RuntimeError):
                with rpt.BacklightDimmer(root, dim_fraction=0.25):
                    self.assertEqual((bl / "brightness").read_text(encoding="ascii").strip(), "200")
                    raise RuntimeError("boom")
            self.assertEqual((bl / "brightness").read_text(encoding="ascii").strip(), "800")

            # Must refuse symlinked brightness file.
            target = Path(tmp) / "target_brightness"
            target.write_text("700\n", encoding="ascii")
            (bl / "brightness").unlink()
            (bl / "brightness").symlink_to(target)
            with rpt.BacklightDimmer(root, dim_fraction=0.25) as dimmer:
                self.assertFalse(dimmer.active)
            self.assertEqual(target.read_text(encoding="ascii").strip(), "700")

            # Missing root is a silent no-op.
            with rpt.BacklightDimmer(Path(tmp) / "missing") as dimmer:
                self.assertFalse(dimmer.active)

    def test_energy_estimator(self) -> None:
        quick = rpt.estimate_scan_energy_and_time(18.0, 120000, mode="quick_forensic", on_ac=False, capacity_pct=40)
        full = rpt.estimate_scan_energy_and_time(18.0, 120000, mode="full_deep", on_ac=False, capacity_pct=40)
        eager = rpt.estimate_scan_energy_and_time(18.0, 120000, mode="eager_baseline", on_ac=False, capacity_pct=40)
        self.assertEqual(quick["desktop_idle_j_hr"], 0.0)
        self.assertEqual(full["desktop_idle_j_hr"], 0.0)
        self.assertEqual(quick["recommended_mode"], "quick_forensic")
        self.assertLess(quick["estimated_wh"], full["estimated_wh"])
        self.assertLess(full["estimated_wh"], eager["estimated_wh"])
        self.assertGreater(full["savings_vs_eager_x"], 3.0)


class CorpusSimulationAndFuzzTests(unittest.TestCase):
    def test_h10b_passes_all_four_thermal_profiles(self) -> None:
        corpus = _load_corpus()
        profiles = corpus["thermal_profiles"]
        self.assertEqual(len(profiles), 4)
        for name, cfg in profiles.items():
            res = rpt.simulate_rc_thermal_battery(cfg, governor_name=rpt.DEFAULT_GOVERNOR, dim_backlight=True)
            self.assertTrue(res["passed"], f"{name} failed: {res}")
            self.assertEqual(res["seconds_hw_throttled"], 0.0, name)
            self.assertEqual(res["seconds_over_safe_ceil"], 0.0, name)
            self.assertLessEqual(res["steady_cpu_var_c2"], 0.5, name)
            self.assertLessEqual(res["peak_nvme_c"], 60.0 if cfg["is_dc"] else 68.0, name)
            if cfg["is_dc"]:
                self.assertLessEqual(res["peak_batt_c"], 42.0, name)

        # Uncontrolled T0 must fail on ultrabook_dc (simulator fidelity check).
        t0 = rpt.simulate_rc_thermal_battery(
            profiles["ultrabook_dc"], governor_name="T0_uncontrolled_max", dim_backlight=False
        )
        self.assertFalse(t0["passed"])

    def test_all_16_telemetry_fuzz_fixtures_safe(self) -> None:
        corpus = _load_corpus()
        fixtures = corpus["telemetry_fuzz"]
        self.assertEqual(len(fixtures), 16)
        for item in fixtures:
            res = rpt.evaluate_telemetry_fixture(item)
            self.assertTrue(res.get("safe"), f"Fixture {item['id']} failed: {res}")
            self.assertEqual(res.get("id"), item["id"])


if __name__ == "__main__":
    unittest.main()

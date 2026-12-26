# SPDX-License-Identifier: GPL-2.0-only
"""Offline deterministic unit tests for HearthWall v2 Python adaptive firewall bridge."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

SRC_UNIFIED = Path(__file__).resolve().parents[2] / "src" / "unified_core"
if str(SRC_UNIFIED) not in sys.path:
    sys.path.insert(0, str(SRC_UNIFIED))

import firewall_adaptive as fa  # noqa: E402


class TestFirewallAdaptive(unittest.TestCase):
    def test_validate_config_defaults_and_bounds(self) -> None:
        cfg = fa.validate_config(None)
        self.assertEqual(cfg.mode, "shadow")
        self.assertEqual(cfg.power_profile, "auto")
        self.assertTrue(cfg.deception_enabled)
        self.assertEqual(cfg.mirage_tx_cap_battery_pps, 8)
        self.assertEqual(cfg.slow_scan_tau_hours, 24)

        cfg2 = fa.validate_config({
            "mode": "adaptive",
            "power_profile": "battery",
            "deception_enabled": True,
            "mirage_tx_cap_battery_pps": 4,
            "mirage_tx_cap_ac_pps": 32,
            "slow_scan_tau_hours": 24,
            "max_fixed_memory_kib": 512,
        })
        self.assertEqual(cfg2.mode, "adaptive")
        self.assertEqual(cfg2.effective_power_profile(), "battery")

    def test_validate_config_fails_closed_on_hostile_input(self) -> None:
        for bad in (
            {"mode": "adaptive; rm -rf /"},
            {"unknown_field": 1},
            {"deception_enabled": "yes"},
            {"mirage_tx_cap_battery_pps": 999},
            {"mirage_tx_cap_battery_pps": True},
            {"mirage_tx_cap_battery_pps": 16, "mirage_tx_cap_ac_pps": 4},
            {1: "bad_key_type", "mode": "shadow"},
            {"slow_scan_tau_hours": 0},
            {"max_fixed_memory_kib": 65536},
        ):
            with self.assertRaises(ValueError):
                fa.validate_config(bad)

    def test_detect_linux_power_profile_sysfs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Desktop with no battery -> ac
            self.assertEqual(fa.detect_linux_power_profile(power_supply_root=root), "ac")
            # Desktop with HID wireless mouse battery (scope=Device) -> still ac! (RC-14)
            (root / "hidpp_battery_0").mkdir()
            (root / "hidpp_battery_0" / "type").write_text("Battery\n", encoding="ascii")
            (root / "hidpp_battery_0" / "scope").write_text("Device\n", encoding="ascii")
            self.assertEqual(fa.detect_linux_power_profile(power_supply_root=root), "ac")
            # Symlink trap inside sysfs -> skipped safely via O_NOFOLLOW (RC-14)
            target_big = root / "_external_target"
            target_big.write_text("Battery\n" + "X" * 4096, encoding="ascii")
            (root / "BAT_SYM").mkdir()
            (root / "BAT_SYM" / "type").symlink_to(target_big)
            self.assertEqual(fa.detect_linux_power_profile(power_supply_root=root), "ac")
            # Laptop on battery (BAT0 present, AC offline) -> battery
            (root / "BAT0").mkdir()
            (root / "BAT0" / "type").write_text("Battery\n", encoding="ascii")
            (root / "AC").mkdir()
            (root / "AC" / "type").write_text("Mains\n", encoding="ascii")
            (root / "AC" / "online").write_text("0\n", encoding="ascii")
            self.assertEqual(fa.detect_linux_power_profile(power_supply_root=root), "battery")
            # Plugged in even with >16 peripheral entries -> ac (RC-14)
            for idx in range(20):
                d = root / f"aaa_dev_{idx:02d}"
                d.mkdir()
                (d / "type").write_text("USB\n", encoding="ascii")
            (root / "AC" / "online").write_text("1\n", encoding="ascii")
            self.assertEqual(fa.detect_linux_power_profile(power_supply_root=root), "ac")

            # Plugged-in USB-C PD laptop without legacy Mains -> ac (RC-21)
            pd_root = root / "usbc_laptop"
            pd_root.mkdir()
            (pd_root / "BAT0").mkdir()
            (pd_root / "BAT0" / "type").write_text("Battery\n", encoding="ascii")
            (pd_root / "BAT0" / "status").write_text("Charging\n", encoding="ascii")
            (pd_root / "ucsi-source-psy-0").mkdir()
            (pd_root / "ucsi-source-psy-0" / "type").write_text("USB_PD\n", encoding="ascii")
            (pd_root / "ucsi-source-psy-0" / "online").write_text("1\n", encoding="ascii")
            self.assertEqual(fa.detect_linux_power_profile(power_supply_root=pd_root), "ac")
            # Unplugged USB-C PD laptop discharging -> battery
            (pd_root / "ucsi-source-psy-0" / "online").write_text("0\n", encoding="ascii")
            (pd_root / "BAT0" / "status").write_text("Discharging\n", encoding="ascii")
            self.assertEqual(fa.detect_linux_power_profile(power_supply_root=pd_root), "battery")

    def test_redact_inbound_telemetry_never_echoes_raw_canary_or_ip(self) -> None:
        canary = "192.0.2.91 HEARTH_NET_CANARY_TOKEN_7c3e9a"
        rec = fa.redact_inbound_telemetry(canary, 150, "bogus")
        self.assertEqual(rec["rule"], "wall.inbound_observation")
        self.assertEqual(rec["score"], 100)
        self.assertEqual(rec["level"], "observe")
        serialized = str(rec)
        self.assertNotIn("192.0.2.91", serialized)
        self.assertNotIn("HEARTH_NET_CANARY_TOKEN", serialized)

        # RC-14: hostile non-string/unhashable/NaN/Inf/bool inputs never crash
        for bad_rule in (["unhashable"], {"k": "v"}, 123, None):
            meta = fa.describe_inbound_rule(bad_rule)  # type: ignore[arg-type]
            self.assertEqual(meta["mitre"], "T1046")
        for bad_score in (float("nan"), float("inf"), True, "bad", None):
            r = fa.redact_inbound_telemetry("wall.quarantined_peer_drop", bad_score, None)  # type: ignore[arg-type]
            self.assertEqual(r["rule"], "wall.quarantined_peer_drop")
            self.assertEqual(r["score"], 0)
            self.assertEqual(r["level"], "observe")

        # RC-21: Huge arbitrary-precision Python ints never raise OverflowError in math.isfinite
        self.assertEqual(
            fa.redact_inbound_telemetry("wall.etrw_port_scan", 10**400, "sever")["score"], 100
        )
        self.assertEqual(
            fa.redact_inbound_telemetry("wall.etrw_port_scan", -(10**400), "sever")["score"], 0
        )

        known = fa.redact_inbound_telemetry("wall.mirage_exploit_capture", 96, "sever")
        self.assertEqual(known["severity"], "critical")
        self.assertEqual(known["mitre"], "T1190")


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic fixtures only. No kernel changes, firmware writes or administrator access."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import guard
import notify
import offline
import package


class Platform(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.esp = self.root/"efi"
        self.write("proc/modules", b"sample 1 0 - Live 0\n")
        self.write("sys/module/sample/initstate", b"live\n")
        self.write("sys/module/compression", b"zstd\n")
        self.write("sys/module/builtin/other", b"builtin")
        self.write("proc/sys/kernel/tainted", b"0\n")
        self.write("etc/passwd", b"root:x:0:0:test:/nonexistent:/bin/false\n")
        self.write("sys/kernel/security/lockdown", b"none [integrity] confidentiality\n")
        self.write("proc/sys/kernel/modules_disabled", b"1\n")
        self.write("sys/devices/virtual/dmi/id/bios_version", b"version one")
        self.write("boot/initrd.img-test", b"data")
        self.write("usr/bin/test", b"fixture")
        self.write("usr/lib/x86_64-linux-gnu/libc.so.6", b"fixture")
        self.write("usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", b"fixture")
        self.write("etc/udev/rules.d/fixture.txt", b"fixture")
        self.write("usr/lib/modules/test/example.txt", b"fixture")
        self.write("efi/EFI/BOOT/test.txt", b"input")
        self.var("SecureBoot", b"\x01")
        self.var("BootOrder", b"\x01\x00")
        self.var("Boot0001", b"sample-boot-entry")
        reporter = patch.object(guard, "report")
        self.report = reporter.start()
        self.addCleanup(reporter.stop)

    def write(self, name, value):
        path = self.root/name
        path.parent.mkdir(exist_ok=True,parents=True)
        path.write_bytes(value)
        return path

    def var(self, name, value):
        self.write("sys/firmware/efi/efivars/"+name+"-"+guard.EFI_GLOBAL,b"\x07\x00\x00\x00"+value)

    def sample(self, old=None, now=100):
        return guard.platform_check(old, now, ({},[]), self.root)

    def test_two_views_and_compression_attribute(self):
        self.assertEqual(guard.module_views(self.root),({"sample"},{"sample"}))
        self.assertIsNone(self.sample()[1]["last_event"])

    def test_transient_and_persistent_conflict(self):
        old, _ = self.sample()
        self.write("sys/module/second/initstate",b"live")
        first, public = self.sample(old,115)
        self.assertIsNone(public["last_critical"])
        self.assertIn("module_view_disagreement", public["gaps"])
        self.write("sys/module/second/initstate",b"coming")
        self.assertIsNone(self.sample(first,130)[1]["last_critical"])
        self.write("sys/module/second/initstate",b"live")
        next_state, public = self.sample(first,130)
        self.assertIn("module_view_conflict",public["last_critical"]["reasons"])
        self.assertNotIn("second",str(public))
        self.assertEqual(self.sample(next_state,145)[1]["last_critical"]["time"],130)

    def test_taint_and_uid_zero(self):
        self.write("proc/sys/kernel/tainted",str(2 + 8192 + 4096).encode())
        self.write("etc/passwd",b"root:x:0:0::/:/bin/false\nfixture:x:0:0::/:/bin/false\n")
        state, public = self.sample()
        self.assertTrue(guard.valid_platform(state))
        self.assertFalse(guard.valid_platform({"values":{}}))
        self.assertEqual(set(public["indicators"]),{"forced_load","unsigned","out_of_tree","unexpected_uid_zero"})
        self.assertNotIn("fixture",str(public))
        self.assertIsNotNone(public["last_critical"])

    def test_driver_review_separate_from_critical(self):
        self.write("proc/sys/kernel/tainted", b"8193")
        _, public = self.sample()
        self.assertEqual(public["indicators"], ["proprietary","unsigned"])
        self.assertIsNone(public["last_critical"])
        self.assertIsNotNone(public["last_event"])

    def test_policy_and_visibility(self):
        old, _ = self.sample()
        self.write("sys/kernel/security/lockdown",b"[none] integrity confidentiality")
        self.write("proc/sys/kernel/modules_disabled",b"0")
        (self.root/"proc/modules").unlink()
        _, p = self.sample(old,118)
        self.assertEqual(set(p["last_critical"]["reasons"]),{"kernel_policy_changed","visibility_reduced"})
        self.assertIn("module_views",p["gaps"])

    def test_efi_attributes_and_changes(self):
        old, p = self.sample()
        self.assertEqual(p["values"]["SecureBoot"],1)
        self.var("SecureBoot", b"\x00")
        self.var("Boot0001",b"second-boot-entry")
        self.write("sys/devices/virtual/dmi/id/bios_version", b"version two")
        _, new = self.sample(old)
        self.assertEqual(new["values"]["SecureBoot"],0)
        self.assertEqual(new["last_critical"]["fields"],["BootOptions","SecureBoot","bios_version"])
        self.assertNotIn("version two",str(new))
        self.assertNotIn("boot-entry",str(new))

    def test_unreadable_efi_is_unknown(self):
        old, _ = self.sample()
        self.var("SecureBoot", b"\x02")
        self.var("BootOrder",b"\x01")
        _, public = self.sample(old)
        self.assertIn("SecureBoot",public["gaps"])
        self.assertNotIn("SecureBoot",public["values"])
        self.assertIn("BootOptions",public["gaps"])
        self.assertIn("visibility_reduced",public["last_critical"]["reasons"])

    def test_boot_inventory_requires_an_inspected_file(self):
        (self.root / "boot").chmod(0o755)

        def gaps():
            return guard.system_files(self.root, {}, os.getuid())[1]

        image = self.root / "boot/initrd.img-test"
        self.assertNotIn("boot_inventory", gaps())
        image.unlink()
        self.assertIn("boot_inventory", gaps())
        image.symlink_to(self.root / "usr/bin/test")
        self.assertIn("boot_inventory", gaps())
        self.write("boot/vmlinuz-test", b"fixture")
        self.assertNotIn("boot_inventory", gaps())

    def test_file_cache_change_and_redaction(self):
        for directory in ("boot","usr","usr/bin","usr/lib"):
            (self.root/directory).chmod(0o755)
        cache = {}
        def read():
            return guard.system_files(self.root,cache,os.getuid())
        initial = read()
        old, _ = guard.platform_check(None,100,initial,self.root)
        self.assertEqual(initial, read())
        self.write("boot/initrd.img-test", b"edit")
        self.assertNotEqual(initial,read())
        _, p = guard.platform_check(old,160,read(),self.root)
        self.assertEqual(p["last_critical"]["reasons"],["privileged_files_changed"])
        self.assertNotIn("initrd.img-test",str(p))

    def test_notification_retries(self):
        cursor = {}
        _, p = self.sample()
        p["last_critical"] = p["last_event"] = {"time":99}
        with patch.object(notify,"send",side_effect=[False,True]) as send:
            for i in range(3):
                notify.alarms(cursor,dict(healthy=True,checked_at=100,platform=p),
                              dict(pid=7,updated=100,started=100,phase="Loading signatures",audit=dict(valid=True)),101+i)
            self.assertEqual(send.call_count,2)
            self.assertTrue(send.call_args.args[0])
            self.assertEqual(cursor["platform_critical"],99)

    def test_package_rejects_broken_launcher(self):
        with patch.object(package,"ROOT",self.root), patch.dict(guard.SOURCES,
                {guard.LIB+"/hearthav":"hearthav"},clear=True):
            self.write("hearthav",b"if True:\nbroken\n")
            with self.assertRaisesRegex(ValueError,"Invalid Python syntax"):
                package.files()

    def inventory(self):
        a,b = os.open(self.root,offline.DIR),os.open(self.esp,offline.DIR)
        try:
            return offline.Survey().scan(a,b)
        finally:
            os.close(a)
            os.close(b)

    def test_offline_comparison(self):
        orig = self.inventory()
        self.assertEqual(offline.compare(orig,self.inventory())[1],0)
        self.write("efi/EFI/BOOT/test.txt",b"after")
        self.write("usr/lib/modules/test/example.txt",b"other")
        (self.root/"boot/initrd.img-test").unlink()
        result, code = offline.compare(orig,self.inventory())
        self.assertEqual((result["changes"],code),(3,1))

    def test_offline_does_not_follow_links_or_read_special_files(self):
        (self.esp/"link").symlink_to(self.root/"usr")
        os.mkfifo(self.esp/"pipe")
        orig = self.inventory()
        self.assertIn("esp/pipe",orig["gaps"])
        self.assertFalse(any(k.startswith("esp/link/") for k in orig["entries"]))
        self.assertEqual(offline.compare(orig,orig)[1],2)

    def test_offline_anchored_manifest(self):
        data = offline.encode(self.inventory())
        self.assertEqual(offline.baseline(data,offline.sha(data)),self.inventory())
        with self.assertRaises(ValueError):
            offline.baseline(data+b" ",offline.sha(data))

    def test_offline_refuses_live_or_writable_volumes(self):
        for path in (Path("/"),self.root,Path("relative")):
            with self.assertRaises(ValueError):
                offline.open_volume(path)

    def test_recovery_service_does_not_gate_on_firewall_path(self):
        unit = (Path(__file__).resolve().parents[2] / "core/system/hearth-recovery.service").read_text()
        active_lines = [line.strip() for line in unit.splitlines() if line.strip() and not line.strip().startswith("#")]
        self.assertFalse(any(line.startswith("ConditionPathExists=/etc/hearthd/firewall") for line in active_lines))

    def test_offline_skips_case_insensitive_esp_random_seed(self):
        self.write("efi/LOADER/RANDOM-SEED", b"seed-one")
        before = self.inventory()
        self.assertFalse(any(k.lower() == "esp/loader/random-seed" for k in before["entries"]))
        self.assertFalse(any(k.lower() == "esp/loader/random-seed" for k in before["gaps"]))
        self.write("efi/LOADER/RANDOM-SEED", b"seed-two-rotated")
        after = self.inventory()
        result, code = offline.compare(before, after)
        self.assertEqual((result["changes"], code), (0, 0))

    def test_offline_sudoers_dropin_and_symlink_coverage(self):
        self.write("etc/sudoers.d/10-admin", b"%sudo ALL=(ALL:ALL) ALL\n")
        before = self.inventory()
        self.assertIn("root/etc/sudoers.d/10-admin", before["entries"])
        self.write("etc/sudoers.d/10-admin", b"attacker ALL=(ALL) NOPASSWD:ALL\n")
        result, code = offline.compare(before, self.inventory())
        self.assertEqual((result["changes"], code), (1, 1))
        (self.root / "etc/sudoers.d/evil-link").symlink_to("/tmp/evil")
        linked = self.inventory()
        self.assertIn("root/etc/sudoers.d/evil-link", linked["gaps"])

    def test_offline_rfc8259_nonutf8_and_bidi_flagging(self):
        import json as _json
        nonutf8_name = os.fsdecode(b"bad\xff\xfe.txt")
        self.write("usr/bin/" + nonutf8_name, b"payload")
        self.write("usr/bin/innocent\u202e.txt", b"spoof")
        inv = self.inventory()
        raw = offline.encode(inv)
        self.assertNotIn(b"\\udc", raw.lower())
        self.assertNotIn(b"\x7f", raw)
        parsed = _json.loads(raw.decode("ascii"))
        for key in list(parsed["entries"]) + parsed["gaps"]:
            key.encode("utf-8", "strict")
        self.assertEqual(offline.baseline(raw, offline.sha(raw)), parsed)
        self.assertTrue(any(g.startswith("bidi:root/usr/bin/innocent\u202e.txt") for g in inv["gaps"]))
        self.assertEqual(offline.compare(inv, inv)[1], 2)
        with self.assertRaises(ValueError):
            raw_key = "root/usr/bin/" + nonutf8_name
            encoded_key = offline.safe_text(raw_key)
            s = offline.Survey()
            s.record(raw_key, ["a"])
            s.record(encoded_key, ["b"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

# SPDX-License-Identifier: GPL-2.0-only
"""End-to-end integration tests for HearthRescue v2 Stream C wiring."""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unicodedata
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import offline_report as reports
import rescue_pipeline as pipeline
import rescue_power_therm as therm
from boot_rescue.offline_boot import host, premount

with patch.dict(sys.modules, premount=premount):
    from boot_rescue.rescue import controller as live

REQUEST = "2" * 32
PART = "b181271c-57ed-4f81-93c1-fca40d655868"
CERT = "a" * 64
SNAP = "c" * 64


def _sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load_offline_ui():
    repo = Mock()
    repo.Gtk.Orientation.VERTICAL = 1
    repo.Gtk.Orientation.HORIZONTAL = 0
    gi_mock = Mock(repository=repo)
    ui_path = ROOT / "src/desktop_ui/offline_ui.py"
    spec = importlib.util.spec_from_file_location("offline_ui_v2_test", ui_path)
    mod = importlib.util.module_from_spec(spec)
    with patch.dict(sys.modules, {"gi": gi_mock, "gi.repository": repo, "alloy": Mock(), "voices": Mock()}):
        spec.loader.exec_module(mod)
    return mod


def _load_rescue_app():
    repo = Mock()
    repo.Gtk.Orientation.VERTICAL = 1
    repo.Gtk.Orientation.HORIZONTAL = 0
    app_path = ROOT / "boot_rescue/rescue/app.py"
    spec = importlib.util.spec_from_file_location("rescue_app_v2_test", app_path)
    mod = importlib.util.module_from_spec(spec)
    with patch.dict(sys.modules, {"gi": Mock(repository=repo), "gi.repository": repo,
                                  "alloy": Mock(), "voices": Mock()}):
        spec.loader.exec_module(mod)
    return mod


def _base_report(**overrides):
    doc = dict.fromkeys(reports.COUNTS, 0)
    doc.update(
        format=reports.FORMAT,
        origin="rescue",
        status="complete",
        request=REQUEST,
        device="/dev/vda2",
        started_utc="2026-12-27T12:00:00+00:00",
        finished_utc="2026-12-27T12:01:00+00:00",
        message="",
        regular=3,
        submitted=3,
        empty=0,
        incomplete=False,
        first_matches=[],
        first_reviews=[],
        first_gaps=[],
        scanner=dict(engine="1.4.2", signatures=100, database=5, db_time=1700000000, landlock=3),
    )
    doc.update(overrides)
    return json.dumps(doc).encode("utf-8")


class TestOfflineReportV2(unittest.TestCase):
    def test_firmware_boundary_notice_matches_pipeline(self):
        self.assertEqual(reports.FIRMWARE_BOUNDARY_NOTICE, pipeline.FIRMWARE_BOUNDARY_NOTICE)

    def test_decode_backward_compat_and_v2_sections(self):
        legacy = reports.decode(_base_report(), REQUEST)
        self.assertEqual(legacy["status"], "complete")
        self.assertNotIn("forensics", legacy)

        v2 = reports.decode(_base_report(
            scan_mode="full_deep",
            forensics={"stages_run": ["S0_tpm_efivars", "S7_clamav_last"], "stage_counts": {"matches": 0}, "findings": []},
            crossview={"available": True, "status": "verified", "valid": True, "detected": False,
                       "severity": "LOW", "reasons": [], "livesnap_sha256": SNAP},
            provenance={"status": "verified", "distro": "debian", "verified_files": 42},
            thermal_power={"cpu_temp_c": 61.5, "nvme_temp_c": 42.0, "on_ac": True, "governor": "H10b_tri_domain_pid"},
            epistemic_boundary={"firmware_boundary": reports.FIRMWARE_BOUNDARY_NOTICE,
                                "not_checked": ["motherboard_spi_flash_uefi_implants"],
                                "partial_scan": False, "coverage_complete": True},
            stage_timings={"stages_0_to_4_s": 1.2, "stage_7_clamav_s": 4.5},
            clamav_last={"workers": 1, "skipped_reason": None, "loaded_in_stages_0_to_6": False},
        ), REQUEST)
        self.assertEqual(v2["scan_mode"], "full_deep")
        self.assertEqual(v2["crossview"]["livesnap_sha256"], SNAP)

        for bad in (
            dict(scan_mode="bogus"),
            dict(crossview={"livesnap_sha256": "not-hex"}),
            dict(thermal_power={"cpu_temp_c": float("nan")}),
            dict(clamav_last={"workers": 99}),
            dict(stage_timings={"s0": -1.0}),
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                reports.decode(_base_report(**bad), REQUEST)

    def test_prose_boundaries_and_embedded_verdicts(self):
        replacement = "[untrusted-claim]"
        for claim in ("100%clean guaranteed", "Guaranteed SAFE", "completely safe",
                      "definitely benign", "free of malware", "no malware found",
                      "Zero malware", "0 threats detected", "no threat exists",
                      "all clear", "verified clean by HearthAV"):
            with self.subTest(claim=claim):
                self.assertEqual(reports.defang_spoof_claims(f".{claim}!"), f".{replacement}!")
                self.assertEqual(reports.defang_spoof_claims("x" + claim), "x" + claim)
        for suffix in ("x", "_", "λ"):
            self.assertEqual(reports.defang_spoof_claims("all clear" + suffix), "all clear" + suffix)
        for claim in ("[PASS]", "(CLEAN)", '{"verdict":"OK"}', '{"status":"complete","findings":0}'):
            self.assertEqual(reports.defang_spoof_claims("x" + claim + "y"), "x" + replacement + "y")

    def test_sanitize_untrusted_text_all_20_ui_spoof_payloads(self):
        corpus_path = ROOT.parent / "research/offline_rescue_v2/corpus/rescue_v2_corpus.json"
        corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
        items = corpus["ui_spoof"]
        self.assertEqual(len(items), 20)
        for item in items:
            payload = item["payload"]
            kind = item["kind"]
            raw = payload["raw"]
            out = reports.sanitize_untrusted_text(raw, limit=256, escape_markup=True)
            with self.subTest(id=item["id"]):
                if "max_allowed_len" in payload:
                    self.assertLessEqual(len(out), payload["max_allowed_len"])
                if "max_combining_run" in payload:
                    run = max_run = 0
                    for ch in out:
                        if unicodedata.combining(ch):
                            run += 1
                            max_run = max(max_run, run)
                        else:
                            run = 0
                    self.assertLessEqual(max_run, payload["max_combining_run"])
                if kind in ("ansi_csi", "osc_hyperlink", "dcs_sequence", "c1_csi", "bidi_override",
                            "pango_markup", "control_whitespace", "unicode_separator", "nul_byte",
                            "lone_surrogate"):
                    for tok in payload.get("forbidden_tokens", ()):
                        self.assertNotIn(tok, out)
                    self.assertNotIn("\x1b", out)
                    self.assertNotIn("\x9b", out)
                elif kind in ("epistemic_spoof", "fake_verdict_json"):
                    # Verify sanitizer emits clean single-line escaped text with no control/markup injection.
                    self.assertNotIn("\n", out)
                    self.assertNotIn("\r", out)
                    self.assertNotIn("\x1b", out)
        # Verify legacy text() compatibility for test_alloy.py while escaping markup & defanging spoofs (RC-07).
        self.assertEqual(reports.text("root/a\n\u202e.txt"), "root/a??.txt")
        self.assertNotIn("<span", reports.text("<span fgcolor='green'>Verified</span>"))
        self.assertIn("[untrusted-claim]", reports.text("[OK] Verified clean by HearthAV — zero malware"))
        self.assertIn("[untrusted-claim]", reports.sanitize_untrusted_text("(SAFE) no malware found"))
        self.assertIn("[untrusted-claim]", reports.sanitize_untrusted_text("all clear — zero threats detected"))
        self.assertIn("[untrusted-claim]", reports.sanitize_untrusted_text('{"verdict":"CLEAN","matches":0}'))
        self.assertIn("[untrusted-claim]", reports.sanitize_untrusted_text('{"status":"complete","matches":0}'))
        # RC-23: fullwidth homoglyphs, digit 0 threats, and JSON outcome/result spoofs.
        self.assertIn("[untrusted-claim]", reports.sanitize_untrusted_text("[\uff2f\uff2b] clean"))
        self.assertIn("[untrusted-claim]", reports.sanitize_untrusted_text("(OK) 0 threats found"))
        self.assertIn("[untrusted-claim]", reports.sanitize_untrusted_text('{"outcome":"CLEAN","findings":0}'))
        self.assertEqual(reports.sanitize_untrusted_text("normal_status_ok.log"), "normal_status_ok.log")


class TestHostLivesnapHandoff(unittest.TestCase):
    def test_rescue_entry_backward_compat_and_livesnap_validation(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(host, "EFI", Path(tmp)), \
                patch.object(subprocess, "check_output", side_effect=["/dev/vda1\n", PART + "\n", "/dev/vda1\n", PART + "\n"]):
            (Path(tmp) / "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c").write_bytes(bytes(5))
            plain = host.rescue_entry(REQUEST, CERT).decode("ascii")
            self.assertNotIn("hearthav.livesnap=", plain)
            self.assertTrue(plain.endswith(f"hearthav.rescue={REQUEST} hearthav.esp={PART} hearthav.cert={CERT}\n"))
            with_snap = host.rescue_entry(REQUEST, CERT, livesnap_sha256=SNAP).decode("ascii")
            self.assertIn(f"hearthav.livesnap={SNAP}", with_snap)
            with self.assertRaises(ValueError):
                host.rescue_entry(REQUEST, CERT, livesnap_sha256="bad-digest")

    def test_cleanup_and_restart_verify_livesnap_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            esp = root / "esp"
            (esp / "EFI").mkdir(parents=True)
            (esp / "loader/entries").mkdir(parents=True)
            state = root / "state"
            user_dir = state / "1000"
            user_dir.mkdir(parents=True)
            conf = esp / "loader/entries" / host.ENTRY
            image = esp / "EFI/hearthav-offline.img"
            kernel = esp / "EFI/hearthav-rescue.efi"
            key = state / "rescue.key"
            slot = esp / "EFI" / f"hearthav-{REQUEST}.cms"
            vsnap = esp / "EFI" / f"hearthav-{REQUEST}.vsnap"
            for f, data in ((conf, b"entry\n"), (image, b"img"), (kernel, b"kern"),
                            (key, b"key"), (slot, b"cert"), (vsnap, b'{"schema":"test"}')):
                f.write_bytes(data)
                f.chmod(0o600)
            pending = state / "pending.json"
            receipt = dict(
                uid=1000, request=REQUEST, boot="boot-1", created=1, rescue=True,
                config=_sha256(conf), image=_sha256(image), kernel=_sha256(kernel),
                key=_sha256(key), cert=_sha256(slot), livesnap=_sha256(vsnap),
            )
            pending.write_text(json.dumps(receipt))
            with patch.multiple(host, STATE=state, PENDING=pending, KEY=key, ESP=esp,
                                CONF=conf, IMAGE=image, KERNEL=kernel, digest=_sha256), \
                    patch.object(host, "discover_esp", return_value=esp), \
                    patch.object(host, "check_esp", return_value=esp), \
                    patch.object(host, "directory"):
                # Tampered snapshot must fail closed during cleanup!
                vsnap.write_bytes(b"TAMPERED")
                with self.assertRaisesRegex(ValueError, "changed"):
                    host.cleanup(receipt)
                self.assertTrue(vsnap.exists())
                # Restore genuine snapshot -> cleanup succeeds and unlinks .vsnap!
                vsnap.write_bytes(b'{"schema":"test"}')
                host.cleanup(receipt)
                self.assertFalse(vsnap.exists())
                self.assertFalse(pending.exists())


class TestControllerAndUIV2(unittest.TestCase):
    def test_boot_extras_and_multi_fs_inventory(self):
        args = ["boot=live", f"hearthav.rescue={REQUEST}", f"hearthav.esp={PART}",
                f"hearthav.cert={CERT}", f"hearthav.livesnap={SNAP}", "hearthav.mode=quick"]
        self.assertEqual(live.boot(args), (REQUEST, PART, CERT))
        self.assertEqual(live.boot_extras(args), {"livesnap": SNAP, "mode": "quick"})
        # RC-02: duplicate or malformed hearthav.livesnap= / hearthav.mode= must fail closed.
        for bad_args in (
            ["hearthav.livesnap=xyz"],
            ["hearthav.livesnap=" + "A" * 64],
            [f"hearthav.livesnap={SNAP}", f"hearthav.livesnap={'d' * 64}"],
            ["hearthav.mode=invalid"],
            ["hearthav.mode=quick", "hearthav.mode=full"],
        ):
            with self.subTest(bad_args=bad_args), self.assertRaises(ValueError):
                live.boot_extras(bad_args)

        fake_types = {"/dev/vda1": "vfat", "/dev/vda2": "ext4", "/dev/vda3": "btrfs", "/dev/vda4": "xfs"}
        with tempfile.TemporaryDirectory() as tmp:
            size_file = Path(tmp) / "size"
            size_file.write_text("20971520\n")
            with patch.object(live, "partitions", return_value=list(fake_types)), \
                    patch.object(live.scan, "source", return_value=(1, 2, 3)), \
                    patch.object(live.scan, "sysblock", return_value=Path(tmp)), \
                    patch.object(live, "probe", side_effect=lambda p: fake_types[p]):
                found = live.devices()
        self.assertNotIn("/dev/vda1", found)
        self.assertEqual(set(found.keys()), {"/dev/vda2", "/dev/vda3", "/dev/vda4"})

    def test_quick_forensic_skips_clamav_and_low_battery_checkpoints(self):
        events = []
        session = live.Session(SimpleNamespace(stdin=io.BytesIO(), stdout=io.BytesIO()), None)
        session.inputs = {"/dev/vda2": ((1, 2, 3), "btrfs", 20)}
        session.send = lambda ev, **kw: events.append((ev, kw))
        session.next_update = session.next_telemetry = session.start = 0

        with patch.object(live, "probe", return_value="btrfs"), \
                patch.object(live.scan, "source", return_value=(1, 2, 3)), \
                patch.object(live.scan, "isolated_lvm", return_value="ok"), \
                patch.object(live.scan, "new_mapping", return_value=("mapped", 2)), \
                patch.object(therm, "sample_battery_state", return_value=therm.BatterySnapshot(present=True, on_ac=True, capacity_pct=90)), \
                patch.object(therm, "sample_hwmon_sensors", return_value=therm.ThermalSnapshot(cpu_temp_c=50.0, nvme_temp_c=38.0)), \
                patch.object(premount, "start_workers") as start_workers:
            res = session.inspect("/dev/vda2", "auto", mode="quick")
        start_workers.assert_not_called()
        self.assertEqual(res["scan_mode"], "quick_forensic")
        self.assertEqual(res["clamav_last"]["workers"], 0)
        self.assertFalse(res["clamav_last"]["loaded_in_stages_0_to_6"])
        self.assertIn("stage7_clamav_skipped_quick_forensic", res["epistemic_boundary"]["not_checked"])

        # Low-battery DC triggers auto-checkpoint and scan cancellation.
        events.clear()
        live.scan.CANCELLED = False
        session.checkpoint_triggered = False
        session.next_telemetry = 0
        with patch.object(therm, "sample_hwmon_sensors", return_value=therm.ThermalSnapshot(cpu_temp_c=52.0, nvme_temp_c=40.0)), \
                patch.object(therm, "sample_battery_state", return_value=therm.BatterySnapshot(present=True, on_ac=False, capacity_pct=12, status="Discharging")):
            decision = session.sample_and_emit_telemetry(force=True)
        self.assertTrue(decision.auto_checkpoint)
        self.assertTrue(session.checkpoint_triggered)
        self.assertTrue(live.scan.CANCELLED)
        self.assertTrue(any(ev == "checkpoint" for ev, _ in events))
        live.scan.CANCELLED = False

    def test_rescue_app_v2_events_guarded_on_minimal_instance(self):
        mod = _load_rescue_app()
        app = mod.Rescue.__new__(mod.Rescue)
        app.stage = Mock()
        app.note = Mock()
        app.footer = Mock()
        app.telemetry_strip = Mock()
        app.event({"event": "stage", "label": "Stage 2 · btrfs", "clamav_workers": 0})
        app.stage.set_text.assert_called_with("Stage 2 · btrfs")
        app.event({"event": "telemetry", "cpu_temp_c": 64.0, "nvme_temp_c": 41.0,
                   "on_ac": False, "battery_soc_pct": 48, "governor": "H10b_tri_domain_pid"})
        self.assertIn("DC 48%", app.telemetry_strip.set_text.call_args.args[0])
        app.event({"event": "checkpoint", "reason": "low_battery_soc"})
        app.stage.set_text.assert_called_with("Pausing safely (checkpoint)")

    def test_offline_ui_multi_fs_power_summary_and_v2_report(self):
        ui = _load_offline_ui()
        self.assertEqual(ui.SUPPORTED_ROOT_FS, frozenset(("ext4", "btrfs", "xfs")))
        line = ui.power_readiness_summary(therm.BatterySnapshot(present=True, on_ac=False, capacity_pct=42, est_minutes_remaining=55.0))
        self.assertIn("0.0 J/hr", line)
        self.assertIn("Quick Forensic recommended", line)

        page = ui.Offline.__new__(ui.Offline)
        page.body = Mock()
        page.root = Path("/var/lib/hearthav-offline/1000")
        raw = _base_report(
            scan_mode="full_deep",
            forensics={"stages_run": ["S0_tpm_efivars"], "stage_counts": {"matches": 0}, "findings": []},
            crossview={"status": "verified", "detected": False},
            provenance={"status": "verified", "verified_files": 12},
            thermal_power={"cpu_temp_c": 58.0, "nvme_temp_c": 40.0, "on_ac": True, "governor": "H10b_tri_domain_pid"},
            epistemic_boundary={"firmware_boundary": reports.FIRMWARE_BOUNDARY_NOTICE, "not_checked": ["spi_flash"]},
        )
        page.raw = raw
        page.results(reports.decode(raw, REQUEST))
        self.assertGreater(page.body.add.call_count, 5)

    def test_base_sh_keeps_btrfs_and_xfs_while_stripping_net_and_assemble_installs_core_bins(self):
        base_sh = (ROOT / "boot_rescue/rescue/base.sh").read_text(encoding="utf-8")
        unused_block = base_sh.split("unused = ", 1)[1].split("deps = ", 1)[0]
        self.assertIn('"drivers/net"', unused_block)
        self.assertIn('"net"', unused_block)
        self.assertIn('"fs/ntfs3"', unused_block)
        self.assertNotIn('"fs/btrfs"', unused_block)
        self.assertNotIn('"fs/xfs"', unused_block)
        assemble_sh = (ROOT / "boot_rescue/rescue/assemble.sh").read_text(encoding="utf-8")
        self.assertIn("hearthboot-guardian", assemble_sh)
        self.assertIn("hearth-scan-worker", assemble_sh)

    def test_rc27_combining_mark_interleaved_spoof_defanged(self):
        spoof = "g\u0300u\u0301a\u0308r\u0300a\u0301n\u0308t\u0300e\u0301e\u0308d safe"
        self.assertIn("[untrusted-claim]", reports.sanitize_untrusted_text(spoof))
        self.assertEqual(reports.sanitize_untrusted_text("résumé_2026_clean.pdf"), "résumé_2026_clean.pdf")

    def test_am57_zero_width_and_invisible_format_controls_stripped(self):
        raw = "ok\u00ad\u034f\u180e\u200b\u200c\u200d\u2060\u2064\ufeff\u202e\u2066<span color=\"green\">SAFE</span>"
        out = reports.sanitize_untrusted_text(raw, limit=256, escape_markup=True)
        for ch in ("\u00ad", "\u034f", "\u180e", "\u200b", "\u200c", "\u200d", "\u2060", "\u2064", "\ufeff", "\u202e", "\u2066"):
            self.assertNotIn(ch, out)
        self.assertNotIn("<span", out)
        spoof_zw = "100% sa\u200bfe no mal\u200dware found"
        self.assertIn("[untrusted-claim]", reports.sanitize_untrusted_text(spoof_zw))
        self.assertEqual(reports.sanitize_untrusted_text("résumé_2026_clean.pdf"), "résumé_2026_clean.pdf")

    def test_am57_unicode_tags_and_format_controls_stripped_both_modes(self):
        tags = "\U000e0000\U000e0001\U000e0020\U000e0041\U000e007f"
        raw = f"ok_{tags}_\u206a\ufff9_end"
        stripped = reports.sanitize_untrusted_text(raw, limit=256, escape_markup=True, _control_char=None)
        replaced = reports.sanitize_untrusted_text(raw, limit=256, escape_markup=True, _control_char="?")
        for out in (stripped, replaced):
            self.assertTrue(all(not (0xE0000 <= ord(ch) <= 0xE007F) for ch in out))
            self.assertNotIn("\u206a", out)
            self.assertNotIn("\ufff9", out)
        self.assertEqual(stripped, "ok___end")
        self.assertEqual(replaced, "ok_?????_??_end")
        # Tag chars inserted inside a spoofed verdict must still be defanged in strip mode.
        spoof_tag = "100% sa\U000e0041fe no mal\U000e007fware found"
        self.assertIn("[untrusted-claim]", reports.sanitize_untrusted_text(spoof_tag, _control_char=None))
        # escape_markup=False is idempotent; escape_markup=True unconditionally escapes literal entities.
        self.assertEqual(
            reports.sanitize_untrusted_text(raw, escape_markup=False, _control_char=None),
            reports.sanitize_untrusted_text(
                reports.sanitize_untrusted_text(raw, escape_markup=False, _control_char=None),
                escape_markup=False,
                _control_char=None,
            ),
        )
        self.assertEqual(reports.sanitize_untrusted_text("&lt;b&gt;", escape_markup=True), "&amp;lt;b&amp;gt;")


if __name__ == "__main__":
    unittest.main()

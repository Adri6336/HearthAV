# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the source installer's boot edit with a private filesystem and fake boot tools."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401,E402

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = _paths.read_installer_lib("lib_boot.sh", ROOT.parent)
HELPER = SCRIPT.split("_change_bpf_lsm_boot() {", 1)[1].split("<<'PYEOF'\n", 1)[1].split("\nPYEOF", 1)[0]
FAKE = r"""
import json, pathlib, sys
root = pathlib.Path(__file__).parent.parent
args = sys.argv[1:]
with (root / "calls").open("a") as log:
    print(pathlib.Path(__file__).name, *args, file=log)
if pathlib.Path(__file__).name == "kernelstub":
    config = root / "etc/kernelstub/configuration"
    data = json.loads(config.read_text())
    opts = data["user"]["kernel_options"]
    if args[0] == "-d":
        opts.remove(args[1])
    elif args[1].endswith(",bpf") and (root / "fail").exists():
        sys.exit(1)
    else:
        opts.append(args[1])
    config.write_text(json.dumps(data))
elif (root / "fail").exists():
    sys.exit(1)
"""


class BootRollback(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        tools = self.root / "bin"
        tools.mkdir()
        for tool in ("update-grub", "reinstall-kernels", "kernelstub"):
            program = tools / tool
            program.write_text(f"#!{sys.executable} -I\n" + FAKE)
            program.chmod(0o700)
        self.helper = HELPER.replace('"/etc/', f'"{self.root}/etc/').replace(
            '"/usr/sbin:/usr/bin:/sbin:/bin"', repr(str(tools)))
        self.assertNotIn('"/etc/', self.helper)
        self.assertIn(repr(str(tools)), self.helper)
        self.calls = self.root / "calls"
        self.fail_flag = self.root / "fail"

    def invoke(self, loader, action="enable", *, fails=False):
        # Run just the embedded Python in isolated mode. Never invoke sudo or the wrapper.
        result = subprocess.run([sys.executable, "-IB", "-", str(ROOT), loader, "yama,bpf", "test", "", action],
                                input=self.helper, cwd=self.root, text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode != 0, fails, result.stderr)
        return result.stdout

    def configure(self, loader):
        path, marker, contents = {
            "grub": ("default/grub", "grub.hearthav.state", 'GRUB_CMDLINE_LINUX="quiet  lsm=apparmor" # saved\n'),
            "systemd-boot": ("kernel/cmdline", "hearthav-lsm.state", "quiet  lsm=apparmor\n"),
            "kernelstub": ("kernelstub/configuration", "hearthav-lsm.prev",
                           json.dumps({"user": {"kernel_options": ["quiet", "lsm=apparmor"]}})),
        }[loader]
        config = self.root / "etc" / path
        config.parent.mkdir(parents=True)
        config.write_text(contents)
        config.chmod(0o600)
        return config, config.with_name(marker), contents

    def test_failed_regeneration_restores_exact_file_and_rebuilds_original(self):
        self.fail_flag.touch()
        for loader in ("grub", "systemd-boot"):
            with self.subTest(loader=loader):
                config, _, contents = self.configure(loader)
                inode = config.stat().st_ino
                self.invoke(loader, fails=True)
                self.assertEqual(config.read_text(), contents)
                self.assertEqual(config.stat().st_ino, inode)
                self.assertEqual(list(config.parent.iterdir()), [config])
                self.assertEqual(len(self.calls.read_text().splitlines()), 2)
                self.calls.unlink()

    def test_existing_record_is_never_replaced_and_no_boot_command_runs(self):
        for loader in ("grub", "systemd-boot", "kernelstub"):
            with self.subTest(loader=loader):
                config, marker, contents = self.configure(loader)
                marker.write_text("saved undo state")
                self.invoke(loader, fails=True)
                self.assertEqual(config.read_text(), contents)
                self.assertEqual(marker.read_text(), "saved undo state")
                self.assertFalse(self.calls.exists())

    def test_kernelstub_restores_existing_option_when_add_fails(self):
        config, _, contents = self.configure("kernelstub")
        self.fail_flag.touch()
        self.invoke("kernelstub", fails=True)
        self.assertEqual(config.read_text(), contents)
        self.assertEqual(list(config.parent.iterdir()), [config])
        self.assertEqual(self.calls.read_text().splitlines(), [
            "kernelstub -d lsm=apparmor", "kernelstub -a lsm=apparmor,bpf", "kernelstub -a lsm=apparmor"])

    def test_unrelated_grub_backup_untouched_and_new_marker_removed(self):
        config, marker, contents = self.configure("grub")
        backup = config.with_name("grub.hearthav.bak")
        backup.write_text("older backup")
        self.invoke("grub", fails=True)
        self.assertEqual(backup.read_text(), "older backup")
        self.assertEqual(config.read_text(), contents)
        self.assertFalse(marker.exists())
        self.assertFalse(self.calls.exists())

    def test_preexisting_bpf_does_not_claim_ownership_or_modify_files(self):
        for loader in ("grub", "systemd-boot", "kernelstub"):
            with self.subTest(loader=loader):
                config, marker, contents = self.configure(loader)
                contents = contents.replace("lsm=apparmor", "lsm=apparmor,bpf")
                config.write_text(contents)
                self.assertIn("ALREADY", self.invoke(loader))
                self.assertFalse(marker.exists())
                self.invoke(loader, "revert")
                self.assertEqual(config.read_text(), contents)
                self.assertFalse(self.calls.exists())

    def test_success_preserves_undo_record_on_repeat_and_reverts(self):
        for loader in ("grub", "systemd-boot", "kernelstub"):
            with self.subTest(loader=loader):
                config, marker, _ = self.configure(loader)
                self.assertIn("UPDATED", self.invoke(loader))
                self.assertIn("lsm=apparmor,bpf", config.read_text())
                self.assertEqual(config.stat().st_mode & 0o777, 0o600)
                original = marker.read_bytes()
                self.assertIn("ALREADY", self.invoke(loader))
                self.assertEqual(marker.read_bytes(), original)
                self.invoke(loader, "revert")
                self.assertIn("lsm=apparmor", config.read_text())
                self.assertNotIn("bpf", config.read_text())
                self.assertEqual(list(config.parent.iterdir()), [config])

    def test_grub_idempotent_reenable_with_matching_marker_and_backup_succeeds(self):
        config, marker, contents = self.configure("grub")
        # First enable creates marker and grub.hearthav.bak.
        self.assertIn("UPDATED", self.invoke("grub"))
        backup = config.with_name("grub.hearthav.bak")
        self.assertTrue(backup.exists())
        orig_bak = backup.read_text()
        self.assertEqual(orig_bak, contents)
        # Simulate user/package restoring /etc/default/grub while marker + backup remain.
        config.write_text(contents)
        self.calls.unlink()
        self.assertIn("UPDATED", self.invoke("grub"))
        self.assertIn("lsm=apparmor,bpf", config.read_text())
        self.assertEqual(backup.read_text(), orig_bak)
        self.assertFalse(config.with_name("grub.hearthav.restore").exists())

    def test_systemd_boot_uses_boot_vmlinuz_and_fails_cleanly_without_tools(self):
        config, marker, contents = self.configure("systemd-boot")
        # Remove reinstall-kernels and replace with kernel-install + /boot/vmlinuz-test.
        tools = self.root / "bin"
        (tools / "reinstall-kernels").unlink()
        ki = tools / "kernel-install"
        ki.write_text(f"#!{sys.executable} -I\n" + FAKE)
        ki.chmod(0o700)
        boot_dir = self.root / "boot"
        boot_dir.mkdir()
        vmlinuz = boot_dir / "vmlinuz-test"
        vmlinuz.write_bytes(b"kernel-image")
        helper = self.helper.replace('Path("/boot")', f'Path("{boot_dir}")')
        res = subprocess.run(
            [sys.executable, "-IB", "-", str(ROOT), "systemd-boot", "yama,bpf", "test", "", "enable"],
            input=helper, cwd=self.root, text=True, capture_output=True, timeout=10,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("UPDATED", res.stdout)
        self.assertEqual(self.calls.read_text().splitlines(), [f"kernel-install add test {vmlinuz}"])

        # With no reinstall-kernels, no kernel-install, and no dracut, fail and roll back cleanly.
        ki.unlink()
        config.write_text(contents)
        marker.unlink()
        self.calls.unlink()
        res_fail = subprocess.run(
            [sys.executable, "-IB", "-", str(ROOT), "systemd-boot", "yama,bpf", "test", "", "enable"],
            input=helper, cwd=self.root, text=True, capture_output=True, timeout=10,
        )
        self.assertNotEqual(res_fail.returncode, 0)
        self.assertIn("No systemd-boot kernel regeneration tool", res_fail.stderr)
        self.assertEqual(config.read_text(), contents)
        self.assertFalse(marker.exists())

    def test_kernelstub_esp_check_handles_multiline_options_and_last_lsm(self):
        esp = self.root / "boot/efi"
        entries = esp / "loader/entries"
        entries.mkdir(parents=True)
        entry = entries / "Pop_OS-current.conf"
        config, _, _ = self.configure("kernelstub")
        config.write_text(json.dumps({
            "user": {
                "setup_loader": True,
                "esp_path": str(esp),
                "kernel_options": ["quiet", "lsm=apparmor,bpf"],
            }
        }))
        # Multi-line options (valid BLS) with tab and lsm=apparmor,bpf on second line -> ALREADY.
        entry.write_text("title Pop!_OS\noptions quiet splash\noptions\tlsm=apparmor,bpf\n")
        self.assertIn("ALREADY", self.invoke("kernelstub"))
        self.assertFalse(self.calls.exists())

        # Duplicate lsm= where LAST lsm= omits bpf -> must trigger kernelstub sync (and fail if entry stays stale).
        entry.write_text("title Pop!_OS\noptions lsm=apparmor,bpf\noptions lsm=apparmor\n")
        self.invoke("kernelstub", fails=True)
        self.assertEqual(self.calls.read_text().splitlines(), ["kernelstub"])

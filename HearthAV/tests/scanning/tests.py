#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Local regression tests. No changes to real desktop files or services."""
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import scanner as s
import behavior as b
import events
import monitor as m


class Case(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        self.state = self.root / "state"
        for module in (s, m, events):
            p = patch.object(module, "STATE", self.state)
            p.start()
            self.addCleanup(p.stop)
        self.log = events.Log()
        self.addCleanup(self.log.close)
        self.test = self.root / "downloads"
        self.test.mkdir()

    def test_rules(self):
        self.assertTrue(s.rules(Path("fake.jpg"), b"\x7fELFsample", 0))
        self.assertTrue(s.rules(Path("fake.pdf.desktop"), b"", 0))
        self.assertTrue(s.rules(Path("a.py"), b"b64decode(x)\neval(y)", 0))
        self.assertTrue(s.rules(Path("b.py"), b".encrypt( os.walk( os.remove(", 0))
        self.assertTrue(s.rules(Path("c.py"), b"key4.db\nrequests.post", 0))
        self.assertFalse(s.rules(Path("photo.png"), b"image", 0))
        self.assertFalse(s.rules(Path("tool.py"), b"print('hello')", 0))
        self.assertFalse(s.rules(Path("readme.txt"), b"b64decode exec", 0))

    def test_documentation(self):
        self.assertFalse(s.rules(Path("package_index.py"),
                         b"https://example.invalid\n>>> test_authorized_keys\n>>> check\n", 0))
        self.assertFalse(s.rules(Path("build_ext.py"),
                         b"# LD_PRELOADs\n# https://example.invalid\n", 0))
        self.assertTrue(s.rules(Path("script.py"),
                        b"LD_PRELOAD\nhttps://example.invalid", 0))
        self.assertTrue(s.rules(Path("test.sh"),
                        b"chmod \n.bashrc\nhttps://example.invalid", 0))

    def test_process_rules(self):
        self.assertTrue(b.process_rules("/tmp/demo", [], []))
        self.assertTrue(b.process_rules("/usr/bin/python3", [b"python3", b"-c", b"# b64decode eval"], []))
        self.assertFalse(b.process_rules("/usr/bin/python3", [b"python3", b"demo.py"], []))
        self.assertFalse(b.process_rules("/usr/bin/ls", [], []))

    def test_burst(self):
        alerts = []
        rate = b.Changes(lambda *a: alerts.append(a))
        for _ in range(50):
            rate.record(Path("same.pdf"), 0)
        self.assertFalse(alerts)
        for i in range(40):
            rate.record(Path(str(i)+".pdf"), 30)
        self.assertEqual(len(alerts), 1)

    def test_no_links_or_fifo(self):
        (self.test / "plain").write_text("data")
        (self.test / "link").symlink_to(self.test / "plain")
        (self.test / "dir").symlink_to(self.test)
        os.mkfifo(self.test / "pipe")
        seen = list(s.walk(self.test, self.fail))
        self.assertEqual([p.name for p, st in seen], ["plain"])
        for item in ("link", "pipe", "dir/plain"):
            with self.assertRaises((ValueError, OSError)):
                with s.regular(self.test / item):
                    self.fail("followed non-regular path")

    def test_changed_during_scan(self):
        path = self.test / "demo"
        path.write_bytes(b"one")
        class Change:
            def scan(self, fd):
                path.write_bytes(b"two")
        out, sha, tag = s.inspect_file(path, Change())
        self.assertIsNone(tag)
        self.assertEqual(out[0][0], "error")

    def test_large(self):
        path = self.test / "big"
        with path.open("wb") as f:
            f.truncate(s.LIMIT + 1)
        self.assertEqual(s.inspect_file(path, None)[0][0][0], "limit")

    def test_startup(self):
        path = self.root / "entry"
        check = b.Startup(self.log.emit, lambda *a: None, [path])
        check.check()
        path.write_text("ordinary")
        check.check()
        path.write_text("changed")
        check.check()
        path.unlink()
        check.check()
        self.assertEqual([a[1] for a in self.log.recent()], ["change"]*3)

    def test_logging(self):
        for i in range(2):
            self.log.emit("review", "/tmp/\n\033[2J\udcff", "test")
        rows = self.log.recent()
        self.assertEqual(len(rows), 1)
        self.assertNotIn("\033", rows[0][2])
        self.assertNotIn("\n", rows[0][2])
        self.assertEqual(self.state.stat().st_mode & 0o777, 0o700)

    def test_quarantine(self):
        import vault, hashlib
        with patch.object(vault, "HOME", self.root), patch.object(vault, "STATE", self.state), \
                patch.object(vault, "VAULT", self.state / "quarantine"):
            path = self.test / "ordinary"
            path.write_bytes(b"abc")
            path.chmod(0o750)
            with self.assertRaises(ValueError):
                vault.isolate(path, "0"*64)
            key = vault.isolate(path, hashlib.sha256(b"abc").hexdigest())
            self.assertFalse(path.exists())
            self.assertEqual(list(vault.items())[0][0], key)
            self.assertEqual((vault.VAULT/key/"payload").stat().st_mode & 0o777, 0o400)
            path.write_bytes(b"abc2")
            with self.assertRaises(FileExistsError):
                vault.restore(key)
            self.assertEqual(path.read_bytes(), b"abc2")
            path.unlink()
            vault.restore(key)
            self.assertEqual(path.read_bytes(), b"abc")
            self.assertEqual(path.stat().st_mode & 0o777, 0o750)
            self.assertFalse(list(vault.items()))

    def test_live_priority(self):
        q = m.Queue()
        q.submit("large", size=1024**2)
        q.submit("first")
        q.submit("second")
        q.submit("second", True)
        self.assertEqual(q.next(), "second")
        self.assertEqual(q.next(), "first")
        self.assertEqual(q.next(), "large")

    def test_worker_recovery(self):
        q = m.Queue()
        calls = []
        starts = []
        class Fake:
            info, db = {}, ("test",)
            def __init__(self, *, startup_check, live=False):
                startup_check()
                starts.append(1)
            def cancel(self):
                pass
            def __enter__(self):
                return self
            def __exit__(self, *args):
                pass
            def scan(self, fd):
                calls.append(1)
                if len(calls) == 1:
                    raise RuntimeError("test worker timeout")
                q.finish()
        for item in ("first", "second"):
            path = self.test / item
            path.write_text("sample")
            q.submit(path)
        with patch.object(m, "Engine", Fake), patch.object(m, "use_fast_background", return_value=False):
            worker = m.Scans(q, self.log.emit)
            worker.start()
            worker.join(4)
            self.assertFalse(worker.is_alive())
            self.assertFalse(worker.fatal, worker.fatal)
            self.assertEqual(len(starts), 2)
            self.assertEqual(len(calls), 2)
            self.assertEqual(worker.counts["error"], 1)
            self.assertEqual(worker.counts["checked"], 1)
            self.assertEqual(worker.generation, 1)

    def test_real_monitor(self):
        existing = self.test / "ordinary"
        existing.write_text("clean")
        service = m.Monitor(self.log, [self.test], [], [], False)
        errors = []
        def run():
            try:
                service.run()
            except Exception as exc:
                errors.append(exc)
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        def wait_until(ok, timeout=40):
            end = time.monotonic()+timeout
            while not ok():
                if errors:
                    raise errors[0]
                if time.monotonic() >= end:
                    self.fail(f"timeout, {service.worker.counts}")
                time.sleep(.1)
        try:
            wait_until(lambda: service.last_full)
            self.assertEqual(service.worker.counts["checked"], 1)
            (self.test / "plain.txt").write_text("harmless")
            (self.test / "fake.jpg").write_bytes(b"\x7fELFsample")
            folder = self.root / "incoming"
            folder.mkdir()
            (folder / "eicar").write_bytes(
                b"X5O!P%@AP[4"+bytes([92])+b"PZX54(P^)7CC)7}$"+b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
            folder.rename(self.test / "moved in")
            wait_until(lambda: {row[1] for row in self.log.recent()} >= {"match", "review"})
            self.assertTrue((self.test / "moved in/eicar").exists())
            self.assertFalse(service.worker.counts["error"])
            self.assertGreaterEqual(len(service.watches.paths), 2)
        finally:
            service.stop = True
            thread.join(10)
            self.assertFalse(thread.is_alive())
        self.assertFalse(errors)


if __name__ == "__main__":
    unittest.main(verbosity=2)

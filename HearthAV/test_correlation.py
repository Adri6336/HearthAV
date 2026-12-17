#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""In-memory v1 replays. No host telemetry, credentials or process control."""
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import correlation as c


def event(kind, ts, category="other", pid=20, start=None, parent=(1, 1),
          comm="tool", dev=1, ino=2, external=True):
    record = {"v": 1, "kind": kind, "ts": ts, "uid": 1000, "pid": pid,
              "start": pid if start is None else start, "ppid": parent[0], "pstart": parent[1],
              "cgroup": 654321, "comm": comm, "dev": dev, "ino": ino, "class": category}
    if kind in ("connect", "sendmsg"):
        record["external"] = external
    return record


def replay(*records):
    engine = c.Correlator(1000)
    return [alert for record in records for alert in engine.feed(record)]


PACKAGE = event("exec", 100, comm="pip3.12")
SECRET = event("open", 101, "credential")
NETWORK = event("connect", 102, "tcp")


class Correlation(unittest.TestCase):
    @unittest.skipUnless(platform.machine() == "x86_64" and shutil.which("cc")
                         and (ROOT / "sensor").is_dir(), "requires native sensor sources and compiler")
    def test_native_wire_contract(self):
        with tempfile.TemporaryDirectory() as folder:
            binary = Path(folder) / "test-sensor"
            subprocess.run(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                            ROOT / "sensor/test_sensor.c", "-o", binary], check=True)
            lines = subprocess.check_output([binary]).splitlines()
        engine = c.Correlator(1000)
        kinds = set()
        for line in lines:
            record = json.loads(line)
            engine.feed(record)
            kinds.add(record["kind"])
        self.assertEqual(kinds, c._KINDS)

    def test_package_tree_across_siblings_after_reader_exit(self):
        records = [
            PACKAGE,
            event("fork", 101, pid=21, parent=(20, 20)),
            event("fork", 102, pid=22, parent=(20, 20)),
            event("exit", 103),
            event("exec", 104, pid=21, comm="private_name"),
            event("open", 105, "credential", pid=21, dev=123456, ino=789012),
            event("exit", 106, pid=21),
            event("fork", 107, pid=23, parent=(22, 22)),
            event("sendmsg", 108, "dns", pid=23),
            event("connect", 109, "tcp", pid=22),
        ]
        alerts = replay(*records)
        self.assertEqual(alerts, [dict(uid=1000, rule="credential_egress", pid=23, start=23, ts=108,
                                       summary=c.SUMMARIES["credential_egress"])])
        for text in ("private_name", "pip3.12", "123456", "789012", "654321"):
            self.assertNotIn(text, json.dumps(alerts))
        self.assertEqual(replay(*json.loads(json.dumps(records))), alerts)

    def test_network_requires_prior_risk_read_and_external_peer(self):
        for name in ("firefox", "ssh", "node", "python", "tool"):
            self.assertFalse(replay(event("exec", 100, comm=name), SECRET, NETWORK))
        self.assertFalse(replay(PACKAGE, NETWORK, event("open", 103, "credential")))
        self.assertFalse(replay(SECRET, event("exec", 102, comm="npm"), event("connect", 103, "udp")))
        self.assertFalse(replay(PACKAGE, SECRET, event("connect", 102, "tcp", external=False)))
        self.assertFalse(replay(PACKAGE, SECRET, event("connect", 100, "tcp")))
        self.assertFalse(replay(PACKAGE, event("write", 101, "credential"), NETWORK))
        for name in ("pip", "npm", "yarn", "cargo", "uv"):
            self.assertTrue(replay(event("exec", 100, comm=name), SECRET, NETWORK))

    def test_window_cooldown_and_rearming(self):
        at = SECRET["ts"] + c.CREDENTIAL_WINDOW
        self.assertFalse(replay(PACKAGE, SECRET, event("sendmsg", at + 1, "udp")))
        alerts = replay(PACKAGE, SECRET, event("sendmsg", at, "udp"),
                        event("open", at + 1, "credential"), event("connect", at + 2, "tcp"),
                        event("open", at + c.COOLDOWN - 1, "credential"),
                        event("connect", at + c.COOLDOWN, "tcp"))
        self.assertEqual([alert["ts"] for alert in alerts], [at, at + c.COOLDOWN])

    def test_identity_boundaries_and_reuse(self):
        self.assertFalse(replay(PACKAGE, SECRET, event("connect", 102, "tcp", pid=21)))
        self.assertFalse(replay(PACKAGE, SECRET, event("connect", 102, "tcp", start=21)))
        self.assertFalse(replay(PACKAGE, SECRET, event("connect", 102, "tcp", pid=21, parent=(20, 19))))
        self.assertTrue(replay(PACKAGE, SECRET, event("connect", 102, "tcp", pid=21, parent=(20, 20))))
        self.assertFalse(replay(PACKAGE, SECRET, event("exit", 102), event("connect", 103, "tcp")))
        self.assertTrue(replay(PACKAGE, SECRET, event("exit", 102, start=19), event("connect", 103, "tcp")))
        # A shell's other children do not inherit a sibling's new risk.
        self.assertFalse(replay(event("exec", 99, comm="sh", pid=1), PACKAGE, SECRET,
                                event("sendmsg", 103, "dns", pid=22)))

    def test_origin_survives_move_copy_and_exec(self):
        for tool in ("firefox", "curl", "wget", "thunderbird"):
            written = event("write", 90, comm=tool, pid=15, ino=101)
            for copier in ("cp", "tar", "unzip"):
                chain = [written, event("open", 91, comm=copier, pid=16, ino=101),
                         event("write", 92, comm=copier, pid=16, ino=102)]
                self.assertTrue(replay(*chain, event("exec", 100, ino=102), SECRET, NETWORK))
                self.assertTrue(replay(*chain, event("open", 100, ino=102, comm="python3"), SECRET, NETWORK))
                self.assertFalse(replay(*chain, event("exec", 100, ino=102, dev=2), SECRET, NETWORK))
                self.assertFalse(replay(*chain, event("open", 100, ino=102, comm="cat"), SECRET, NETWORK))
            self.assertTrue(replay(written, event("exec", 100, ino=101), SECRET, NETWORK))

    def test_origin_and_copy_expiration(self):
        origin = event("write", 100, "download", pid=15, ino=11)
        at = 101 + c.ORIGIN_WINDOW
        self.assertFalse(replay(origin, event("exec", at, ino=11),
                                event("open", at + 1, "credential"), event("sendmsg", at + 2, "dns")))
        at = 102 + c.COPY_WINDOW
        self.assertFalse(replay(origin, event("open", 101, pid=16, comm="cp", ino=11),
                                event("write", at, comm="cp", pid=16, ino=12), event("exec", at+1, ino=12),
                                event("open", at + 2, "credential"), event("connect", at + 3, "udp")))

    def test_documents_distinct_and_recent(self):
        repeated = [event("write", i, "document") for i in range(100, 140)]
        self.assertFalse(replay(*repeated))
        writes = [event("write", 200 + i, "document", ino=i) for i in range(1, 5)]
        self.assertFalse(replay(*writes, event("open", 205, "document", ino=5)))
        self.assertFalse(replay(*writes, event("write", 205, "document", ino=0)))
        self.assertFalse(replay(*writes, event("write", 205 + c.DOCUMENT_WINDOW, "document", ino=5)))
        last = event("write", 201 + c.DOCUMENT_WINDOW, "document", dev=2, ino=1)
        self.assertEqual(replay(*writes, last)[0]["rule"], "document_burst")
        split = [event("write", 200 + i, "document", ino=i, pid=20+i, parent=(20, 20))
                 for i in range(1, 6)]
        self.assertFalse(replay(event("exec", 100, comm="sh"), *split))
        self.assertEqual(replay(PACKAGE, *split)[0]["rule"], "document_burst")

    def test_memory_and_persistence_need_corroboration(self):
        startup = event("write", 103, "persistence")
        self.assertFalse(replay(PACKAGE, event("rwx", 101), startup))
        self.assertEqual(replay(PACKAGE, SECRET, startup)[0]["rule"], "persistence_write")
        alerts = replay(event("exec", 100, "download"), event("rwx", 101), startup)
        self.assertEqual([a["rule"] for a in alerts], ["memory_execution", "persistence_write"])
        self.assertFalse(replay(event("memfd", 100), event("execveat", 101+c.MEMORY_WINDOW)))
        self.assertFalse(replay(event("memfd", 100), event("execveat", 101, pid=21)))
        alerts = replay(event("memfd", 100), event("fork", 101, pid=21, parent=(20, 20)),
                        event("execveat", 102, pid=21))
        self.assertEqual(alerts[0]["rule"], "memory_execution")
        self.assertFalse(replay(*(event(kind, i) for i, kind in enumerate(
            ("ptrace", "process_vm_writev", "userns", "module", "io_uring", "anon_exec", "mprotect"), 100))))

    def test_loss_forgets_sequences_and_inodes(self):
        loss = dict(v=1, kind="loss", ts=102, uid=1000, count=18)
        alerts = replay(event("write", 99, "download", pid=19), PACKAGE, SECRET, loss,
                        event("connect", 103, "tcp"), event("exec", 104),
                        event("open", 105, "credential"), event("connect", 106, "tcp"))
        self.assertEqual([a["rule"] for a in alerts], ["telemetry_loss"])
        self.assertEqual((alerts[0]["pid"], alerts[0]["start"]), (0, 0))
        self.assertIn("18", alerts[0]["summary"])

    def test_expiry_and_eviction(self):
        engine = c.Correlator(1000)
        with patch.object(c, "PROCESS_LIMIT", 3), patch.object(c, "ORIGIN_LIMIT", 2):
            for i in range(1, 201):
                engine.feed(event("write", i, "download", pid=i, ino=i))
            self.assertEqual(len(engine._processes), 3)
            self.assertEqual(len(engine._origins), 2)
            self.assertNotIn((1, 1), engine._origins)
            engine.feed(event("exec", 201 + c.PROCESS_IDLE))
            self.assertEqual(len(engine._processes), 1)
            self.assertFalse(engine._origins)
        self.assertFalse(replay(PACKAGE, event("open", 101 + c.PROCESS_IDLE, "credential"),
                                event("connect", 102 + c.PROCESS_IDLE, "tcp")))

    def test_invalid_records_rejected_before_state_changes(self):
        for uid in (0, 999, 60000, -1, True, 1000.0):
            with self.assertRaises(ValueError):
                c.Correlator(uid)
        bad = [[], None, {}, dict(v=1, kind="loss", ts=101, uid=1000, count=-1),
               dict(NETWORK, external=1), dict(SECRET, path="private"), dict(PACKAGE, kind=[])]
        for key, value in (("uid", 1001), ("v", True), ("pid", 0), ("ppid", -1), ("start", 0),
                           ("pstart", 1 << 64), ("ino", -1), ("dev", 1 << 32), ("ts", float("nan")),
                           ("comm", "x"*16), ("comm", "a\n"), ("kind", "unknown"), ("class", []),
                           ("class", "dns"), ("cgroup", {})):
            bad.append({**PACKAGE, key: value})
        engine = c.Correlator(1000)
        for record in bad:
            with self.subTest(record=record), self.assertRaises(ValueError):
                engine.feed(record)
        self.assertFalse(engine._processes)
        self.assertFalse(engine._origins)


if __name__ == "__main__":
    unittest.main()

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

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import correlation as c
import core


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
                         and (ROOT / "confinement/sensor").is_dir(), "requires native sensor sources and compiler")
    def test_native_wire_contract(self):
        with tempfile.TemporaryDirectory() as folder:
            binary = Path(folder) / "test-sensor"
            subprocess.run(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                            ROOT / "confinement/sensor/test_sensor.c", "-o", binary], check=True)
            lines = subprocess.check_output([binary]).splitlines()
            frames = subprocess.check_output([binary, "--binary"])
        records = [json.loads(line) for line in lines]
        decoded = [core.decode_frame(fields, 1000) for fields in core.FRAME.iter_unpack(frames)]
        self.assertEqual(decoded, records + [None])
        engine = c.Correlator(1000)
        kinds = set()
        for record in records:
            engine.feed(record)
            kinds.add(record["kind"])
        self.assertEqual(kinds, c._KINDS)
        self.assertIn("interpreter", {r.get("class") for r in records if r["kind"] == "exec"})
        self.assertEqual({r["kind"] for r in records if r.get("class") == "sensitive_persistence"},
                         {"write", "rename", "unlink", "truncate"})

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
        for name in ("firefox", "ssh", "tool", "python-helper", "node-dev", "bashrc"):
            self.assertFalse(replay(event("exec", 100, comm=name), SECRET, NETWORK))
        self.assertFalse(replay(PACKAGE, NETWORK, event("open", 103, "credential")))
        self.assertFalse(replay(SECRET, event("exec", 102, comm="npm"), event("connect", 103, "udp")))
        self.assertFalse(replay(PACKAGE, SECRET, event("connect", 102, "tcp", external=False)))
        self.assertFalse(replay(PACKAGE, SECRET, event("connect", 100, "tcp")))
        self.assertFalse(replay(PACKAGE, event("write", 101, "credential"), NETWORK))
        for name in ("pip", "npm", "yarn", "cargo", "uv"):
            self.assertTrue(replay(event("exec", 100, comm=name), SECRET, NETWORK))

    def test_local_resolver_is_not_external_egress(self):
        for kind in ("connect", "sendmsg"):
            for category in ("dns", "local_dns"):
                local = event(kind, 102, category, external=False)
                self.assertFalse(replay(SECRET, local))
                alerts = replay(PACKAGE, SECRET, local, local, event(kind, 103, "dns"))
                self.assertEqual([a["rule"] for a in alerts], ["credential_local_dns", "credential_egress"])
                self.assertIn("Forwarding is unknown", alerts[0]["summary"])
                self.assertNotIn("non-loopback", alerts[0]["summary"])
        with self.assertRaises(ValueError):
            replay(event("sendmsg", 102, "local_dns"))

    def test_interpreter_without_download_uses_image_or_initial_name(self):
        dns = event("connect", 102, "dns", external=False)
        remote = event("sendmsg", 103, "udp")
        # No script, command line or download evidence. The comm field
        # need not identify the image and may change after exec.
        image = event("exec", 100, "interpreter", comm="task")
        alerts = replay(image, SECRET, dns, remote)
        self.assertEqual([a["rule"] for a in alerts], ["credential_local_dns", "credential_egress"])
        self.assertFalse(replay(image, SECRET))
        self.assertFalse(replay(image, dns, remote))
        self.assertFalse(replay(image, SECRET, event("connect", 102, "tcp", start=21)))
        self.assertFalse(replay(image, SECRET, event("connect", 102 + c.CREDENTIAL_WINDOW, "tcp")))
        for name in ("python", "python3.13t", "node", "nodejs", "bash", "dash", "perl", "ruby3.1"):
            with self.subTest(name=name):
                self.assertTrue(replay(event("exec", 100, comm=name), SECRET, NETWORK))
                self.assertTrue(replay(event("open", 101, "credential", comm=name), dns))
        # A later task label alone cannot turn a known application into
        # an interpreter.
        self.assertFalse(replay(event("exec", 100, comm="editor"),
                                event("open", 101, "credential", comm="node"), NETWORK))

    def test_shell_does_not_mark_unrelated_commands(self):
        shell = event("exec", 100, "interpreter", comm="bash")
        fork = event("fork", 101, pid=21, parent=(20, 20))
        ssh = event("exec", 102, pid=21, comm="ssh", parent=(20, 20))
        read = event("open", 103, "credential", pid=21, comm="ssh")
        send = event("connect", 104, "tcp", pid=21, comm="ssh")
        self.assertFalse(replay(shell, fork, ssh, read, send))
        self.assertFalse(replay(shell, fork, ssh, event("open", 103, "credential"), send))
        self.assertFalse(replay(shell, event("exec", 101, comm="ssh"),
                                event("open", 102, "credential"), event("sendmsg", 103, "tcp")))
        self.assertFalse(replay(shell, event("rwx", 101), event("ptrace", 102)))
        # Before exec a fork still runs the same interpreter.
        self.assertEqual(replay(shell, fork, read, send)[0]["rule"], "credential_egress")

    def test_interpreter_access_follows_helpers_without_refresh(self):
        image = event("exec", 100, "interpreter")
        child = event("fork", 102, pid=21, parent=(20, 20))
        helper = event("exec", 103, pid=21, comm="client")
        send = event("sendmsg", 104, "udp", pid=21)
        alerts = replay(image, SECRET, child, helper, send, event("connect", 105, "tcp"),
                        event("connect", 106, "dns", external=False))
        self.assertEqual([(a["rule"], a["pid"]) for a in alerts],
                         [("credential_egress", 21), ("credential_local_dns", 20)])
        # Later accesses by the shell cannot refresh a previous helper's window.
        at = 102 + c.CREDENTIAL_WINDOW
        self.assertFalse(replay(image, SECRET, child, helper, event("open", at, "credential"),
                                event("connect", at+1, "tcp", pid=21)))
        # A helper started after the window does not inherit a risky origin.
        self.assertFalse(replay(image, SECRET, event("fork", at, pid=21, parent=(20, 20)),
                                event("exec", at+1, pid=21, comm="ssh"),
                                event("open", at+2, "credential", pid=21),
                                event("connect", at+3, "tcp", pid=21)))

    def test_sensitive_persistence_mutations_need_no_previous_cue(self):
        # The sensor classifies authorized_keys as credential for a read
        # and sensitive persistence for a requested modification.
        self.assertFalse(replay(SECRET, event("write", 102, "credential")))
        for operation in ("write", "rename", "unlink", "truncate"):
            change = event(operation, 103, "sensitive_persistence")
            self.assertEqual([a["rule"] for a in replay(change, change)], ["persistence_write"])
        self.assertFalse(replay(event("exec", 100, "interpreter", comm="pip"),
                                event("write", 101, "persistence")))
        for kind, category in (("open", "sensitive_persistence"), ("exec", "sensitive_persistence"),
                               ("write", "interpreter"), ("open", "interpreter")):
            with self.assertRaises(ValueError):
                replay(event(kind, 100, category))

    def test_provenance_independent_of_task_labels(self):
        for name in ("git", "git-fetch", "make", "gcc", "g++", "go", "clang-16"):
            self.assertTrue(replay(event("exec", 100, comm=name), SECRET, NETWORK))
        # Only the image classification supplies the risk signal. Later
        # records share identity but their names carry no evidence.
        image = event("exec", 100, "user_exec", comm="worker")
        later = 121 * c.SECOND
        alerts = replay(image, event("open", later, "credential", comm="tool"),
                        event("sendmsg", later + 1, "udp", comm="other"))
        self.assertEqual(alerts[0]["rule"], "credential_egress")
        self.assertFalse(replay(image, event("open", later, "credential", start=21),
                                event("sendmsg", later + 1, "udp", start=21)))
        # An unlabelled reader gets a brief signal for tainted data. A
        # subsequent credential request can be followed by a child.
        data = event("open", 100, "download", comm="worker", ino=11)
        self.assertFalse(replay(data, NETWORK))
        self.assertTrue(replay(data, SECRET, event("connect", 102, "tcp", pid=21, parent=(20, 20))))
        self.assertTrue(replay(data, event("fork", 101, pid=21, parent=(20, 20)),
                               event("exec", 102, pid=21), event("open", 103, "credential", pid=21),
                               event("sendmsg", 104, "udp", pid=21)))
        self.assertFalse(replay(data, event("open", later, "credential"), event("connect", later+1, "tcp")))

    def test_moved_and_built_output_survives_older_hint_limit(self):
        later = 121 * c.SECOND
        for mark in (event("rename", 10, "download", pid=10, ino=111),
                     event("write", 10, "download", pid=10, ino=111)):
            alerts = replay(mark, event("exec", later, ino=111), event("open", later+1, "credential"),
                            event("connect", later+2, "tcp"))
            self.assertEqual(alerts[0]["rule"], "credential_egress")
        self.assertTrue(replay(event("exec", 80, pid=10, comm="make"),
                               event("write", 90, pid=11, parent=(10, 10), ino=222),
                               event("exec", 100, ino=222), SECRET, NETWORK))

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
            for copier in ("cp", "tar", "unzip", "worker"):
                chain = [written, event("open", 91, comm=copier, pid=16, ino=101),
                         event("write", 92, comm=copier, pid=16, ino=102)]
                self.assertTrue(replay(*chain, event("exec", 100, ino=102), SECRET, NETWORK))
                self.assertTrue(replay(*chain, event("open", 100, ino=102, comm="python3"), SECRET, NETWORK))
                self.assertFalse(replay(*chain, event("exec", 100, ino=102, dev=2), SECRET, NETWORK))
                self.assertTrue(replay(*chain, event("open", 100, ino=102, comm="cat"), SECRET, NETWORK))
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
        writes = [event("write", 200 + i, "document", ino=i) for i in range(1, c.DOCUMENT_COUNT)]
        self.assertFalse(replay(*writes, event("open", 200 + c.DOCUMENT_COUNT, "document", ino=c.DOCUMENT_COUNT)))
        self.assertFalse(replay(*writes, event("write", 200 + c.DOCUMENT_COUNT, "document", ino=0)))
        self.assertFalse(replay(*writes, event("write", 200 + c.DOCUMENT_COUNT + c.DOCUMENT_WINDOW,
                                               "document", ino=c.DOCUMENT_COUNT)))
        last = event("write", 201 + c.DOCUMENT_WINDOW, "document", dev=2, ino=1)
        self.assertEqual(replay(*writes, last)[0]["rule"], "document_burst")
        split = [event("write", 200 + i, "document", ino=i, pid=20+i, parent=(20, 20))
                 for i in range(1, c.DOCUMENT_COUNT + 1)]
        self.assertFalse(replay(event("exec", 100, comm="sh"), *split))
        self.assertEqual(replay(PACKAGE, *split)[0]["rule"], "document_burst")

    def test_mutations_count_unique_files_even_across_operations(self):
        for operation in ("unlink", "truncate", "rename"):
            changes = [event(operation, 100+i, "document", ino=i) for i in range(1, c.DOCUMENT_COUNT + 1)]
            self.assertEqual(replay(*changes)[0]["rule"], "document_burst")
            self.assertFalse(replay(*(dict(record, **{"class": "other"}) for record in changes)))
        ops = ("write", "rename", "unlink", "truncate")
        mixed = [event(ops[i % len(ops)], 100+i, "document", ino=i)
                 for i in range(1, c.DOCUMENT_COUNT)]
        self.assertFalse(replay(*mixed, event("truncate", 100 + c.DOCUMENT_COUNT, "document", ino=2)))
        self.assertEqual(replay(*mixed, event("unlink", 100 + c.DOCUMENT_COUNT, "document", ino=c.DOCUMENT_COUNT))[0]["rule"],
                         "document_burst")
        self.assertEqual(replay(event("exec", 100, "download"),
                                event("rename", 101, "persistence"))[0]["rule"], "persistence_write")

    def test_memory_and_persistence_need_corroboration(self):
        startup = event("write", 103, "persistence")
        self.assertFalse(replay(PACKAGE, event("rwx", 101), startup))
        self.assertEqual(replay(PACKAGE, SECRET, startup)[0]["rule"], "persistence_write")
        alerts = replay(event("exec", 100, "download"), event("rwx", 101), startup)
        self.assertEqual([a["rule"] for a in alerts], ["memory_execution", "persistence_write"])
        # Benign SHM memfd + fork + normal execveat/rwx must not false-trigger
        self.assertFalse(replay(event("memfd", 100), event("execveat", 101+c.MEMORY_WINDOW)))
        self.assertFalse(replay(event("memfd", 100), event("execveat", 101, pid=21)))
        self.assertFalse(replay(event("memfd", 100), event("fork", 101, pid=21, parent=(20, 20)),
                                event("execveat", 102, pid=21)))
        for kind in ("ptrace", "process_vm_writev", "userns", "module", "io_uring", "anon_exec", "mprotect"):
            self.assertFalse(replay(event(kind, 100), event(kind, 101)))

    def test_execution_and_memory_signals(self):
        # Plain SHM memfd alone does not fire on unrelated exec/JIT (Wayland/PipeWire/Electron)
        for kind in ("exec", "execveat", "rwx", "anon_exec", "mprotect"):
            with self.subTest(kind=kind):
                self.assertFalse(replay(event("memfd", 100), event(kind, 101)))
        self.assertEqual(replay(event("exec", 100, "memfd"))[0]["rule"], "memory_execution")
        for kind in ("rwx", "anon_exec", "mprotect"):
            self.assertFalse(replay(PACKAGE, event(kind, 101)))
            self.assertEqual(replay(event("exec", 100, "download"), event(kind, 101))[0]["rule"],
                             "memory_execution")

    def test_process_interference_and_kernel_pairs(self):
        for rule, kinds in (("process_interference", ("ptrace", "process_vm_writev")),
                            ("kernel_activity", ("io_uring", "userns", "module"))):
            for kind in kinds:
                self.assertEqual(replay(event("exec", 100, "download"), event(kind, 101))[0]["rule"], rule)
                for other in kinds:
                    if other == kind:
                        continue
                    self.assertEqual(replay(event(kind, 100), event(other, 101))[0]["rule"], rule)
                    self.assertFalse(replay(event(kind, 100), event(other, 101+c.MEMORY_WINDOW)))
                    self.assertFalse(replay(event(kind, 100), event(other, 99)))
                    self.assertFalse(replay(event(kind, 100), event(other, 101, start=21)))
        # Parent namespace request precedes child observation.
        alerts = replay(event("userns", 100), event("fork", 101, pid=21, parent=(20, 20)),
                        event("module", 102, pid=21), event("open", 103, "credential", pid=21),
                        event("sendmsg", 104, "tcp", pid=21))
        self.assertEqual([a["rule"] for a in alerts], ["kernel_activity", "credential_egress"])

    def test_loss_reports_gaps_and_retains_bounded_evidence(self):
        loss = dict(v=1, kind="loss", ts=102, uid=1000, count=18)
        alerts = replay(event("write", 99, "download", pid=19, ino=111), PACKAGE, SECRET, loss,
                        event("connect", 103, "tcp"), event("exec", 104, pid=21, ino=111),
                        event("open", 105, "credential", pid=21), event("connect", 106, "tcp", pid=21))
        self.assertEqual([a["rule"] for a in alerts], ["telemetry_loss", "credential_egress", "credential_egress"])
        self.assertEqual((alerts[0]["pid"], alerts[0]["start"]), (0, 0))
        self.assertIn("18", alerts[0]["summary"])
        self.assertIn("gap", alerts[0]["summary"])
        self.assertEqual(len(replay(PACKAGE, SECRET, loss, event("connect", 103, "tcp", start=21))), 1)
        self.assertEqual(len(replay(PACKAGE, SECRET, loss,
                                    event("connect", 103 + c.CREDENTIAL_WINDOW, "tcp"))), 1)
        self.assertEqual(len(replay(PACKAGE, loss, event("open", 103, "credential"),
                                    event("connect", 104, "tcp"))), 2)

    def test_expiry_and_eviction(self):
        engine = c.Correlator(1000)
        with patch.object(c, "PROCESS_LIMIT", 3), patch.object(c, "ORIGIN_LIMIT", 2):
            for i in range(1, 201):
                engine.feed(event("write", i, "download", pid=i, ino=i))
            self.assertEqual(len(engine._processes), 3)
            self.assertEqual(len(engine._origins), 2)
            self.assertNotIn((1, 1), engine._origins)
            engine.feed(event("exec", 201 + max(c.PROCESS_IDLE, c.ORIGIN_WINDOW)))
            self.assertEqual(len(engine._processes), 1)
            self.assertFalse(engine._origins)
        self.assertFalse(replay(PACKAGE, event("open", 101 + c.PROCESS_IDLE, "credential"),
                                event("connect", 102 + c.PROCESS_IDLE, "tcp")))

    def test_invalid_records_rejected_before_state_changes(self):
        for uid in (0, 999, 65534, 65535, -1, True, 1000.0):
            with self.assertRaises(ValueError):
                c.Correlator(uid)
        for uid in (1000, 60513, 65533):
            self.assertEqual(c.Correlator(uid).uid, uid)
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

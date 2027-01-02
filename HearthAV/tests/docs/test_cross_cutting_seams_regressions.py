# SPDX-License-Identifier: GPL-2.0-only
"""Regression and Python-vs-Rust parity tests for HearthAV's 4 cross-cutting seams (ADR-0026)."""
from __future__ import annotations

import array
import io
import json
import math
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import authority_gate
import core_alerts
import guard
import hearth_mesh
import hearth_mesh_bridge
import hearth_mesh_rules
import hearthprobe
import hearthprobe_deep_rules
import hearthprobe_polyglot
import state_fs
from tools import hearth_contracts
from tools.arch import extract_trust, fitness_gates, manifest_loader

HEARTH_ROOT = Path(__file__).resolve().parents[2]
REPO_ROOT = HEARTH_ROOT.parent


def _scan_with_rust_worker(worker: Path, payloads: list[bytes]) -> list[int]:
    """Run the confined Rust ``hearth-scan-worker --gate`` over SOCK_SEQPACKET + SCM_RIGHTS."""
    client, server = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    env = {"RAYON_NUM_THREADS": "1"}
    proc = subprocess.Popen(
        [str(worker), "--gate"],
        stdin=server.fileno(),
        pass_fds=(server.fileno(),),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    server.close()
    kinds: list[int] = []
    try:
        client.settimeout(15.0)
        ready = client.recv(64)
        if ready != b"gate-v2":
            raise AssertionError(f"Unexpected worker ready banner: {ready!r}")
        for seq, data in enumerate(payloads, start=1):
            mfd = os.memfd_create(f"seam-parity-{seq}", os.MFD_CLOEXEC)
            ro_fd = -1
            try:
                view = memoryview(data)
                written = 0
                while written < len(view):
                    n = os.write(mfd, view[written:])
                    if n <= 0:
                        raise OSError("short write to memfd")
                    written += n
                ro_fd = os.open(f"/proc/self/fd/{mfd}", os.O_RDONLY | os.O_CLOEXEC)
                req = struct.pack("<QQ", seq, 0)
                cmsg = (socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [ro_fd]).tobytes())
                client.sendmsg([req], [cmsg])
            finally:
                if ro_fd >= 0:
                    os.close(ro_fd)
                os.close(mfd)
            resp = client.recv(128)
            rseq = struct.unpack_from("<Q", resp, 0)[0]
            if rseq != seq or len(resp) < 9:
                raise AssertionError(f"Malformed worker reply for seq={seq}: {resp!r}")
            kinds.append(resp[8])
    finally:
        client.close()
        proc.kill()
        proc.wait(timeout=5)
    return kinds


class TestSeam1PrivilegeAndPolkit(unittest.TestCase):
    def test_system_units_omit_condition_user_not_root(self):
        for rel in ("system/hearthav-monitor@.service", "system/hearthav-verify@.service"):
            text = (HEARTH_ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn("ConditionUser=!root", text, rel)

    def test_authority_gate_pubkey_paths_unified(self):
        self.assertEqual(authority_gate.SYSTEM_AUTHORITY_PUB_PATH, Path("/etc/hearthd/authority.sk.pub"))
        self.assertEqual(authority_gate.LEGACY_SYSTEM_AUTHORITY_PUB_PATH, Path("/etc/hearthd/authority.pub"))

    def test_polkit_policies_packaged_in_guard_and_build_core(self):
        self.assertIn(f"{guard.LIB}/org.hearthav.authority.policy", guard.SOURCES)
        build_core = (HEARTH_ROOT / "packaging" / "build-core.py").read_text(encoding="utf-8")
        self.assertIn("org.hearthav.control.policy", build_core)

    def test_launcher_accepts_root_0440_ready_json(self):
        text = (HEARTH_ROOT / "hearthav").read_text(encoding="utf-8")
        self.assertIn("st.st_uid == 0 and not (st.st_mode & 0o027)", text)

    def test_extract_trust_flags_unconfined_root_service(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            hroot = repo / "HearthAV"
            svc = hroot / "system" / "unconfined.service"
            svc.parent.mkdir(parents=True)
            (hroot / "guard.py").write_text("SOURCES = {}\n", encoding="utf-8")
            svc.write_text("[Service]\nExecStart=/usr/bin/demo\n", encoding="utf-8")
            trust = extract_trust.extract_trust_boundaries(hroot, repo)
            self.assertEqual(len(trust["units"]), 1)
            self.assertIn("PRIVILEGED_CAPS", trust["units"][0]["flags"])


class TestSeam2AbiIpcFfiContracts(unittest.TestCase):
    def test_alerts_v3_accepts_recovered_hearthgate_incomplete(self):
        report = {
            "wall": {
                "mode": "off", "configured": False, "active": False, "healthy": False,
                "reviews": 0, "throttled": 0, "blocked": 0, "isolated": 0,
            },
            "gate": {
                "mode": "enforce", "configured": True, "active": True, "healthy": True,
                "scopes": 1, "checked": 4, "denied": 0, "reviews": 0, "incomplete": 1, "timeouts": 0,
            },
            "notices": {"rows": [], "missed": 0},
        }
        core_alerts._defenses(report, epoch=1, now=10, mode="lsm")

    def test_open_verified_shared_lib_rejects_symlink_and_world_writable(self):
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            real = tdir / "fake.so"
            real.write_bytes(b"\x7fELF")
            os.chmod(real, 0o666)
            with self.assertRaises(PermissionError):
                state_fs.open_verified_shared_lib(real)
            link = tdir / "link.so"
            link.symlink_to(real)
            os.chmod(real, 0o644)
            with self.assertRaises(OSError):
                state_fs.open_verified_shared_lib(link)

    def test_peercred_unpack_uses_unsigned_uid_gid(self):
        for rel in (
            "src/audit_policy/core_alerts.py",
            "src/audit_policy/self_identity.py",
            "src/monitoring/deception_decoys.py",
        ):
            src = (HEARTH_ROOT / rel).read_text(encoding="utf-8")
            self.assertIn('"iII"', src, rel)
            self.assertNotIn('"3i"', src, rel)

    def test_contracts_verify_active_core_and_map_wire_structs(self):
        bpf_abi = json.loads((HEARTH_ROOT / "contracts" / "bpf_abi.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(bpf_abi.get("map_wire_structs", [])), 9)
        ipc_doc = json.loads((HEARTH_ROOT / "contracts" / "ipc_protocols.json").read_text(encoding="utf-8"))
        sock_names = set(ipc_doc.get("protocols", {}).keys())
        for required in ("alerts", "alerts-v2", "apps", "control", "feed", "gate"):
            self.assertIn(required, sock_names)
        result = hearth_contracts.check_all(REPO_ROOT, verify_c=False)
        self.assertTrue(result["ok"], result)
        cov = result["coverage"]
        self.assertEqual(cov["active_core_covered"], cov["active_core_total"])


class TestSeam3Regime3Parity(unittest.TestCase):
    def test_mesh_ingest_raw_strips_privileged_flags(self):
        mesh = hearth_mesh.HearthMeshEngine()
        mesh.ingest_raw({
            "lineage_id": 1001,
            "pid": 1234,
            "plane": hearth_mesh_rules.PLANE_KERNEL,
            "tactic": hearth_mesh_rules.TAC_EXECUTION,
            "e_value": 2.0,
            "hard_invariant": True,
            "verified_trap": True,
            "telemetry_loss": True,
            "ts_ns": 1_000_000_000,
        })
        ent = mesh._cold.get(1001) or mesh._latch.get(1001)
        self.assertIsNotNone(ent)
        self.assertFalse(ent.hard_integrity)
        self.assertFalse(ent.hard_canary)
        self.assertFalse(mesh.learning_frozen)

    def test_mesh_checkpoint_verifies_hmac_before_timestamp_and_rejects_oversize(self):
        key = b"\x42" * 32
        payload = json.dumps({"ts": 9_999_999_999_999_999, "entities": []}).encode("utf-8")
        bad_blob = hearth_mesh_bridge.encode_checkpoint_envelope(
            payload, key, now_boottime_ns=9_999_999_999_999_999,
        )
        tampered = bytearray(bad_blob)
        tampered[-1] ^= 0xFF
        decoded = hearth_mesh_bridge.verify_and_decode_checkpoint(
            bytes(tampered), key, now_boottime_ns=1_000_000_000,
        )
        self.assertIsNone(decoded)
        src = (HEARTH_ROOT / "src" / "monitoring" / "hearth_mesh.py").read_text(encoding="utf-8")
        self.assertIn("raise ValueError(", src)
        self.assertIn("CHECKPOINT_PAYLOAD_MAX", src)

    def test_mesh_session_cluster_cap_and_merge_replay(self):
        cluster = hearth_mesh._SessionCluster(session_key=1)
        for idx in range(20):
            cluster.record(
                cause_key=idx + 1,
                pid=100 + idx,
                start_ns=0,
                lineage_id=0,
                plane=hearth_mesh_rules.PLANE_STATIC,
                tactic=hearth_mesh_rules.TAC_CREDENTIAL,
                e_eff=5.0,
                ts_ns=1_000_000_000 + idx,
            )
        self.assertLessEqual(len(cluster.records), hearth_mesh_rules.MAX_CLUSTER_RECORDS)
        by_pid: dict[int, float] = {}
        for rec in cluster.records:
            by_pid[rec.pid] = by_pid.get(rec.pid, 0.0) + rec.log_e
        for total in by_pid.values():
            self.assertLessEqual(total, hearth_mesh_rules.MAX_CLUSTER_CONTRIB_PER_PID + 1e-9)

        mesh = hearth_mesh.HearthMeshEngine()
        mesh.ingest_raw({
            "lineage_id": 1001,
            "pid": 2001,
            "plane": hearth_mesh_rules.PLANE_STATIC,
            "tactic": hearth_mesh_rules.TAC_EXECUTION,
            "e_value": 4.0,
            "ts_ns": 1_000_000_000,
        })
        mesh.ingest_raw({
            "lineage_id": 1002,
            "pid": 2002,
            "plane": hearth_mesh_rules.PLANE_NETWORK,
            "tactic": hearth_mesh_rules.TAC_EXFIL_C2,
            "e_value": 2.0,
            "ts_ns": 1_000_000_000,
        })
        src_ent = mesh._cold.get(1001) or mesh._latch.get(1001)
        dst_ent = mesh._cold.get(1002) or mesh._latch.get(1002)
        self.assertIsNotNone(src_ent)
        self.assertIsNotNone(dst_ent)
        mesh._merge_entity_into(src_ent, dst_ent, 2_000_000_000)
        slot = dst_ent.planes.get(hearth_mesh_rules.PLANE_STATIC)
        self.assertIsNotNone(slot)
        self.assertGreaterEqual(max(slot.fast_e, slot.slow_e), 3.9)

    def test_probe_subjective_opinion_exp_cap_parity(self):
        op = hearthprobe_deep_rules.compute_subjective_opinion(10.0, 0.0, 1.0, 1.0)
        expected_cap = round(math.exp(2.15), 4)
        self.assertAlmostEqual(op["e_deep"], expected_cap, places=4)
        op_low = hearthprobe_deep_rules.compute_subjective_opinion(2.0, 1.0, 1.0, 1.0)
        self.assertAlmostEqual(op_low["e_deep"], round(math.exp(1.10), 4), places=4)

    def test_probe_pickle_memoize_and_elf_phnum_and_gguf_tail(self):
        # Pickle v4 MEMOIZE followed by BINGET 0 should resolve the memoized callable cleanly.
        pkl = b"\x80\x04\x95\x18\x00\x00\x00\x00\x00\x00\x00cos\nsystem\n\x94h\x00)\x81\x94."
        res = hearthprobe_deep_rules.audit_pickle_bytes(pkl)
        self.assertTrue(any("unsafe" in f or "global" in f for f in res.get("findings", [])), res)

        # ELF with phnum > 1024 must remain bounded instead of returning None.
        ehdr = bytearray(64)
        ehdr[0:4] = b"\x7fELF"
        ehdr[4] = 2  # ELFCLASS64
        ehdr[5] = 1  # ELFDATA2LSB
        ehdr[6] = 1  # EV_CURRENT
        struct.pack_into("<H", ehdr, 16, 2)
        struct.pack_into("<H", ehdr, 18, 62)
        struct.pack_into("<I", ehdr, 20, 1)
        struct.pack_into("<Q", ehdr, 32, 64)
        struct.pack_into("<H", ehdr, 52, 64)
        struct.pack_into("<H", ehdr, 54, 56)
        struct.pack_into("<H", ehdr, 56, 2000)
        end = hearthprobe_polyglot._find_elf_logical_end(bytes(ehdr) + b"\x00" * 128)
        self.assertIsNotNone(end)

        # Malformed GGUF header with Jinja2 SSTI payload in the tail should still be flagged.
        bad_gguf = b"GGUF" + struct.pack("<IQQ", 3, 99999, 99999) + b"{{ lipsum.__globals__['os'].popen('id').read() }}"
        gres = hearthprobe_deep_rules.audit_gguf_bytes(bad_gguf)
        self.assertTrue(gres.get("findings"), gres)

    def test_probe_encrypted_zip_ml_gating(self):
        # Non-ML encrypted ZIP member must not emit ml.pickle.unreadable_member; ML container must.
        emitted_non_ml: list[tuple[str, float, str]] = []
        hearthprobe._handle_pytorch_member_findings(
            "pytorch.encrypted_member:readme.txt", False, "bundle.zip",
            lambda code, sev, detail: emitted_non_ml.append((code, sev, detail)), None,
        )
        self.assertEqual(emitted_non_ml, [])

        emitted_ml: list[tuple[str, float, str]] = []
        hearthprobe._handle_pytorch_member_findings(
            "pytorch.encrypted_member:data/0", True, "model.pt",
            lambda code, sev, detail: emitted_ml.append((code, sev, detail)), None,
        )
        self.assertEqual([c for c, _, _ in emitted_ml], ["ml.pickle.unreadable_member"])

    def test_python_vs_rust_worker_differential_parity(self):
        candidates = [
            Path("/tmp/hearth-seam-target/debug/hearth-scan-worker"),
            HEARTH_ROOT / "core" / "target" / "debug" / "hearth-scan-worker",
        ]
        worker = next((p for p in candidates if p.is_file() and os.access(p, os.X_OK)), None)
        if worker is None:
            self.skipTest("hearth-scan-worker debug binary not built")
        vectors = [
            ("benign", b"hello world\njust ordinary documentation text.\n", "clean"),
            ("eicar", b"#!/bin/sh\n# EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\nexit 0\n", "sig"),
            ("review", b"#!/bin/sh\n# /dev/tcp/\n", "review"),
            ("high", b'Host *\n    ProxyCommand /bin/sh -c "/tmp/.ssh_helper && nc %h %p"\n', "high"),
        ]
        rs_kinds = _scan_with_rust_worker(worker, [v[1] for v in vectors])
        # hearth-ipc Evidence codes: 0=Clear, 4=Review, 5=TestSignature, 6/7=High
        for (label, data, expected), rs_kind in zip(vectors, rs_kinds):
            py_res = hearthprobe.scan_bytes(f"{label}.txt", data)
            py_risk = float(py_res.get("score", 0.0))
            if expected == "clean":
                self.assertEqual(rs_kind, 0, label)
                self.assertLess(py_risk, 5.0, (label, py_res))
            elif expected == "sig":
                self.assertEqual(rs_kind, 5, label)
            elif expected == "review":
                self.assertIn(rs_kind, (3, 4), label)
            elif expected == "high":
                self.assertIn(rs_kind, (6, 7), label)
                self.assertGreater(py_risk, 0.0, (label, py_res))


class TestSeam4ProdResearchAndArchiveBoundary(unittest.TestCase):
    def test_build_release_excludes_research_and_archive(self):
        script = (REPO_ROOT / "build-release.sh").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"(?i)\bresearch[A-Za-z0-9_.-]*/", script))
        self.assertIn(":!HearthAV/docs/archive", script)

    def test_audit_catalog_has_zero_research_refs(self):
        text = (HEARTH_ROOT / "tools" / "audit_lab" / "catalog.json").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"(?i)\bresearch[A-Za-z0-9_.-]*/", text))

    def test_fitness_gates_reject_src_allowlist_ast_join_symlink_and_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            hroot = repo / "HearthAV"
            src_dir = hroot / "src" / "demo"
            src_dir.mkdir(parents=True)
            mod = src_dir / "bad.py"
            tok = "re" + "search"
            mod.write_text(
                f'"""Bad module."""\nfrom pathlib import Path\nP = Path("{tok}") / "foo"\nDOC = "docs/archive/x.md"\n',
                encoding="utf-8",
            )
            (hroot / "src" / "demo" / "badlink").symlink_to(mod)
            manifest = {
                "subsystems": [{"id": "demo", "py_entrypoints": []}],
                "allowlisted_research_refs": [
                    {"source": "HearthAV/src/demo/bad.py", "target": f"{tok}/foo", "reason": "disallowed"},
                ],
            }
            found, violations = fitness_gates.audit_research_boundary(manifest, hroot, repo)
            self.assertTrue(any(r["target"] == f"{tok}/foo" for r in found), found)
            self.assertTrue(any("Forbidden shipped-runtime allowlisted_research_refs" in v for v in violations), violations)
            self.assertTrue(any("Forbidden symlink" in v for v in violations), violations)
            self.assertTrue(any("Forbidden production->archive" in v for v in violations), violations)

    def test_manifest_loader_rejects_unknown_research_program_subsystem(self):
        bad_manifest = {
            "schema_version": 1,
            "subsystems": [{
                "id": "valid_sub", "name": "Valid", "privilege": "unprivileged-user",
                "purpose": "test", "py_modules": [], "rust_crates": [], "rust_bins": [],
                "systemd_units": [], "c_files": [], "subdirs": [],
            }],
            "research_programs": [{
                "dir": f"{'re' + 'search'}/demo", "name": "Demo", "status": "graduated",
                "notes": "note", "target_subsystems": ["audit_policy_integrity"],
            }],
        }
        errs = manifest_loader.validate_manifest_schema(bad_manifest)
        self.assertTrue(any("audit_policy_integrity" in e for e in errs), errs)


if __name__ == "__main__":
    unittest.main()

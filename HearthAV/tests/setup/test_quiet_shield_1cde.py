# SPDX-License-Identifier: GPL-2.0-only
"""Unit tests for HearthAV Quiet Shield v1 Streams 1C, 1D, and 1E."""
from collections import deque
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import hearth_mesh
import hearth_mesh_rules as mesh_rules
import monitor
import preferences
import preferences_store
import setup_core
import setup_desktop
import setup_plan


REPO_ROOT = Path(__file__).resolve().parents[3]


class QuietShield1CPythonTests(unittest.TestCase):
    def test_keyed_token_uses_per_boot_salt_and_supports_explicit_salt(self):
        self.assertEqual(len(hearth_mesh._BOOT_SALT), 32)
        t1 = hearth_mesh.keyed_token_u64("peer", "198.51.100.7")
        t2 = hearth_mesh.keyed_token_u64("peer", "198.51.100.7")
        self.assertEqual(t1, t2)
        self.assertGreater(t1, 0)
        self.assertLess(t1, 1 << 62)
        s_a = hearth_mesh.keyed_token_u64("peer", "198.51.100.7", salt=b"A" * 32)
        s_b = hearth_mesh.keyed_token_u64("peer", "198.51.100.7", salt=b"B" * 32)
        self.assertNotEqual(s_a, s_b)
        self.assertNotEqual(t1, s_a)

    def test_configure_monitor_mesh_unpinned_from_verifier_shadow(self):
        eng = hearth_mesh.HearthMeshEngine(mode="shadow")
        hearth_mesh.configure_monitor_mesh(eng, {"sensitivity": "balanced"}, verifier=True, economy=False)
        self.assertEqual(eng.mode, "adaptive")
        hearth_mesh.configure_monitor_mesh(eng, {"sensitivity": "sensitive"}, verifier=True, economy=True)
        self.assertEqual(eng.mode, "strict")
        self.assertEqual(eng.power, "battery")
        hearth_mesh.configure_monitor_mesh(eng, {"sensitivity": "high"}, verifier=True, economy=False)
        self.assertEqual(eng.mode, "strict")
        hearth_mesh.configure_monitor_mesh(eng, {"sensitivity": "balanced", "mesh_mode": "shadow"}, verifier=False)
        self.assertEqual(eng.mode, "shadow")
        hearth_mesh.configure_monitor_mesh(eng, None, verifier=False)
        self.assertEqual(eng.mode, "shadow")

    def test_dispatch_monitor_signal_wires_all_three_wall_cues(self):
        cues = (
            mesh_rules.CueCommand(
                cue_kind=mesh_rules.CUE_WALL_EGRESS_SCRUTINY,
                target_pid=4242,
                target_lineage=0x1111,
                origin_plane=mesh_rules.PLANE_KERNEL,
            ),
            mesh_rules.CueCommand(
                cue_kind=mesh_rules.CUE_WALL_EGRESS_HOLD,
                target_pid=4242,
                target_lineage=0x1111,
                origin_plane=mesh_rules.PLANE_IMMUNE,
            ),
            mesh_rules.CueCommand(
                cue_kind=mesh_rules.CUE_WALL_WATCH_IOC,
                target_pid=0,
                target_peer=0xDEAD_BEEF,
                origin_plane=mesh_rules.PLANE_INTENT,
            ),
        )
        verdict = mesh_rules.MeshVerdict(
            response_level=3,
            log_e_total=8.0,
            active_planes=(mesh_rules.PLANE_KERNEL, mesh_rules.PLANE_NETWORK),
            tactic_count=2,
            rule_id="mesh.r3_corroborated_stasis",
            cues=cues,
        )

        class _StubMesh:
            def ingest(self, _obs):
                return verdict

        relayed = []
        mon_sink = SimpleNamespace(mesh=_StubMesh(), wall_cue_sink=relayed.append)
        out = hearth_mesh.dispatch_monitor_signal(
            mon_sink, "review", "HearthAV", "Suspicious activity (PID 4242)", "fusion.major",
        )
        self.assertIs(out, verdict)
        self.assertIsInstance(mon_sink._wall_cues, deque)
        self.assertEqual([c.cue_kind for c in mon_sink._wall_cues], [c.cue_kind for c in cues])
        self.assertEqual([c.cue_kind for c in relayed], [c.cue_kind for c in cues])

        logged = []
        mon_log = SimpleNamespace(
            mesh=_StubMesh(),
            log=SimpleNamespace(emit=lambda lvl, subj, msg, **kw: logged.append((lvl, subj, msg, kw.get("rule_id")))),
        )
        hearth_mesh.dispatch_monitor_signal(
            mon_log, "review", "HearthAV", "Suspicious activity (PID 4242)", "fusion.major",
        )
        self.assertEqual(
            [row[3] for row in logged],
            [
                mesh_rules.CUE_WALL_EGRESS_SCRUTINY,
                mesh_rules.CUE_WALL_EGRESS_HOLD,
                mesh_rules.CUE_WALL_WATCH_IOC,
            ],
        )
        self.assertEqual(logged[1][0], "review")

    def test_trap_status_prefers_public_summary_over_raw_summary(self):
        class _FakeDeception:
            def public_summary(self):
                return {"active": True, "coverage_incomplete": False}

            def summary(self):
                return {"active": True, "leak_scalar": 0.9999}

        mon = object.__new__(monitor.Monitor)
        mon.deception = _FakeDeception()
        mon.deception_enabled = True
        status = mon.trap_status()
        self.assertEqual(status, {"active": True, "coverage_incomplete": False})
        self.assertNotIn("leak_scalar", status)

    def test_scoped_heal_writable_grants_graduated_under_protect_home_ro(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            state = home / ".local/state/hearthav"
            autostart = home / ".config/autostart"
            state.mkdir(parents=True)
            autostart.mkdir(parents=True)
            ro_flag = getattr(os, "ST_RDONLY", 1)

            def fake_statvfs(path_str):
                p = Path(path_str)
                if p == state or p == autostart:
                    return SimpleNamespace(f_flag=0)
                return SimpleNamespace(f_flag=ro_flag)

            self.assertTrue(hearth_mesh.scoped_heal_writable(home, state, statvfs_fn=fake_statvfs))
            all_ro = lambda _p: SimpleNamespace(f_flag=ro_flag)
            self.assertFalse(hearth_mesh.scoped_heal_writable(home, state, statvfs_fn=all_ro))


class QuietShield1DBpfSourceTests(unittest.TestCase):
    def test_fuse_removed_from_both_gate_bpf_sources(self):
        for rel in ("HearthAV/core/bpf/gate.bpf.c", "HearthAV/confinement/lsm/gate.bpf.c"):
            src = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn("case 'f':", src, rel)
            self.assertIn("FUSE_SUPER_MAGIC", src, rel)
            self.assertIn("0x65735546", src, rel)

    def test_self_bpf_enforces_root_prog_load_and_all_audited_types(self):
        src = (REPO_ROOT / "HearthAV/core/bpf/self.bpf.c").read_text(encoding="utf-8")
        for prog_type in (
            "BPF_PROG_TYPE_LSM",
            "BPF_PROG_TYPE_XDP",
            "BPF_PROG_TYPE_SCHED_CLS",
            "BPF_PROG_TYPE_SCHED_ACT",
            "BPF_PROG_TYPE_TRACING",
            "BPF_PROG_TYPE_EXT",
            "BPF_PROG_TYPE_SK_MSG",
        ):
            self.assertIn(prog_type, src)
        self.assertIn("is_cgroup_bpf_prog(type)", src)
        self.assertIn("return refuse(MODULE,SELF_DEFENSE);", src)

    def test_sensor_and_wall_identity_cover_high_uids_and_covert_protocols(self):
        sensor_src = (REPO_ROOT / "HearthAV/core/bpf/sensor.bpf.c").read_text(encoding="utf-8")
        abi_src = (REPO_ROOT / "HearthAV/core/bpf/include/hearth_abi.h").read_text(encoding="utf-8")
        self.assertIn("HEARTH_USER_UID_MAX_EXCL", sensor_src)
        self.assertIn("65534", abi_src)
        self.assertIn("RATE_SENSITIVE_FILE", sensor_src)
        self.assertIn("emit_saturation", sensor_src)
        wall_id_src = (REPO_ROOT / "HearthAV/core/bpf/wall_identity.bpf.c").read_text(encoding="utf-8")
        self.assertIn("hw_covert_protocol", wall_id_src)
        self.assertIn("HW_RAW_SOCKET", wall_id_src)


class QuietShield1ESetupTests(unittest.TestCase):
    def test_sysctl_dropin_contains_seven_desktop_safe_knobs_and_preserves_userns(self):
        conf = REPO_ROOT / "HearthAV/system/90-hearthav-quiet-shield.conf"
        text = conf.read_text(encoding="utf-8")
        self.assertIn("# Managed by HearthAV Quiet Shield", text)
        for setting in (
            "kernel.io_uring_disabled = 1",
            "kernel.yama.ptrace_scope = 1",
            "vm.memfd_noexec = 1",
            "kernel.kptr_restrict = 2",
            "kernel.perf_event_paranoid = 3",
            "kernel.dmesg_restrict = 1",
            "kernel.unprivileged_bpf_disabled = 1",
        ):
            self.assertIn(setting, text)
        for line in text.splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                self.assertNotIn("unprivileged_userns_clone", stripped)
        self.assertEqual(setup_core.quiet_shield_sysctl_bytes(), conf.read_bytes())

    def test_preferences_store_quiet_shield_vs_fail_closed_defaults(self):
        self.assertFalse(preferences_store.DEFAULTS["immune_heal"])
        self.assertFalse(preferences_store.DEFAULTS["auto_quarantine"])
        self.assertFalse(preferences_store.DEFAULTS["pause_process"])
        self.assertFalse(preferences_store.DEFAULTS["bash_inspector"])
        self.assertTrue(preferences_store.QUIET_SHIELD["immune_heal"])
        self.assertEqual(preferences_store.QUIET_SHIELD["energy"], "adaptive")
        self.assertEqual(preferences_store.QUIET_SHIELD["sensitivity"], "balanced")
        validated = preferences_store.validate(preferences_store.QUIET_SHIELD)
        self.assertTrue(validated["immune_heal"])
        self.assertFalse(validated["auto_quarantine"])

    def test_setup_core_quiet_shield_sysctl_install_and_remove(self):
        self.assertEqual(setup_core.QUIET_SHIELD_WALL, "autonomous")
        self.assertEqual(setup_core.QUIET_SHIELD_GATE, "enforce")
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            os.chmod(d, 0o755)
            target = d / "90-hearthav-quiet-shield.conf"
            prev = setup_core.install_quiet_shield_sysctl(target=target, apply=False)
            self.assertIsNone(prev)
            self.assertTrue(target.is_file())
            self.assertEqual(target.stat().st_mode & 0o777, 0o644)
            self.assertIn(b"kernel.io_uring_disabled = 1", target.read_bytes())
            self.assertIn(b"kernel.yama.ptrace_scope = 1", target.read_bytes())
            self.assertTrue(setup_core.remove_quiet_shield_sysctl(target=target))
            self.assertFalse(target.exists())
            self.assertFalse(setup_core.remove_quiet_shield_sysctl(target=target))

    def test_setup_plan_quiet_shield_options_and_explicit_opt_outs(self):
        self.assertIn("Quiet Shield", setup_plan.quiet_shield_summary())
        opts = setup_plan.quiet_shield_options(True, can_gate=True, wall_allowed=("off", "shadow", "autonomous"))
        self.assertEqual((opts.unified, opts.watch, opts.wall, opts.gate), (True, True, "autonomous", "enforce"))
        opts_shadow = setup_plan.quiet_shield_options(True, can_gate=False, wall_allowed=("off", "shadow"))
        self.assertEqual((opts_shadow.wall, opts_shadow.gate), ("shadow", "off"))

        base = setup_plan.Options(True, True, False, "off", "off")
        args = SimpleNamespace(quiet_shield=True, wall="off", gate=None, scanner_only=False, no_unified=False)
        setup_plan.apply_quiet_shield_args(
            base, args, available=True,
            wall_options_fn=lambda: (("off", "shadow", "autonomous"), ""),
            gate_eligible_fn=lambda: True,
            installed=False,
        )
        # Fresh install: explicit --wall off is respected; unspecified --gate receives Quiet Shield enforce.
        self.assertEqual(base.wall, "off")
        self.assertEqual(base.gate, "enforce")

        # Upgrade: saved wall="off"/gate="off" opt-outs are preserved when CLI flags are omitted.
        upgrade = setup_plan.Options(True, True, False, "off", "off")
        args_up = SimpleNamespace(quiet_shield=True, wall=None, gate=None, scanner_only=False, no_unified=False)
        setup_plan.apply_quiet_shield_args(
            upgrade, args_up, available=True,
            wall_options_fn=lambda: (("off", "shadow", "autonomous"), ""),
            gate_eligible_fn=lambda: True,
            installed=True,
        )
        self.assertEqual((upgrade.wall, upgrade.gate), ("off", "off"))

        prot = setup_plan.Protection(
            preferences.DEFAULTS.copy(), Path("/tmp"), enhanced=False, inspector=False,
            quarantine=False, pause=False, can_inspect=True, saved=False,
            immune_heal=True, can_immune=True,
        )
        ch = prot.changes()
        self.assertEqual(ch["energy"], "adaptive")
        self.assertEqual(ch["sensitivity"], "balanced")
        self.assertTrue(ch["immune_heal"])
        self.assertIn("Quiet Shield", prot.describe())

    def test_install_hearthav_sh_syntax_and_quiet_shield_defaults(self):
        for p in _paths.installer_script_paths(REPO_ROOT):
            res = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"{p}: {res.stderr}")
        text = _paths.read_installer_source(REPO_ROOT)
        self.assertIn("WANT_IMMUNE=1", text)
        self.assertIn("--no-immune-heal", text)
        self.assertIn("--no-gate", text)
        self.assertIn("--no-wall", text)
        self.assertIn("--no-sysctl", text)
        self.assertIn("90-hearthav-quiet-shield.conf", text)

    def test_loc_budgets_for_critical_python_and_rust_files(self):
        for rel, limit in (
            ("HearthAV/src/monitoring/monitor.py", 2000),
            ("HearthAV/src/monitoring/hearth_mesh.py", 2000),
            ("HearthAV/src/setup/setup_desktop.py", 2000),
            ("HearthAV/src/setup/setup_plan.py", 2000),
            ("HearthAV/src/setup/setup_core.py", 2000),
            ("HearthAV/src/audit_policy/preferences_store.py", 2000),
            ("HearthAV/core/bins/hearthd/src/service.rs", 2500),
            ("HearthAV/core/bins/hearthd/src/wall.rs", 2500),
            ("HearthAV/core/bins/hearthd/src/defenses.rs", 2500),
        ):
            lines = len((REPO_ROOT / rel).read_text(encoding="utf-8").splitlines())
            self.assertLessEqual(lines, limit, f"{rel} exceeded LOC budget ({lines} > {limit})")

    def test_setup_core_exec_without_dunder_file_polkit_and_sysctl(self):
        import ast

        core_path = REPO_ROOT / "HearthAV" / "src" / "setup" / "setup_core.py"
        core_src = core_path.read_text(encoding="utf-8")

        # 1. Zero bare __file__ Name nodes so `python3 -IBS -c <script>` never hits NameError.
        tree = ast.parse(core_src, filename="<string>")
        bare_file_refs = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Name) and n.id == "__file__"]
        self.assertEqual(bare_file_refs, [], f"Bare __file__ references in setup_core.py: {bare_file_refs}")

        # 2. Execute setup_core.py as <string> without __file__ (mirroring setup_desktop.py:866).
        ns = {"__name__": "setup_core_inline"}
        exec(compile(core_src, "<string>", "exec"), ns)
        self.assertNotIn("__file__", ns)

        polkit_disk = (REPO_ROOT / "HearthAV" / "system" / "org.hearthav.authority.policy").read_bytes()
        ctrl_polkit_disk = (REPO_ROOT / "HearthAV" / "system" / "org.hearthav.control.policy").read_bytes()
        sysctl_disk = (REPO_ROOT / "HearthAV" / "system" / "90-hearthav-quiet-shield.conf").read_bytes()
        self.assertEqual(ns["quiet_shield_sysctl_bytes"](), sysctl_disk)
        self.assertEqual(ns["_authority_polkit_policy_bytes"](), polkit_disk)
        self.assertEqual(ns["_control_polkit_policy_bytes"](), ctrl_polkit_disk)

        # 3. Install & remove both policies and sysctl via the inline <string> namespace.
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            os.chmod(d, 0o755)
            tmp_polkit = d / "org.hearthav.authority.policy"
            tmp_ctrl = d / "org.hearthav.control.policy"
            tmp_sysctl = d / "90-hearthav-quiet-shield.conf"
            self.assertTrue(ns["install_authority_polkit_policy"](target=tmp_polkit))
            self.assertTrue(ns["install_control_polkit_policy"](target=tmp_ctrl))
            self.assertIsNone(ns["install_quiet_shield_sysctl"](target=tmp_sysctl, apply=False))
            self.assertEqual(tmp_polkit.read_bytes(), polkit_disk)
            self.assertEqual(tmp_ctrl.read_bytes(), ctrl_polkit_disk)
            self.assertEqual(tmp_sysctl.read_bytes(), sysctl_disk)
            self.assertEqual(tmp_polkit.stat().st_mode & 0o777, 0o644)
            self.assertEqual(tmp_ctrl.stat().st_mode & 0o777, 0o644)
            self.assertEqual(tmp_sysctl.stat().st_mode & 0o777, 0o644)
            self.assertTrue(ns["remove_authority_polkit_policy"](target=tmp_polkit))
            self.assertTrue(ns["remove_control_polkit_policy"](target=tmp_ctrl))
            self.assertTrue(ns["remove_quiet_shield_sysctl"](target=tmp_sysctl))
            self.assertFalse(tmp_polkit.exists())
            self.assertFalse(tmp_ctrl.exists())
            self.assertFalse(tmp_sysctl.exists())

        # 4. Fresh-install rollback in switch() removes both policies and quiet-shield sysctl.
        removed = []
        with patch.object(setup_core, "remove_authority_polkit_policy", side_effect=lambda: removed.append("polkit")), \
                patch.object(setup_core, "remove_control_polkit_policy", side_effect=lambda: removed.append("ctrl_polkit")), \
                patch.object(setup_core, "remove_quiet_shield_sysctl", side_effect=lambda: removed.append("sysctl")), \
                patch.object(setup_core, "archive_state"), \
                patch.object(setup_core, "system"):
            with self.assertRaisesRegex(RuntimeError, "boom"):
                setup_core.switch({}, {}, lambda _files: (_ for _ in ()).throw(RuntimeError("boom")))
        self.assertIn("polkit", removed)
        self.assertIn("ctrl_polkit", removed)
        self.assertIn("sysctl", removed)

    def test_setup_core_default_balanced_firewall_activation(self):
        """Fresh install activates and confirms Balanced firewall; existing/disabled/refused stay safe."""
        import socket as _socket

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            cfg = d / "etc"
            cfg.mkdir(mode=0o755)
            state = d / "state"
            state.mkdir(mode=0o700)
            cli = d / "hearth-ctl"
            cli.write_text("#!/bin/sh\n", encoding="utf-8")
            cli.chmod(0o755)
            sock_path = d / "control"
            srv = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            self.addCleanup(srv.close)

            tok = "a" * 64
            files_en = {cfg / "firewall": b"enabled\n"}
            files_dis = {cfg / "firewall": b"disabled\n"}

            with patch.object(setup_core, "CONFIG", cfg):
                # 1. Fresh install: applies balanced and confirms pending token.
                calls = []
                def fake_ok(argv, **kw):
                    calls.append(argv)
                    if argv[1:4] == ["profile", "balanced", "--confirm"]:
                        return SimpleNamespace(returncode=0, stdout=f"pending {tok}\n", stderr="")
                    if argv[1:3] == ["confirm", tok]:
                        return SimpleNamespace(returncode=0, stdout="confirmed\n", stderr="")
                    raise AssertionError(f"Unexpected argv: {argv}")

                with patch.object(setup_core.subprocess, "run", side_effect=fake_ok):
                    self.assertTrue(setup_core.activate_default_firewall(
                        files_en, state_dir=state, control_socket=sock_path, cli=cli, enforce_live_root=False,
                    ))
                self.assertEqual(calls, [
                    [str(cli), "profile", "balanced", "--confirm", "30s"],
                    [str(cli), "confirm", tok],
                ])

                # 2. Existing confirmed checkpoint: never overwritten.
                (state / "fw-confirmed.toml").write_text('profile = "strict"\n', encoding="utf-8")
                with patch.object(setup_core.subprocess, "run") as m_run:
                    self.assertFalse(setup_core.activate_default_firewall(
                        files_en, state_dir=state, control_socket=sock_path, cli=cli, enforce_live_root=False,
                    ))
                    m_run.assert_not_called()
                (state / "fw-confirmed.toml").unlink()

                # 3. Firewall disabled (e.g., SELinux enforcing / no nft): skipped cleanly.
                with patch.object(setup_core.subprocess, "run") as m_run:
                    self.assertFalse(setup_core.activate_default_firewall(
                        files_dis, state_dir=state, control_socket=sock_path, cli=cli, enforce_live_root=False,
                    ))
                    m_run.assert_not_called()

                # 4. Preflight refusal (e.g., active SSH session): non-fatal False without confirm.
                with patch.object(setup_core.subprocess, "run",
                                  return_value=SimpleNamespace(returncode=1, stdout="", stderr="refused")) as m_run:
                    self.assertFalse(setup_core.activate_default_firewall(
                        files_en, state_dir=state, control_socket=sock_path, cli=cli, enforce_live_root=False,
                    ))
                    self.assertEqual(m_run.call_count, 1)

                # 5. Confirm failure rolls back pending token cleanly.
                rb_calls = []
                def fake_confirm_fail(argv, **kw):
                    rb_calls.append(argv)
                    if argv[1] == "profile":
                        return SimpleNamespace(returncode=0, stdout=f"pending {tok}\n", stderr="")
                    if argv[1] == "confirm":
                        return SimpleNamespace(returncode=1, stdout="refused\n", stderr="")
                    return SimpleNamespace(returncode=0, stdout="restored\n", stderr="")

                with patch.object(setup_core.subprocess, "run", side_effect=fake_confirm_fail):
                    self.assertFalse(setup_core.activate_default_firewall(
                        files_en, state_dir=state, control_socket=sock_path, cli=cli, enforce_live_root=False,
                    ))
                self.assertEqual(rb_calls[-1], [str(cli), "rollback", tok])


if __name__ == "__main__":
    unittest.main()

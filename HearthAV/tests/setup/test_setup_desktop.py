# SPDX-License-Identifier: GPL-2.0-only
"""Offline installer checks. Never contact a service, package manager or registry."""
import argparse
import configparser
from contextlib import redirect_stdout
import fcntl
import hashlib
import io
from itertools import product
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest.mock import Mock, call, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import setup_desktop as setup
import setup_core as core
import steam
import freshclam_status as updates

IMAGE = "sha256:" + "e" * 64
APT = ["/usr/bin/apt-get", "-o", "Dir::Etc::sourcelist=/etc/apt/sources.list.d/system.sources",
       "-o", "Dir::Etc::sourceparts=-"]


def services(*active):
    return {name: updates.Unit(name in active, name in active) for name in updates.UNITS}


class Plans(unittest.TestCase):
    def test_unified_monitor_can_start_before_cloud_network_setup(self):
        # Network initialization can precede sysinit.target on cloud images.
        # An implicit After=basic.target would make this ordering cyclic.
        unit = configparser.ConfigParser(interpolation=None)
        unit.read(ROOT / "core/system/hearthd.service")
        order = unit["Unit"]
        self.assertFalse(order.getboolean("DefaultDependencies", fallback=True))
        after = set(order["After"].split())
        self.assertTrue({"local-fs.target", "systemd-sysusers.service"} <= after)
        self.assertFalse(after & {"basic.target", "sysinit.target", "network.target", "network-pre.target"})
        self.assertIn("network-pre.target", order["Wants"].split())
        self.assertTrue({"network-pre.target", "systemd-user-sessions.service", "shutdown.target"}
                        <= set(order["Before"].split()))
        self.assertIn("shutdown.target", order["Conflicts"].split())
        # Deterministic startup failures (exit code 1) must fail immediately into
        # hearth-recovery.service without looping 5x while blocking network-pre.target
        # and systemd-user-sessions.service (display manager / login). Abnormal exits
        # (SIGKILL/OOM/crash/watchdog/timeout) still restart with FDSTORE handover.
        self.assertEqual(order["OnFailure"], "hearth-recovery.service")
        self.assertEqual(order["StartLimitBurst"], "5")
        self.assertEqual(order["StartLimitIntervalSec"], "12min")
        svc = unit["Service"]
        self.assertEqual(svc["Restart"], "on-abnormal")
        # Relaxed 15s -> 30s alongside readiness.rs 15s idle poll (HearthMesh v2 battery batching).
        self.assertEqual(svc["WatchdogSec"], "30s")
        self.assertEqual(svc["FileDescriptorStoreMax"], "512")

    def test_opt_in_journal_socket_does_not_wait_for_sysinit(self):
        unit = configparser.ConfigParser(interpolation=None)
        unit.read(ROOT / "core/system/hearth-journal.socket")
        order = unit["Unit"]
        self.assertFalse(order.getboolean("DefaultDependencies", fallback=True))
        self.assertEqual(order["ConditionPathExists"], "/etc/hearthd/journal")
        self.assertIn("systemd-sysusers.service", order["After"].split())
        self.assertFalse(set(order["After"].split()) & {"basic.target", "sysinit.target"})
        self.assertTrue({"hearthd.service", "sockets.target", "shutdown.target"}
                        <= set(order["Before"].split()))
        self.assertIn("shutdown.target", order["Conflicts"].split())

    def test_distribution_routing(self):
        for name, like, expected in (("steamos", "arch", "steam"), ("steamos", "debian", "steam"),
                                     ("ubuntu", "debian", "apt"), ("debian", "", "apt"),
                                     ("fedora", "", "dnf"), ("pop", "ubuntu debian", "apt"),
                                     ("derivative", "fedora", "dnf")):
            with self.subTest(name=name):
                self.assertEqual(setup.family({"ID": name, "ID_LIKE": like}), expected)
        for info, atomic in (({"ID": "other"}, False), ({"ID": "fedora"}, True),
                             ({"ID": "fedora", "VARIANT_ID": "silverblue"}, False)):
            with self.assertRaises(ValueError):
                setup.family(info, atomic)

    def test_primary_family_precedes_fallback_and_ambiguous_derivatives_stop(self):
        self.assertEqual(setup.family({"ID": "fedora", "ID_LIKE": "debian"}), "dnf")
        self.assertEqual(setup.family({"ID": "ubuntu", "ID_LIKE": "fedora"}), "apt")
        self.assertEqual(setup.family({"ID": "derived", "ID_LIKE": "ubuntu debian"}), "apt")
        for likes in ("debian fedora", "fedora ubuntu"):
            with self.subTest(likes=likes), self.assertRaises(ValueError):
                setup.family({"ID": "derived", "ID_LIKE": likes})
        for variant in ("silverblue", "kinoite", "sericea", "onyx", "coreos",
                        "sway-atomic", "budgie-atomic", "cosmic-atomic"):
            with self.subTest(variant=variant), self.assertRaisesRegex(ValueError, "read-only"):
                setup.family({"ID": "fedora", "VARIANT_ID": variant})
        self.assertEqual(setup.family({"ID": "steamos"}, atomic=True), "steam")

    def test_enterprise_10_does_not_need_optional_window_positioning(self):
        rocky = {"ID": "rocky", "ID_LIKE": "rhel centos fedora", "VERSION_ID": "10.3"}
        kind = setup.family(rocky)
        self.assertNotIn("gtk-layer-shell", setup.PACKAGES[kind])
        self.assertIn("gtk-layer-shell", setup.PACKAGES["dnf"])
        self.assertEqual(set(setup.PACKAGES[kind]), set(setup.PACKAGES["dnf"]) - {"gtk-layer-shell"})
        for other in (dict(rocky, ID="fedora"),
                      dict(rocky, ID_LIKE="fedora"), dict(rocky, VERSION_ID="100.3")):
            self.assertEqual(setup.family(other), "dnf")
        for el9 in (dict(rocky, VERSION_ID="9.7"), {"ID": "rhel", "VERSION_ID": "9.4"},
                    {"ID": "almalinux", "ID_LIKE": "rhel centos fedora", "VERSION_ID": "9.5"}):
            self.assertEqual(setup.family(el9), "dnf-el9")
        self.assertEqual(setup.family({"ID": "rhel", "VERSION_ID": "10.0"}), "dnf-el10")
        for other in (dict(rocky, ID_LIKE="rhel"), dict(rocky, ID_LIKE="rhel fedora debian"),
                      dict(rocky, VARIANT_ID="silverblue")):
            with self.assertRaises(ValueError):
                setup.family(other)

    def test_enterprise_10_dnf_plan_preserves_tools_without_enabling_sources(self):
        kind = setup.family({"ID": "rocky", "ID_LIKE": "rhel centos fedora", "VERSION_ID": "10"})
        for unified, absent in product((False, True), ((), ("clamav-devel", "clamav-freshclam"))):
            names = setup.PACKAGES[kind] + (setup.UNIFIED_PACKAGES[kind] if unified else ())
            lines = [f"package {p} is not installed\n" if p in absent else f"{p}\tx86_64\tinstalled\n"
                     for p in names]
            reply = Mock(returncode=len(absent), stdout="".join(lines), stderr="")
            with self.subTest(unified=unified, absent=absent), \
                    patch.object(setup.platform, "machine", return_value="x86_64"), \
                    patch.object(setup, "read_units", return_value=services(setup.UPDATER)), \
                    patch.object(setup.subprocess, "run", return_value=reply) as run:
                packages, commands = setup.native_plan(kind, unified)
                self.assertEqual(packages, list(absent))
                expected = ["install", *absent] if absent else ["upgrade", "clamav-devel", "clamav-freshclam"]
                self.assertEqual(commands, [["/usr/bin/dnf", "-y", "--refresh", *expected]])
                query = run.call_args.args[0]
                self.assertEqual(query[0], "/usr/bin/rpm")
                self.assertEqual("nftables" in query, unified)
                self.assertEqual("elfutils-libelf" in query, unified)
                self.assertNotIn("gtk-layer-shell", query)
                self.assertIn("gtk3", query)
                self.assertIn("clamav-freshclam", query)
                run.assert_called_once()

    def test_preflight_matrix_with_simulated_managers_and_kernel(self):
        with patch.object(setup.platform, "freedesktop_os_release") as release, patch.object(
                setup.platform, "machine", return_value="x86_64"), patch("ctypes.CDLL") as libc, \
                patch.object(setup.guard, "managed_generation", return_value=None), patch.object(
                setup.os.path, "lexists", return_value=False), patch.object(Path, "exists", return_value=False), \
                patch.object(setup.os, "access", return_value=True), \
                patch.object(Path, "is_dir", return_value=True), patch.object(Path, "is_file", return_value=False), \
                patch.object(setup.subprocess, "run", side_effect=AssertionError("No package manager calls")):
            cases = (("ubuntu", "apt", "/usr/bin/apt-get"), ("debian", "apt", "/usr/bin/apt-get"),
                     ("pop", "apt", "/usr/bin/apt-get"), ("linuxmint", "apt", "/usr/bin/apt-get"),
                     ("fedora", "dnf", "/usr/bin/dnf"), ("steamos", "steam", steam.PODMAN))
            for name, kind, manager in cases:
                with self.subTest(name=name):
                    release.return_value = {"ID": name}
                    libc.return_value.syscall.return_value = 3
                    with patch.object(Path, "is_file", new=lambda path: str(path) == manager):
                        self.assertEqual(setup.preflight(), (kind, name))
                    with self.assertRaises(ValueError):
                        setup.preflight()
                    libc.return_value.syscall.return_value = 1
                    with patch.object(Path, "is_file", new=lambda path: str(path) == manager):
                        self.assertEqual(setup.preflight(), (kind, name))
                    libc.return_value.syscall.return_value = -1
                    with self.assertRaisesRegex(ValueError, "Landlock"):
                        setup.preflight()

    def test_manager_actions_update_engine_and_only_install_other_missing_packages(self):
        with patch.object(setup.setup_apt, "command", return_value=APT), \
                patch.object(setup, "read_units", return_value=services()), patch.object(
                setup, "missing", side_effect=[["libclamav-dev"], ["clamav-devel"]]):
            apt = setup.native_plan("apt")[1]
            dnf = setup.native_plan("dnf")[1]
        self.assertEqual(apt[0], [*APT, "update"])
        self.assertEqual(apt[1], [*APT, "-y", "--no-remove", "install", "libclamav-dev",
                                  "clamav-freshclam"])
        self.assertEqual(dnf[:2], [["/usr/bin/dnf", "-y", "--refresh", "install", "clamav-devel"],
                                   ["/usr/bin/dnf", "-y", "--refresh", "upgrade", "clamav-freshclam"]])
        for plan in (apt, dnf):
            self.assertEqual(plan[-1], [setup.SYSTEMCTL, "enable", "--now", setup.UPDATER])
        with patch.object(setup, "missing", return_value=[]), patch.object(
                setup, "read_units", return_value=services(setup.UPDATER)):
            self.assertEqual(setup.native_plan("dnf"), ([], [
                ["/usr/bin/dnf", "-y", "--refresh", "upgrade", "clamav-devel", "clamav-freshclam"]]))

    def test_inventory_batches_native_multiarch_and_absent_packages(self):
        names = ("gcc", "headers", "runtime", "docs", "absent")
        for kind, arch, generic, status in (("apt", "amd64", "all", 1), ("dnf", "x86_64", "noarch", 3)):
            data = (f"gcc\t{arch}\tinstalled\ngcc\ti386\tinstalled\nheaders\ti386\tinstalled\n"
                    f"runtime\t{arch}\tinstalled\ndocs\t{generic}\tinstalled\n")
            unified = setup.UNIFIED_PACKAGES[kind]
            absent = ("absent", *unified)
            diagnostic = ""
            if kind == "apt":
                diagnostic = "".join(f"dpkg-query: no packages found matching {p}\n" for p in absent)
            else:
                data += "".join(f"package {p} is not installed\n" for p in absent)
            response = Mock(returncode=status, stdout=data, stderr=diagnostic)
            with self.subTest(kind=kind), patch.dict(setup.PACKAGES, {kind: names}), \
                    patch.object(setup.platform, "machine", return_value="x86_64"), \
                    patch.object(setup.subprocess, "run", return_value=response) as run:
                self.assertEqual(setup.missing(kind, unified=True), ["headers", *absent])
                run.assert_called_once()
                expected_names = [*names, *unified]
                self.assertEqual(run.call_args.args[0][-len(expected_names):], expected_names)
                self.assertEqual(run.call_args.kwargs["env"]["LC_ALL"], "C")

    def test_apt_incomplete_packages_and_alternate_architectures(self):
        for machine, arch in (("aarch64", "arm64"), ("riscv64", "riscv64"), ("ppc64le", "ppc64el")):
            data = f"gcc\t{arch}\tinstalled\nheaders\t{arch}\tunpacked\nextra\t\tnot-installed\n"
            with self.subTest(machine=machine), patch.dict(setup.PACKAGES, {"apt": ("gcc", "headers", "extra")}), \
                    patch.object(setup.platform, "machine", return_value=machine), patch.object(
                        setup.subprocess, "run", return_value=Mock(returncode=0, stdout=data, stderr="")):
                self.assertEqual(setup.missing("apt"), ["headers", "extra"])

    def test_package_inventory_failure_stops_before_service_planning(self):
        for kind in ("apt", "dnf"):
            for error in (FileNotFoundError(), subprocess.TimeoutExpired("query", 15),
                          Mock(returncode=2, stdout="", stderr="database unavailable"),
                          Mock(returncode=1, stdout="", stderr=""), Mock(returncode=0, stdout="", stderr=""),
                          Mock(returncode=0, stdout="unknown\tarch\tinstalled\n", stderr=""),
                          Mock(returncode=0, stdout="gcc\t\tinstalled\n", stderr=""),
                          Mock(returncode=0, stdout="malformed\n", stderr="")):
                with self.subTest(kind=kind, error=error), patch.object(
                        setup.subprocess, "run", side_effect=[error]), patch.object(setup, "read_units") as units:
                    with self.assertRaisesRegex(ValueError, "package manager"):
                        setup.native_plan(kind)
                    units.assert_not_called()

    def test_debian_package_enables_competing_boot_jobs(self):
        guide = Mock(ui=True)
        units = {setup.UPDATER, setup.TIMER, setup.ONCE}

        def authorize(command, *args):
            if "disable" in command:
                units.difference_update(command[4:])

        with patch.object(setup, "read_units", side_effect=lambda: services(*units)), patch.object(
                setup.guard, "definitions", return_value=[]), patch.object(setup, "run", side_effect=authorize) as run:
            setup.prepare_native(guide, [["/usr/bin/apt-get", "install", "clamav-freshclam"],
                                         [setup.SYSTEMCTL, "enable", "--now", setup.UPDATER]])
        self.assertEqual([call.args[0][1:] for call in run.call_args_list[1:]], [
            [setup.SYSTEMCTL, "disable", "--now", setup.TIMER, setup.ONCE],
            [setup.SYSTEMCTL, "start", setup.UPDATER]])

    def test_changed_service_plan_is_never_replayed(self):
        old = [[setup.SYSTEMCTL, "enable", "--now", setup.UPDATER]]
        with patch.object(setup, "update_plan", return_value=[]), patch.object(setup, "run") as run, \
                patch.object(setup.guard, "definitions", return_value=[]):
            setup.prepare_native(Mock(ui=True), old)
            run.assert_not_called()
        with patch.object(setup, "update_plan", return_value=old), patch.object(setup, "run") as run, \
                self.assertRaisesRegex(ValueError, "changed"):
            setup.prepare_native(Mock(ui=True), [])
        run.assert_not_called()

    def test_initial_definitions_wait_checks_the_deadline_and_counts_service_time(self):
        for ready, query_cost, changed in ((0, 0, False), (600, 0, False), (None, 0, False),
                                            (None, 3, False), (None, 3, True)):
            now = 0
            observed = []
            plans = 0

            def advance(seconds):
                nonlocal now
                self.assertGreater(seconds, 0)
                self.assertLessEqual(seconds, 5)
                now += seconds

            def plan():
                nonlocal plans
                plans += 1
                if plans > 1 and query_cost:
                    advance(query_cost)
                if changed and now >= 60:
                    return [[setup.SYSTEMCTL, "start", setup.UPDATER]]
                return []

            def definitions():
                observed.append(now)
                return [] if ready is not None and now >= ready else ["main_database_missing"]

            with self.subTest(ready=ready, cost=query_cost, changed=changed), patch.object(
                    setup, "time", Mock(monotonic=lambda: now, sleep=advance)), patch.object(
                    setup, "update_plan", side_effect=plan), patch.object(setup, "run") as run, patch.object(
                    setup.guard, "definitions", side_effect=definitions):
                if ready is not None:
                    setup.prepare_native(Mock(ui=True), [])
                    self.assertEqual(observed[-1], ready)
                else:
                    with self.assertRaisesRegex(ValueError, "FreshClam") as error:
                        setup.prepare_native(Mock(ui=False), [])
                    if not changed:
                        self.assertIn("space", str(error.exception))
                        self.assertGreaterEqual(observed[-1], 600)
                self.assertLessEqual(now, (65 if changed else 600) + query_cost)
                self.assertLessEqual(len(observed), 121)
                self.assertEqual(plans, len(observed) + 1 + int(changed))
                run.assert_not_called()

    def test_daemon_and_one_competing_job(self):
        for job in (setup.TIMER, setup.ONCE):
            with self.subTest(job=job), patch.object(
                    setup, "read_units", return_value=services(setup.UPDATER, job)):
                self.assertEqual(setup.update_plan(), [
                    [setup.SYSTEMCTL, "disable", "--now", job],
                    [setup.SYSTEMCTL, "start", setup.UPDATER]])
                # Refuse to announce success if the units still compete afterwards.
                with patch.object(setup, "run"), patch.object(setup.guard, "definitions", return_value=[]), \
                        self.assertRaisesRegex(ValueError, "FreshClam"):
                    setup.prepare_native(Mock(ui=True), setup.update_plan())

    def test_freshclam_plans_converge_or_request_review(self):
        for state in product((False, True), repeat=6):
            daemon, running, timer, ticking, boot, updating = state
            enabled = {setup.UPDATER: daemon, setup.TIMER: timer, setup.ONCE: boot}
            active = {setup.UPDATER: running, setup.TIMER: ticking, setup.ONCE: updating}

            def read_units():
                return {name: updates.Unit(enabled[name], active[name]) for name in updates.UNITS}

            with self.subTest(state=state), patch.object(setup, "read_units", side_effect=read_units), \
                    patch.object(setup.guard, "definitions", return_value=[]):
                if ((ticking and not timer) or (not daemon and (timer or boot) and (running or not ticking))
                        or (updating and not boot and (daemon or not ticking))):
                    with self.assertRaisesRegex(ValueError, "FreshClam"):
                        setup.update_plan()
                    continue
                for tool, action, *args in setup.update_plan():
                    self.assertEqual(tool, setup.SYSTEMCTL)
                    self.assertIn(action, ("enable", "disable", "start"))
                    for unit in args:
                        if unit != "--now":
                            if action != "start":
                                enabled[unit] = action == "enable"
                            active[unit] = action != "disable"
                self.assertEqual(setup.update_plan(), [])
                self.assertNotEqual(active[setup.UPDATER], active[setup.TIMER])
                for unit in (setup.UPDATER, setup.TIMER):
                    self.assertEqual(active[unit], enabled[unit])
                self.assertFalse(enabled[setup.UPDATER] and enabled[setup.ONCE])
                self.assertFalse(active[setup.UPDATER] and active[setup.ONCE])

    def test_service_snapshot_distinguishes_static_missing_and_unknown_units(self):
        daemon = f"Id={setup.UPDATER}\nLoadState=loaded\nUnitFileState=enabled\nActiveState=active"
        timer = f"Id={setup.TIMER}\nLoadState=not-found\nUnitFileState=\nActiveState=inactive"
        once = f"Id={setup.ONCE}\nLoadState=loaded\nUnitFileState=static\nActiveState=inactive"
        normal = "\n\n".join((timer, once, daemon))
        with patch.object(setup.subprocess, "run") as query:
            query.return_value = Mock(returncode=0, stdout=normal)
            self.assertEqual(setup.update_plan(), [])
            query.assert_called_once()
            self.assertEqual(query.call_args.args[0][-3:], list(updates.UNITS))
            query.return_value.stdout = normal.replace("static", "enabled")
            self.assertEqual(setup.update_plan()[0][-1], setup.ONCE)
            for transcript in (normal.replace("enabled", "enabled-runtime"),
                               normal.replace("static", "alias"),
                               normal.replace("static", "indirect"),
                               normal.replace("static", "generated")):
                with self.subTest(accepted=transcript):
                    query.return_value.stdout = transcript
                    self.assertEqual(setup.update_plan(), [])
            for transcript in (normal.replace("loaded", "error"),
                               normal.replace("static", "bad-state"), normal.replace("inactive", "deactivating"),
                               normal.replace("static\nActiveState=inactive", "static\nActiveState=activating"),
                               normal.replace(timer, once), normal.replace(once, ""), ""):
                with self.subTest(transcript=transcript), self.assertRaisesRegex(ValueError, "FreshClam"):
                    query.return_value.stdout = transcript
                    setup.update_plan()
            query.return_value = Mock(returncode=1, stdout=normal)
            with self.assertRaisesRegex(ValueError, "FreshClam"):
                setup.update_plan()

    def test_daemon_must_exist_after_install_or_be_replaced_by_a_healthy_schedule(self):
        units = {name: updates.Unit(False, False, available=False) for name in updates.UNITS}
        with patch.object(setup, "read_units", return_value=units):
            self.assertEqual(setup.update_plan(installing=True)[0][-1], setup.UPDATER)
            with self.assertRaisesRegex(ValueError, "missing or masked"):
                setup.update_plan()
            units[setup.TIMER] = updates.Unit(True, True)
            with patch.object(setup.guard, "definitions", return_value=[]):
                self.assertEqual(setup.update_plan(), [])

    def test_unified_offer_matches_account_and_platform_requirements(self):
        with patch.object(setup.os, "getuid", return_value=1000), patch.object(
                setup.platform, "machine", return_value="x86_64"), patch.object(Path, "exists", return_value=True), \
                patch.object(Path, "is_file", return_value=True), patch.object(core.pwd, "getpwuid") as account:
            account.return_value = Mock(pw_dir="/home/pat", pw_name="pat")
            self.assertTrue(setup.supported("apt"))
            self.assertFalse(setup.supported("steam"))
            with patch.object(setup.platform, "machine", return_value="aarch64"):
                self.assertFalse(setup.supported("apt"))
            with patch.object(setup.platform, "machine", return_value="aarch64"), \
                    patch.object(core, "CORE_ARCH", "aarch64"):
                self.assertTrue(setup.supported("apt"))
            with patch.object(core, "CORE_ARCH", "aarch64"):
                self.assertFalse(setup.supported("apt"))
            account.return_value.pw_dir = "/srv/users/pat"
            self.assertFalse(setup.supported("dnf"))
            with self.assertRaisesRegex(ValueError, "account"):
                core.change("install", 1000)
            account.side_effect = KeyError
            self.assertFalse(setup.supported("apt"))

    def test_fedora_uses_clamav_dependency_for_openssl(self):
        self.assertIn("clamav-devel", setup.PACKAGES["dnf"])
        self.assertNotIn("openssl-devel", setup.PACKAGES["dnf"])

    def test_no_competing_updater(self):
        with patch.object(setup.setup_apt, "command", return_value=APT), \
                patch.object(setup, "missing", return_value=[]), patch.object(
                setup, "read_units", return_value=services(setup.TIMER)):
            with patch.object(setup.guard, "definitions", return_value=[]):
                self.assertEqual(setup.native_plan("apt")[1], [[*APT, "update"],
                    [*APT, "-y", "--no-remove", "install", "libclamav-dev", "clamav-freshclam"]])
                setup.prepare_native(Mock(), [])
            with patch.object(setup.guard, "definitions", return_value=["daily_database_age"]), \
                    self.assertRaisesRegex(ValueError, "scheduled"):
                setup.native_plan("apt")

    def test_steam_app_has_no_network_and_updater_has_no_home(self):
        with patch.dict(os.environ, {"WAYLAND_DISPLAY": "", "DISPLAY": ":1", "XAUTHORITY": "/missing"}), \
                patch.object(steam, "_is_dir_nofollow", return_value=True), \
                patch.object(steam, "_is_socket_nofollow", side_effect=lambda p: str(p) == "/tmp/.X11-unix/X1"):
            gui = steam.run(IMAGE, "hearthav", "gui", app=Path("/test"), database=steam.DATABASE, display=True)
        self.assertIn("--network=none", gui)
        self.assertIn("--userns=keep-id", gui)
        self.assertIn("--cap-drop=all", gui)
        self.assertIn(f"{steam.DATABASE}:/var/lib/clamav:ro", gui)
        self.assertIn(f"{Path.home()}:{Path.home()}:rw", gui)
        update = steam.updater(IMAGE)
        self.assertEqual(update.count("-v"), 1)
        self.assertIn(f"{steam.DATABASE}:/var/lib/clamav:rw", update)
        self.assertNotIn("--network=none", update)
        with self.assertRaises(ValueError):
            steam.updater("--privileged")

    def test_steam_refreshes_incomplete_definitions_before_launch(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root/"image.id").write_text(IMAGE)
            db = root/"db"
            db.mkdir()
            for name in ("main.cvd", "bytecode.cld", "daily.cld"):
                (db/name).write_bytes(b"test")
            with patch.multiple(steam, __file__=str(root/"steam.py"), DATABASE=db), patch.object(
                    steam, "notify") as notice, patch.dict(os.environ, HOME=temp, WAYLAND_DISPLAY="", DISPLAY=":1",
                                                 XAUTHORITY="/missing"), patch.object(
                    steam, "_is_dir_nofollow", return_value=True), patch.object(
                    steam, "_is_socket_nofollow", side_effect=lambda p: str(p) == "/tmp/.X11-unix/X1"), patch.object(
                    steam.subprocess, "Popen", side_effect=FileNotFoundError), patch.object(
                    steam.subprocess, "run") as run:
                steam.launch()
                notice.assert_not_called()
                self.assertEqual(run.call_count, 1)
                self.assertIn("--network=none", run.call_args.args[0])
                for name in ("main.cvd", "bytecode.cld", "daily.cld"):
                    with self.subTest(name=name):
                        run.reset_mock()
                        (db/name).unlink()
                        (db/"daily.cid").write_bytes(b"unrelated")
                        steam.launch()
                        self.assertIn("threat list", notice.call_args.args[0])
                        notice.reset_mock()
                        (db/name).write_bytes(b"test")
                        self.assertIn("/usr/bin/freshclam", run.call_args_list[0].args[0])
                        self.assertIn("--network=none", run.call_args.args[0])
                for age in (86400, -3601):
                    with self.subTest(age=age):
                        run.reset_mock()
                        os.utime(db/"daily.cld", (time.time()-age,)*2)
                        steam.launch()
                        self.assertIn("/usr/bin/freshclam", run.call_args_list[0].args[0])


class Install(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o077))
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name) / "Test User"
        self.home.mkdir(mode=0o700)
        self.app = self.home/".local/share/hearthav-desktop"
        self.entry = self.app.parent/"applications/hearthav-desktop.desktop"
        self.guide = Mock(ui=None)
        self.args = argparse.Namespace(check=False, remove=False)
        for context in (patch.dict(os.environ, HOME=str(self.home)),
                        patch.multiple(setup, APP=self.app, SHORTCUT=self.entry),
                        patch.object(steam, "DATABASE", self.app.parent/"hearthav-definitions"),
                        patch.object(setup, "preflight", return_value=("apt", "Test Linux")),
                        # This desktop fixture must not discover the host's EFI variables
                        # or probe real release packages beside the checkout.
                        patch.object(setup, "offline_capable", return_value=False),
                        patch.object(setup.setup_stage, "runtime_snapshot",
                                     return_value=dict(proc_self_fd=True, seccomp_mode=2, memory={
                                         "available_mib": 4096, "visible_cgroup_max_mib": None})),
                        patch.object(setup, "executable", return_value=True),
                        patch.object(setup, "current_options", return_value=setup.Options()),
                        patch.object(setup, "supported", return_value=False),
                        patch.object(setup, "native_plan", return_value=([], [])),
                        patch.object(setup, "apply_protection"),
                        patch.object(setup, "read_units", return_value=services(setup.UPDATER)),
                        patch.object(setup.guard, "definitions", return_value=[]),
                        patch.object(setup, "watch_state", return_value=(True, True)),
                        patch.object(setup.subprocess, "run", side_effect=AssertionError("Unexpected process"))):
            context.start()
            self.addCleanup(context.stop)

    def install_manual(self):
        # Establish an app without a sign-in service for the rollback fixtures.
        with patch.object(setup, "run"), patch.object(self.args, "scanner_only", True, create=True):
            setup.main(self.guide, self.args)

    def test_explicit_no_rescue_skips_discovery_and_export(self):
        with patch.object(setup, "offline_sources") as sources, patch.object(setup.rescue_iso, "export") as export, \
                patch.object(self.args, "rescue", False, create=True), patch.object(setup, "install") as install:
            setup.main(self.guide, self.args)
            install.assert_called_once()
            self.assertFalse(install.call_args.args[-1].rescue)
            sources.assert_not_called()
            export.assert_not_called()

    def test_cancel_and_check_do_not_write_files(self):
        self.guide.message.return_value = False
        setup.main(self.guide, self.args)
        self.assertEqual(list(self.home.iterdir()), [])
        self.args.check = True
        with redirect_stdout(io.StringIO()) as out:
            setup.main(self.guide, self.args)
        self.assertIn(setup.guard.RELEASE, out.getvalue())
        self.assertIn("No changes made", out.getvalue())
        self.assertEqual(list(self.home.iterdir()), [])

    def test_source_gui_reports_only_committed_choices_and_skips_removal(self):
        result = self.home / "result"
        self.guide.ui = self.guide.wizard = True
        self.guide.configure.return_value = False
        with patch.dict(os.environ, HEARTH_SOURCE_INSTALL="1", HEARTH_RESULT=str(result)), \
                patch.object(setup, "existing", return_value=True), patch.object(setup, "install") as install, \
                patch.object(setup, "completion", return_value=("Installed", False)), \
                patch.object(setup.subprocess, "Popen", side_effect=OSError("launch failed")):
            self.assertEqual(setup.execute(self.guide, self.args), 130)
            self.guide.maintenance.assert_not_called()
            self.assertFalse(result.exists())
            install.assert_not_called()
            self.guide.configure.return_value = True

            def commit(guide, kind, plans, before, options):
                options.desktop = options.watch = True
                options.protection = None

            install.side_effect = commit
            self.assertEqual(setup.execute(self.guide, self.args), 0)
            self.assertEqual(result.read_text(), "0 1 0 1 0 0 0 0 0 0\n")
            self.assertIn("couldn’t open", self.guide.message.call_args.args[0])
            options = setup.Options(unified=True)
            setup._source_result(options)
            self.assertTrue(options.warnings)
            self.assertEqual(result.read_text(), "0 1 0 1 0 0 0 0 0 0\n")

    def test_source_result_preserves_all_gate_modes(self):
        for unified, gate, expected in (
            (True, "off", "1 0 0 0 0 0 0 0 0 0\n"),
            (True, "enforce", "1 0 0 0 0 0 0 0 0 1\n"),
            (True, "shadow", "1 0 0 0 0 0 0 0 0 2\n"),
            (False, "enforce", "0 0 0 0 0 0 0 0 0 0\n"),
            (False, "shadow", "0 0 0 0 0 0 0 0 0 0\n"),
        ):
            with self.subTest(unified=unified, gate=gate):
                result = self.home / f"result-{unified}-{gate}"
                options = setup.Options(unified=unified, gate=gate)
                with patch.dict(os.environ, HEARTH_SOURCE_INSTALL="1", HEARTH_RESULT=str(result)):
                    setup._source_result(options)
                self.assertEqual(result.read_text(), expected)
                self.assertFalse(options.warnings)

    def test_gate_dir_eligibility_allows_upg_0775_and_rejects_shared_world_or_links(self):
        downloads = self.home / "Downloads"
        self.home.chmod(0o755)

        # Missing ~/Downloads is rejected unless allow_missing_downloads=True.
        self.assertFalse(setup.gate_dir_eligible(self.home))
        self.assertTrue(setup.gate_dir_eligible(self.home, allow_missing_downloads=True))

        # Dangling and live symlinks are rejected even with allow_missing_downloads=True.
        downloads.symlink_to(self.home / "nonexistent")
        self.assertFalse(setup.gate_dir_eligible(self.home))
        self.assertFalse(setup.gate_dir_eligible(self.home, allow_missing_downloads=True))
        real_target = self.home / "RealDownloads"
        real_target.mkdir(mode=0o755)
        downloads.unlink()
        downloads.symlink_to(real_target)
        self.assertFalse(setup.gate_dir_eligible(self.home))
        self.assertFalse(setup.gate_dir_eligible(self.home, allow_missing_downloads=True))
        downloads.unlink()

        # Real directory with 0755 passes.
        downloads.mkdir(mode=0o755)
        downloads.chmod(0o755)
        self.assertTrue(setup.gate_dir_eligible(self.home))

        # 0775 on Downloads or home passes for a User Private Group, fails for a shared group.
        downloads.chmod(0o775)
        with patch.object(setup.guard, "personal_group", return_value=True):
            self.assertTrue(setup.gate_dir_eligible(self.home))
        with patch.object(setup.guard, "personal_group", return_value=False):
            self.assertFalse(setup.gate_dir_eligible(self.home))

        self.home.chmod(0o775)
        downloads.chmod(0o755)
        with patch.object(setup.guard, "personal_group", return_value=True):
            self.assertTrue(setup.gate_dir_eligible(self.home))
        with patch.object(setup.guard, "personal_group", return_value=False):
            self.assertFalse(setup.gate_dir_eligible(self.home))
        self.home.chmod(0o755)

        # World-writable (0777) is always rejected, even when personal_group is True.
        downloads.chmod(0o777)
        with patch.object(setup.guard, "personal_group", return_value=True):
            self.assertFalse(setup.gate_dir_eligible(self.home))

        # End-to-end check in setup.main(--unified --gate enforce): UPG 0775 succeeds, shared 0775 fails.
        downloads.chmod(0o775)
        setup.supported.return_value = True
        self.args.unified = True
        self.args.gate = "enforce"
        self.args.check = True
        with patch.object(setup.guard, "personal_group", return_value=True), \
                patch.object(setup, "wall_options", return_value=(core.WALL_MODES, None)), \
                redirect_stdout(io.StringIO()) as out:
            setup.main(self.guide, self.args)
        self.assertIn("HearthGate · Check direct launches from ~/Downloads", out.getvalue())
        with patch.object(setup.guard, "personal_group", return_value=False), \
                patch.object(setup, "wall_options", return_value=(core.WALL_MODES, None)), \
                self.assertRaisesRegex(ValueError, "HearthGate needs an existing ~/Downloads directory"):
            setup.main(self.guide, self.args)

    def test_finish_activation_focused_prompt_cancel_130_and_core_only_update(self):
        downloads = self.home / "Downloads"
        downloads.mkdir(mode=0o755)
        downloads.chmod(0o755)
        setup.supported.return_value = True
        prior = setup.Options(True, True, False, "off", "enforce")
        setup.current_options.return_value = prior
        self.args.finish_activation = True
        self.args.unified = True
        self.args.wall = "autonomous"
        self.args.gate = "enforce"
        self.guide.ui = self.guide.wizard = True
        self.guide.confirm_activation = Mock(return_value=False)

        # 1. Dismissing "Remind me later" returns exit code 130 without touching maintenance/configure/core.
        with patch.object(setup, "existing", return_value=True), \
                patch.object(setup, "wall_options", return_value=(core.WALL_MODES, None)), \
                patch.object(setup, "_core_already_activated", return_value=False), \
                patch.object(setup, "suspend_watch") as suspend, \
                patch.object(setup, "admin_core") as admin, \
                patch.object(setup, "install") as full_install:
            self.assertEqual(setup.execute(self.guide, self.args), 130)
            self.guide.maintenance.assert_not_called()
            self.guide.configure.assert_not_called()
            self.guide.confirm_activation.assert_called_once_with("Automatic limits", "Check and block (~/Downloads)", note=None)
            suspend.assert_not_called()
            admin.assert_not_called()
            full_install.assert_not_called()

        # 2. Accepting performs core-only activation (pausing/resuming monitor) without full reinstall.
        self.guide.confirm_activation.reset_mock()
        self.guide.confirm_activation.return_value = True
        self.guide.message.return_value = False
        live = dict(
            mode="lsm", partial=False, control=True,
            wall=dict(configured=True, active=True, healthy=True, mode="autonomous"),
            gate=dict(configured=True, active=True, healthy=True, mode="enforce"),
        )
        with patch.object(setup, "existing", return_value=True), \
                patch.object(setup, "wall_options", return_value=(core.WALL_MODES, None)), \
                patch.object(setup, "_core_already_activated", return_value=False), \
                patch.object(setup, "suspend_watch", return_value=("v1", (True, True))) as suspend, \
                patch.object(setup, "restore_watch") as restore, \
                patch.object(setup, "admin_core") as admin, \
                patch.object(setup, "_wait_core_runtime") as wait_rt, \
                patch.object(setup, "install") as full_install, \
                patch.object(setup, "background_warning", return_value=None), \
                patch("core_alerts.current_status", return_value=live):
            self.assertEqual(setup.execute(self.guide, self.args), 0)
            suspend.assert_called_once_with()
            admin.assert_called_once_with(self.guide, True, "autonomous", "enforce")
            wait_rt.assert_called_once_with(self.guide)
            restore.assert_called_once_with(("v1", (True, True)))
            full_install.assert_not_called()
            self.assertTrue(self.guide.message.call_args.args[0].startswith("BPF LSM protection is active."))

        # 3. Failed admin_core still restores the suspended background monitor.
        with patch.object(setup, "existing", return_value=True), \
                patch.object(setup, "wall_options", return_value=(core.WALL_MODES, None)), \
                patch.object(setup, "_core_already_activated", return_value=False), \
                patch.object(setup, "suspend_watch", return_value=("v1", (True, True))), \
                patch.object(setup, "restore_watch") as restore, \
                patch.object(setup, "admin_core", side_effect=ValueError("auth cancelled")):
            self.assertEqual(setup.execute(self.guide, self.args), 1)
            restore.assert_called_once_with(("v1", (True, True)))

        # 4. Already-active BPF LSM + matching defenses exits 0 silently without prompting.
        self.guide.confirm_activation.reset_mock()
        self.guide.message.reset_mock()
        with patch.object(setup, "existing", return_value=True), \
                patch.object(setup, "wall_options", return_value=(core.WALL_MODES, None)), \
                patch.object(setup, "_core_already_activated", return_value=True), \
                patch.object(setup, "admin_core") as admin:
            self.assertEqual(setup.execute(self.guide, self.args), 0)
            self.guide.confirm_activation.assert_not_called()
            self.guide.message.assert_not_called()
            admin.assert_not_called()

        # 5. Terminal cancel also returns 130 so the autostart trigger is preserved.
        self.guide.ui = self.guide.wizard = False
        self.guide.message.return_value = False
        self.args.terminal = True
        with patch.object(setup, "existing", return_value=True), \
                patch.object(setup, "wall_options", return_value=(core.WALL_MODES, None)), \
                patch.object(setup, "_core_already_activated", return_value=False), \
                patch.object(setup, "admin_core") as admin:
            self.assertEqual(setup.execute(self.guide, self.args), 130)
            admin.assert_not_called()

        # 6. Missing unified install fails cleanly instead of launching a fresh install.
        with patch.object(setup, "existing", return_value=False):
            with self.assertRaisesRegex(ValueError, "isn’t installed"):
                setup.main(self.guide, self.args)

    def test_unavailable_wall_mode_stops_before_package_or_service_work(self):
        setup.supported.return_value = True
        self.args.wall = "shadow"
        self.args.check = True
        with patch.object(setup, "wall_options", return_value=(("off",), "Inactive BPF LSM")):
            with self.assertRaisesRegex(ValueError, "Inactive BPF LSM"):
                setup.main(self.guide, self.args)
        setup.native_plan.assert_not_called()
        self.assertEqual(list(self.home.iterdir()), [])

    def test_update_keeps_both_core_modes_and_desktop_protection(self):
        setup.supported.return_value = True
        prior = setup.Options(True, True, False, "shadow", "enforce")
        setup.current_options.return_value = prior
        self.args.check = True
        (self.home / "Downloads").mkdir()
        with patch.object(setup, "existing", return_value=True), \
                patch.object(setup, "wall_options", return_value=(core.WALL_MODES, None)), \
                patch.object(setup.platform, "machine", return_value="x86_64"), \
                redirect_stdout(io.StringIO()) as output:
            setup.main(self.guide, self.args)
        for phrase in ("Enhanced monitoring", "Active immune healing", "HearthWall · Observe",
                       "HearthGate · Check direct launches", "No changes made"):
            self.assertIn(phrase, output.getvalue())
        self.assertIsNone(prior.protection)

    def test_switching_to_scanner_clears_core_modes_without_discarding_profile(self):
        setup.supported.return_value = True
        prior = setup.Options(True, True, False, "shadow", "enforce")
        setup.current_options.return_value = prior
        self.guide.ui = "zenity"
        self.guide.maintenance.return_value = "update"
        self.guide.edition.return_value = setup.Options(False, False)
        self.guide.message.side_effect = (True, False)
        with patch.object(setup, "existing", return_value=True), patch.object(setup, "install") as install:
            setup.main(self.guide, self.args)
        after = install.call_args.args[-1]
        self.assertEqual(after, setup.Options())
        self.assertFalse(after.protection.immune_heal)
        self.assertFalse(after.protection.enhanced)
        self.assertEqual((prior.wall, prior.gate), ("shadow", "enforce"))

    def test_unified_recommended_and_existing_choices_preserved(self):
        setup.supported.return_value = True
        self.guide.wizard = True
        with patch.object(setup, "install") as install:
            setup.main(self.guide, self.args)
            self.assertEqual(install.call_args.args[-1], setup.Options(True, True))
            setup.native_plan.assert_called_with("apt", True)
            with patch.object(setup, "existing", return_value=True):
                setup.main(self.guide, self.args)
                self.assertEqual(install.call_args.args[-1], setup.Options())
            self.args.scanner_only = True
            setup.main(self.guide, self.args)
            self.assertEqual(install.call_args.args[-1], setup.Options())

    def test_failed_core_activation_restores_app_and_user_service(self):
        self.install_manual()
        (self.app/"desktop.py").write_text("old version")
        setup.supported.return_value = True
        self.args.unified = True
        with patch.object(setup, "run"), patch.object(setup, "watch") as watch, patch.object(
                setup, "admin_core", side_effect=ValueError("declined")):
            def toggle(value):
                path = setup.unit_path()
                if value:
                    path.parent.mkdir(parents=True)
                    path.write_text(setup.WATCH)
                else:
                    path.unlink()
            watch.side_effect = toggle
            with self.assertRaisesRegex(ValueError, "declined"):
                setup.main(self.guide, self.args)
        self.assertFalse(setup.unit_path().exists())
        self.assertEqual((self.app/"desktop.py").read_text(), "old version")
        self.assertTrue(setup.existing())

    def test_declined_install_rolls_back_only_untouched_new_decoys(self):
        docs = self.home/"Documents"
        docs.mkdir()
        note = docs/"note.txt"
        note.write_text("personal file")
        setup.supported.return_value = True
        self.args.unified = True

        def decline(*args):
            key, = (self.home/".ssh").glob("id_*")
            key.write_text("edited")
            raise ValueError("declined")

        with patch.object(setup, "run"), patch.object(setup, "watch"), \
                patch.object(setup, "admin_core", side_effect=decline), self.assertRaisesRegex(ValueError, "declined"):
            setup.main(self.guide, self.args)
        self.assertFalse(self.app.exists() or self.entry.exists())
        self.assertEqual(list(docs.iterdir()), [note])
        self.assertEqual(note.read_text(), "personal file")
        self.assertFalse(list(self.home.glob(".local/share/.sync-profile-*/credentials.conf")))
        key, = (self.home/".ssh").glob("id_*")
        self.assertEqual(key.read_text(), "edited")

    def test_declined_upgrade_preserves_preexisting_decoys(self):
        self.install_manual()
        key, = (self.home/".ssh").glob("id_*")
        config, = self.home.glob(".local/share/.sync-profile-*/credentials.conf")
        before = {p: (p.stat().st_ino, p.read_bytes()) for p in (key, config)}
        docs = self.home/"Documents"
        docs.mkdir()
        setup.supported.return_value = True
        self.args.unified = True
        with patch.object(setup, "run"), patch.object(setup, "watch"), \
                patch.object(setup, "admin_core", side_effect=ValueError("declined")), \
                self.assertRaisesRegex(ValueError, "declined"):
            setup.main(self.guide, self.args)
        self.assertTrue(setup.existing())
        self.assertEqual(list(docs.iterdir()), [])
        self.assertEqual({p: (p.stat().st_ino, p.read_bytes()) for p in before}, before)

    def test_foreground_monitor_prevents_update_and_removal_without_blocking_preview(self):
        self.install_manual()
        before = setup.installed_files()
        with (self.home/".local/state/hearthav-desktop/monitor.lock").open("ab") as lock, \
                patch.object(setup, "install") as install, patch.object(setup, "remove") as remove:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.args.check = True
            with redirect_stdout(io.StringIO()) as out:
                setup.main(self.guide, self.args)
            self.assertIn("No changes made", out.getvalue())
            self.args.check = False
            for removing in (False, True):
                self.args.remove = removing
                with self.assertRaisesRegex(ValueError, "foreground"):
                    setup.main(self.guide, self.args)
            install.assert_not_called()
            remove.assert_not_called()
        self.assertEqual(setup.installed_files(), before)

    def test_late_start_of_foreground_monitor_preserves_previous_app(self):
        self.install_manual()
        before = setup.installed_files()
        with (self.home/".local/state/hearthav-desktop/monitor.lock").open("ab") as lock, \
                patch.object(setup, "run", side_effect=lambda *_: fcntl.flock(lock, fcntl.LOCK_EX)), \
                self.assertRaisesRegex(ValueError, "foreground"):
            setup.main(self.guide, self.args)
        self.assertEqual(setup.installed_files(), before)

    def test_declined_removal_restores_inspector_startup(self):
        import bash_inspector
        self.install_manual()
        bash_inspector.preview_startup(self.app, True)
        startup = self.home/".config/autostart/hearthav-bash-inspector.desktop"
        before = startup.read_bytes()
        setup.current_options.return_value = setup.Options(unified=True)
        self.args.remove = True
        with patch.object(setup, "admin_core", side_effect=ValueError("declined")), \
                self.assertRaisesRegex(ValueError, "declined"):
            setup.main(self.guide, self.args)
        self.assertTrue(setup.existing())
        self.assertEqual(startup.read_bytes(), before)
        with patch.object(setup, "admin_core"):
            setup.main(self.guide, self.args)
        self.assertFalse(startup.exists() or setup.existing())

    def test_user_reload_failure_restores_old_monitor_on_update_and_removal(self):
        self.install_manual()
        unit = setup.unit_path()
        unit.parent.mkdir(parents=True)
        unit.write_text(setup.WATCH)
        setup.current_options.return_value = setup.Options(watch=True)
        health = self.home/".local/state/hearthav-desktop/status.json"
        health.write_text(json.dumps(dict(pid=11, phase="Monitoring", updated=time.time(),
                                         engine="test", signatures=23, database=5, db_time=time.time())))
        for remove in (False, True):
            self.args.remove = remove
            actions = []

            def run(command, problem):
                if command[0] == setup.SYSTEMCTL:
                    actions.append(command[2])
                    if actions == ["disable", "daemon-reload"]:
                        raise ValueError("reload failed")

            with self.subTest(remove=remove), patch.object(setup, "run", side_effect=run), \
                    patch.object(setup.subprocess, "check_output", return_value=b"11"), \
                    patch.object(setup.time, "sleep", side_effect=AssertionError("Unexpected wait")), \
                    self.assertRaisesRegex(ValueError, "reload failed"):
                setup.main(self.guide, self.args)
            self.assertTrue(setup.existing())
            self.assertEqual(unit.read_text(), setup.WATCH)
            self.assertEqual(actions, ["disable", "daemon-reload", "daemon-reload", "enable"])

    def test_failed_changes_restore_exact_service_for_the_previous_installer(self):
        self.install_manual()
        unit = setup.unit_path()
        unit.parent.mkdir(parents=True)
        setup.supported.return_value = True
        setup.current_options.return_value = setup.Options(unified=True, watch=True)
        health = self.home/".local/state/hearthav-desktop/status.json"
        health.write_text(json.dumps(dict(pid=11, phase="Monitoring", updated=time.time(),
                                         engine="test", signatures=23, database=5, db_time=time.time())))
        legacy = setup.WATCH.replace("KillMode=mixed\nTimeoutStopSec=15s\n", "")
        for original in (legacy, setup.WATCH):
            for remove in (False, True):
                for stage in ("reload", "core"):
                    with self.subTest(legacy=original == legacy, remove=remove, stage=stage):
                        unit.write_text(original)
                        self.args.remove = remove
                        self.args.unified = not remove
                        actions = []
                        started = []

                        def run(command, problem):
                            if command[0] == setup.SYSTEMCTL:
                                actions.append(command[2])
                                if stage == "reload" and actions == ["disable", "daemon-reload"]:
                                    raise ValueError("reload failed")
                                if command[2] == "enable":
                                    started.append(unit.read_text())

                        with patch.object(setup, "run", side_effect=run), \
                                patch.object(setup, "admin_core", side_effect=ValueError("core failed")), \
                                patch.object(setup.subprocess, "check_output", return_value=b"11"), \
                                patch.object(setup.time, "sleep", side_effect=AssertionError("Unexpected wait")), \
                                self.assertRaisesRegex(ValueError, stage + " failed"):
                            setup.main(self.guide, self.args)
                        self.assertTrue(setup.existing())
                        self.assertEqual(unit.read_bytes(), original.encode())
                        # Under two-phase commit -> activate, admin_core runs before watch(True),
                        # so a core failure never starts the new unit and restores only the prior unit.
                        self.assertEqual(started, [original])

    def test_exact_legacy_unit_only_and_bounded_group_cleanup(self):
        path = setup.unit_path()
        path.parent.mkdir(parents=True)
        legacy = setup.WATCH.replace("KillMode=mixed\nTimeoutStopSec=15s\n", "")
        self.assertIn("KillMode=mixed\nTimeoutStopSec=15s\n", setup.WATCH)
        self.assertEqual(hashlib.sha256(legacy.encode()).hexdigest(),
                         "8bdfbff4895cc4e19c6439200b36c57b0eacf5697f6793b27f9fcc7d1d8e023d")
        with patch.object(setup, "run") as run:
            path.write_text(legacy.replace("Nice=10", "Nice=15"))
            with self.assertRaises(ValueError):
                setup.watch(False)
            run.assert_not_called()
            for valid in (setup.WATCH, legacy):
                path.write_text(valid)
                setup.watch(False)
                self.assertFalse(path.exists())
                self.assertEqual([c.args[0][2] for c in run.call_args_list], ["disable", "daemon-reload"])
                run.reset_mock()
            with self.assertRaisesRegex(ValueError, "version"):
                setup.watch(True, version=legacy.replace("Nice=10", "Nice=15"))
            self.assertFalse(path.exists())
            path.write_text(setup.WATCH)
            with self.assertRaisesRegex(ValueError, "changed"):
                setup.watch(False, version=legacy)
            self.assertEqual(path.read_text(), setup.WATCH)
            run.assert_not_called()

    def test_stopped_or_loading_monitor_is_not_ready(self):
        health = self.home/".local/state/hearthav-desktop/status.json"
        health.parent.mkdir(parents=True)

        def status(phase, age=0):
            health.write_text(json.dumps(dict(pid=11, phase=phase, updated=time.time(), engine="test",
                                              signatures=23, database=5, db_time=time.time()-age)))

        status("Scanner stopped")
        phases = iter((("Loading signatures",), ("Monitoring", 72*3600), ("Monitoring", -7200), ("Monitoring",)))
        with patch.object(setup, "run"), patch.object(setup.subprocess, "check_output", return_value=b"11"), \
                patch.object(setup.time, "sleep", side_effect=lambda _: status(*next(phases))) as pause:
            setup.watch(True)
            self.assertEqual(pause.call_count, 4)

    def test_failed_first_reload_does_not_leave_or_disable_an_unstarted_unit(self):
        with patch.object(setup, "run", side_effect=ValueError("manager unavailable")) as run, \
                self.assertRaisesRegex(ValueError, "manager unavailable"):
            setup.watch(True)
        self.assertFalse(setup.unit_path().exists())
        self.assertEqual([c.args[0][2] for c in run.call_args_list], ["daemon-reload", "daemon-reload"])

    def test_rollback_restores_app_even_if_new_unit_cannot_stop(self):
        self.install_manual()
        (self.app/"desktop.py").write_text("old version")
        self.args.unified = True
        setup.supported.return_value = True

        def run(command, problem):
            if "disable" in command:
                raise ValueError("shutdown failure")

        with patch.object(setup, "run", side_effect=run), patch.object(setup, "admin_core"), \
                patch.object(setup, "enable_watch", side_effect=ValueError("activation failure")), \
                self.assertRaisesRegex(ValueError, "activation failure.*shutdown failure"):
            setup.main(self.guide, self.args)
        self.assertEqual((self.app/"desktop.py").read_text(), "old version")
        self.assertTrue(setup.existing())

    def test_desktop_permissions_and_icon(self):
        folder = self.home/"Desktop"
        folder.mkdir()
        folder.chmod(0o775)
        with patch.object(setup.guard, "personal_group", return_value=False), self.assertRaises(ValueError):
            setup.check_folder(folder)
        with patch.object(setup.guard, "personal_group", return_value=True):
            setup.change_icon(True, False)
            self.assertEqual(setup.desktop_path().read_text(), setup.shortcut(False))
            setup.change_icon(False, False)
            folder.chmod(0o777)
            with self.assertRaises(ValueError):
                setup.check_folder(folder)

    def test_localized_desktop_never_redirects_the_fixed_shortcut(self):
        config = self.home / ".config/user-dirs.dirs"
        config.parent.mkdir()
        config.write_text('XDG_DESKTOP_DIR="$HOME/Bureau"\n')
        bureau = self.home / "Bureau"
        bureau.mkdir()
        foreign = bureau / "HearthAV.desktop"
        foreign.write_bytes(b"Existing shortcut")
        target = self.home / "Desktop"

        def preview(offered):
            self.guide.wizard = True
            self.guide.configure.return_value = False
            self.args.check = False
            setup.main(self.guide, self.args)
            self.assertIs(self.guide.configure.call_args.args[4], offered)
            self.args.check = True
            with redirect_stdout(io.StringIO()) as out:
                setup.main(setup.Guide(True), self.args)
            self.assertIn("~/Desktop/HearthAV.desktop" if offered else "existing ~/Desktop", out.getvalue())

        preview(False)
        self.assertFalse(target.exists())
        target.symlink_to(bureau, target_is_directory=True)
        preview(False)
        with self.assertRaises(ValueError):
            setup.change_icon(True, False)
        target.unlink()
        target.mkdir()
        target.chmod(0o777)
        preview(False)
        target.chmod(0o700)
        preview(True)
        setup.change_icon(True, False)
        self.assertEqual((target / "HearthAV.desktop").read_bytes(), setup.shortcut(False).encode())
        config.write_text('XDG_DESKTOP_DIR="$HOME/Escritorio"\n')
        setup.change_icon(False, False)
        self.assertEqual(foreign.read_bytes(), b"Existing shortcut")
        self.assertEqual(list(target.iterdir()), [])
        self.assertFalse((self.home / "Escritorio").exists())

    def test_launchers_and_rollback_preserve_private_data(self):
        private = self.home/".local/state/hearthav-desktop/quarantine"
        private.mkdir(parents=True)
        (private/"fixture").write_text("keep")
        with patch.object(setup, "run") as run, patch.object(self.args, "scanner_only", True, create=True):
            setup.main(self.guide, self.args)
            self.assertEqual(run.call_count, 2)
            self.assertIn("scanner.test_engine(require_current=True)", run.call_args.args[0][-2])
        self.assertTrue(setup.existing())
        self.assertIn(f'Exec="{self.app}/hearthav" gui', self.entry.read_text())
        self.assertTrue(os.access(self.app/"hearthav", os.X_OK))
        (self.app/"desktop.py").write_text("original")
        with patch.object(setup, "run", side_effect=[None, ValueError("scanner failed")]):
            with self.assertRaisesRegex(ValueError, "scanner failed"):
                setup.main(self.guide, self.args)
        self.assertEqual((self.app/"desktop.py").read_text(), "original")
        with patch.object(setup, "run"), patch.object(Path, "replace", side_effect=OSError("shortcut error")):
            with self.assertRaisesRegex(OSError, "shortcut error"):
                setup.main(self.guide, self.args)
        self.assertEqual((self.app/"desktop.py").read_text(), "original")
        self.args.remove = True
        setup.main(self.guide, self.args)
        self.assertFalse(self.entry.exists() or self.app.exists())
        self.assertEqual((private/"fixture").read_text(), "keep")

    def test_steam_uses_only_rootless_podman(self):
        def build(command, *args, **kw):
            self.assertEqual(command[0], "/usr/bin/podman")
            if command[1] == "build":
                target = command[command.index("--iidfile")+1]
                target.write_text(IMAGE)
                self.assertEqual([p.name for p in command[-1].iterdir()], ["Containerfile"])
                self.assertIn("FROM docker.io/library/debian:trixie-slim", (command[-1]/"Containerfile").read_text())
        setup.preflight.return_value = ("steam", "SteamOS")
        with patch.object(setup, "run", side_effect=build) as run:
            setup.main(self.guide, self.args)
            self.assertEqual(run.call_count, 4)
        setup.native_plan.assert_not_called()
        setup.read_units.assert_not_called()
        self.assertIn("steam.py", self.entry.read_text())
        self.assertTrue(setup.existing())

    def test_steam_does_not_reuse_native_services(self):
        setup.preflight.return_value = ("steam", "SteamOS")
        for before in (setup.Options(watch=True), setup.Options(unified=True)):
            setup.current_options.return_value = before
            with self.subTest(before=before), patch.object(setup, "existing", return_value=True), \
                    patch.object(setup, "install") as install, self.assertRaisesRegex(ValueError, "native"):
                setup.main(self.guide, self.args)
            install.assert_not_called()
        setup.read_units.assert_not_called()

    def test_desktop_icon_switches_launchers_and_rolls_back(self):
        self.app.mkdir(parents=True)
        (self.app/setup.MARKER).write_text(setup.STAMP)
        self.entry.parent.mkdir()
        self.entry.write_text(setup.shortcut(True))
        setup.desktop_path().parent.mkdir()
        setup.change_icon(True, True)
        setup.current_options.return_value = setup.Options(desktop=True)
        setup.supported.return_value = True
        self.args.unified = True
        with patch.object(setup, "run"), patch.object(setup, "watch"), \
                patch.object(setup, "admin_core", side_effect=ValueError("rollback")), \
                self.assertRaisesRegex(ValueError, "rollback"):
            setup.main(self.guide, self.args)
        self.assertEqual(setup.desktop_path().read_text(), setup.shortcut(True))
        self.args.scanner_only, self.args.unified = True, False
        self.install_manual()
        self.assertEqual(setup.desktop_path().read_text(), setup.shortcut(False))
        # The launcher changed independently after the initial inspection.
        setup.desktop_path().write_text("local edit")
        with self.assertRaisesRegex(ValueError, "shortcut changed"):
            setup.change_icon(False, False)
        self.assertEqual(setup.desktop_path().read_text(), "local edit")

    def test_never_replace_or_remove_unrecognized_files(self):
        self.app.mkdir(parents=True)
        self.args.remove = True
        other = self.app/"other"
        other.write_text("unrelated")
        (self.app/setup.MARKER).write_text(setup.STAMP)
        with self.assertRaises(ValueError):
            setup.main(self.guide, self.args)
        self.assertTrue(other.exists())

    def test_removal_rechecks_inventory_after_confirmation(self):
        self.install_manual()
        self.args.remove = True
        setup.current_options.return_value = setup.Options(unified=True)
        added = self.app/"personal.txt"

        def confirm(*args, **kwargs):
            if kwargs.get("action") == "Remove HearthAV":
                added.write_text("my file")
                self.entry.write_text("my launcher")
            return True

        self.guide.message.side_effect = confirm
        with patch.object(setup, "admin_core") as core_change, self.assertRaises(ValueError):
            setup.main(self.guide, self.args)
        core_change.assert_not_called()
        self.assertEqual(added.read_text(), "my file")
        self.assertEqual(self.entry.read_text(), "my launcher")
        self.assertTrue((self.app/"hearthav").is_file())

    def test_removal_preserves_changes_during_final_authorization(self):
        self.install_manual()
        self.args.remove = True
        setup.current_options.return_value = setup.Options(unified=True)
        changed = self.app/"desktop.py"

        def edit(*args):
            changed.write_text("local changes")

        with patch.object(setup, "admin_core", side_effect=edit), self.assertRaisesRegex(ValueError, "changed"):
            setup.main(self.guide, self.args)
        self.assertEqual(changed.read_text(), "local changes")
        self.assertEqual(self.entry.read_text(), setup.shortcut(False))

    def test_removal_never_recurses_into_late_additions(self):
        self.install_manual()
        self.args.remove = True
        extra = self.app/"system/personal.txt"
        unlink = Path.unlink

        def add_after_start(path, *args, **kwargs):
            if path.parent == self.app and not extra.exists():
                extra.write_text("personal")
            unlink(path, *args, **kwargs)

        with patch.object(Path, "unlink", new=add_after_start), self.assertRaises(OSError):
            setup.main(self.guide, self.args)
        self.assertEqual(extra.read_text(), "personal")

    def test_removal_preserves_user_service_edits(self):
        self.install_manual()
        unit = setup.unit_path()
        unit.parent.mkdir(parents=True)
        self.args.remove = True
        setup.current_options.return_value = setup.Options(watch=True)
        for during_stop in (False, True):
            unit.write_text(setup.WATCH)

            def confirm(*args, **kwargs):
                if not during_stop:
                    unit.write_text("local edits")
                return True

            def stop(*args):
                unit.write_text("local edits")

            self.guide.message.side_effect = confirm
            with self.subTest(during_stop=during_stop), patch.object(setup, "run", side_effect=stop) as run, \
                    self.assertRaisesRegex(ValueError, "changed"):
                setup.main(self.guide, self.args)
            self.assertEqual(run.call_count, int(during_stop))
            self.assertEqual(unit.read_text(), "local edits")
            self.assertTrue(setup.existing())

    def test_rollback_preserves_menu_edits_and_restores_service(self):
        self.install_manual()
        (self.app/"desktop.py").write_text("previous app")
        unit = setup.unit_path()
        unit.parent.mkdir(parents=True)
        unit.write_text(setup.WATCH)
        setup.current_options.return_value = setup.Options(unified=True, watch=True)
        self.args.scanner_only = True

        def decline(*args):
            self.entry.write_text("local edits")
            raise ValueError("declined")

        with patch.object(setup, "run"), patch.object(setup, "enable_watch"), \
                patch.object(setup, "admin_core", side_effect=decline), self.assertRaises(ValueError):
            setup.main(self.guide, self.args)
        self.assertEqual(self.entry.read_text(), "local edits")
        self.assertEqual(unit.read_text(), setup.WATCH)
        self.assertEqual((self.app/"desktop.py").read_text(), "previous app")

    def test_symlinked_output_or_shortcut_is_rejected(self):
        self.entry.parent.mkdir(parents=True)
        self.entry.symlink_to(self.home/"missing")
        with self.assertRaises(ValueError):
            setup.existing()
        self.entry.unlink()
        self.app.symlink_to(self.home)
        with self.assertRaises(ValueError):
            setup.existing()


class Bundle(unittest.TestCase):
    def test_staged_scanner_check_loads_real_icon_before_engine_test(self):
        try:
            import gi
            gi.require_version("Gtk", "3.0")
        except (ImportError, ValueError):
            self.skipTest("GTK 3 is required for the guided desktop")
        with tempfile.TemporaryDirectory() as temp:
            app = Path(temp)/"new"
            setup.setup_stage.stage(app)
            # Use the real setup script and GTK loader in an isolated interpreter.
            # Only the native engine is absent in this uncompiled stage.
            probe = """import sys
from unittest.mock import Mock
sys.path.insert(0, sys.argv[1])
import scanner
scanner.test_engine = Mock()
""" + setup.CHECK + "scanner.test_engine.assert_called_once_with(require_current=True)\n"
            command = [sys.executable, "-IB", "-c", probe, app]
            subprocess.run(command, cwd="/", env={"HOME": temp}, check=True)
            (app/"system/hearthav.svg").unlink()
            missing = subprocess.run(command, cwd="/", env={"HOME": temp}, capture_output=True)
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn(b"hearthav.svg", missing.stderr)

    def test_failed_core_publish_does_not_leave_an_unowned_temporary_file(self):
        with tempfile.TemporaryDirectory() as work:
            binary, config = Path(work)/"bin", Path(work)/"config"
            target = binary/"worker"
            with patch.multiple(core, BIN=binary, CONFIG=config, PROGRAMS=(target,),
                                FILES=(target,), SETTINGS=(), RECEIPT=config/"receipt"), \
                    patch.object(core, "system"), patch.object(core, "command"):
                for operation in ("fchmod", "replace"):
                    with self.subTest(operation=operation), patch.object(
                            core.os, operation, side_effect=OSError("I/O error")), self.assertRaises(OSError):
                        core.publish({target: b"test"})
                    self.assertEqual(list(binary.iterdir()), [])
                    core.publish({})
                    self.assertFalse(binary.exists() or config.exists())
                    core.publish({target: b"retry"})
                    self.assertEqual(target.read_bytes(), b"retry")
                    core.publish({})

    def test_failed_recovery_stop_restores_previous_service_state(self):
        previous = {"previous": b"fixture"}
        for active, enabled in product((False, True), repeat=2):
            def system(action, *args, **kwargs):
                if action == "stop" and kwargs.get("check", True):
                    raise ValueError("stop failed")
                return Mock(returncode=int(not {"is-enabled": enabled, "is-active": active}.get(action, True)))

            with self.subTest(active=active, enabled=enabled), patch.object(
                    core.pwd, "getpwuid", return_value=Mock(pw_dir="/home/pat", pw_name="pat")), patch.object(
                    core.pwd, "getpwnam", side_effect=KeyError), patch.object(os.path, "lexists", return_value=False), \
                    patch.object(core, "inventory", return_value=previous), patch.object(
                    core, "system", side_effect=system) as commands, patch.object(core, "publish") as publish:
                with self.assertRaisesRegex(ValueError, "stop failed"):
                    core.change("remove", 1000)
                publish.assert_not_called()
                self.assertEqual(call("enable", core.SERVICE) in commands.call_args_list, enabled)
                self.assertEqual(call("start", core.SERVICE) in commands.call_args_list, active)
                # Simulate a later failure after the stop succeeded.
                commands.side_effect = lambda action, *args, **kw: system(action, check=False)
                publish.side_effect = (ValueError("publish failed"), None)
                with patch.object(core, "firewall_handle", return_value=None), self.assertRaisesRegex(
                        ValueError, "publish failed"):
                    core.change("remove", 1000)
                publish.assert_called_with(previous, enabled=enabled, active=active)

    def test_core_is_pinned_to_fixed_paths_sizes_and_hashes(self):
        parts = [str(i).encode() for i in range(len(core.FILES))]
        pins = [(len(data), core.digest(data)) for data in parts]
        blob = b"".join(parts)
        self.assertEqual(core.decode(io.BytesIO(blob), pins), dict(zip(core.FILES, parts)))
        for damaged in (blob[:-1], blob+b"x", b"x"+blob[1:]):
            with self.assertRaises(ValueError):
                core.decode(io.BytesIO(damaged), pins)

    def test_failed_cleanup_commands_still_restore_previous_core_files(self):
        previous = {"previous": b"fixture"}

        def system(action, *args, check=True):
            if not check and action == "disable":
                raise subprocess.TimeoutExpired(action, 180)
            if not check and action == "stop":
                raise FileNotFoundError("systemctl")
            return Mock(returncode=0)

        with patch.object(core, "desktop_account", return_value=True), patch.object(
                core.pwd, "getpwnam", side_effect=KeyError), patch.object(os.path, "lexists", return_value=False), \
                patch.object(core, "inventory", return_value=previous), patch.object(
                core, "firewall_handle", return_value=None), patch.object(core, "system", side_effect=system) as commands, \
                patch.object(core, "publish", side_effect=[ValueError("publish failed"), None]) as publish:
            with self.assertRaisesRegex(ValueError, "publish failed"):
                core.change("remove", 1000)
        self.assertEqual(commands.call_args_list[-2:], [call("disable", "--now", core.SERVICE, check=False),
                                                       call("stop", "hearth-recovery.service", check=False)])
        self.assertEqual(publish.call_args_list, [call({}), call(previous, enabled=True, active=True)])

    def test_receipt_binds_account_settings_and_code(self):
        files = {path: b"fixture" for path in (*core.FILES, *core.SETTINGS)}
        receipt = core.receipt(files, 1000)
        self.assertNotEqual(core.receipt(files, 1001), receipt)
        for path in files:
            self.assertNotEqual(core.receipt({**files, path: b"changed"}, 1000), receipt)

    def test_core_receipt_requires_integer_account_and_complete_inventory(self):
        files = {path: b"fixture" for path in (*core.FILES, *core.SETTINGS)}
        valid = core.receipt(files, 1000)
        data = json.loads(valid)
        fixture = Mock()
        fixture.lstat.return_value = Mock(st_uid=0, st_nlink=1, st_mode=stat.S_IFREG | 0o644, st_size=len(valid))
        with patch.object(core, "RECEIPT", fixture), patch.object(os.path, "lexists", return_value=True):
            fixture.read_bytes.return_value = valid
            self.assertTrue(core.owned(1000))
            with self.assertRaisesRegex(ValueError, "administrator"):
                core.owned(1001)
            for value in (None, [], {}, {"desktop_uid": 1000}, dict(data, desktop_uid=1000.0),
                          dict(data, sha256=[]), dict(data, sha256=["x"*64] * len(files)),
                          dict(data, sha256=[None] * len(files))):
                with self.subTest(value=value), self.assertRaisesRegex(ValueError, "administrator"):
                    fixture.read_bytes.return_value = json.dumps(value).encode()
                    core.owned(1000)
            for malformed in (b"invalid", b"["*1600+b"]"*1600):
                fixture.read_bytes.return_value = malformed
                with self.assertRaisesRegex(ValueError, "administrator"):
                    core.owned(1000)

    def test_foreign_firewall_is_never_selected(self):
        with patch.object(core.subprocess, "check_output", return_value=
                          b'{"nftables":[{"table":{"name":"avfw","family":"inet","handle":2}}]}'):
            with self.assertRaisesRegex(ValueError, "Unrecognized"):
                core.firewall_handle()

    def test_one_file_runs_from_any_folder_without_the_source_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp)/"HearthAV Setup.run"
            second = Path(tmp)/"second.run"
            for dest in (first, second):
                subprocess.run([sys.executable, "-IB", ROOT/"packaging/build-setup.py", dest], check=True, cwd="/")
            self.assertEqual(first.read_bytes(), second.read_bytes())
            for cmd in ([first], ["/bin/sh", first]):
                result = subprocess.run([*cmd, "--help"], env={"HOME": tmp}, cwd="/",
                                        check=True, capture_output=True)
                self.assertIn(b"--check", result.stdout)
                self.assertIn(b"--remove", result.stdout)
                self.assertIn(b"--rescue", result.stdout)

    def test_one_file_extracts_into_private_runtime_dir_not_tmp(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            runtime_dir = base / "runtime"
            runtime_dir.mkdir(mode=0o700)
            bundle = base / "HearthAV-Setup.run"
            subprocess.run([sys.executable, "-IB", ROOT/"packaging/build-setup.py", bundle], check=True, cwd="/")
            # Inspect the ENTRY shim and verify it prioritizes XDG_RUNTIME_DIR / ~/.cache over /tmp.
            header = bundle.read_bytes().split(b"PK\x03\x04", 1)[0].decode("utf-8")
            self.assertIn("XDG_RUNTIME_DIR", header)
            self.assertIn("hearthav-installer", header)
            self.assertIn("os.chmod(work, 0o700)", header)
            res = subprocess.run(
                ["/bin/sh", str(bundle), "--version"],
                env={"HOME": str(base), "XDG_RUNTIME_DIR": str(runtime_dir)},
                cwd="/", check=True, capture_output=True,
            )
            self.assertIn(b"HearthAV ", res.stdout)
            # Temp extraction dir must be cleaned up after exit.
            self.assertEqual(list(runtime_dir.iterdir()), [])


class LifecycleHardening(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o077))
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name) / "user"
        self.home.mkdir(mode=0o700)
        self.app = self.home / ".local/share/hearthav-desktop"
        self.entry = self.app.parent / "applications/hearthav-desktop.desktop"
        self.guide = Mock(ui=None)
        for ctx in (
            patch.dict(os.environ, HOME=str(self.home), DISPLAY="", WAYLAND_DISPLAY=""),
            patch.multiple(setup, APP=self.app, SHORTCUT=self.entry),
            patch.object(setup, "read_units", return_value=services(setup.UPDATER)),
            patch.object(setup.guard, "definitions", return_value=[]),
        ):
            ctx.start()
            self.addCleanup(ctx.stop)

    @staticmethod
    def stage_fixture(app):
        app.mkdir()
        (app / "hearthav").write_text("installed")

    def test_cancel_at_publication_restores_exact_monitor_despite_cancel_event(self):
        unit = setup.unit_path()
        unit.parent.mkdir(parents=True)
        self.guide.cancelled = setup.threading.Event()
        for enabled, active in product((False, True), repeat=2):
            unit.write_text(setup.WATCH_VERSIONS[1])
            self.guide.cancelled.clear()
            commands = []

            def execute(command, **kwargs):
                if setup.CHECK in command:
                    self.guide.cancelled.set()
                elif command[0] == setup.SYSTEMCTL:
                    commands.append(command[2:])
                return Mock(returncode=0)

            with self.subTest(enabled=enabled, active=active), \
                    patch.object(setup._ACTIVE_GUIDE, "current", self.guide, create=True), \
                    patch.object(setup, "watch_state", return_value=(enabled, active)), \
                    patch.object(setup, "running_watch", return_value=dict(pid=1, signatures=2, database=3)), \
                    patch.object(setup.setup_stage, "stage", side_effect=self.stage_fixture), \
                    patch.object(setup, "prepare_native"), patch.object(subprocess, "run", side_effect=execute), \
                    self.assertRaisesRegex(ValueError, "cancelled"):
                setup.install(self.guide, "apt", [], setup.Options(watch=True), setup.Options())
            self.assertEqual(unit.read_text(), setup.WATCH_VERSIONS[1])
            expected = [["disable", "--now", setup.UNIT], ["daemon-reload"], ["daemon-reload"]]
            if enabled or active:
                expected.append(["enable", "--now", setup.UNIT] if enabled and active
                                else ["enable" if enabled else "start", setup.UNIT])
            self.assertEqual(commands, expected)
            self.assertFalse(self.app.exists() or self.entry.exists())
            self.assertFalse((self.home / ".local").exists())

    def test_failed_activation_reverts_core_and_desktop_before_saving_user_settings(self):
        self.app.mkdir(parents=True)
        (self.app / setup.MARKER).write_text(setup.STAMP)
        (self.app / "hearthav").write_text("previous app")
        self.entry.parent.mkdir()
        self.entry.write_text(setup.shortcut(True))
        self.entry.chmod(0o640)
        for failed in ("hearthd.service", setup.UNIT, "commit"):
            transaction = Mock()

            def run(command, *args, **kwargs):
                if "is-active" in command and failed in command:
                    raise ValueError("inactive service")

            if failed == "commit":
                transaction.commit.side_effect = ValueError("commit failure")
            with self.subTest(failed=failed), patch.object(setup.core, "begin_transaction", return_value=transaction), \
                    patch.object(setup, "run", side_effect=run), patch.object(setup, "prepare_native"), \
                    patch.object(setup.setup_stage, "stage", side_effect=self.stage_fixture), \
                    patch.object(setup, "enable_watch"), patch.object(setup, "apply_protection") as apply, \
                    patch("deception.provision"), self.assertRaisesRegex(ValueError, "inactive service|commit failure"):
                setup.install(self.guide, "apt", [], setup.Options(unified=True),
                              setup.Options(unified=True, watch=True))
            transaction.start.assert_called_once()
            transaction.rollback.assert_called_once()
            apply.assert_not_called()
            self.assertEqual((self.app / "hearthav").read_text(), "previous app")
            self.assertEqual(self.entry.read_text(), setup.shortcut(True))
            self.assertEqual(self.entry.stat().st_mode & 0o777, 0o640)
            self.assertFalse(os.path.lexists(setup.launcher_path()) or setup.unit_path().exists())
            self.assertFalse(setup.launcher_path().parent.exists() or (self.home / ".config").exists())

    def test_concurrent_additions_are_preserved_without_skipping_remaining_undo(self):
        self.app.mkdir(parents=True)
        (self.app / setup.MARKER).write_text(setup.STAMP)
        (self.app / "hearthav").write_text("previous app")
        setup.desktop_path().parent.mkdir()

        def failure(*args, **kwargs):
            (self.app / "my notes").write_text("personal")
            setup.desktop_path().write_text("edited")
            unit = setup.unit_path()
            unit.parent.mkdir(parents=True)
            unit.write_text(setup.WATCH)
            raise ValueError("declined")

        with patch.object(setup, "run") as run, patch.object(setup, "prepare_native"), \
                patch.object(setup.setup_stage, "stage", side_effect=self.stage_fixture), \
                patch.object(setup.core, "begin_transaction", side_effect=failure), patch("deception.provision"), \
                self.assertRaisesRegex(ValueError, "declined.*shortcut.*preserved for recovery"):
            setup.install(self.guide, "apt", [], setup.Options(),
                          setup.Options(unified=True, desktop=True, watch=True))
        self.assertEqual((self.app / "hearthav").read_text(), "previous app")
        self.assertEqual(setup.desktop_path().read_text(), "edited")
        self.assertEqual(setup.unit_path().read_text(), setup.WATCH)
        self.assertFalse(any("disable" in c.args[0] for c in run.call_args_list))
        self.assertFalse(self.entry.exists() or os.path.lexists(setup.launcher_path()))
        changed, = self.app.parent.glob(".hearthav-*/changed/my notes")
        self.assertEqual(changed.read_text(), "personal")

    def test_two_phase_commit_activate_ordering_and_early_quiesce(self):
        unit = setup.unit_path()
        unit.parent.mkdir(parents=True)
        unit.write_text(setup.WATCH)
        trace = []
        before = setup.Options(unified=True, watch=True)
        after = setup.Options(unified=True, watch=True, wall="shadow", gate="enforce")
        after.offline = True
        after.rescue = True
        fake_offline_info = {"rescue_deb": Path("/fake/HearthAV-Rescue-amd64.deb")}

        def fake_suspend():
            trace.append("suspend_watch")
            unit.unlink()
            return setup.WATCH

        def fake_prepare(guide, commands):
            trace.append("prepare_native")

        def fake_run(cmd, *args, **kwargs):
            s = " ".join(str(x) for x in cmd)
            if "build.sh" in s:
                trace.append("build.sh")
            elif "test_engine" in s:
                trace.append("test_engine")

        def fake_admin_core(guide, enable, *args):
            if enable == "start":
                trace.append("admin_core:start")
            elif enable is True:
                trace.append(f"admin_core:install:start={args[2] if len(args) > 2 else True}")
            else:
                trace.append("admin_core:remove")

        def fake_offline(guide, work, options, info):
            trace.append("install_offline_companions")

        def fake_apply(guide, options, *, launch_inspector=True):
            trace.append(f"apply_protection:launch={launch_inspector}")
            return True

        def fake_watch(enable, **kwargs):
            trace.append(f"watch:{enable}")

        def fake_launch(options):
            trace.append("launch_bash_inspector")

        with patch.object(setup, "suspend_watch", side_effect=fake_suspend), \
                patch.object(setup, "prepare_native", side_effect=fake_prepare), \
                patch.object(setup, "run", side_effect=fake_run), \
                patch.object(setup, "admin_core", side_effect=fake_admin_core), \
                patch.object(setup, "install_offline_companions", side_effect=fake_offline), \
                patch.object(setup, "apply_protection", side_effect=fake_apply), \
                patch.object(setup, "watch", side_effect=fake_watch), \
                patch.object(setup, "launch_bash_inspector", side_effect=fake_launch), \
                patch.object(setup, "_wait_core_runtime", side_effect=lambda *a: trace.append("wait_core_runtime")), \
                patch.object(setup, "check_monitor_idle"):
            setup.install(self.guide, "apt", [], before, after, offline_info=fake_offline_info)

        self.assertEqual(trace, [
            "suspend_watch",
            "prepare_native",
            "build.sh",
            "test_engine",
            "admin_core:install:start=False",
            "install_offline_companions",
            "admin_core:start",
            "wait_core_runtime",
            "watch:True",
            "apply_protection:launch=False",
            "launch_bash_inspector",
        ])
        # Safe ~/.local/bin/hearthav symlink was created and points to APP/hearthav.
        link = setup.launcher_path()
        self.assertTrue(link.is_symlink())
        self.assertEqual(os.readlink(link), str(self.app / "hearthav"))

    def test_pycache_ignored_during_upgrade_and_cleaned_on_remove(self):
        self.app.mkdir(parents=True)
        (self.app / "system").mkdir()
        (self.app / setup.MARKER).write_text(setup.STAMP)
        (self.app / "hearthav").write_text("#!/bin/sh\n")
        cache = self.app / "__pycache__"
        cache.mkdir()
        (cache / "scanner.cpython-312.pyc").write_bytes(b"pyc")
        # Safe user-owned __pycache__/*.pyc must not brick installed_files().
        inv = setup.installed_files()
        self.assertIn(self.app / "hearthav", inv)
        self.assertNotIn(cache, inv)
        # Hostile non-.pyc file inside __pycache__ MUST still be rejected!
        bad = cache / "evil.py"
        bad.write_text("bad")
        with self.assertRaises(ValueError):
            setup.installed_files()
        bad.unlink()
        # Removal cleans __pycache__ cleanly without failing rmdir.
        self.guide.message.return_value = True
        with patch.object(setup, "check_monitor_idle"):
            setup.remove(self.guide, setup.Options())
        self.assertFalse(self.app.exists())

    def test_run_streaming_timeout_fires_on_silent_hang(self):
        logs = []
        guide = Mock(stream_output=True, log=logs.append, cancelled=None)
        started = time.monotonic()
        with self.assertRaisesRegex(ValueError, "timed out"):
            setup.run([sys.executable, "-c", "import time; time.sleep(10)"],
                      "Command timed out", timeout=0.3, guide=guide)
        self.assertLess(time.monotonic() - started, 3.0)

    def test_run_streaming_honors_cancel_event(self):
        import threading as _threading
        cancel_ev = _threading.Event()
        guide = Mock(stream_output=True, log=lambda *_: None, cancelled=cancel_ev)
        timer = _threading.Timer(0.2, cancel_ev.set)
        timer.start()
        self.addCleanup(timer.cancel)
        started = time.monotonic()
        with self.assertRaisesRegex(ValueError, "cancelled"):
            setup.run([sys.executable, "-c", "import time; time.sleep(10)"],
                      "Command failed", timeout=10, guide=guide)
        self.assertLess(time.monotonic() - started, 3.0)

    def test_interrupt_also_stops_a_command_that_closed_its_output(self):
        import threading
        guide = Mock(stream_output=True, log=lambda *_: None)
        self.addCleanup(setup._INTERRUPTED.clear)
        timer = threading.Timer(0.2, setup._INTERRUPTED.set)
        timer.start()
        self.addCleanup(timer.cancel)
        with self.assertRaisesRegex(ValueError, "cancelled"):
            setup.run([sys.executable, "-c", "import os,time; os.close(1); os.close(2); time.sleep(5)"],
                      "Command failed", timeout=2, guide=guide)

    def test_freshclam_once_active_waits_instead_of_aborting(self):
        busy = {
            updates.UPDATER: updates.Unit(True, True),
            updates.TIMER: updates.Unit(False, False),
            updates.ONCE: updates.Unit(False, True),
        }
        ready = {
            updates.UPDATER: updates.Unit(True, True),
            updates.TIMER: updates.Unit(False, False),
            updates.ONCE: updates.Unit(False, False),
        }
        calls = iter([busy, busy, ready])
        with patch.object(setup, "read_units", side_effect=lambda: next(calls)), \
                patch.object(setup.time, "sleep") as pause:
            self.assertEqual(setup._wait_update_plan(self.guide, max_wait=30), [])
        self.assertEqual(pause.call_count, 2)

    @staticmethod
    def _make_deb(path, pkg, files, *, control_extra=None, control_fields=None, symlinks=None, compress="xz"):
        def _ar_entry(name, payload):
            hdr = f"{name:<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(payload):<10}`\n".encode("ascii")
            return hdr + payload + (b"\n" if len(payload) % 2 else b"")

        ctrl_buf = io.BytesIO()
        with tarfile.open(fileobj=ctrl_buf, mode=f"w:{compress}") as tf:
            extra_fields = "".join(f"{k}: {v}\n" for k, v in (control_fields or {}).items())
            ctrl_txt = f"Package: {pkg}\nVersion: 1.0\nArchitecture: amd64\n{extra_fields}".encode("utf-8")
            ti = tarfile.TarInfo("./control")
            ti.size = len(ctrl_txt)
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(ctrl_txt))
            for cname, cdata in (control_extra or {}).items():
                ci = tarfile.TarInfo(f"./{cname}")
                ci.size = len(cdata)
                ci.mode = 0o755
                tf.addfile(ci, io.BytesIO(cdata))
        data_buf = io.BytesIO()
        with tarfile.open(fileobj=data_buf, mode=f"w:{compress}") as tf:
            for rel, body in files.items():
                di = tarfile.TarInfo(f"./{rel.lstrip('/')}")
                di.size = len(body)
                di.mode = 0o644
                tf.addfile(di, io.BytesIO(body))
            for rel, target in (symlinks or {}).items():
                si = tarfile.TarInfo(f"./{rel.lstrip('/')}")
                si.type = tarfile.SYMTYPE
                si.linkname = target
                tf.addfile(si)
        ext = f".{compress}" if compress else ""
        blob = (
            b"!<arch>\n"
            + _ar_entry("debian-binary", b"2.0\n")
            + _ar_entry(f"control.tar{ext}", ctrl_buf.getvalue())
            + _ar_entry(f"data.tar{ext}", data_buf.getvalue())
        )
        path.write_bytes(blob)
        path.chmod(0o644)

    def test_offline_rescue_mandatory_disallows_barebones_and_uses_tmp_reinstall(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            work.chmod(0o700)
            package = work / "installed"
            package.mkdir()
            original = work / "original.iso"
            original.write_bytes(b"prefix-initrd-gap-kernel-boot")
            original.chmod(0o644)
            digest = hashlib.sha256(original.read_bytes()).hexdigest()
            for name, data in (("initrd.img", b"initrd"), ("vmlinuz", b"kernel"), ("host.py", b"")):
                (package / name).write_bytes(data)
                (package / name).chmod(0o644)
            setup.rescue_iso.pack(package, original)

            rescue = work / "HearthAV-Rescue-amd64.deb"
            self._make_deb(
                rescue,
                "hearthav-rescue",
                {
                    "usr/lib/hearthav-rescue-image/vmlinuz": b"kernel",
                    "usr/lib/hearthav-rescue-image/initrd.img": b"initrd",
                    "usr/lib/hearthav-rescue-image/iso-layout.gz": (package / "iso-layout.gz").read_bytes(),
                },
                control_fields={"HearthAV-ISO-SHA256": digest},
                compress="",
            )
            offline = work / "HearthAV-Offline-amd64.deb"
            self._make_deb(
                offline,
                "hearthav-offline",
                {
                    "usr/lib/hearthav-offline/host.py": b"# host\n",
                    "usr/lib/systemd/system/hearthav-offline.service": b"[Unit]\n",
                },
                symlinks={
                    "usr/lib/systemd/system/multi-user.target.wants/hearthav-offline.service":
                        "../hearthav-offline.service",
                },
            )
            # Barebones (offline=True, rescue=False) must fail loudly.
            bare = setup.Options()
            bare.offline = True
            bare.rescue = False
            with self.assertRaisesRegex(ValueError, "Barebones"):
                setup.install_offline_companions(self.guide, work, bare, {"offline_deb": offline})

            # Direct explicit HEARTHAV_BUNDLE_DIR finds strictly verified companions (without Archive).
            has_dpkg_deb = Path("/usr/bin/dpkg-deb").is_file()
            with patch.object(setup, "offline_capable", return_value=True), \
                    patch.dict(os.environ, {"HEARTHAV_BUNDLE_DIR": str(work)}, clear=False), \
                    (patch.object(setup, "_rescue_digest", return_value=digest) if not has_dpkg_deb else patch.object(setup, "offline_capable", return_value=True)):
                os.environ.pop("HEARTHAV_BUNDLE_ARCHIVE", None)
                info = setup.offline_sources("apt")
            self.assertIsNotNone(info)
            self.assertEqual(info["rescue_deb"], rescue)
            self.assertEqual(info["offline_deb"], offline)

            # Inside a single-file bundle (HEARTHAV_BUNDLE_ARCHIVE set), unpinned adjacent .debs MUST be ignored.
            with patch.object(setup, "offline_capable", return_value=True), \
                    patch.dict(os.environ, {
                        "HEARTHAV_BUNDLE_DIR": str(work),
                        "HEARTHAV_BUNDLE_ARCHIVE": str(work / "HearthAV-Setup.run"),
                    }):
                isolated = setup.offline_sources("apt")
            self.assertIsNone(isolated["rescue_deb"])
            self.assertIsNone(isolated["offline_deb"])

            # Verify staging dir is explicitly under /tmp/hearthav-apt-debs-* (mode 0755) and passes --reinstall.
            opts = setup.Options()
            opts.offline = opts.rescue = True
            recorded_cmds = []

            def fake_run(cmd, *args, **kwargs):
                recorded_cmds.append(cmd)
                deb_args = [a for a in cmd if str(a).endswith(".deb")]
                self.assertEqual(len(deb_args), 2)
                parent = Path(deb_args[0]).parent
                self.assertEqual(parent.parent, Path("/tmp"))
                self.assertTrue(parent.name.startswith("hearthav-apt-debs-"))
                self.assertEqual(parent.stat().st_mode & 0o777, 0o755)

            with patch.object(setup, "run", side_effect=fake_run), \
                    patch.dict(os.environ, HOME=str(work)), \
                    patch.object(setup.rescue_iso, "IMAGE_ROOT", package), \
                    patch.multiple(setup, RESCUE_KERNEL=package / "vmlinuz", RESCUE_IMAGE=package / "initrd.img",
                                   OFFLINE_HELPER=package / "host.py"), \
                    patch.object(setup.setup_apt, "command", return_value=APT), \
                    (patch.object(setup, "_rescue_digest", return_value=digest) if not has_dpkg_deb else patch.object(setup, "run", side_effect=fake_run)):
                setup.install_offline_companions(self.guide, work, opts, info)
                result = setup.rescue_iso.export(verify_only=True)
                self.assertEqual(result.read_bytes(), original.read_bytes())
                self.assertIn(str(result), " ".join(opts.notes))
            self.assertEqual(len(recorded_cmds), 1)
            self.assertIn("--reinstall", recorded_cmds[0])
            self.assertIn("Dir::Etc::sourceparts=-", recorded_cmds[0])

    def test_rescue_disabled_or_legacy_does_not_install_or_export(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(setup, "run") as run, \
                patch.object(setup.rescue_iso, "export") as export, \
                patch.object(setup, "_extract_embedded_rescue", return_value=Path(tmp) / "rescue.deb"), \
                patch.object(setup, "_rescue_digest", return_value=None):
            opts = setup.Options()
            info = {"rescue_embedded": True}
            setup.install_offline_companions(self.guide, Path(tmp), opts, info)
            opts.offline = opts.rescue = True
            with self.assertRaisesRegex(ValueError, "--rebuild"):
                setup.install_offline_companions(self.guide, Path(tmp), opts, info)
            run.assert_not_called()
            export.assert_not_called()

    def test_setup_core_package_index_format_and_no_start_then_start(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_bin = root / "bin"
            fake_lib = root / "lib" / "app"
            fake_bin.mkdir(mode=0o755)
            fake_lib.mkdir(parents=True, mode=0o755)
            (root / "lib").chmod(0o755)
            tool = fake_bin / "sample-tool"
            tool.write_bytes(b"\x7fELF" + b"\x00" * 60)
            tool.chmod(0o755)
            deep_elf = fake_lib / "helper"
            deep_elf.write_bytes(b"\x7fELF" + b"\x00" * 60)
            deep_elf.chmod(0o755)
            shared_obj = fake_lib / "libfoo.so.1"
            shared_obj.write_bytes(b"\x7fELF" + b"\x00" * 60)
            shared_obj.chmod(0o755)
            non_elf = fake_lib / "script"
            non_elf.write_bytes(b"#!/bin/sh\necho hi\n")
            non_elf.chmod(0o755)

            # Default owner_uid=0 rejects non-root files when running unprivileged.
            if os.geteuid() != 0:
                self.assertIsNone(core.build_package_index(roots=([str(fake_bin)], [str(root / "lib")])))

            data = core.build_package_index(
                roots=([str(fake_bin)], [str(root / "lib")]),
                owner_uid=os.getuid(),
            )
            self.assertIsNotNone(data)
            lines = data.decode("ascii").splitlines()
            self.assertIn(lines[0], ("ownership-v1 dpkg", "ownership-v1 rpm", "ownership-v1 pacman"))
            self.assertLessEqual(len(lines) - 1, core.MAX_INDEX_ENTRIES)
            self.assertLessEqual(len(data), core.MAX_INDEX_BYTES)
            indexed_paths = []
            for line in lines[1:]:
                self.assertLessEqual(len(line), 384)
                parts = line.split(" ")
                self.assertEqual(len(parts), 5)
                self.assertTrue(parts[4].startswith("/"))
                indexed_paths.append(parts[4])
            self.assertIn(str(tool), indexed_paths)
            self.assertIn(str(deep_elf), indexed_paths)
            self.assertNotIn(str(shared_obj), indexed_paths)
            self.assertNotIn(str(non_elf), indexed_paths)

            # Verify setup_core.change("start", uid) refreshes package.index and calls activate(True, True).
            cfg = root / "etc_hearthd"
            cfg.mkdir(mode=0o755)
            with patch.object(core, "CONFIG", cfg), \
                    patch.object(core, "desktop_account", return_value=True), \
                    patch.object(core, "inventory", return_value={cfg / "desktop.json": b"{}"}), \
                    patch.object(core, "build_package_index", return_value=data), \
                    patch.object(core.shutil, "which", return_value=None), \
                    patch.object(core, "activate") as act:
                core.change("start", 1000)
            act.assert_called_once_with(True, True)
            self.assertEqual((cfg / "package.index").read_bytes(), data)

    def test_install_hearthav_script_calm_defaults_and_hardening_guards(self):
        script = _paths.read_installer_source(ROOT.parent)
        # Calm defaults (balanced sensitivity, opt-in immune healing)
        self.assertIn("OPT_ENHANCED=0", script)
        self.assertIn("OPT_IMMUNE=0", script)
        # Mandatory unified Rescue + --reinstall + no barebones
        self.assertIn("OPT_OFFLINE=$OPT_RESCUE", script)
        self.assertIn("setup_desktop.install_rescue_only(", script)
        self.assertIn("--offline --rescue", script)
        # The desktop transaction owns suspension after the source bundle builds.
        self.assertNotIn("quiesce_existing_services", script)
        # Uninstall fixes H-1 & H-9
        self.assertIn("setup_core.py\" remove", script)
        self.assertIn("bash-inspector@hearthav.local", script)
        self.assertIn("$HOME/.config/hearthav", script)
        self.assertIn("/boot/grub/grub.cfg", script)
        # Post-reboot script SHA-256 verification
        self.assertIn("EXPECTED_SHA=", script)
        # Private workdir (not /tmp for shims)
        self.assertIn("make_private_workdir", script)

    def test_cli_no_unified_and_autostart_downgrade_and_enable_watch(self):
        # Verify the live CLI parser exposes both --no-unified and --autostart.
        help_res = subprocess.run(
            [sys.executable, "-IB", str(_paths.source_path("setup_desktop.py")), "--help"],
            capture_output=True, text=True, check=True,
        )
        self.assertIn("--no-unified", help_res.stdout)
        self.assertIn("--autostart", help_res.stdout)

        for kwargs, before, expected in (
            ({"no_unified": True, "autostart": True},
             setup.Options(unified=True, watch=True, wall="autonomous", gate="enforce"),
             (False, True, "off", "off")),
            ({"no_unified": True, "autostart": True},
             setup.Options(unified=False, watch=False, wall="off", gate="off"),
             (False, True, "off", "off")),
            ({"no_unified": True, "no_autostart": True},
             setup.Options(unified=True, watch=True, wall="shadow", gate="enforce"),
             (False, False, "off", "off")),
        ):
            with self.subTest(kwargs=kwargs, before=before):
                captured = {}
                def fake_install(guide, kind, commands, bef, opts, **kw):
                    captured["options"] = opts

                base = dict(
                    check=False, remove=False, finish_activation=False,
                    scanner_only=False, no_unified=False, unified=False,
                    wall=None, gate=None, autostart=False, no_autostart=False,
                    offline=False, rescue=False, desktop_shortcut=False,
                    enhanced=False, inspector=False, auto_quarantine=False,
                    pause_process=False, immune_heal=False,
                    terminal=True, yes=True,
                )
                base.update(kwargs)
                args = setup.argparse.Namespace(**base)
                with patch.object(setup, "existing", return_value=True), \
                        patch.object(setup, "check_monitor_idle"), \
                        patch.object(setup, "preflight", return_value=("apt", "Ubuntu")), \
                        patch.object(setup, "current_options", return_value=before), \
                        patch.object(setup, "supported", return_value=False), \
                        patch.object(setup, "offline_capable", return_value=False), \
                        patch.object(setup, "can_offer_icon", return_value=False), \
                        patch.object(setup, "native_plan", return_value=([], [])), \
                        patch.object(setup, "check_folder"), \
                        patch.object(setup, "print_status"), \
                        patch.object(setup, "install", side_effect=fake_install), \
                        patch.object(setup, "_report_completion"):
                    setup.main(setup.Guide(True), args)
                opts = captured["options"]
                self.assertEqual((opts.unified, opts.watch, opts.wall, opts.gate), expected)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Regression tests for install-hearthav.sh modular split and deep-audit bug fixes."""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

TESTS_DIR = Path(__file__).resolve().parents[1]
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))
import _paths  # noqa: F401,E402

REPO_ROOT = _paths.REPO_ROOT
INSTALL_SH = REPO_ROOT / "install-hearthav.sh"


def _extract_bash_func(text: str, name: str) -> str:
    """Extract a top-level bash function definition by brace tracking."""
    m = re.search(rf"^{re.escape(name)}\(\)\s*\{{", text, flags=re.MULTILINE)
    if not m:
        raise AssertionError(f"Function {name}() not found")
    depth = 0
    for idx in range(m.end() - 1, len(text)):
        ch = text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[m.start():idx + 1]
    raise AssertionError(f"Unclosed brace for function {name}()")


def _run_bash(script: str, *, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    """Run bash script with stdin detached from any controlling tty when setsid exists."""
    bash_bin = shutil.which("bash") or "/bin/bash"
    cmd = [bash_bin, "-c", script]
    setsid = shutil.which("setsid")
    if setsid:
        cmd = [setsid, "-w", *cmd]
    return subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
        check=False,
    )


class TestInstallerModularAudit(unittest.TestCase):
    """Verify modular decomposition budgets, loader hardening, and bug-audit remediations."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.entry_text = INSTALL_SH.read_text(encoding="utf-8")
        cls.full_text = _paths.read_installer_source(REPO_ROOT)

    def test_01_modular_syntax_budgets_and_no_dead_record_cached_artifact(self) -> None:
        paths = _paths.installer_script_paths(REPO_ROOT)
        self.assertGreaterEqual(len(paths), 10)
        for p in paths:
            with self.subTest(script=p.name):
                self.assertTrue(p.is_file(), f"Missing installer script: {p}")
                res = subprocess.run(["/bin/bash", "-n", str(p)], capture_output=True, text=True, check=False)
                self.assertEqual(res.returncode, 0, f"{p}: {res.stderr}")
                loc = len(p.read_text(encoding="utf-8").splitlines())
                limit = 450 if p == INSTALL_SH else 800
                self.assertLessEqual(loc, limit, f"{p.name} exceeded budget ({loc} > {limit})")

        self.assertNotIn("record_cached_artifact", self.full_text)

    def test_02_source_installer_lib_security_checks(self) -> None:
        loader_src = _extract_bash_func(self.entry_text, "_source_installer_lib")
        lib_names = _paths.INSTALLER_LIBS
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            libdir = td / "installer"
            libdir.mkdir(mode=0o775)
            libdir.chmod(0o775)
            for name in lib_names:
                fp = libdir / name
                fp.write_text("# lib\n", encoding="utf-8")
                fp.chmod(0o664)

            harness = f"""
set -euo pipefail
fail() {{ printf 'FAIL:%s\\n' "$1" >&2; exit 41; }}
INSTALLER_LIB_DIR="{libdir}"
{loader_src}
_source_installer_lib
echo "LOADED_OK"
"""
            # 1. UPG 0775 dir + 0664 files accepted.
            ok_res = _run_bash(harness)
            self.assertEqual(ok_res.returncode, 0, ok_res.stderr)
            self.assertIn("LOADED_OK", ok_res.stdout)

            # 2. World-writable file rejected.
            target = libdir / "lib_tui.sh"
            target.chmod(0o666)
            ww_res = _run_bash(harness)
            self.assertEqual(ww_res.returncode, 41)
            self.assertIn("World-writable installer library refused", ww_res.stderr)
            target.chmod(0o664)

            # 3. Symlinked library file rejected.
            real_file = td / "real_tui.sh"
            real_file.write_text("# real\n", encoding="utf-8")
            real_file.chmod(0o644)
            target.unlink()
            target.symlink_to(real_file)
            sym_res = _run_bash(harness)
            self.assertEqual(sym_res.returncode, 41)
            self.assertIn("Missing or symlinked installer library", sym_res.stderr)
            target.unlink()
            target.write_text("# lib\n", encoding="utf-8")
            target.chmod(0o664)

            # 4. Symlinked library directory rejected.
            symdir = td / "sym_installer"
            symdir.symlink_to(libdir)
            symdir_res = _run_bash(harness.replace(f'INSTALLER_LIB_DIR="{libdir}"', f'INSTALLER_LIB_DIR="{symdir}"'))
            self.assertEqual(symdir_res.returncode, 41)
            self.assertIn("Unsafe or missing installer library directory", symdir_res.stderr)

    def test_03_fix_a_cleanup_without_priv_or_tui_loaded(self) -> None:
        lifecycle = _paths.read_installer_lib("lib_lifecycle.sh", REPO_ROOT)
        cleanup_src = _extract_bash_func(lifecycle, "cleanup")
        script = f"""
set -euo pipefail
warn() {{ printf 'WARN:%s\\n' "$1" >&2; }}
WORK_DIR=""; BUILD_WORK_DIR=""; SUDO_KEEPALIVE_PID=""; SUDO_AUTHED=0
LOCK_COPROC_PID=""; LOCK_COPROC_WFD=""; INSTALL_STARTED=0; INSTALL_COMMITTED=0
SERVICE_SNAPSHOT=""; DOWNLOADS_CREATED=""; CACHE_CREATED=""; PACKAGES_ATTEMPTED=0
{cleanup_src}
trap cleanup EXIT
exit 7
"""
        res = _run_bash(script)
        self.assertEqual(res.returncode, 7)
        self.assertNotIn("command not found", res.stderr)

    def test_04_fix_b_trusted_system_py_and_apt_comment_skip(self) -> None:
        priv = _paths.read_installer_lib("lib_priv.sh", REPO_ROOT)
        self.assertIn("_is_trusted_system_py /usr/bin/python3", priv)
        self.assertNotIn("_is_trusted_priv_bin /usr/bin/python3", priv)
        self.assertIn("grep -qE '^[[:space:]]*[^#[:space:]]'", priv)
        fn_src = _extract_bash_func(priv, "_is_trusted_system_py")
        # System /usr/bin/python3 accepted (even when it is a symlink to /usr/bin/python3.X).
        if Path("/usr/bin/python3").exists():
            res_ok = _run_bash(f"set -euo pipefail\n{fn_src}\n_is_trusted_system_py /usr/bin/python3\n")
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
        # Non-/usr/bin path rejected.
        res_bad = _run_bash(f"set -euo pipefail\n{fn_src}\n_is_trusted_system_py /tmp/python3\n")
        self.assertNotEqual(res_bad.returncode, 0)

    def test_05_fix_c_bootstrap_sets_sudo_authed_on_success(self) -> None:
        priv = _paths.read_installer_lib("lib_priv.sh", REPO_ROOT)
        boot_src = _extract_bash_func(priv, "bootstrap_python_bin")
        self.assertIn("if [[ $_boot_ok -eq 1 ]]; then\n        SUDO_AUTHED=1\n    else\n        _priv_revoke_now\n    fi", boot_src)
        with tempfile.TemporaryDirectory() as tmp:
            fake_tty = Path(tmp) / "fake_tty"
            fake_tty.write_text("", encoding="utf-8")
            # Run with mocked _priv_exec_interactive succeeding (verify SUDO_AUTHED=1).
            # Replace tty check to simulate interactive terminal.
            patched = boot_src.replace('if [[ ! -t 0 ]] && ! { : </dev/tty; } 2>/dev/null; then', 'if false; then')
            res_ok = _run_bash(f"""
set -euo pipefail
fail() {{ echo "FAIL:$1" >&2; exit 42; }}
detect_priv_tool() {{ PRIV_TOOL="/usr/bin/sudo"; PRIV_PREFIX=(/usr/bin/sudo -n --); }}
_priv_exec_interactive() {{ return 0; }}
_priv_revoke_now() {{ echo "REVOKED"; }}
SUDO_AUTHED=0; IS_RHEL_FAMILY=0; OS_MAJOR=""; OS_PRETTY="Test"; PKG_FAMILY="pacman"; C_YELLOW=""; C_RESET=""
{patched}
bootstrap_python_bin
echo "SUDO_AUTHED=$SUDO_AUTHED"
""")
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
            self.assertIn("SUDO_AUTHED=1", res_ok.stdout)
            self.assertNotIn("REVOKED", res_ok.stdout)

            res_fail = _run_bash(f"""
set -euo pipefail
fail() {{ echo "FAIL:$1" >&2; exit 42; }}
detect_priv_tool() {{ PRIV_TOOL="/usr/bin/sudo"; PRIV_PREFIX=(/usr/bin/sudo -n --); }}
_priv_exec_interactive() {{ return 1; }}
_priv_revoke_now() {{ echo "REVOKED"; }}
SUDO_AUTHED=0; IS_RHEL_FAMILY=0; OS_MAJOR=""; OS_PRETTY="Test"; PKG_FAMILY="pacman"; C_YELLOW=""; C_RESET=""
{patched}
bootstrap_python_bin
echo "SUDO_AUTHED=$SUDO_AUTHED"
""")
            self.assertEqual(res_fail.returncode, 0, res_fail.stderr)
            self.assertIn("SUDO_AUTHED=0", res_fail.stdout)
            self.assertIn("REVOKED", res_fail.stdout)

    def test_06_fix_d_acquire_outer_lock_idempotent_and_early(self) -> None:
        uninst = _paths.read_installer_lib("lib_uninstall.sh", REPO_ROOT)
        lock_src = _extract_bash_func(uninst, "acquire_outer_lock")
        self.assertIn('if [[ -n ${LOCK_COPROC_PID:-} ]] && kill -0 "$LOCK_COPROC_PID" 2>/dev/null; then', lock_src)

        actions = _paths.read_installer_lib("lib_actions.sh", REPO_ROOT)
        rescue_src = _extract_bash_func(actions, "run_install_rescue_only")
        self.assertLess(rescue_src.index("acquire_outer_lock"), rescue_src.index("prepare_log"))
        self.assertLess(rescue_src.index("acquire_outer_lock"), rescue_src.index("make_private_build_workdir"))

        flows = _paths.read_installer_lib("lib_flows.sh", REPO_ROOT)
        main_src = _extract_bash_func(flows, "run_main_install")
        self.assertLess(main_src.index("acquire_outer_lock"), main_src.index("prepare_log"))
        self.assertLess(main_src.index("acquire_outer_lock"), main_src.index("make_private_build_workdir"))

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            os.chmod(tdir, 0o700)
            res = _run_bash(f"""
set -euo pipefail
fail() {{ echo "FAIL:$1" >&2; exit 43; }}
PY_BIN="{sys.executable}"
HEARTH_DIR="{_paths.HEARTH_ROOT}"
XDG_RUNTIME_DIR="{tdir}"
CACHE_DIR="{tdir}/cache"
LOCK_COPROC_PID=""; LOCK_COPROC_WFD=""
{lock_src}
acquire_outer_lock
first_pid=$LOCK_COPROC_PID
acquire_outer_lock
[[ "$first_pid" == "$LOCK_COPROC_PID" ]] || exit 44
exec {{LOCK_COPROC_WFD}}>&- 2>/dev/null || true
wait "$LOCK_COPROC_PID" 2>/dev/null || true
echo "IDEMPOTENT_OK"
""")
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("IDEMPOTENT_OK", res.stdout)

    def test_07_fix_e_persistent_rust_cache_reused_offline(self) -> None:
        flows = _paths.read_installer_lib("lib_flows.sh", REPO_ROOT)
        rust_src = _extract_bash_func(flows, "ensure_rust_toolchain")
        cache_lib = _paths.read_installer_lib("lib_cache.sh", REPO_ROOT)
        priv_cache_fn = _extract_bash_func(cache_lib, "ensure_private_cache_dir")
        plat_lib = _paths.read_installer_lib("lib_platform.sh", REPO_ROOT)
        cargo_fn = _extract_bash_func(plat_lib, "cargo_is_modern")

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            cache_dir = td / "cache"
            build_dir = td / "build"
            bin_dir = cache_dir / "rust-toolchain" / "cargo" / "bin"
            up_dir = cache_dir / "rust-toolchain" / "rustup"
            for d in (cache_dir, cache_dir / "rust-toolchain", cache_dir / "rust-toolchain" / "cargo", bin_dir, up_dir, build_dir):
                d.mkdir(parents=True, mode=0o700, exist_ok=True)
                os.chmod(d, 0o700)
            # rustup-init.sh creates cargo/bin as 0755 under umask 022 while parents stay 0700.
            os.chmod(bin_dir, 0o755)
            rustc = bin_dir / "rustc"
            rustc.write_text("#!/bin/sh\necho 'rustc 1.86.0 (test)'\n", encoding="utf-8")
            rustc.chmod(0o755)
            cargo = bin_dir / "cargo"
            cargo.write_text("#!/bin/sh\necho 'cargo 1.86.0 (test)'\n", encoding="utf-8")
            cargo.chmod(0o755)
            # Provide minimal PATH with no system rustc/rustup/curl.
            empty_path = td / "empty_bin"
            empty_path.mkdir()
            for tool in ("stat", "awk", "mkdir"):
                src = shutil.which(tool)
                if src:
                    (empty_path / tool).symlink_to(src)
            script = f"""
set -euo pipefail
fail() {{ echo "FAIL:$1" >&2; exit 45; }}
tui_update() {{ echo "TUI:$*"; }}
tui_run() {{ echo "SHOULD_NOT_DOWNLOAD" >&2; exit 46; }}
OPT_UNIFIED=1; FORCE_REBUILD=0; CACHE_DIR="{cache_dir}"; BUILD_WORK_DIR="{build_dir}"
RUST_TARGET="x86_64-unknown-linux-gnu"; LOG_FILE="{td}/log"; PY_BIN="{sys.executable}"; HEARTH_DIR="{_paths.HEARTH_ROOT}"
{priv_cache_fn}
{cargo_fn}
{rust_src}
ensure_rust_toolchain
"""
            res = _run_bash(script, env={"PATH": str(empty_path), "HOME": str(td)})
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("Reusing verified cached Rust toolchain", res.stdout)
            self.assertNotIn("SHOULD_NOT_DOWNLOAD", res.stderr)

            # Group-writable cargo/bin (0775) must still be refused.
            os.chmod(bin_dir, 0o775)
            res_gw = _run_bash(script, env={"PATH": str(empty_path), "HOME": str(td)})
            self.assertEqual(res_gw.returncode, 46, res_gw.stdout + res_gw.stderr)
            self.assertIn("SHOULD_NOT_DOWNLOAD", res_gw.stderr)
            self.assertNotIn("Reusing verified cached Rust toolchain", res_gw.stdout)

    def test_08_fix_f_incremental_cargo_cache_hardening(self) -> None:
        flows = _paths.read_installer_lib("lib_flows.sh", REPO_ROOT)
        helper_src = _extract_bash_func(flows, "_resolve_incremental_cargo_cache")
        cache_lib = _paths.read_installer_lib("lib_cache.sh", REPO_ROOT)
        priv_cache_fn = _extract_bash_func(cache_lib, "ensure_private_cache_dir")

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            cache = td / "cache"
            cache.mkdir(mode=0o700)
            os.chmod(cache, 0o700)
            run_case = lambda force, target_setup: _run_bash(f"""
set -euo pipefail
CACHE_DIR="{cache}"; FORCE_REBUILD={force}; INC_CARGO_CACHE="sentinel"
{priv_cache_fn}
{helper_src}
{target_setup}
_resolve_incremental_cargo_cache
printf 'OUT=%s\\n' "$INC_CARGO_CACHE"
""")
            # 1. Clean 0700 cache dir creates private cargo-target.
            r1 = run_case(0, "")
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertEqual(r1.stdout.strip(), f"OUT={cache}/cargo-target")

            # 2. 0755 cargo-target rejected.
            (cache / "cargo-target").chmod(0o755)
            r2 = run_case(0, "")
            self.assertEqual(r2.stdout.strip(), "OUT=")

            # 3. Symlinked cargo-target rejected.
            real_ct = td / "real-ct"
            real_ct.mkdir(mode=0o700)
            shutil.rmtree(cache / "cargo-target")
            (cache / "cargo-target").symlink_to(real_ct)
            r3 = run_case(0, "")
            self.assertEqual(r3.stdout.strip(), "OUT=")
            (cache / "cargo-target").unlink()

            # 4. Non-private CACHE_DIR rejected.
            cache.chmod(0o755)
            r4 = run_case(0, "")
            self.assertEqual(r4.stdout.strip(), "OUT=")
            cache.chmod(0o700)

            # 5. FORCE_REBUILD=1 clears INC_CARGO_CACHE.
            r5 = run_case(1, "")
            self.assertEqual(r5.stdout.strip(), "OUT=")

    def test_09_fix_g_prepare_docker_path_shims_non_path_docker(self) -> None:
        plan = _paths.read_installer_lib("lib_plan.sh", REPO_ROOT)
        fn_src = _extract_bash_func(plan, "prepare_docker_path")
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            snap_dir = td / "snap_bin"
            snap_dir.mkdir(mode=0o755)
            fake_docker = snap_dir / "docker"
            fake_docker.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_docker.chmod(0o755)
            work_dir = td / "work"
            work_dir.mkdir(mode=0o700)
            res = _run_bash(
                f"""
set -euo pipefail
WORK_DIR="{work_dir}"
_trusted_docker_bin() {{ printf '%s' "{fake_docker}"; }}
run_as_root() {{ return 1; }}
{fn_src}
out=$(prepare_docker_path)
printf 'PATH_OUT=%s\\n' "$out"
""",
                env={"PATH": "/usr/bin:/bin", "HOME": str(td)},
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn(f"PATH_OUT={work_dir}/bin:/usr/bin:/bin", res.stdout)
            shim = work_dir / "bin" / "docker"
            self.assertTrue(shim.is_file())
            self.assertEqual(shim.stat().st_mode & 0o777, 0o700)
            self.assertIn(str(fake_docker), shim.read_text(encoding="utf-8"))

    def test_10_fix_h_refresh_priv_ticket_soft_mode(self) -> None:
        priv = _paths.read_installer_lib("lib_priv.sh", REPO_ROOT)
        fn_src = _extract_bash_func(priv, "refresh_priv_ticket")
        priv_helpers = "\n".join(
            ln for ln in priv.splitlines()
            if ln.startswith(("_priv_is_sudo()", "_priv_sudo_check_n()", "_priv_sudo_v()"))
        )
        with tempfile.TemporaryDirectory() as tmp:
            fake_sudo = Path(tmp) / "sudo"
            fake_sudo.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            fake_sudo.chmod(0o755)
            patched = priv_helpers.replace("/usr/bin/sudo", str(fake_sudo))
            res = _run_bash(f"""
set -euo pipefail
fail() {{ echo "SHOULD_NOT_FAIL" >&2; exit 99; }}
tui_sock_call() {{ return 0; }}
SUDO_AUTHED=1; PRIV_TOOL="{fake_sudo}"; C_BOLD=""; C_RESET=""
{patched}
{fn_src}
refresh_priv_ticket --soft
""")
            self.assertEqual(res.returncode, 1)
            self.assertNotIn("SHOULD_NOT_FAIL", res.stderr)

        flows = _paths.read_installer_lib("lib_flows.sh", REPO_ROOT)
        uninst = _paths.read_installer_lib("lib_uninstall.sh", REPO_ROOT)
        self.assertIn("refresh_priv_ticket --soft", flows)
        self.assertIn("refresh_priv_ticket --soft", uninst)

    def test_11_fix_i_root_component_detection_and_sysctl_guards(self) -> None:
        uninst = _paths.read_installer_lib("lib_uninstall.sh", REPO_ROOT)
        has_fn = _extract_bash_func(uninst, "has_root_hearthav_components")
        for p in (
            "/etc/sysctl.d/90-hearthav-quiet-shield.conf",
            "/usr/share/polkit-1/actions/org.hearthav.authority.policy",
            "/usr/share/polkit-1/actions/org.hearthav.control.policy",
        ):
            self.assertIn(p, has_fn)
        self.assertIn("builtin compgen -G", has_fn)

        # Step 2 uninstall must check Quiet Shield managed header before removing sysctl file.
        step2_pos = uninst.index("# Step 2:")
        step3_pos = uninst.index("# Step 3:")
        step2 = uninst[step2_pos:step3_pos]
        self.assertIn("Managed by HearthAV Quiet Shield", step2)

        # Step 6 delegates sysctl/Polkit installation canonically to setup_core.py under root;
        # lib_flows.sh must never install unpinned files from user-writable $HEARTH_DIR/system/.
        flows = _paths.read_installer_lib("lib_flows.sh", REPO_ROOT)
        fin = _extract_bash_func(flows, "finalize_post_install")
        fin_code = "\n".join(ln for ln in fin.splitlines() if not ln.lstrip().startswith("#"))
        self.assertNotIn('$HEARTH_DIR/system/', fin_code)
        core_py = (_paths.HEARTH_ROOT / "src" / "setup" / "setup_core.py").read_text(encoding="utf-8")
        self.assertIn("if os.geteuid() == 0:\n        return _QUIET_SHIELD_SYSCTL_DEFAULT", core_py)
        self.assertIn("_is_managed_quiet_shield_sysctl", core_py)

    def test_12_fix_j_xdg_abs_dir_and_fix_k_monotonic_wait(self) -> None:
        xdg_src = _extract_bash_func(self.entry_text, "_xdg_abs_dir")
        res = _run_bash(f"""
set -euo pipefail
{xdg_src}
printf '%s|%s|%s|%s|%s' \\
    "$(_xdg_abs_dir "/" "/fb")" \\
    "$(_xdg_abs_dir "///" "/fb")" \\
    "$(_xdg_abs_dir "/tmp/../etc" "/fb")" \\
    "$(_xdg_abs_dir "/tmp/.." "/fb")" \\
    "$(_xdg_abs_dir "/abs/path///" "/fb")"
""")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout, "/fb|/fb|/fb|/fb|/abs/path")

        plan = _paths.read_installer_lib("lib_plan.sh", REPO_ROOT)
        self.assertIn("SECONDS=0", plan)
        self.assertIn("elapsed=$SECONDS", plan)
        self.assertNotIn("date +%s", plan)

    def test_13_fix_l_security_and_shell_hygiene(self) -> None:
        # 1. bls_entries revert rejects traversal names.
        boot = _paths.read_installer_lib("lib_boot.sh", REPO_ROOT)
        self.assertIn('not isinstance(name, str) or "/" in name or name in ("", ".", "..") or not name.endswith(".conf")', boot)
        # 2. Generated activate-bpf-lsm.sh uses bash -p and clean PATH, and cleans script on finish write failure.
        self.assertIn("#!/bin/bash -p\nset -euo pipefail\nPATH=\"/usr/sbin:/usr/bin:/sbin:/bin\"\nexport PATH", boot)
        self.assertIn('rm -f -- "$finish_tmp" "$AUTOSTART_SCRIPT"', boot)
        # 3. start_tui_session cleans up and returns 1 on socket timeout.
        tui = _paths.read_installer_lib("lib_tui.sh", REPO_ROOT)
        start_fn = _extract_bash_func(tui, "start_tui_session")
        self.assertIn('TUI_SESSION_PID=""\n    return 1', start_fn)
        # 4. sanitize_installer_env uses while IFS= read -r (no unquoted for _fn in $_fns).
        san_fn = _extract_bash_func(self.entry_text, "sanitize_installer_env")
        self.assertIn("while IFS= read -r _fn; do", san_fn)
        self.assertIn("while IFS= read -r _var; do", san_fn)
        self.assertNotIn("for _fn in $_fns", san_fn)
        # 5. detect_os_release uses read -ra (no unquoted for _w in $OS_ID_LIKE).
        plat = _paths.read_installer_lib("lib_platform.sh", REPO_ROOT)
        os_fn = _extract_bash_func(plat, "detect_os_release")
        self.assertIn('read -ra _like_words <<< "$OS_ID_LIKE"', os_fn)
        self.assertNotIn("for _w in $OS_ID_LIKE", os_fn)

    def test_14_root_maintenance_lease_pipe_and_uninstall_hardening(self) -> None:
        """Regression: SUDO_AUTHED=1 lease issuance must pipe lease_json without heredoc stdin collision."""
        import json as _json
        seal_lib = _paths.read_installer_lib("lib_seal_lease.sh", REPO_ROOT)
        iss_fn = _extract_bash_func(seal_lib, "issue_installer_maintenance_lease")
        self.assertNotIn('"$PY_BIN" -IB - "$HEARTH_DIR" "$out_lease" <<', iss_fn)

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            work = td / "work"
            work.mkdir(mode=0o700)
            seal_dir = td / "seal"
            seal_dir.mkdir(mode=0o755)
            out_lease = work / "purge.lease"
            # Mock run_as_root to emit a valid signed lease JSON on stdout (mirroring root PYEOF).
            script = f"""
set -euo pipefail
PY_BIN="{sys.executable}"
HEARTH_DIR="{_paths.HEARTH_ROOT}"
WORK_DIR="{work}"
SEAL_DIR="{seal_dir}"
SUDO_AUTHED=1
ensure_root_lease_key() {{ return 0; }}
run_as_root() {{
    cat >/dev/null
    printf '{{"action":"purge","boot_id":"11111111-2222-3333-4444-555555555555","expires_boot_ns":2000,"issued_boot_ns":1000,"mac":"%064d","nonce":"%032d","uid":%s}}\\n' 0 1 "$(id -u)"
}}
{iss_fn}
issue_installer_maintenance_lease "purge" "{out_lease}"
"""
            res = _run_bash(script)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue(out_lease.is_file())
            self.assertEqual(out_lease.stat().st_mode & 0o777, 0o600)
            parsed = _json.loads(out_lease.read_text(encoding="utf-8"))
            self.assertEqual(parsed["action"], "purge")
            self.assertEqual(parsed["uid"], os.getuid())

        # Verify guarded-mode post-reboot cleanup and uninstall residual/polkit checks.
        boot = _paths.read_installer_lib("lib_boot.sh", REPO_ROOT)
        self.assertIn('rm -f -- "\\$FINISH"\n', boot)
        self.assertIn('rm -f -- "\\$SELF" 2>/dev/null || true', boot)
        clear_fn = _extract_bash_func(boot, "clear_post_reboot_helper")
        self.assertIn("run_as_root", clear_fn)

        uninst = _paths.read_installer_lib("lib_uninstall.sh", REPO_ROOT)
        self.assertIn("hearth-anchor.service", uninst)
        self.assertIn("systemctl is-active --quiet hearthd.service", uninst)
        self.assertIn("Full Uninstall Incomplete — Some Files Remain", uninst)
        self.assertIn("Uninstall Incomplete — Some Files Remain", uninst)
        self.assertIn("org.hearthav.control.policy", uninst[uninst.index("# Step 5"):])

        flows = _paths.read_installer_lib("lib_flows.sh", REPO_ROOT)
        self.assertNotIn("$HEARTH_DIR/system/org.hearthav.control.policy", flows)
        core_py = (_paths.HEARTH_ROOT / "src" / "setup" / "setup_core.py").read_text(encoding="utf-8")
        self.assertIn("install_control_polkit_policy()", core_py)


if __name__ == "__main__":
    unittest.main()

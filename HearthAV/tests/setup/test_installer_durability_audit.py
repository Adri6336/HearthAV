#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Regression tests for the 10+ installer durability deep-audit remediations."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

TESTS_DIR = Path(__file__).resolve().parents[1]
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))
import _paths  # noqa: F401,E402

import setup_apt as apt  # noqa: E402
import setup_platform  # noqa: E402

REPO_ROOT = _paths.REPO_ROOT
INSTALL_SH = REPO_ROOT / "install-hearthav.sh"
BUILD_CORE_PY = _paths.HEARTH_ROOT / "packaging" / "build-core.py"


def _load_build_core():
    spec = importlib.util.spec_from_file_location("hearthav_build_core_audit", BUILD_CORE_PY)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _extract_bash_func(text: str, name: str) -> str:
    """Extract a top-level bash function definition by brace tracking."""
    m = re.search(rf"^{re.escape(name)}\(\)\s*\{{", text, flags=re.MULTILINE)
    if not m:
        raise AssertionError(f"Function {name}() not found in install-hearthav.sh")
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


def _extract_nested_run_priv_blocks(text: str) -> list[str]:
    """Extract every `_run_priv() { ... }` helper body in install-hearthav.sh."""
    blocks: list[str] = []
    for m in re.finditer(r"^[ \t]*_run_priv\(\)\s*\{", text, flags=re.MULTILINE):
        depth = 0
        for idx in range(m.end() - 1, len(text)):
            ch = text[idx]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    blocks.append(text[m.start():idx + 1])
                    break
    return blocks


def _strip_shell_comments(text: str) -> list[tuple[int, str]]:
    """Return (lineno, line) pairs omitting pure comment lines."""
    out: list[tuple[int, str]] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        out.append((lineno, line))
    return out


def _index_uri(url: str) -> str:
    return f"'{url}/dists/stable/InRelease' mirror_InRelease 0 \n"


def _run_bash_no_tty(script: str, *, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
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


class TestInstallerDurabilityAudit(unittest.TestCase):
    """Focused unit and behavioral regression tests for all durability audit fixes."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.sh_text = _paths.read_installer_source(REPO_ROOT)
        cls.sh_lines = cls.sh_text.splitlines()
        cls.build_core = _load_build_core()

    # ── Fix 1: Zero undefined run_priv calls ─────────────────────────────────
    def test_01_no_undefined_run_priv_and_step6_uses_run_as_root(self) -> None:
        bad = [
            (lineno, line.strip())
            for lineno, line in _strip_shell_comments(self.sh_text)
            if re.search(r"(?<![A-Za-z0-9_])run_priv(?![A-Za-z0-9_])", line)
        ]
        self.assertEqual(bad, [], f"Undefined run_priv references remain: {bad}")

        run_priv_blocks = _extract_nested_run_priv_blocks(self.sh_text)
        self.assertEqual(len(run_priv_blocks), 3, "Expected exactly 3 local _run_priv helpers")

        step6_idx = self.sh_text.find("# ── Step 6:")
        self.assertGreater(step6_idx, 0)
        step6_text = self.sh_text[step6_idx:]
        self.assertIn("run_as_root ", step6_text)
        self.assertNotIn("_run_priv ", step6_text)

    # ── Fix 2: setup_apt derivative distros + deferred select_apt_sources ────
    def test_02_setup_apt_derivative_distros_accept_and_reject(self) -> None:
        expected = {
            "elementary": (("elementary.list", "ubuntu.sources"), "http://packages.elementary.io/appcenter", "https://deb.debian.org"),
            "zorin": (("zorin.list", "ubuntu.sources"), "https://packages.zorinos.com/stable", "https://deb.debian.org"),
            "kali": (("kali.list",), "http://http.kali.org/kali", "http://archive.ubuntu.com/ubuntu"),
            "mx": (("mx.list", "debian.sources"), "http://mxrepo.com/mx/repo", "http://archive.ubuntu.com/ubuntu"),
        }
        reg_file = SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0, st_size=300)
        root_dir = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0, st_size=4096)

        def _fake_lstat(path_self: Path):
            if str(path_self) in ("/", "/etc", "/etc/apt", "/etc/apt/sources.list.d"):
                return root_dir
            return reg_file

        for distro, (expected_files, good_url, bad_url) in expected.items():
            with self.subTest(distro=distro):
                self.assertIn(distro, apt.SOURCES)
                files, _domains = apt.SOURCES[distro]
                self.assertIsInstance(files, tuple)
                self.assertEqual(files, expected_files)

                os_info = {"ID": distro, "ID_LIKE": ""}
                with patch.object(apt.platform, "freedesktop_os_release", return_value=os_info), \
                        patch.object(Path, "lstat", _fake_lstat), \
                        patch.object(apt, "os") as mock_os, \
                        patch.object(subprocess, "run") as mock_run:
                    mock_os.getuid.return_value = 1000
                    mock_os.stat.return_value.st_uid = 0
                    mock_run.return_value.stdout = _index_uri(good_url)
                    argv = apt.command()
                    self.assertIn(f"Dir::Etc::sourcelist=/etc/apt/sources.list.d/{expected_files[0]}", argv)

                    mock_run.return_value.stdout = _index_uri(good_url) + _index_uri("https://evil.example/deb")
                    with self.assertRaisesRegex(ValueError, "distribution-only"):
                        apt.command()

                    mock_run.return_value.stdout = _index_uri(bad_url)
                    with self.assertRaisesRegex(ValueError, "distribution-only"):
                        apt.command()

        # Malformed hostnames (.ubuntu.com, evil..ubuntu.com) must be rejected.
        for bad_host_url in ("https://.ubuntu.com/ubuntu", "https://evil..ubuntu.com/ubuntu"):
            with self.subTest(malformed_url=bad_host_url):
                with patch.object(apt.platform, "freedesktop_os_release", return_value={"ID": "ubuntu", "ID_LIKE": "debian"}), \
                        patch.object(Path, "lstat", _fake_lstat), \
                        patch.object(apt, "os") as mock_os, \
                        patch.object(subprocess, "run") as mock_run:
                    mock_os.getuid.return_value = 1000
                    mock_os.stat.return_value.st_uid = 0
                    mock_run.return_value.stdout = _index_uri(bad_host_url)
                    with self.assertRaisesRegex(ValueError, "distribution-only"):
                        apt.command()

        # Pop!_OS must still reject deb.debian.org.
        with patch.object(apt.platform, "freedesktop_os_release", return_value={"ID": "pop", "ID_LIKE": "ubuntu debian"}), \
                patch.object(Path, "lstat", _fake_lstat), \
                patch.object(apt, "os") as mock_os, \
                patch.object(subprocess, "run") as mock_run:
            mock_os.getuid.return_value = 1000
            mock_os.stat.return_value.st_uid = 0
            mock_run.return_value.stdout = _index_uri("https://deb.debian.org")
            with self.assertRaisesRegex(ValueError, "distribution-only"):
                apt.command()

    def test_02b_select_apt_sources_deferred_until_needed(self) -> None:
        calls = [
            (lineno, line.strip())
            for lineno, line in _strip_shell_comments(self.sh_text)
            if "select_apt_sources" in line and not line.strip().startswith("select_apt_sources()")
        ]
        self.assertEqual(len(calls), 2, f"Expected only lazy + --check select_apt_sources calls, got: {calls}")
        self.assertIn("[[ ${#APT_GET[@]} -gt 0 ]] || select_apt_sources", calls[0][1])
        prev_line = self.sh_lines[calls[1][0] - 2]
        self.assertIn("PKG_FAMILY == apt", prev_line)
        self.assertIn("${#MISSING_PKGS[@]} -gt 0", prev_line)

    # ── Fix 3: Upfront Python >= 3.10 bootstrap ──────────────────────────────
    def test_03_bootstrap_python_bin_called_and_fails_cleanly(self) -> None:
        func_src = _extract_bash_func(self.sh_text, "bootstrap_python_bin")
        call_pos = self.sh_text.find("\n    bootstrap_python_bin\n")
        abort_pos = self.sh_text.find('fail "HearthAV requires Python 3.10 or newer under /usr/bin."')
        self.assertGreater(call_pos, 0)
        self.assertGreater(abort_pos, call_pos)
        guard_line = self.sh_text[self.sh_text.rfind("\n", 0, call_pos - 1) + 1:call_pos]
        self.assertIn("$CHECK_ONLY -eq 0", guard_line)
        self.assertIn('"$ACTION" != "uninstall"' if '"$ACTION"' in guard_line else '$ACTION != "uninstall"', guard_line)
        self.assertIn('$ACTION != "purge"', guard_line)

        # Missing privilege tool -> clean fail.
        res_no_priv = _run_bash_no_tty(
            f"""
set -euo pipefail
fail() {{ printf 'FAIL:%s\\n' "$1" >&2; exit 42; }}
detect_priv_tool() {{ PRIV_TOOL=""; PRIV_PREFIX=(); }}
IS_RHEL_FAMILY=0; OS_MAJOR=""; OS_PRETTY="TestOS"; PKG_FAMILY="apt"; C_YELLOW=""; C_RESET=""
{func_src}
bootstrap_python_bin
"""
        )
        self.assertEqual(res_no_priv.returncode, 42)
        self.assertIn("no trusted privilege tool", res_no_priv.stderr)

        # RHEL 9 hint when missing privilege tool.
        res_el9 = _run_bash_no_tty(
            f"""
set -euo pipefail
fail() {{ printf 'FAIL:%s\\n' "$1" >&2; exit 42; }}
detect_priv_tool() {{ PRIV_TOOL=""; PRIV_PREFIX=(); }}
IS_RHEL_FAMILY=1; OS_MAJOR="9"; OS_PRETTY="Rocky 9"; PKG_FAMILY="dnf"; C_YELLOW=""; C_RESET=""
{func_src}
bootstrap_python_bin
"""
        )
        self.assertEqual(res_el9.returncode, 42)
        self.assertIn("python3.12 python3.12-devel", res_el9.stderr)

        # Non-interactive session with priv tool -> clean fail without attempting install.
        res_non_tty = _run_bash_no_tty(
            f"""
set -euo pipefail
fail() {{ printf 'FAIL:%s\\n' "$1" >&2; exit 43; }}
detect_priv_tool() {{ PRIV_TOOL="/usr/bin/sudo"; PRIV_PREFIX=(/usr/bin/sudo -n --); }}
IS_RHEL_FAMILY=0; OS_MAJOR=""; OS_PRETTY="TestOS"; PKG_FAMILY="apt"; C_YELLOW=""; C_RESET=""
{func_src}
bootstrap_python_bin
"""
        )
        self.assertEqual(res_non_tty.returncode, 43)
        self.assertIn("non-interactive session cannot bootstrap", res_non_tty.stderr)

    # ── Fix 4: verify_all_requirements_ready ordering & behavior ─────────────
    def test_04_verify_all_requirements_ready_order_and_checks(self) -> None:
        func_src = _extract_bash_func(self.sh_text, "verify_all_requirements_ready")
        main_src = _extract_bash_func(self.sh_text, "run_main_install")
        step1_pos = main_src.find('if [[ ${#MISSING_PKGS[@]} -gt 0 ]]; then\n        if [[ $PKG_FAMILY == "apt" ]]; then')
        verify_call_pos = main_src.find("verify_all_requirements_ready\n")
        step2_pos = main_src.find("ensure_rust_toolchain\n")
        self.assertGreater(step1_pos, 0)
        self.assertGreater(verify_call_pos, step1_pos)
        self.assertGreater(step2_pos, verify_call_pos)

        self.assertIn("start_freshclam_updater", func_src)
        self.assertIn("-O2 -target bpf -x c -c - -o", func_src)
        self.assertIn("docker.socket docker.service", func_src)
        self.assertIn("_trusted_docker_bin", func_src)
        self.assertIn("prepare_docker_path", func_src)

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            bindir = td / "bin"
            bindir.mkdir()
            log_file = td / "install.log"
            build_dir = td / "build"
            build_dir.mkdir()
            for tool in ("cc", "make", "pkg-config", "g++", "cmake", "python3-config"):
                p = bindir / tool
                p.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                p.chmod(0o755)
            rm_bin = shutil.which("rm")
            self.assertIsNotNone(rm_bin)
            (bindir / "rm").symlink_to(rm_bin)
            # Broken clang -> must fail preflight with -target bpf message.
            clang = bindir / "clang"
            clang.write_text("#!/bin/sh\necho 'bpf target missing' >&2\nexit 1\n", encoding="utf-8")
            clang.chmod(0o755)

            env = {"PATH": str(bindir), "HOME": str(td)}
            res_fail = _run_bash_no_tty(
                f"""
set -euo pipefail
fail() {{ printf 'FAIL:%s\\n' "$1" >&2; exit 44; }}
start_freshclam_updater() {{ echo "FRESHCLAM_STARTED"; }}
USE_CACHED_BUNDLE=0; OPT_UNIFIED=1; OPT_RESCUE=0; STAGED_RESCUE_DEB=""
PY_BIN="/usr/bin/python3"; BUILD_WORK_DIR="{build_dir}"; LOG_FILE="{log_file}"
{func_src}
verify_all_requirements_ready
""",
                env=env,
            )
            self.assertEqual(res_fail.returncode, 44)
            self.assertIn("FRESHCLAM_STARTED", res_fail.stdout)
            self.assertIn("-target bpf compile probe failed", res_fail.stderr)

            # Working clang -> passes preflight.
            clang.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            clang.chmod(0o755)
            res_ok = _run_bash_no_tty(
                f"""
set -euo pipefail
fail() {{ printf 'FAIL:%s\\n' "$1" >&2; exit 44; }}
start_freshclam_updater() {{ echo "FRESHCLAM_STARTED"; }}
USE_CACHED_BUNDLE=0; OPT_UNIFIED=1; OPT_RESCUE=0; STAGED_RESCUE_DEB=""
PY_BIN="/usr/bin/python3"; BUILD_WORK_DIR="{build_dir}"; LOG_FILE="{log_file}"
{func_src}
verify_all_requirements_ready
""",
                env=env,
            )
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
            self.assertIn("FRESHCLAM_STARTED", res_ok.stdout)

            # Cached bundle skips compiler probes but still starts FreshClam early.
            res_cached = _run_bash_no_tty(
                f"""
set -euo pipefail
fail() {{ printf 'FAIL:%s\\n' "$1" >&2; exit 44; }}
start_freshclam_updater() {{ echo "FRESHCLAM_STARTED"; }}
USE_CACHED_BUNDLE=1; OPT_UNIFIED=1; OPT_RESCUE=1; STAGED_RESCUE_DEB=""
PY_BIN="/usr/bin/python3"; BUILD_WORK_DIR="{build_dir}"; LOG_FILE="{log_file}"
{func_src}
verify_all_requirements_ready
""",
                env={"PATH": str(td / "empty"), "HOME": str(td)},
            )
            self.assertEqual(res_cached.returncode, 0, res_cached.stderr)
            self.assertIn("FRESHCLAM_STARTED", res_cached.stdout)

    # ── Fix 5: pacman binutils/-Sy, cached recompute_plan, rescue-only pkgs ──
    def test_05_pacman_binutils_sync_cached_plan_and_rescue_pkgs(self) -> None:
        self.assertIn("binutils", setup_platform.PACKAGES_BY_FAMILY["pacman"])
        self.assertIn("/usr/bin/pacman -Sy --needed --noconfirm", self.sh_text)

        recompute_src = _extract_bash_func(self.sh_text, "recompute_plan")
        bundle_pos = recompute_src.find("if [[ -z $EXPLICIT_RESCUE_DEB ]] && cached_bundle_is_valid; then")
        cached_branch_pos = recompute_src.find("if [[ $USE_CACHED_BUNDLE -eq 1 ]]; then")
        else_pos = recompute_src.find("\n    else\n", cached_branch_pos)
        missing_pos = recompute_src.find("MISSING_PKGS=()\n    local pkg")
        self.assertGreater(bundle_pos, 0)
        self.assertGreater(cached_branch_pos, bundle_pos)
        self.assertGreater(else_pos, cached_branch_pos)
        self.assertGreater(missing_pos, else_pos)

        cached_pkgs_block = recompute_src[cached_branch_pos:else_pos]
        non_cached_pkgs_block = recompute_src[else_pos:missing_pos]
        self.assertIn("binutils", non_cached_pkgs_block)
        for compile_only in ("gcc ", "g++", "clang", "cmake", "make", "pkg-config", "python3-dev", "binutils"):
            self.assertNotIn(compile_only, cached_pkgs_block, f"Compile-only pkg {compile_only!r} leaked into cached plan")

        rescue_only_src = _extract_bash_func(self.sh_text, "run_install_rescue_only")
        for req_pkg in ("make", "pkg-config", "python3-dev"):
            self.assertRegex(rescue_only_src, rf"\b{re.escape(req_pkg)}\b")

    # ── Fix 6: check_free_space_mib spaces in mountpoint + preflight floors ──
    def test_06_check_free_space_mib_handles_spaces_and_preflight_floors(self) -> None:
        func_src = _extract_bash_func(self.sh_text, "check_free_space_mib")
        self.assertEqual(self.sh_text.count('check_free_space_mib "$(_existing_parent_dir /var/cache /)" 500'), 2)
        self.assertEqual(self.sh_text.count('check_free_space_mib "$(_existing_parent_dir /var/lib/docker /var/lib /)" 2000'), 2)

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            bindir = td / "bin"
            bindir.mkdir()
            awk = shutil.which("awk")
            self.assertIsNotNone(awk)
            (bindir / "awk").symlink_to(awk)
            df_stub = bindir / "df"
            # Fake df mimics real GNU coreutils: rejects -P combined with --output.
            # When -B1 --output=avail fails, check_free_space_mib must fall back to df -Pm
            # and handle spaces + numeric tokens in the mountpoint.
            df_stub.write_text(
                """#!/bin/sh
has_p=0
has_out=0
for a in "$@"; do
    case "$a" in
        -P|-Pm) has_p=1 ;;
        --output|--output=*) has_out=1 ;;
    esac
done
if [ "$has_p" = "1" ] && [ "$has_out" = "1" ]; then
    echo "df: options -P and --output are mutually exclusive" >&2
    exit 1
fi
if [ "$has_out" = "1" ]; then
    exit 1
fi
printf 'Filesystem     1048576-blocks Used Available Capacity Mounted on\\n'
printf '/dev/sda1                1024  774       250      76%% /mnt/my disk 2024 backup\\n'
""",
                encoding="utf-8",
            )
            df_stub.chmod(0o755)
            env = {"PATH": str(bindir), "HOME": str(td)}
            res_low = _run_bash_no_tty(
                f"""
set -euo pipefail
fail() {{ printf 'FAIL:%s\\n' "$1" >&2; exit 45; }}
{func_src}
check_free_space_mib "/mnt/my disk 2024 backup" 500 "system package downloads"
""",
                env=env,
            )
            self.assertEqual(res_low.returncode, 45)
            self.assertIn("only 250 MiB available", res_low.stderr)

            res_ok = _run_bash_no_tty(
                f"""
set -euo pipefail
fail() {{ printf 'FAIL:%s\\n' "$1" >&2; exit 45; }}
{func_src}
check_free_space_mib "/mnt/my disk 2024 backup" 200 "system package downloads"
""",
                env=env,
            )
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)

            # GNU LC_ALL=C df -B1 --output=avail path (bytes -> MiB conversion: 314572800 / 1048576 == 300 MiB).
            df_stub.write_text(
                """#!/bin/sh
has_p=0
has_out=0
has_b1=0
for a in "$@"; do
    case "$a" in
        -P|-Pm) has_p=1 ;;
        --output=avail) has_out=1 ;;
        -B1) has_b1=1 ;;
    esac
done
if [ "$has_p" = "1" ] && [ "$has_out" = "1" ]; then
    echo "df: options -P and --output are mutually exclusive" >&2
    exit 1
fi
if [ "$has_b1" = "1" ] && [ "$has_out" = "1" ]; then
    printf '        Avail\\n    314572800\\n'
    exit 0
fi
exit 1
""",
                encoding="utf-8",
            )
            res_gnu_low = _run_bash_no_tty(
                f"""
set -euo pipefail
fail() {{ printf 'FAIL:%s\\n' "$1" >&2; exit 46; }}
{func_src}
check_free_space_mib "/mnt/my disk 2024 backup" 500 "system package downloads"
""",
                env=env,
            )
            self.assertEqual(res_gnu_low.returncode, 46)
            self.assertIn("only 300 MiB available", res_gnu_low.stderr)

            res_gnu_ok = _run_bash_no_tty(
                f"""
set -euo pipefail
fail() {{ printf 'FAIL:%s\\n' "$1" >&2; exit 46; }}
{func_src}
check_free_space_mib "/mnt/my disk 2024 backup" 250 "system package downloads"
""",
                env=env,
            )
            self.assertEqual(res_gnu_ok.returncode, 0, res_gnu_ok.stderr)

    # ── Fix 7: All 3 _run_priv helpers propagate HEARTH_RUN0_UID for run0 ────
    def test_07_all_run_priv_helpers_pass_hearth_run0_uid(self) -> None:
        blocks = _extract_nested_run_priv_blocks(self.sh_text)
        self.assertEqual(len(blocks), 3)
        uid_str = str(os.getuid())
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp) / "fake_run0"
            stub.write_text("#!/bin/sh\nprintf '%s\\n' \"$@\"\n", encoding="utf-8")
            stub.chmod(0o755)
            for idx, block in enumerate(blocks):
                with self.subTest(helper_index=idx):
                    self.assertIn('if [ "$priv_bin" = "/usr/bin/run0" ]; then', block)
                    self.assertIn('"--setenv=HEARTH_RUN0_UID=$(id -u)" -- "$@"', block)
                    rewritten = block.replace('"$priv_bin" "--setenv=', f'"{stub}" "--setenv=').replace('"$priv_bin" = "/usr/bin/run0"', f'"{stub}" = "{stub}"')
                    res = _run_bash_no_tty(
                        f"""
set -euo pipefail
priv_bin="{stub}"
priv_opt=""
{rewritten}
_run_priv /usr/bin/true arg1
"""
                    )
                    self.assertEqual(res.returncode, 0, res.stderr)
                    self.assertEqual(
                        res.stdout.splitlines(),
                        [f"--setenv=HEARTH_RUN0_UID={uid_str}", "--", "/usr/bin/true", "arg1"],
                    )

        detect_src = _extract_bash_func(self.sh_text, "detect_priv_tool")
        self.assertIn('"--setenv=HEARTH_RUN0_UID=$(id -u)"', detect_src)

    # ── Fix 8: refresh_priv_ticket before Step 5 tui_run & rescue-only ───────
    def test_08_refresh_priv_ticket_wired_and_handles_expiry(self) -> None:
        func_src = _extract_bash_func(self.sh_text, "refresh_priv_ticket")
        step5_idx = self.sh_text.find("# ── Step 5:")
        refresh_call = self.sh_text.find("\n        refresh_priv_ticket\n", step5_idx)
        tui_run_step4 = self.sh_text.find("tui_run --step 4", step5_idx)
        self.assertGreater(step5_idx, 0)
        self.assertGreater(refresh_call, step5_idx)
        self.assertGreater(tui_run_step4, refresh_call)

        rescue_only_src = _extract_bash_func(self.sh_text, "run_install_rescue_only")
        rescue_refresh = rescue_only_src.find("\n    refresh_priv_ticket\n")
        rescue_step3 = rescue_only_src.find("tui_run --step 3")
        self.assertGreater(rescue_refresh, 0)
        self.assertGreater(rescue_step3, rescue_refresh)

        priv_helpers = "\n".join(
            line for line in self.sh_lines
            if line.startswith(("_priv_is_sudo()", "_priv_sudo_check_n()", "_priv_sudo_v()"))
        )
        self.assertIn("_priv_is_sudo()", priv_helpers)
        self.assertIn("_priv_sudo_check_n()", priv_helpers)
        self.assertIn("_priv_sudo_v()", priv_helpers)

        # SUDO_AUTHED=0 -> immediate return 0.
        res_skip = _run_bash_no_tty(
            f"""
set -euo pipefail
fail() {{ printf 'FAIL:%s\\n' "$1" >&2; exit 47; }}
{priv_helpers}
SUDO_AUTHED=0; PRIV_TOOL="/usr/bin/sudo"; C_BOLD=""; C_RESET=""
{func_src}
refresh_priv_ticket
"""
        )
        self.assertEqual(res_skip.returncode, 0)

        # Expired sudo in non-interactive mode -> clean fail.
        with tempfile.TemporaryDirectory() as tmp:
            fake_sudo = Path(tmp) / "sudo"
            fake_sudo.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            fake_sudo.chmod(0o755)
            patched_helpers = priv_helpers.replace("/usr/bin/sudo", str(fake_sudo))
            res_exp = _run_bash_no_tty(
                f"""
set -euo pipefail
fail() {{ printf 'FAIL:%s\\n' "$1" >&2; exit 48; }}
tui_sock_call() {{ return 0; }}
{patched_helpers}
SUDO_AUTHED=1; PRIV_TOOL="{fake_sudo}"; C_BOLD=""; C_RESET=""
{func_src}
refresh_priv_ticket
"""
            )
            self.assertEqual(res_exp.returncode, 48)
            self.assertIn("non-interactive mode", res_exp.stderr)

            # Still-valid sudo ticket -> return 0 cleanly.
            fake_sudo.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_sudo.chmod(0o755)
            res_valid = _run_bash_no_tty(
                f"""
set -euo pipefail
fail() {{ printf 'FAIL:%s\\n' "$1" >&2; exit 48; }}
tui_sock_call() {{ return 0; }}
{patched_helpers}
SUDO_AUTHED=1; PRIV_TOOL="{fake_sudo}"; C_BOLD=""; C_RESET=""
{func_src}
refresh_priv_ticket
"""
            )
            self.assertEqual(res_valid.returncode, 0, res_valid.stderr)

    # ── Fix 9: start_tui_session guarded by TUI_ALT_SCREEN ───────────────────
    def test_09_start_tui_session_guarded_by_tui_alt_screen(self) -> None:
        func_src = _extract_bash_func(self.sh_text, "start_tui_session")
        self.assertNotIn("--alt-screen", func_src)
        self.assertIn('session --sock "$TUI_SOCK" --state "$TUI_STATE"', func_src)

        calls = [
            lineno
            for lineno, line in _strip_shell_comments(self.sh_text)
            if "start_tui_session" in line and not line.strip().startswith("start_tui_session()")
        ]
        self.assertEqual(len(calls), 1, f"Expected single start_tui_session call site, got lines {calls}")
        guard_line = self.sh_lines[calls[0] - 2].strip()
        self.assertEqual(guard_line, "if [[ ${TUI_ALT_SCREEN:-0} -eq 1 ]]; then")

    # ── Fix 10: TUI_ACTIVE=1 set before first tui_update --draw ──────────────
    def test_10_tui_active_set_before_first_draw_in_all_flows(self) -> None:
        for fn_name in ("run_uninstall", "run_install_rescue_only"):
            with self.subTest(func=fn_name):
                body = _extract_bash_func(self.sh_text, fn_name)
                active_pos = body.find("TUI_ACTIVE=1")
                draw_match = re.search(r"tui_update[^\n]*--draw", body)
                self.assertGreater(active_pos, 0, f"TUI_ACTIVE=1 missing in {fn_name}")
                self.assertIsNotNone(draw_match, f"tui_update --draw missing in {fn_name}")
                self.assertLess(active_pos, draw_match.start(), f"TUI_ACTIVE=1 must precede first --draw in {fn_name}")

        # Main install flow too.
        main_idx = self.sh_text.find("# Switch into the live dashboard")
        self.assertGreater(main_idx, 0)
        main_slice = self.sh_text[main_idx:]
        active_pos = main_slice.find("TUI_ACTIVE=1")
        draw_match = re.search(r"tui_update[^\n]*--draw", main_slice)
        self.assertGreater(active_pos, 0)
        self.assertIsNotNone(draw_match)
        self.assertLess(active_pos, draw_match.start())

    # ── Fix 11: build-core.py persistent rust-toolchain cache & fallback ─────
    def test_11_build_core_rust_toolchain_cache_accept_and_reject(self) -> None:
        bc = self.build_core
        self.assertTrue(bc._is_installer_bootstrap_dir("rust-toolchain"))
        self.assertTrue(bc._is_installer_bootstrap_dir("build.AbCd1234"))
        self.assertFalse(bc._is_installer_bootstrap_dir("rust-toolchain-evil"))
        self.assertFalse(bc._is_installer_bootstrap_dir("../rust-toolchain"))

        with tempfile.TemporaryDirectory() as tmp:
            # Make temp ancestors strictly owner-only so _verified_safe_dir_ancestors passes.
            eff_home = Path(tmp) / "home"
            cache_root = eff_home / ".cache" / "hearthav-installer"
            rt_root = cache_root / "rust-toolchain"
            cargo_dir = rt_root / "cargo"
            cargo_bin = cargo_dir / "bin"
            rustup_dir = rt_root / "rustup"
            tc_bin = rustup_dir / "toolchains" / "stable-x86_64-unknown-linux-gnu" / "bin"
            for d in (eff_home, eff_home / ".cache", cache_root, rt_root, cargo_dir, cargo_bin,
                      rustup_dir, rustup_dir / "toolchains", tc_bin.parent, tc_bin):
                d.mkdir(mode=0o700, exist_ok=True)
                os.chmod(d, 0o700)

            def _mock_safe_anc(p: Path, **_kw):
                for x in [p, *p.parents]:
                    if not x.is_relative_to(eff_home):
                        continue
                    try:
                        st = os.lstat(x)
                    except OSError:
                        return None
                    if stat.S_ISLNK(st.st_mode) or (st.st_mode & 0o022):
                        return None
                return p

            with patch.object(bc, "_is_private_upg_gid", return_value=False), \
                    patch.object(bc, "_effective_user_home", return_value=eff_home), \
                    patch.object(bc, "_verified_safe_dir_ancestors", side_effect=_mock_safe_anc):
                # Accept valid cargo, rustup, cargo/bin, and rustup/toolchains/<safe>/bin.
                self.assertEqual(bc._trusted_cargo_home(str(cargo_dir), "CARGO_HOME", eff_home), str(cargo_dir))
                self.assertEqual(bc._trusted_cargo_home(str(rustup_dir), "RUSTUP_HOME", eff_home), str(rustup_dir))
                self.assertTrue(bc._is_installer_bootstrap_rust_bin(cargo_bin, eff_home))
                self.assertTrue(bc._is_installer_bootstrap_rust_bin(tc_bin, eff_home))

                sanitized = bc._sanitized_cargo_env({
                    "HOME": str(eff_home),
                    "CARGO_HOME": str(cargo_dir),
                    "RUSTUP_HOME": str(rustup_dir),
                    "PATH": f"{cargo_bin}:{tc_bin}:/usr/bin:/bin",
                }, offline=True)
                self.assertEqual(sanitized["CARGO_HOME"], str(cargo_dir))
                self.assertEqual(sanitized["RUSTUP_HOME"], str(rustup_dir))
                self.assertIn(str(cargo_bin), sanitized["PATH"].split(":"))
                self.assertIn(str(tc_bin), sanitized["PATH"].split(":"))

                # Reject arbitrary path and bare cargo dir as PATH bin.
                self.assertFalse(bc._is_installer_bootstrap_rust_bin(cargo_dir, eff_home))
                self.assertIsNone(bc._trusted_cargo_home(str(cache_root / "evil" / "cargo"), "CARGO_HOME", eff_home))

                # Reject bad toolchain names including '..' and '--flag' directly.
                for bad_tc in ("bad$name", "a" * 65, "bad:tc", "stable/../../bin", "..", "--flag"):
                    bad_bin = rustup_dir / "toolchains" / bad_tc / "bin"
                    self.assertFalse(bc._is_installer_bootstrap_rust_bin(bad_bin, eff_home), f"Accepted {bad_tc!r}")

                # Reject arbitrary CLANG value while accepting /usr/bin/clang-<ver>.
                evil_clang_env = bc._sanitized_cargo_env({
                    "HOME": str(eff_home),
                    "CLANG": "/usr/bin/clang-evil",
                    "PATH": "/usr/bin:/bin",
                }, offline=True)
                self.assertNotIn("CLANG", evil_clang_env)
                ok_clang_env = bc._sanitized_cargo_env({
                    "HOME": str(eff_home),
                    "CLANG": "/usr/bin/clang-18",
                    "PATH": "/usr/bin:/bin",
                }, offline=True)
                self.assertEqual(ok_clang_env.get("CLANG"), "/usr/bin/clang-18")

                # Reject config.toml inside cargo/.
                cfg = cargo_dir / "config.toml"
                cfg.write_text("[build]\n", encoding="utf-8")
                self.assertIsNone(bc._trusted_cargo_home(str(cargo_dir), "CARGO_HOME", eff_home))
                self.assertFalse(bc._is_installer_bootstrap_rust_bin(cargo_bin, eff_home))
                cfg.unlink()

                # Reject 0755 bootstrap root and 0755 cargo dir.
                os.chmod(rt_root, 0o755)
                self.assertIsNone(bc._trusted_cargo_home(str(cargo_dir), "CARGO_HOME", eff_home))
                os.chmod(rt_root, 0o700)
                os.chmod(cargo_dir, 0o755)
                self.assertIsNone(bc._trusted_cargo_home(str(cargo_dir), "CARGO_HOME", eff_home))
                os.chmod(cargo_dir, 0o700)

                # Reject group-writable directory (home dir and PATH bin).
                os.chmod(cargo_dir, 0o720)
                self.assertIsNone(bc._trusted_cargo_home(str(cargo_dir), "CARGO_HOME", eff_home))
                os.chmod(cargo_dir, 0o700)
                os.chmod(cargo_bin, 0o770)
                sanitized_gw = bc._sanitized_cargo_env({
                    "HOME": str(eff_home),
                    "CARGO_HOME": str(cargo_dir),
                    "RUSTUP_HOME": str(rustup_dir),
                    "PATH": f"{cargo_bin}:{tc_bin}:/usr/bin:/bin",
                }, offline=True)
                self.assertNotIn(str(cargo_bin), sanitized_gw["PATH"].split(":"))
                os.chmod(cargo_bin, 0o700)

                # Reject symlinked cargo dir.
                real_cargo = cache_root / "real-cargo"
                cargo_dir.rename(real_cargo)
                cargo_dir.symlink_to(real_cargo)
                self.assertIsNone(bc._trusted_cargo_home(str(cargo_dir), "CARGO_HOME", eff_home))
                cargo_dir.unlink()
                real_cargo.rename(cargo_dir)

                # Reject symlinked rustup dir.
                real_rustup = cache_root / "real-rustup"
                rustup_dir.rename(real_rustup)
                rustup_dir.symlink_to(real_rustup)
                self.assertIsNone(bc._trusted_cargo_home(str(rustup_dir), "RUSTUP_HOME", eff_home))
                rustup_dir.unlink()
                real_rustup.rename(rustup_dir)

        # Verify install-hearthav.sh falls back to $BUILD_WORK_DIR when cache unsafe or FORCE_REBUILD=1
        # and performs a post-mkdir 0700 re-verification.
        self.assertIn('rust_cache_root="$CACHE_DIR/rust-toolchain"', self.sh_text)
        self.assertIn("if [[ $FORCE_REBUILD -eq 0 ]] && ensure_private_cache_dir; then", self.sh_text)
        self.assertIn('$_rc_m != "700"', self.sh_text)
        self.assertIn("_post_ok=1", self.sh_text)
        self.assertIn('"$rust_cache_cargo/config.toml"', self.sh_text)
        self.assertIn('export RUSTUP_HOME="$BUILD_WORK_DIR/rustup" CARGO_HOME="$BUILD_WORK_DIR/cargo"', self.sh_text)

    # ── Red-Team REVISE Hardening Guards ─────────────────────────────────────
    def test_12_redteam_revise_hardening_guards(self) -> None:
        # RC-22: all non-comment /usr/bin/sudo lines remain within a 60-line span.
        sudo_lines = [
            lineno for lineno, line in _strip_shell_comments(self.sh_text)
            if "/usr/bin/sudo" in line
        ]
        self.assertTrue(sudo_lines)
        self.assertLessEqual(max(sudo_lines) - min(sudo_lines), 60, f"/usr/bin/sudo lines span {sudo_lines}")

        # Guarded dirname for rustup which rustc.
        self.assertIn("if [[ -n $_rustc_path && $_rustc_path == /* ]]; then", self.sh_text)
        self.assertIn('rust_bin_dir=$(dirname -- "$_rustc_path")', self.sh_text)

        # Zero bare `env ` calls in run_install_rescue_only and main Steps 2-5 build sections.
        rescue_src = _extract_bash_func(self.sh_text, "run_install_rescue_only")
        steps2_5 = self.sh_text[self.sh_text.find("# ── Steps 2–4:"):self.sh_text.find("# ── Step 6:")]
        for label, section in (("run_install_rescue_only", rescue_src), ("steps_2_to_5", steps2_5)):
            bare_env = [
                line.strip()
                for line in section.splitlines()
                if not line.lstrip().startswith("#") and re.search(r"(?<![/\w-])env\s", line)
            ]
            self.assertEqual(bare_env, [], f"Bare env call(s) in {label}: {bare_env}")

        # BAT_JOBS / BAT_NICE numeric validation.
        self.assertIn("[[ $BAT_JOBS =~ ^[0-9]+$ ]] && (( 10#$BAT_JOBS >= 1 )) || BAT_JOBS=4", self.sh_text)
        self.assertIn("[[ $BAT_NICE =~ ^[0-9]+$ ]] || BAT_NICE=0", self.sh_text)

        # build-core.py uses _system_first_env for cmake/clang preflight, shell build scripts, and dpkg-shlibdeps.
        bc_src = BUILD_CORE_PY.read_text(encoding="utf-8")
        self.assertIn("sys_env = _system_first_env(env)", bc_src)
        self.assertIn('path=sys_path if tool == "cmake" else search_path', bc_src)
        self.assertIn('env=sys_env, check=True', bc_src)
        self.assertIn('env = _system_first_env(_sanitized_cargo_env(os.environ))', bc_src)
        self.assertIn('["dpkg-shlibdeps", "-O", *programs]', bc_src)

    # ── install4.log: Cargo deps/ Hard-Link Artifact Staging ─────────────────
    def test_13_build_core_copy_regular_nofollow_cargo_hardlink(self) -> None:
        bc = _load_build_core()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rel = root / "release"
            deps = rel / "deps"
            out = root / "stage"
            deps.mkdir(parents=True, mode=0o755)
            out.mkdir(parents=True, mode=0o755)
            rel.chmod(0o755)
            deps.chmod(0o755)

            # 1. Single-link regular 0o755 artifact succeeds.
            solo = rel / "solo"
            solo.write_bytes(b"\x7fELFsolo")
            solo.chmod(0o755)
            bc._copy_regular_nofollow(solo, out / "solo")
            self.assertEqual((out / "solo").read_bytes(), b"\x7fELFsolo")

            # 2. Cargo-style hard link: release/hearthd <-> release/deps/hearthd-<hex>.
            dep_hd = deps / "hearthd-0123456789abcdef"
            dep_hd.write_bytes(b"\x7fELFhdaemon")
            dep_hd.chmod(0o755)
            hd = rel / "hearthd"
            os.link(dep_hd, hd)
            bc._copy_regular_nofollow(hd, out / "hearthd")
            self.assertEqual((out / "hearthd").read_bytes(), b"\x7fELFhdaemon")

            # 3. Hyphenated Cargo crate: release/hearth-ctl <-> release/deps/hearth_ctl-<hex>.
            dep_ctl = deps / "hearth_ctl-deadbeefcafebabe"
            dep_ctl.write_bytes(b"\x7fELFctl")
            dep_ctl.chmod(0o755)
            ctl = rel / "hearth-ctl"
            os.link(dep_ctl, ctl)
            bc._copy_regular_nofollow(ctl, out / "hearth-ctl")
            self.assertEqual((out / "hearth-ctl").read_bytes(), b"\x7fELFctl")

            # 4. Reject st_nlink == 3 (deps/ + external hard link).
            extra = root / "extra-link"
            os.link(hd, extra)
            with self.assertRaises(PermissionError):
                bc._copy_regular_nofollow(hd, out / "bad-nlink3")
            extra.unlink()

            # 5. Reject external hard link (st_nlink == 2 outside deps/).
            ext_src = root / "external"
            ext_src.write_bytes(b"\x7fELFext")
            ext_src.chmod(0o755)
            ext_dst = rel / "extbin"
            os.link(ext_src, ext_dst)
            with self.assertRaises(PermissionError):
                bc._copy_regular_nofollow(ext_dst, out / "bad-ext")

            # 6. Reject wrong-name sibling in deps/ (even if same inode).
            wrong_dep = deps / "other_name-0123456789abcdef"
            wrong_dep.write_bytes(b"\x7fELFwrong")
            wrong_dep.chmod(0o755)
            wrong_bin = rel / "mismatch"
            os.link(wrong_dep, wrong_bin)
            with self.assertRaises(PermissionError):
                bc._copy_regular_nofollow(wrong_bin, out / "bad-mismatch")

            # 7. Reject group-writable 0o775 artifact.
            dep_gw = deps / "gwbin-abcdef0123456789"
            dep_gw.write_bytes(b"\x7fELFgw")
            dep_gw.chmod(0o775)
            gw_bin = rel / "gwbin"
            os.link(dep_gw, gw_bin)
            with self.assertRaises(PermissionError):
                bc._copy_regular_nofollow(gw_bin, out / "bad-gw")

            # 8. Reject symlinked release artifact.
            sym_bin = rel / "symbin"
            sym_bin.symlink_to(solo)
            with self.assertRaises((OSError, PermissionError)):
                bc._copy_regular_nofollow(sym_bin, out / "bad-sym")

            # 9. Reject symlinked deps/ directory.
            real_deps = root / "real-deps"
            deps.rename(real_deps)
            deps.symlink_to(real_deps)
            with self.assertRaises(PermissionError):
                bc._copy_regular_nofollow(hd, out / "bad-symdeps")
            deps.unlink()
            real_deps.rename(deps)

    # ── install5.log: Cargo 1.100+ Layout v2 (build-dir-new-layout) Hard Links ─
    def test_14_build_core_copy_regular_nofollow_cargo_layout_v2(self) -> None:
        bc = _load_build_core()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rel = root / "release"
            rel_build_unit = rel / "build" / "hearthd" / "0123456789abcdef" / "out"
            top_build_unit = root / "build" / "hearth-ctl" / "deadbeefcafebabe" / "out"
            out = root / "stage"
            for d in (rel, rel / "build", rel / "build" / "hearthd", rel_build_unit.parent, rel_build_unit,
                      root / "build", root / "build" / "hearth-ctl", top_build_unit.parent, top_build_unit, out):
                d.mkdir(parents=True, mode=0o755, exist_ok=True)
                os.chmod(d, 0o755)

            # 1. Accept 2-link hardlink release/hearthd <-> release/build/hearthd/<hash>/out/hearthd.
            b_hd = rel_build_unit / "hearthd"
            b_hd.write_bytes(b"\x7fELFhdaemon-v2")
            b_hd.chmod(0o755)
            hd = rel / "hearthd"
            os.link(b_hd, hd)
            bc._copy_regular_nofollow(hd, out / "hearthd")
            self.assertEqual((out / "hearthd").read_bytes(), b"\x7fELFhdaemon-v2")

            # 2. Accept 2-link hardlink release/hearth-ctl <-> build/hearth-ctl/<hash>/out/hearth-ctl.
            b_ctl = top_build_unit / "hearth-ctl"
            b_ctl.write_bytes(b"\x7fELFctl-v2")
            b_ctl.chmod(0o755)
            ctl = rel / "hearth-ctl"
            os.link(b_ctl, ctl)
            bc._copy_regular_nofollow(ctl, out / "hearth-ctl")
            self.assertEqual((out / "hearth-ctl").read_bytes(), b"\x7fELFctl-v2")

            # 3. Reject st_nlink == 3 (release/build/... + external hardlink) with diagnostic metadata.
            extra = root / "extra-v2"
            os.link(hd, extra)
            with self.assertRaises(PermissionError) as ctx:
                bc._copy_regular_nofollow(hd, out / "bad-nlink3")
            err_msg = str(ctx.exception)
            self.assertIn("mode=", err_msg)
            self.assertIn("uid=", err_msg)
            self.assertIn("nlink=3", err_msg)
            extra.unlink()

            # 4. Reject wrong filename inside release/build/.../out/other_bin.
            wrong_out = rel_build_unit / "other_bin"
            wrong_out.write_bytes(b"\x7fELFwrong")
            wrong_out.chmod(0o755)
            wrong_bin = rel / "wrongname"
            os.link(wrong_out, wrong_bin)
            with self.assertRaises(PermissionError):
                bc._copy_regular_nofollow(wrong_bin, out / "bad-wrongname")

            # 5. Reject symlinked release/build/ directory and symlinked nested unit directory.
            real_unit = rel_build_unit.parent
            sym_unit_bak = root / "unit-bak"
            real_unit.rename(sym_unit_bak)
            real_unit.symlink_to(sym_unit_bak)
            with self.assertRaises(PermissionError):
                bc._copy_regular_nofollow(hd, out / "bad-symunit")
            real_unit.unlink()
            sym_unit_bak.rename(real_unit)

            real_build = rel / "build"
            sym_build_bak = root / "build-bak"
            real_build.rename(sym_build_bak)
            real_build.symlink_to(sym_build_bak)
            with self.assertRaises(PermissionError):
                bc._copy_regular_nofollow(hd, out / "bad-symbuild")
            real_build.unlink()
            sym_build_bak.rename(real_build)

            # 6. Reject group-writable 0o775 intermediate directory inside release/build/.
            os.chmod(rel / "build" / "hearthd", 0o775)
            with self.assertRaises(PermissionError):
                bc._copy_regular_nofollow(hd, out / "bad-gwdir")
            os.chmod(rel / "build" / "hearthd", 0o755)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Build and test the working sources without replacing signed release artifacts."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

_HERE = Path(__file__).resolve().parent
ROOT = _HERE.parent if _HERE.name == "packaging" and (_HERE.parent / "hearthav").is_file() else _HERE


def _stage_test_inputs(work: Path) -> None:
    """Copy only the scanner registry and offline test fixtures after packaging."""
    (work / "docs").mkdir(exist_ok=True)
    shutil.copyfile(ROOT / "docs/subsystems.json", work / "docs/subsystems.json")
    for relative in (
        "research/old/offline_boot/blue/hearthboot_crossview.py",
        "research/offline_rescue_v2/corpus/rescue_v2_corpus.json",
    ):
        target = work.parent / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT.parent / relative, target)


def _verify_and_stage_tools(work: Path, env: dict[str, str], *, audit_s1: bool = False) -> None:
    """Verify generated docs, ABI contracts, and governance gates, then stage tools into work."""
    gen_docs = ROOT / "tools" / "gen_docs.py"
    if not gen_docs.is_file():
        return
    subprocess.run([sys.executable, "-IB", str(gen_docs), "--check", "--no-cache"], cwd=ROOT.parent, env=env, check=True)
    hearth_contracts = ROOT / "tools" / "hearth_contracts.py"
    if hearth_contracts.is_file():
        subprocess.run([sys.executable, "-IB", str(hearth_contracts), "--check", "--verify-c"], cwd=ROOT.parent, env=env, check=True)
    hearthscale = ROOT / "tools" / "hearthscale.py"
    if hearthscale.is_file():
        for gate_args in (("audit", "--json"), ("rc-compile", "--json")):
            subprocess.run([sys.executable, "-IB", str(hearthscale), *gate_args], cwd=ROOT.parent, env=env, check=True, stdout=subprocess.DEVNULL)
    hearthaudit = ROOT / "tools" / "hearthaudit.py"
    if hearthaudit.is_file() and (ROOT / "tools" / "audit_lab").is_dir():
        subprocess.run([sys.executable, "-IB", str(hearthaudit), "run", "--tier", "S0", "--json"], cwd=ROOT.parent, env=env, check=True, stdout=subprocess.DEVNULL)
        if audit_s1:
            subprocess.run([sys.executable, "-IB", str(hearthaudit), "run", "--tier", "S1", "--json"], cwd=ROOT.parent, env=env, check=True, stdout=subprocess.DEVNULL)
    # The AST regression test also imports the generator from its temporary checkout.
    (work / "tools").mkdir()
    for helper in ("gen_docs.py", "shipments.py", "python_graph.py"):
        shutil.copy(ROOT / "tools" / helper, work / "tools" / helper)
    if (ROOT / "tools" / "arch").is_dir():
        shutil.copytree(
            ROOT / "tools" / "arch",
            work / "tools" / "arch",
            ignore=shutil.ignore_patterns("__pycache__", ".arch_cache.json"),
        )
    for opt_helper in ("hearth_contracts.py", "hearthscale.py", "hearthaudit.py"):
        if (ROOT / "tools" / opt_helper).is_file():
            shutil.copy(ROOT / "tools" / opt_helper, work / "tools" / opt_helper)
    if (ROOT / "tools" / "audit_lab").is_dir():
        shutil.copytree(
            ROOT / "tools" / "audit_lab",
            work / "tools" / "audit_lab",
            ignore=shutil.ignore_patterns("__pycache__"),
        )
    if (ROOT / "contracts").is_dir():
        shutil.copytree(ROOT / "contracts", work / "contracts", ignore=shutil.ignore_patterns("__pycache__"))
    if (ROOT / "docs" / "subsystems").is_dir():
        shutil.copytree(ROOT / "docs" / "subsystems", work / "docs" / "subsystems")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("headers", nargs="?", type=Path, help="unpacked development headers")
    parser.add_argument("--session", action="store_true", help="also run offline AppArmor and CPython tests")
    parser.add_argument("--system-gate", action="store_true", help="also build and test both system gate packages offline")
    parser.add_argument("--core", action="store_true", help="also test the LSM policy offline and the project sandbox locally")
    parser.add_argument("--gtk", action="store_true", help="exercise desktop layouts on a private Xvfb display")
    parser.add_argument("--audit-s1", action="store_true", help="also run live HearthAudit v1 Tier-S1 probes before building")
    args = parser.parse_args()
    if os.getuid() == 0 or os.geteuid() != os.getuid():
        parser.error("Run as an ordinary user.")
    headers = [str(args.headers.resolve(strict=True))] if args.headers else []
    display = shutil.which("xvfb-run") if args.gtk else None
    if args.gtk and not display:
        parser.error("--gtk requires xvfb-run, Xvfb and xauth")
    with tempfile.TemporaryDirectory(prefix="hearthav-check-") as folder:
        work = Path(folder)/"HearthAV"
        home = Path(folder)/"home"
        work.mkdir()
        home.mkdir(mode=0o700)
        for pattern in ("hearthav", "LICENSE", "install.sh", "uninstall.sh"):
            for source in ROOT.glob(pattern):
                shutil.copy(source, work/source.name)
        shutil.copytree(ROOT / "src", work / "src", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(ROOT / "packaging", work / "packaging", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(ROOT / "native", work / "native")
        shutil.copytree(ROOT / "tests", work / "tests", ignore=shutil.ignore_patterns("__pycache__", "qa"))
        (work / "prebuilt").mkdir()
        for art in ("hs_atlas.bin", "hearthav-offline-reader"):
            src_art = ROOT / "prebuilt" / art
            if src_art.is_file():
                shutil.copy(src_art, work / "prebuilt" / art)
        (work / "docs" / "guides").mkdir(parents=True, exist_ok=True)
        for guide in ("AUDIT.md", "PORTABLE.md", "OFFLINE-STARTUP.md", "WEB.md"):
            src_guide = ROOT / "docs" / "guides" / guide
            if src_guide.is_file():
                shutil.copy(src_guide, work / "docs" / "guides" / guide)
        shutil.copytree(ROOT/"system", work/"system")
        shutil.copytree(ROOT/"core/system", work/"core/system")
        # The desktop alert catalogue, IPC, and installer audits read Rust and BPF sources.
        # Include the workspace source trees, without build output or toolchains.
        for kind in ("bins", "crates"):
            for source in (ROOT / "core" / kind).glob("*/src/**/*.rs"):
                destination = work / source.relative_to(ROOT)
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, destination)
        for source in (ROOT / "core" / "bpf").rglob("*.c"):
            destination = work / source.relative_to(ROOT)
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, destination)
        for source in (ROOT / "core" / "bpf").rglob("*.h"):
            destination = work / source.relative_to(ROOT)
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, destination)
        # The installer, rescue, and UX lifecycle suites inspect top-level wrapper scripts.
        for top_script in ("install-hearthav.sh", "build-release.sh", "README.md"):
            src_script = ROOT.parent / top_script
            if src_script.is_file():
                shutil.copy2(src_script, work.parent / top_script)
        shutil.copytree(ROOT / "confinement", work / "confinement", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(ROOT / "boot_rescue", work / "boot_rescue", ignore=shutil.ignore_patterns("__pycache__"))
        env = {"HOME": str(home), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}

        def run(*args):
            subprocess.run(args, cwd=work, env=env, check=True)

        _verify_and_stage_tools(work, env, audit_s1=args.audit_s1)

        run("./packaging/build.sh", *headers)
        flags = ["-I"+headers[0]+"/usr/include", "-I"+headers[0]+"/usr/include/"+
                 subprocess.check_output(["cc", "-dumpmachine"], text=True).strip()] if headers else []
        run("cc", "-std=c11", "-O2", "-pthread", "-Wall", "-Wextra", "-Werror", *flags, "tests/native/test_engine.c",
            "-l:libclamav.so.12" if headers else "-lclamav", "-o", "test-engine")
        native = subprocess.run(["./test-engine"], cwd=work, env=env)
        if native.returncode != 77:  # LTS 1.4 has no separate verdict field.
            native.check_returncode()
        run("./packaging/build-shield.sh")
        run(sys.executable, "-IB", "packaging/package.py")
        run("./hearthav", "self-test")
        _stage_test_inputs(work)
        tests = [sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests", "-p", "test*.py"]
        if display:
            # Only tests receive a display. Do not forward a user's desktop,
            # session bus, authentication file or audio configuration.
            gui_env = dict(env, HEARTHAV_GTK_TESTS="1", GDK_BACKEND="x11", NO_AT_BRIDGE="1",
                           GTK_THEME="Adwaita", PATH=env["PATH"] + ":" + str(Path(display).resolve().parent))
            # No GPU is required. GLX can probe host video drivers in a device-less sandbox.
            subprocess.run([display, "-a", "-e", "/dev/stderr", "-s",
                            "-screen 0 1600x1000x24 -nolisten tcp -extension GLX", *tests],
                           cwd=work, env=gui_env, check=True)
        else:
            run(*tests)
        if args.core:
            run("cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
                "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=2", "confinement/lsm/test_gate.c", "-o", "test-lsm")
            run("./test-lsm")
            run("cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
                "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=2", ROOT/"confinement/lsm/test_managed.c", "-o", "test-managed")
            run("./test-managed")
            run(sys.executable, "-IB", "confinement/lsm/test_desk.py")
            run(sys.executable, "-IBS", "confinement/sandbox/test_sandbox.py")
        if args.session:
            run(sys.executable, "-IBS", "confinement/apparmor/test_session.py")
            run(sys.executable, "-IB", "confinement/python-policy/test_launcher.py")
        if args.system_gate:
            run("cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
                "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=2",
                "confinement/exec-gate/test_gate.c", "-o", "test-gate")
            run("./test-gate")
            run("./confinement/exec-gate/build.sh", work/"hearth-exec-gate")
            run(sys.executable, "-IB", "packaging/package.py")
            run("./confinement/python-policy/build-site.sh", work/"_hearthav_policy.so")
            run(sys.executable, "-IB", "packaging/package.py")


if __name__ == "__main__":
    main()

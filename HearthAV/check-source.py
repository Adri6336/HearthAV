#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Build and test the working sources without replacing signed release artifacts."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent


def main():
    if os.getuid() == 0 or os.geteuid() != os.getuid() or len(sys.argv) > 2:
        raise SystemExit("Run check-source.py [unpacked-development-headers] as an ordinary user.")
    headers = [str(Path(sys.argv[1]).resolve(strict=True))] if len(sys.argv) == 2 else []
    with tempfile.TemporaryDirectory(prefix="hearthav-check-") as folder:
        work = Path(folder)/"src"
        home = Path(folder)/"home"
        work.mkdir()
        home.mkdir(mode=0o700)
        for pattern in ("*.py", "*.c", "hearthav", "LICENSE", "build.sh", "build-shield.sh",
                        "hearthav-offline-reader"):
            for source in ROOT.glob(pattern):
                shutil.copy(source, work/source.name)
        shutil.copytree(ROOT/"system", work/"system")
        env = {"HOME": str(home), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}

        def run(*args):
            subprocess.run(args, cwd=work, env=env, check=True)

        run("./build.sh", *headers)
        flags = ["-I"+headers[0]+"/usr/include", "-I"+headers[0]+"/usr/include/"+
                 subprocess.check_output(["cc", "-dumpmachine"], text=True).strip()] if headers else []
        run("cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", *flags, "test_engine.c",
            "-l:libclamav.so.12" if headers else "-lclamav", "-o", "test-engine")
        native = subprocess.run(["./test-engine"], cwd=work, env=env)
        if native.returncode != 77:  # LTS 1.4 has no separate verdict field.
            native.check_returncode()
        run("./build-shield.sh")
        run(sys.executable, "-IB", "package.py")
        run("./hearthav", "self-test")
        run(sys.executable, "-B", "-m", "unittest", "discover", "-p", "test*.py")


if __name__ == "__main__":
    main()

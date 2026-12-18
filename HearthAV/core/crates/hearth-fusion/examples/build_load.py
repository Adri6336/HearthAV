# SPDX-License-Identifier: GPL-2.0-only
"""Run a synthetic detector replay while two generated libraries compile.

Only wait4 accounting for the replay child is measured. Neither compiler's
events nor host processes, journal, network, or private source code are read.
"""
import concurrent.futures
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time


def compile_loop(root, rust, stop):
    env = {k: os.environ[k] for k in ("PATH", "HOME", "RUSTUP_HOME") if k in os.environ}
    env.update(CARGO_NET_OFFLINE="true", CARGO_HOME=str(root / ".cargo"),
               CARGO_TARGET_DIR=str(root / "target"), TMPDIR=str(root))
    if rust:
        (root / "Cargo.toml").write_text(
            '[package]\nname="synthetic_load"\nversion="0.0.0"\nedition="2021"\n'
            '[lib]\npath="example.rs"\n')
        cmd = ["cargo", "build", "--lib", "--release", "--offline", "--quiet"]
    else:
        cmd = ["gcc", "-O2", "-c", "example.c", "-o", "example.o"]
    count = 0
    while not stop.is_set() and count < 200:
        if rust:
            source = "".join(
                f"pub fn f{i}(x:u64)->u64{{x.rotate_left({i % 64}) ^ {i+count}}}\n"
                for i in range(150))
            (root / "example.rs").write_text(source)
        else:
            source = "".join(
                f"unsigned f{i}(unsigned x){{return (x << {i%31}) ^ {i+count}u;}}\n"
                for i in range(150))
            (root / "example.c").write_text(source)
        subprocess.run(cmd, cwd=root, env=env, check=True, timeout=30)
        count += 1
    return count


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: build_load.py PATH_TO_RELEASE_BUILD_REPLAY")
    executable = str(Path(sys.argv[1]).resolve(strict=True))
    with tempfile.TemporaryDirectory() as directory, concurrent.futures.ThreadPoolExecutor(2) as pool:
        stop = threading.Event()
        jobs = [pool.submit(compile_loop, Path(directory), rust, stop) for rust in (True, False)]
        try:
            start = time.monotonic()
            pid = os.posix_spawn(executable, [executable], {})
            _, status, usage = os.wait4(pid, 0)
            elapsed = time.monotonic() - start
        finally:
            stop.set()
        rust, gcc = [job.result() for job in jobs]
    if status or not rust or not gcc:
        raise SystemExit("incomplete synthetic replay or build")
    cpu = usage.ru_utime + usage.ru_stime
    print(f"elapsed_s={elapsed:.3f} replay_cpu_s={cpu:.4f} replay_pct_one_core={cpu*100/elapsed:.2f} "
          f"replay_peak_KiB={usage.ru_maxrss} cargo_builds={rust} gcc_builds={gcc}")


if __name__ == "__main__":
    main()

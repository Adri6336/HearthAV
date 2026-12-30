"""Check pinned production inputs and build a temporary, offline Rust observation probe."""

import os
from pathlib import Path
import re
import shutil
import subprocess
import textwrap

from public import BASELINE, digest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
AV = ROOT / "HearthAV"
MONITORING = AV / "src/monitoring"
MESH = AV / "core/crates/hearth-fusion/src/mesh"
DAEMON = AV / "core/bins/hearthd/src"
LAB = AV / "tests/vm/hearthshell_vm_lab"
RUNTIME = [MONITORING / f"hearth_mesh{suffix}.py" for suffix in ("", "_bridge", "_rules")]
CONFINEMENT = [AV / "src/hearthshell/hearthshell_sandbox_worker.py",
               AV / "prebuilt/libhs_confinement.so"]
SOURCES = [
    *RUNTIME, *CONFINEMENT, MONITORING / "monitor.py", AV / "src/hearthshell/bash_inspector.py",
    AV / "core/Cargo.lock", AV / "core/Cargo.toml", AV / "core/bpf/sensor.bpf.c",
    AV / "core/crates/hearth-ipc/src/lib.rs", LAB / "vm_runner.py", LAB / "Dockerfile",
    LAB / "guest_init.sh", LAB / "container_entrypoint.sh", LAB / "build_guest_artifacts.sh",
    AV / "native/hearthshell/hs_confinement.c",
    *(DAEMON / f"{name}.rs" for name in ("mesh_orch", "service", "wall", "defenses")),
    *(p for crate in ("hearth-fusion", "hearth-abi")
      for p in sorted((AV / "core/crates" / crate).rglob("*"))
      if p.is_file() and (p.suffix == ".rs" or p.name == "Cargo.toml")),
]


def source_hashes():
    """Reject drift before loading any mesh code, including local changes off the baseline."""
    relative = [str(p.relative_to(ROOT)) for p in SOURCES]
    subprocess.run(["git", "diff", "--exit-code", "--quiet", BASELINE, "--", *relative],
                   cwd=ROOT, check=True)
    tracked = subprocess.check_output(["git", "ls-tree", "-r", "--name-only", BASELINE, "--", *relative],
                                      cwd=ROOT).decode().splitlines()
    if sorted(relative) != sorted(tracked):
        raise ValueError("Unexpected or missing baseline inputs")
    return {path: digest((ROOT / path).read_bytes()) for path in relative}


def function_block(path, token, terminator):
    source = path.read_text()
    if source.count(token) != 1:
        raise ValueError(f"Expected one {token} in {path}")
    start = source.index(token)
    return source[start:source.index(terminator, start + len(token))]


def extracts():
    parser = DAEMON / "mesh_orch.rs"
    limit, = re.findall(r"^const MAX_MESH_OBS_BYTES: usize = 512;$", parser.read_text(), re.M)
    parse = function_block(parser, "pub(super) fn parse_mesh_obs(", "\n/// Sync")
    bridge = function_block(MESH / "mod.rs", "    fn bridge_ts_valid(", "\n    fn synthetic_pid_key")
    return {"C0_PARSER": limit + "\n" + parse, "C0_CLOCK": textwrap.dedent(bridge)}


def build(directory, data):
    """Use Cargo.lock and compile the probe against exactly the workspace release rlibs."""
    paths = dict(os.environ)
    if not shutil.which("cargo"):
        folder = Path.home() / ".rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin"
        paths["PATH"] = f"{folder}:{paths['PATH']}"
    for key, content in extracts().items():
        file = directory / f"{key}.rs"
        file.write_text(content)
        paths[key] = str(file)
    inputs = directory / "inputs.json"
    inputs.write_bytes(data)
    paths["C0_INPUT"] = str(inputs)
    subprocess.run(["cargo", "build", "--offline", "--locked", "--release", "--quiet",
                    "--manifest-path", str(AV / "core/Cargo.toml"), "--target-dir", str(directory),
                    "-p", "hearth-fusion"], check=True, cwd=ROOT, env=paths, timeout=300)
    deps = directory / "release/deps"
    output = directory / "c0.so"
    cmd = ["rustc", "--edition=2021", "--crate-type=cdylib", "-Dwarnings", "-Copt-level=2",
           "-Cpanic=abort", "-Coverflow-checks=on", "-Cstrip=symbols", "-L", f"dependency={deps}",
           "--remap-path-prefix", f"{directory}=/c0-build", "--remap-path-prefix", f"{ROOT}=/repo"]
    for name in ("hearth_fusion", "serde", "serde_json"):
        rlib, = deps.glob(f"lib{name}-*.rlib")
        cmd.extend(["--extern", f"{name}={rlib}"])
    subprocess.run([*cmd, str(HERE / "probe.rs"), "-o", str(output)],
                   cwd=ROOT, check=True, env=paths, timeout=120)
    versions = {tool: subprocess.check_output([tool, "--version"], env=paths).decode().strip()
                for tool in ("cargo", "rustc")}
    return output, versions

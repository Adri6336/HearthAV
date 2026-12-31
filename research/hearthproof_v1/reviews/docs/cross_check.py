#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Check both historical product trees with the opposite version of the documentation tools."""

from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from measure import INVENTORY_BASE, INVENTORY, check_tree, git, require


def worker(tool_root):
    """Use the other checkout's generator, with all paths pointing to this checkout's product."""
    tools = tool_root / "HearthAV/tools"
    sys.path.insert(0, str(tools))
    import gen_docs as docs

    for name, module in sys.modules.copy().items():
        if name in ("gen_docs", "python_graph", "shipments") or name.startswith("arch."):
            require(Path(module.__file__).resolve().is_relative_to(tools), "wrong generator import")
    docs.REPO_ROOT = Path.cwd()
    docs.HEARTH_ROOT = docs.REPO_ROOT / "HearthAV"
    docs.MANIFEST_PATH = docs.HEARTH_ROOT / "docs/subsystems.json"
    docs.OUT_DIR = docs.HEARTH_ROOT / "docs/generated"
    sys.argv = ["gen_docs.py", "--check", "--no-cache"]
    return docs.main()


def confirm(root, revision):
    check_tree(root, revision)
    files = git(root, "ls-tree", "-r", "--name-only", revision, "--", "HearthAV/docs/generated",
                "HearthAV/docs/subsystems.json", "HearthAV/src/audit_policy/shipping_manifest.json")
    outputs = files.decode().splitlines()
    require(len(outputs) == 9, "expected seven ledgers and two manifests")
    for name in outputs:
        require((root / name).read_bytes() == git(root, "show", f"{revision}:{name}"), f"drift in {name}")


def main(args):
    if len(args) == 2 and args[0] == "--worker":
        return worker(Path(args[1]))
    if len(args) != 2:
        raise SystemExit("usage: cross_check.py CLEAN_BEFORE_TREE CLEAN_AFTER_TREE")
    endpoints = [(Path(path).resolve(), rev) for path, rev in zip(args, (INVENTORY_BASE, INVENTORY))]
    for path, rev in endpoints:
        confirm(path, rev)
    for (tree, revision), (tools, generator) in zip(endpoints, reversed(endpoints)):
        print(f"Source {revision[:12]}, generator {generator[:12]}", flush=True)
        subprocess.run([sys.executable, "-IB", Path(__file__).resolve(), "--worker", tools],
                       check=True, cwd=tree, timeout=90)
    for path, rev in endpoints:
        confirm(path, rev)
    print("Both uncached comparisons passed. All 18 output files retain their registered bytes.")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

#!/usr/bin/env python3
"""Run the nftables integration test only in a no-NIC disposable QEMU guest.

Usage: python3 guest.py --kernel /path/to/vmlinuz --modules /path/to/kernel
The uncompressed module tree and kernel must match. No host netns or root needed.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

MODULES = """nfnetlink nf_defrag_ipv4 nf_defrag_ipv6 nf_conntrack nf_tables
nft_ct nft_limit inet_diag tcp_diag udp_diag nf_conntrack_netlink veth""".split()

INIT = """#!/bin/sh
/bin/busybox --install -s /bin
set -eu
trap 'poweroff -f' EXIT
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /run
for m in MODULES; do insmod /$m.ko; done
/bin/ip link set lo up
/bin/ip netns add remote
/bin/ip link add local0 type veth peer name remote0
/bin/ip link set remote0 netns remote
/bin/ip addr add 198.51.100.1/24 dev local0
/bin/ip addr add 10.111.120.1/24 dev local0
/bin/ip link set local0 up
/bin/ip netns exec remote /bin/ip addr add 198.51.100.2/24 dev remote0
/bin/ip netns exec remote /bin/ip addr add 10.111.120.2/24 dev remote0
/bin/ip netns exec remote /bin/ip link set remote0 up
/bin/ip netns exec remote /bin/ip link set lo up
/bin/ip netns exec remote /bin/ip addr add 203.0.113.9/32 dev lo
/bin/ip route add 203.0.113.9 via 198.51.100.2
mkdir -m 700 /narrow
chown 980:980 /narrow
/bin/setpriv --reuid 980 --regid 980 --clear-groups --nnp --bounding-set=-all,+net_admin --inh-caps=+net_admin --ambient-caps=+net_admin /verify --ignored --exact tests::narrow_guest --nocapture --test-threads=1
mkdir -m 700 /state
/verify --ignored --exact tests::firewall_guest --nocapture --test-threads=1
echo HEARTH-FIREWALL-PASS
"""


def main():
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        raise SystemExit("Run unprivileged.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True)
    parser.add_argument("--modules", required=True, type=Path)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--bios")
    parser.add_argument("--firmware")
    parser.add_argument("--lib-path")
    args = parser.parse_args()
    output = subprocess.check_output([
        "cargo", "test", "--locked", "--no-run", "--lib", "-p", "hearth-netlink",
        "--message-format=json"], cwd=Path(__file__).parent, text=True)
    executables = [x["executable"] for line in output.splitlines()
                   if (x := json.loads(line)).get("executable")]
    if len(executables) != 1:
        raise SystemExit("Expected one test binary")
    with tempfile.TemporaryDirectory(prefix="hearth-fw-") as tmp:
        root = Path(tmp) / "fs"
        for directory in ("dev", "proc", "sys", "etc", "run", "bin", "tmp", "var"):
            (root/directory).mkdir(parents=True, exist_ok=True)
        (root/"var/run").symlink_to("/run")
        (root/"etc/resolv.conf").write_text("nameserver 203.0.113.53\n")
        shutil.copy("/usr/bin/busybox", root/"bin")
        (root/"bin/sh").symlink_to("busybox")
        for src, dst in [(executables[0], "verify"), ("/usr/sbin/ip", "bin/ip"),
                         ("/usr/bin/setpriv", "bin/setpriv")]:
            shutil.copy(src, root/dst)
            deps = subprocess.check_output(["ldd", src], text=True)
            if "not found" in deps:
                raise SystemExit(deps)
            for lib in re.findall(r"\s(/[^\s]+) \(0x", deps):
                target = root/lib.lstrip("/")
                target.parent.mkdir(exist_ok=True, parents=True)
                shutil.copy(lib, target)
        for name in MODULES:
            shutil.copy(next(args.modules.rglob(name+".ko")), root)
        (root/"init").write_text(INIT.replace("MODULES", " ".join(MODULES)))
        (root/"init").chmod(0o755)
        image = Path(tmp)/"guest.cpio"
        with image.open("wb") as out:
            subprocess.run(["cpio", "--quiet", "-o", "-H", "newc", "--owner=0:0"],
                           cwd=root, input="".join(f"{p.relative_to(root)}\n"
                           for p in root.rglob("*")).encode(), stdout=out, check=True)
        cmd = [args.qemu, "-nodefaults", "-no-user-config", "-nic", "none", "-no-reboot",
               "-display", "none", "-monitor", "none", "-serial", "stdio", "-accel", "tcg",
               "-cpu", "max", "-m", "1024M", "-kernel", args.kernel, "-initrd", image,
               "-append", "console=ttyS0 loglevel=3 panic=-1 hearth_firewall_guest"]
        if args.bios:
            cmd += ["-bios", args.bios]
        if args.firmware:
            cmd += ["-L", args.firmware]
        env = dict(os.environ, TMPDIR=tmp)
        if args.lib_path:
            env["LD_LIBRARY_PATH"] = args.lib_path
            env["QEMU_MODULE_DIR"] = str(Path(args.lib_path)/"qemu")
        result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, timeout=90, text=True, env=env)
        print(result.stdout)
        if result.returncode or "HEARTH-FIREWALL-PASS" not in result.stdout.splitlines() or \
                result.stdout.count("1 passed") != 3:
            raise SystemExit("Guest verification failed.")


if __name__ == "__main__":
    main()

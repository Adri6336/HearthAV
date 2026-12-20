#!/usr/bin/env python3
"""Run the nftables integration test only in a no-NIC disposable QEMU guest.

Usage: python3 guest.py --kernel /path/to/vmlinuz --modules /path/to/kernel
The module tree and kernel must match. No host netns or root needed.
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
VPN_MODULES = """nf_socket_ipv4 nf_socket_ipv6 nft_socket""".split()

DOCKER_MODULES = """llc stp bridge br_netfilter x_tables nft_compat nf_nat
nft_chain_nat nft_masq nft_fib nft_fib_ipv4 nft_fib_ipv6 xt_conntrack xt_addrtype
xt_tcpudp xt_MASQUERADE xt_comment xt_nat""".split()


def wireguard_modules(tree):
    # depmod lists transitive dependencies in reverse load order. In particular,
    # the helper modules for WireGuard differ between the 6.17 and 7.2 guests.
    index = tree / "modules.dep"
    if tree.name == "kernel" and not index.is_file():
        index = tree.parent / "modules.dep"
    if index.is_file():
        for entry in index.read_text().splitlines():
            path, sep, dependencies = entry.partition(":")
            if sep and Path(path).name.partition(".ko")[0] == "wireguard":
                deps = [Path(p).name.partition(".ko")[0] for p in dependencies.split()]
                return [*reversed(deps), "wireguard"]
        raise SystemExit("WireGuard missing from guest modules.dep")
    # Some unpacked packages ship only the module files, without an index.
    return ["udp_tunnel", "ip6_udp_tunnel", "libcurve25519", "wireguard"]


def stage_modules(tree, root, names):
    """Copy modules from one trusted kernel tree into a private guest image."""
    codecs = {".gz": "gzip", ".xz": "xz", ".zst": "zstd"}
    wanted = set(names)
    sources = {}
    for path in tree.rglob("*.ko*"):
        name, _, suffix = path.name.partition(".ko")
        if name not in wanted or (suffix and suffix not in codecs):
            continue
        if name in sources:
            raise SystemExit(f"Multiple guest modules named {name}.ko. Select one kernel tree.")
        sources[name] = (path, suffix)
    # Some kernels build these in. The guest must still exercise all dependent
    # functionality, including the actual TUN device check when OpenVPN is used.
    missing = wanted - sources.keys() - {"nfnetlink", "tun"}
    if missing:
        raise SystemExit("Missing guest modules: " + ", ".join(sorted(missing)))
    staged = []
    for name in dict.fromkeys(names):
        if name not in sources:
            continue
        path, suffix = sources[name]
        with (root / (name + ".ko")).open("xb") as out:
            if suffix:
                program = codecs[suffix]
                if not shutil.which(program):
                    raise SystemExit(f"Install {program} to unpack {path.name} for guest tests.")
                subprocess.run([program, "-dc", "--", path], stdout=out, check=True)
            else:
                with path.open("rb") as source:
                    shutil.copyfileobj(source, out)
        staged.append(name)
    return staged


DOCKER_START = """
# TCG can exceed dockerd's internal child boot deadline under build load.
# Start the real runtime first and check readiness before launching Docker.
/bin/containerd --address /run/containerd/containerd.sock >/run/containerd.log 2>&1 &
runtimepid=$!
for i in $(seq 1 60); do
    if grep -q 'containerd successfully booted' /run/containerd.log; then break; fi
    kill -0 "$runtimepid" 2>/dev/null || { tail -20 /run/containerd.log; exit 1; }
    sleep 1
done
test -S /run/containerd/containerd.sock
/bin/dockerd -G root --containerd=/run/containerd/containerd.sock --storage-driver=vfs --userland-proxy=false --host=unix:///run/docker.sock >/run/docker.log 2>&1 &
dockerpid=$!
docker_check() {
    /bin/docker --host=unix:///run/docker.sock "$@" || { tail -25 /run/docker.log; exit 1; }
}
for i in $(seq 1 40); do
    if grep -q 'API listen' /run/docker.log; then break; fi
    kill -0 "$dockerpid" 2>/dev/null || { tail -25 /run/docker.log; exit 1; }
    sleep 1
done
docker_check network create --driver bridge guestbridge >/dev/null
docker_check network inspect guestbridge >/dev/null
snapshot() {
    /bin/iptables-save >/run/iptables
    grep -v '^#' /run/iptables >"$1"
    grep -q DOCKER-USER "$1"
}
snapshot /run/before
"""

DOCKER_END = """
snapshot /run/after
cmp /run/before /run/after
docker_check network inspect guestbridge >/dev/null
docker_check network rm guestbridge >/dev/null
kill "$dockerpid" "$runtimepid"
echo HEARTH-DOCKER-COEXISTENCE-PASS
"""

INIT = """#!/bin/sh
/bin/busybox --install -s /bin
set -eu
trap 'poweroff -f' EXIT
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /run
# initramfs and anonymous tmpfs roots can default to writable-by-all.
chmod 0755 / /run /etc
chmod 0644 /etc/resolv.conf
mount -t cgroup2 none /sys/fs/cgroup
mkdir -p /sys/fs/cgroup/hearth.slice/hearth-agent.slice/hearth-agent-test.scope
for m in MODULES; do insmod /$m.ko; done
/bin/ip link set lo up
/bin/ip addr add 192.0.2.111/32 dev lo
/bin/ip -6 addr add 2001:db8:111::77/128 dev lo nodad
/bin/ip netns add remote
/bin/ip link add local0 type veth peer name remote0
/bin/ip link set remote0 netns remote
/bin/ip addr add 198.51.100.1/24 dev local0
/bin/ip addr add 10.111.120.1/24 dev local0
/bin/ip -6 addr add 2001:db8:51::1/64 dev local0 nodad
/bin/ip -6 addr add fd42:111:120::1/64 dev local0 nodad
/bin/ip link set local0 up
/bin/ip netns exec remote /bin/ip addr add 198.51.100.2/24 dev remote0
/bin/ip netns exec remote /bin/ip addr add 10.111.120.2/24 dev remote0
remote() { /bin/ip netns exec remote "$@"; }
remote /bin/ip -6 addr add 2001:db8:51::2/64 dev remote0 nodad
remote /bin/ip -6 addr add fd42:111:120::2/64 dev remote0 nodad
/bin/ip netns exec remote /bin/ip link set remote0 up
/bin/ip netns exec remote /bin/ip link set lo up
/bin/ip netns exec remote /bin/ip addr add 203.0.113.9/32 dev lo
/bin/ip route add 203.0.113.9 via 198.51.100.2
remote /bin/ip -6 addr add 2001:db8:113::9/128 dev lo nodad
remote /bin/ip -6 addr add 2001:db8:113::42/128 dev lo nodad
/bin/ip -6 route add 2001:db8:113::/64 via 2001:db8:51::2

# Isolated overlay route and peer for a synthetic foreign-chain fixture.
/bin/ip link add tailscale0 type veth peer name overlay0
/bin/ip link set overlay0 netns remote
/bin/ip addr add 100.90.0.1/32 dev tailscale0
/bin/ip link set tailscale0 up
remote /bin/ip addr add 100.90.0.2/32 dev overlay0
remote /bin/ip link set overlay0 up
remote /bin/ip route add 100.90.0.1/32 dev overlay0
/bin/ip route add 100.90.0.2/32 dev tailscale0 src 100.90.0.1 table 52
/bin/ip rule add pref 5270 to 100.90.0.2/32 lookup 52

/bin/ip -6 addr add fd7a:115c:a1e0::1/128 dev tailscale0 nodad
remote /bin/ip -6 addr add fd7a:115c:a1e0::2/128 dev overlay0 nodad
remote /bin/ip -6 route add fd7a:115c:a1e0::1/128 dev overlay0
/bin/ip -6 route add fd7a:115c:a1e0::2/128 dev tailscale0 src fd7a:115c:a1e0::1 table 52
/bin/ip -6 rule add pref 5270 to fd7a:115c:a1e0::2/128 lookup 52

# Generate unique throwaway keys in the guest. No host keys, agents or
# configuration files are copied into the initramfs.
umask 077
wg genkey >/run/one
wg genkey >/run/two
/bin/ip link add tunnel0 type wireguard
remote /bin/ip link add tunnel1 type wireguard
wg set tunnel0 listen-port 54320 private-key /run/one peer "$(wg pubkey </run/two)" allowed-ips 10.123.45.2/32,fd42:111:45::2/128 endpoint '[2001:db8:113::42]:54321'
remote /bin/wg set tunnel1 listen-port 54321 private-key /run/two peer "$(wg pubkey </run/one)" allowed-ips 10.123.45.1/32,fd42:111:45::1/128 endpoint '[2001:db8:51::1]:54320'
/bin/ip addr add 10.123.45.1/24 dev tunnel0
/bin/ip -6 addr add fd42:111:45::1/64 dev tunnel0 nodad
remote /bin/ip addr add 10.123.45.2/24 dev tunnel1
remote /bin/ip -6 addr add fd42:111:45::2/64 dev tunnel1 nodad
/bin/ip link set tunnel0 up
remote /bin/ip link set tunnel1 up
/bin/busybox ping -c 1 -W 4 10.123.45.2
/bin/busybox ping6 -c 1 -W 4 fd42:111:45::2
wg show tunnel0 endpoints | grep -F '[2001:db8:113::42]:54321' >/dev/null
mkdir -p /run/sshd /home/tester/.ssh
chmod 755 /run/sshd /home
echo 'root:x:0:0:root:/root:/bin/sh' >/etc/passwd
echo 'sshd:x:110:110:sshd:/:/bin/false' >>/etc/passwd
echo 'tester:x:1000:1000:test:/home/tester:/bin/sh' >>/etc/passwd
echo 'root:x:0:' >/etc/group
echo 'sshd:x:110:' >>/etc/group
echo 'tester:x:1000:' >>/etc/group
ssh-keygen -q -t ed25519 -f /run/host -N ''
ssh-keygen -q -t ed25519 -f /run/client -N ''
cp /run/client.pub /home/tester/.ssh/authorized_keys
chown -R 1000:1000 /home/tester
echo "[fd42:111:45::1]:23022 $(cat /run/host.pub)" >/run/known
/usr/sbin/sshd -e -f /dev/null -h /run/host -p 23022 -o ListenAddress=fd42:111:45::1 -o UsePAM=no -o PasswordAuthentication=no -o AuthenticationMethods=publickey -o PermitRootLogin=no -o DisableForwarding=yes
umask 022
mkdir -m 700 /narrow
chown 980:980 /narrow
/bin/setpriv --reuid 980 --regid 980 --clear-groups --nnp --bounding-set=-all,+net_admin --inh-caps=+net_admin --ambient-caps=+net_admin /verify --ignored --exact tests::narrow_guest --nocapture --test-threads=1
DOCKER_START
mkdir -m 700 /state
/verify --ignored --exact tests::firewall_guest --nocapture --test-threads=1
DOCKER_END
echo HEARTH-FIREWALL-PASS
"""


def openvpn_fixture(root):
    """Fresh CA and mutually authenticated leaf certificates for this VM."""
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    pki = root/"fixture-pki"
    pki.mkdir(mode=0o700)
    now = datetime.datetime.now(datetime.timezone.utc)
    ca = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def name(role):
        return x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, f"guest-{role}")])

    for role in ("ca", "client", "server"):
        is_ca = role == "ca"
        key = ca if is_ca else rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cert = (x509.CertificateBuilder().subject_name(name(role)).issuer_name(name("ca"))
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(hours=1))
                .not_valid_after(now + datetime.timedelta(hours=1))
                .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
                .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                               key_encipherment=not is_ca, data_encipherment=False,
                               key_agreement=False, key_cert_sign=is_ca, crl_sign=is_ca,
                               encipher_only=False, decipher_only=False), critical=True))
        if not is_ca:
            eku = x509.ExtendedKeyUsageOID
            purpose = eku.SERVER_AUTH if role == "server" else eku.CLIENT_AUTH
            cert = cert.add_extension(x509.ExtendedKeyUsage([purpose]), critical=True)
            path = pki/(role+".key")
            path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            path.chmod(0o600)
        (pki/(role+".crt")).write_bytes(cert.sign(ca, hashes.SHA256()).public_bytes(
            serialization.Encoding.PEM))


def main():
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        raise SystemExit("Run unprivileged.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True)
    parser.add_argument("--modules", required=True, type=Path)
    parser.add_argument("--large-feed", action="store_true",
                        help="run a separate maximum-cardinality feed guest in release mode")
    parser.add_argument("--openvpn", action="store_true",
                        help="exercise private mutually authenticated OpenVPN over UDP and TCP")
    parser.add_argument("--docker", action="store_true",
                        help="also run Docker bridge and iptables-nft coexistence in the guest")
    parser.add_argument("--sshd", default="/usr/sbin/sshd",
                        help="path to an OpenSSH server binary copied to the guest")
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--bios")
    parser.add_argument("--firmware")
    parser.add_argument("--lib-path")
    args = parser.parse_args()
    os.umask(0o022)  # Host group-write defaults must not enter trusted guest inputs.
    if args.large_feed and (args.openvpn or args.docker):
        parser.error("Run --large-feed in a separate guest")
    output = subprocess.check_output([
        "cargo", "test", "--locked", "--no-run", "--lib", "-p", "hearth-netlink",
        "--message-format=json", *(["--release"] if args.large_feed else [])], cwd=Path(__file__).parent, text=True)
    executables = [x["executable"] for line in output.splitlines()
                   if (x := json.loads(line)).get("executable")]
    if len(executables) != 1:
        raise SystemExit("Expected one test binary")
    with tempfile.TemporaryDirectory(prefix="hearth-fw-") as tmp:
        root = Path(tmp) / "fs"
        for directory in ("dev", "proc", "sys", "etc", "run", "bin", "tmp", "var", "usr/sbin"):
            (root/directory).mkdir(parents=True, exist_ok=True)
        (root/"var/run").symlink_to("/run")
        (root/"etc/resolv.conf").write_text("nameserver 203.0.113.53\n")
        shutil.copy("/usr/bin/busybox", root/"bin")
        (root/"bin/sh").symlink_to("busybox")
        binaries = [(executables[0], "verify"), ("/usr/sbin/ip", "bin/ip"),
                         ("/usr/bin/setpriv", "bin/setpriv"),
                         ("/usr/bin/wg", "bin/wg"), ("/usr/bin/ssh", "bin/ssh"),
                         ("/usr/bin/ssh-keygen", "bin/ssh-keygen"),
                         (args.sshd, "usr/sbin/sshd")]
        modules = MODULES + VPN_MODULES
        init = INIT.replace("DOCKER_START", DOCKER_START if args.docker else "")
        init = init.replace("DOCKER_END", DOCKER_END if args.docker else "")
        if args.large_feed:
            modules = MODULES
            binaries = binaries[:2]
            init = init.split("# Isolated overlay route", 1)[0] + """
mkdir -m 700 /state
echo +memory >/sys/fs/cgroup/cgroup.subtree_control
mkdir /sys/fs/cgroup/fixture
echo 536870912 >/sys/fs/cgroup/fixture/memory.max
/bin/sh -ec 'echo $$ >/sys/fs/cgroup/fixture/cgroup.procs; exec /verify --ignored --exact tests::large_feed_guest --nocapture --test-threads=1' || {
    cat /sys/fs/cgroup/fixture/memory.events
    exit 1
}
echo -n 'Peak test cgroup bytes '
cat /sys/fs/cgroup/fixture/memory.peak
echo HEARTH-LARGE-FEED-PASS
"""
        else:
            modules += wireguard_modules(args.modules)
        if args.openvpn:
            openvpn_fixture(root)
            binaries.append(("/usr/sbin/openvpn", "bin/openvpn"))
            # Ubuntu OpenVPN 2.5 loads this OpenSSL 3 module at startup.
            # Both test peers still require TLS 1.2+ and AES-256-GCM.
            provider = Path("/usr/lib/x86_64-linux-gnu/ossl-modules/legacy.so")
            if provider.is_file():
                dest = root/provider.relative_to("/")
                dest.parent.mkdir(exist_ok=True, parents=True)
                shutil.copy(provider, dest)
            modules.append("tun")
            init = init.replace("mkdir -m 700 /state", """
test -c /dev/net/tun || { echo "OpenVPN requires CONFIG_TUN"; exit 1; }
remote /bin/ip addr add 203.0.113.42/32 dev lo
/bin/ip route add 203.0.113.42 via 198.51.100.2
mkdir -m 700 /state""")
        if args.docker:
            modules += DOCKER_MODULES
            for program in ("docker", "dockerd", "containerd", "runc"):
                binaries.append(("/usr/bin/" + program, "bin/" + program))
            binaries.append(("/usr/sbin/xtables-nft-multi", "bin/xtables-nft-multi"))
            for tool in ("iptables", "ip6tables"):
                for suffix in ("", "-save", "-restore"):
                    (root/("bin/"+tool+suffix)).symlink_to("xtables-nft-multi")
            xtables = Path("/usr/lib/x86_64-linux-gnu/xtables")
            shutil.copytree(xtables, root/xtables.relative_to("/"))
        for src, dst in binaries:
            shutil.copy(src, root/dst)
            deps = subprocess.check_output(["ldd", src], text=True)
            if "not found" in deps:
                raise SystemExit(deps)
            for lib in re.findall(r"\s(/[^\s]+) \(0x", deps):
                target = root/lib.lstrip("/")
                target.parent.mkdir(exist_ok=True, parents=True)
                shutil.copy(lib, target)
        modules = stage_modules(args.modules, root, modules)
        (root/"init").write_text(init.replace("MODULES", " ".join(modules)))
        (root/"init").chmod(0o755)
        image = Path(tmp)/"guest.cpio"
        with image.open("wb") as out:
            subprocess.run(["cpio", "--quiet", "-o", "-H", "newc", "--owner=0:0"],
                           cwd=root, input="".join(f"{p.relative_to(root)}\n"
                           for p in root.rglob("*")).encode(), stdout=out, check=True)
        cmd = [args.qemu, "-nodefaults", "-no-user-config", "-nic", "none", "-no-reboot",
               "-display", "none", "-monitor", "none", "-serial", "stdio", "-accel", "tcg",
               "-cpu", "max", "-m", "2048M" if args.docker or args.large_feed else "1024M", "-kernel", args.kernel, "-initrd", image,
               "-append", "console=ttyS0 loglevel=3 panic=-1 hearth_firewall_guest"]
        if args.bios:
            cmd += ["-bios", args.bios]
        if args.firmware:
            cmd += ["-L", args.firmware]
        env = dict(os.environ, TMPDIR=tmp)
        if args.lib_path:
            env["LD_LIBRARY_PATH"] = args.lib_path
            env["QEMU_MODULE_DIR"] = str(Path(args.lib_path)/"qemu")
        try:
            result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    stdin=subprocess.DEVNULL, timeout=900 if args.large_feed else 300 if args.docker else 180,
                                    text=True, env=env)
        except subprocess.TimeoutExpired as error:
            print((error.stdout or b"").decode(errors="replace"))
            raise SystemExit("Guest verification timed out.") from error
        print(result.stdout)
        if args.large_feed:
            if (result.returncode or "HEARTH-LARGE-FEED-PASS" not in result.stdout.splitlines()
                    or result.stdout.count("1 passed") != 1):
                raise SystemExit("Large feed verification failed.")
            return
        if args.openvpn:
            for marker in ("HEARTH-OPENVPN-UDP-PASS", "HEARTH-OPENVPN-TCP-PASS", "HEARTH-OPENVPN-PASS"):
                if marker not in result.stdout.splitlines():
                    raise SystemExit(f"OpenVPN verification failed. Missing {marker}.")
        if args.docker and "HEARTH-DOCKER-COEXISTENCE-PASS" not in result.stdout.splitlines():
            raise SystemExit("Docker coexistence verification failed.")
        if result.returncode or "HEARTH-FIREWALL-PASS" not in result.stdout.splitlines() or \
                result.stdout.count("1 passed") != 3:
            raise SystemExit("Guest verification failed.")


if __name__ == "__main__":
    main()

# HearthShell Hardware-Isolated KVM Test VM Lab

Reproducible, hardware-isolated QEMU/KVM testing environment for HearthAV and HearthShell (`hearthav-kvm-testvm:v1`). Designed to run untrusted security tests, C11 confinement builds, and adversarial multi-hop TLS/PKI benchmarks with **zero host filesystem leakage**, **zero external network connectivity**, and **zero host sudo**.

## Security & Isolation Architecture

- **Hardware Virtualization Only**: Runs `qemu-system-x86_64 -accel kvm -cpu host` inside an offline Docker container (`--device /dev/kvm --network none --cap-drop ALL --cap-add CHOWN --cap-add FOWNER --cap-add DAC_OVERRIDE --security-opt no-new-privileges:true`). Fails closed if `/dev/kvm` is unavailable.
- **Zero External Network**: QEMU launches with `-nic none`; the guest initramfs brings up only loopback (`lo`, `127.0.0.1`) and ships an empty `/etc/resolv.conf`.
- **100% Ephemeral Execution**:
  - `/dev/vda` (`/opt/vm-lab/rootfs.ext4`, Ubuntu 24.04) is mounted read-only with a RAM `tmpfs` `overlayfs` at `/`.
  - `/dev/vdb` (per-run packed `payload.ext4`) is mounted read-only at `/workspace_ro` with a RAM `tmpfs` `overlayfs` at `/workspace`.
  - `/dev/vdc` (per-run `out.ext4`, 32 MiB) is mounted `rw,nosuid,nodev,noexec` at `/out`. After QEMU powers off, files are extracted in userspace via `debugfs`, stripped of any symlinks/special files, and chowned to the host UID/GID.
- **Unprivileged Guest User**: Jobs execute inside `chroot` via `setpriv --reuid=1000 --regid=1000 --clear-groups --no-new-privs` as `tester` (`uid=1000`, `gid=1000`), with all SUID/SGID bits stripped from the guest rootfs.
- **Concurrent Safe**: Every invocation uses an isolated temporary directory and container name while mounting `/opt/vm-lab/{vmlinuz,initramfs.cpio.gz,rootfs.ext4}` strictly read-only.

## Files

- [Dockerfile](Dockerfile) — Two-stage image build (`ubuntu:24.04` curated guest rootfs + `hearthav-lab:phase3` runtime with Ubuntu `linux-image-kvm` 6.8.0 kernel).
- [guest_init.sh](guest_init.sh) — Initramfs `/init` setting up overlayfs mounts, loopback networking, Landlock ABI probing, unprivileged `tester` job execution, sentinel markers, and clean ACPI poweroff.
- [build_guest_artifacts.sh](build_guest_artifacts.sh) — Build-time generator for `/opt/vm-lab/{vmlinuz,initramfs.cpio.gz,rootfs.ext4}`.
- [container_entrypoint.sh](container_entrypoint.sh) — Per-run container entrypoint packing `payload.ext4`/`out.ext4`, running QEMU/KVM, and extracting `/out` safely in userspace.
- [vm_runner.py](vm_runner.py) — Reusable Python API (`ensure_image`, `run_in_vm`) and CLI (`build`, `smoke`, `exec`).
- [tls_test_pki.py](tls_test_pki.py) — Air-gapped loopback (`127.0.0.1`) synthetic Root -> Intermediate -> Leaf PKI and 10 HTTPS/HTTP test scenarios (`LocalTLSTestLab`).
- [smoke_test.py](smoke_test.py) — End-to-end two-boot verification harness (kernel, network isolation, unprivileged identity, ephemeral overlay reset, `build-hearthshell.sh` + Phase-2 Landlock/Seccomp attestation, and all 10 TLS/PKI scenarios).

## Quick Start

### 1. Build (or Rebuild) the VM Image

```bash
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py build
# Force full rebuild:
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py build --rebuild
```

### 2. Run the Full End-to-End Smoke Test

```bash
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py smoke
# Machine-readable JSON report:
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py smoke --json
```

### 3. Execute Arbitrary Commands or Test Suites Inside KVM

```bash
# Run a command inside an ephemeral KVM VM and extract artifacts written to /out
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py exec \
  --cmd 'sh HearthAV/packaging/build-hearthshell.sh && python3 -m unittest discover -s HearthAV/tests/hearthshell -p "test_hearthshell_v2.py"' \
  --out-dir /tmp/hearthav_vm_results \
  --timeout 240
```

### 4. Programmatic Python API

```python
from pathlib import Path
import sys

sys.path.insert(0, "HearthAV/tests/vm/hearthshell_vm_lab")
import vm_runner

res = vm_runner.run_in_vm(
    repo_root=Path("."),
    command="uname -r && python3 HearthAV/tests/vm/hearthshell_vm_lab/tls_test_pki.py --self-test > /out/tls.json",
    timeout_s=120,
    memory_mb=2048,
    cpus=2,
    output_dir=Path("/tmp/vm_out"),
)
assert res["ok"], res
print(res["guest_kernel"], res["landlock_abi"], res["output_files"])
```

### 5. Using `LocalTLSTestLab` Inside the Guest VM

```python
import sys
sys.path.insert(0, "HearthAV/tests/vm/hearthshell_vm_lab")
from tls_test_pki import LocalTLSTestLab

with LocalTLSTestLab() as lab:
    ca_bundle = lab["ca_bundle_path"]
    endpoints = lab["endpoints"]
    # Scenarios: valid_ca, self_signed, expired, wrong_san, weak_rsa,
    # downgrade_redirect, cross_org_redirect, ua_cloaking,
    # multihop_malicious, multihop_clean
    print(ca_bundle, sorted(endpoints.keys()))
```

# Pre-Flight Checklist — HearthAV Systemwide Efficacy Test

Complete every applicable item **before** running `run_systemwide_efficacy.py --execute` or any external protocol (`P1`–`P8`).

---

## 1. Repository & Evidence Freeze

- [ ] Confirm clean working tree (`git status --short`) and record exact commit SHA (`git rev-parse HEAD`).
- [ ] Verify generated ledgers are fresh (`python3 HearthAV/tools/gen_docs.py --check`).
- [ ] Verify `HearthAV/tools/audit_lab/catalog.json` validates cleanly and matches `research/auditing-methods/metrics_catalog.json` (checked automatically by `preflight` stage).
- [ ] Record host kernel (`uname -r`), OS release (`/etc/os-release`), Landlock ABI, CPU model/governor, RAM, and AC/battery power state.
- [ ] Copy [`config/run_config.example.json`](config/run_config.example.json) to a local config file if overriding defaults (`mc_trials`, `tail_samples`, `kvm_memory_mb`, etc.).

## 2. Software & Hardware Prerequisites by Stage

| Stage / Protocol | Required Tools & Hardware | Notes |
| :--- | :--- | :--- |
| `preflight`, `governance`, `audit_s0`, `audit_s1`, `redteam_meta`, `report` | Python 3.10+ (stdlib only), `git`, `cc` for `--verify-c` | Works completely offline as an ordinary user. |
| `benchmarks` | C toolchain, `libclamav-dev`, local ClamAV definitions, Linux procfs | Use a disposable offline VM. The response timing builds a temporary package and quarantines the EICAR test file in a private home. |
| `unit_tests` (`--allow-check-source`) | `build-essential`, `libclamav-dev` (`/usr/include/clamav.h`), `dpkg-dev`, `libssl-dev` | Without `libclamav-dev`, omit `--allow-check-source`. |
| `rust_workspace` (`--allow-rust`) | Rust toolchain (`cargo`, `rustc`) + locked offline Cargo cache | Runs `cargo test --workspace --locked --offline` and strict `rustdoc`. |
| `kvm_lab` (`--allow-kvm`) | `/dev/kvm`, `docker`, prebuilt `hearthav-kvm-testvm:v1` image | Zero external network (`-nic none`), ephemeral overlayfs. |
| `P1` Hypervisor / Kernel Oracle | Dedicated air-gapped KVM host or test machine, `perf`/`trace-cmd`/`ftrace`, `qemu-system-x86_64` | Never run live exploits on a personal workstation. |
| `P2` Wild Base-Rate & TESSERACT | Isolated dataset storage, `N_benign >= 29,957` real benign OS/OSS files, dated holdout splits | Keep wild malware strictly offline and air-gapped. |
| `P3` LangSec & ML Fuzzing | `cargo-fuzz` / `afl++` / `libFuzzer`, isolated scratch disk | Enforce strict memory and timeout caps per input. |
| `P4` Physical Silicon Energy/Thermal | Bare-metal laptop(s), `turbostat`, `powertop`, Intel RAPL or `amd_energy`, optional inline USB-C wattmeter, `nvme-cli`/`smartctl` | Disable Wi-Fi/BT, lock screen brightness, pre-condition thermals. |
| `P5` Crash / RawFS / TPM / FIDO2 | Loopback/`dm-flakey` block device, `ext4`/`btrfs`/`xfs`/LUKS2 images, physical TPM 2.0 chips (multiple vendors), physical FIDO2 key (`YubiKey`/`SoloKey`) | Use disposable test volumes and test credentials only. |
| `P6` Red-Team & Inter-Auditor | Independent read-only auditor session(s), disjoint corpus storage | Mandatory `hearthaudit.py meta-audit` SHA-256 + MinHash check. |
| `P7` Human / Elder Study | IRB/ethics approval, accessible consent forms, screen-reader setup, disposable profiles | Zero real malware, credentials, or surprise alarms. |
| `P8` Cross-Distro & Pcap Soak | Ubuntu 24.04, Debian 12/13, Fedora (SELinux enforcing), Arch BLS, SteamOS immutable; host-side `tcpdump`/`tshark` | Capture on host bridge/veth outside guest namespace. |

## 3. Safety & Air-Gap Guardrails

- [ ] **Never run `run_systemwide_efficacy.py --execute` as `root`.**
- [ ] **Never execute live or unverified malware outside air-gapped KVM (`-nic none`).**
- [ ] **Never commit raw human-study CSVs, personal paths, IP addresses, or private packet captures to Git.**
- [ ] **Preserve signed release artifacts:** do not overwrite `HearthAV-Setup.run`, `SHA256SUMS.sig`, `*.deb`, or `*.tar.gz`.
- [ ] **Back up the append-only ledger** (`ledger/audit_ledger.jsonl`) out-of-band after each milestone run.

## 4. Estimated Runtime & Disk Budget

| Bundle | Typical Wall Time | Peak Temp Disk |
| :--- | :---: | :---: |
| Default offline (`preflight`..`report`, no KVM/Rust) | ~1–3 min | < 200 MiB |
| Full offline + `--full-unit-tests` | ~4–8 min | < 500 MiB |
| `--allow-rust` (`cargo test` + `cargo doc`) | ~2–6 min | ~2–6 GiB (`core/target`) |
| `--allow-kvm` (`smoke` + guest `S1` + `AM-1`) | ~4–12 min | ~4 GiB |
| Complete `P1`–`P8` physical/wild/human program | Weeks–months (longitudinal `P2`, `P7`) | Varies by wild corpus |

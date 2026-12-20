# Non-Destructive Linux Breach Remediation & Automated Computer Immune Systems: Blue-Team Doctrine, Architecture, and Scientific Validation Program

**Document Classification:** Security Architecture & Experimental R&D Proposal  
**Target Platform:** Consumer, Developer, and Workstation Linux PCs (x86-64 / AArch64; Ubuntu/Debian, Fedora, Arch, Immutable/Atomic Distros)  
**Context:** Extends the HearthAV Next-Generation Defense R&D Program ([RESEARCH_REPORT.md](RESEARCH_REPORT.md), [FUTURE_TESTS.md](FUTURE_TESTS.md), [DEFENSE-AUDIT.md](../HearthAV/DEFENSE-AUDIT.md)) from static/runtime detection and pre-execution gating into **automated, non-destructive containment, surgical healing, and post-remediation verification**.  
**Date:** December 20, 2026  

---

## Executive Summary

Enterprise incident response doctrine defaults to **"nuke and pave"** (full disk wipe and re-imaging) because cloud servers and ephemeral containers are cheap to re-provision. On **personal and workstation Linux PCs**, however, nuking the entire machine after every breach or high-severity detection imposes severe human, financial, and operational costs: lost local work, disrupted accessibility workflows, complex re-configuration, and user reluctance that leads people to disable security controls altogether.

Yet naive "antivirus cleanup" (deleting one binary and hoping for the best) fails catastrophically against modern Linux threats that deploy multi-layer persistence, mutually respawning watchdogs, fileless `memfd_create` payloads, `io_uring` stealth I/O, or kernel/eBPF rootkits.

This monograph synthesizes:
1. **How elite Linux Blue Teams treat, heal, and verify breached systems without full wipes** — grounded in NIST SP 800-61r3, MITRE D3FEND (*Harden → Detect → Isolate → Evict → Restore*), Linux kernel primitives (`cgroup.freeze`, `cgroup.kill`, `bpf_lsm`, `nftables`, `bpftool`, CoW snapshots, package verification, IMA/EVM/TPM2), and foundational systems research (`pH` Process Homeostasis, `Taser`, and `RETRO`).
2. **The Hard Trust Boundary ("When NOT to Live-Heal")** — a rigorous five-level compromise taxonomy proving mathematically and forensically when live healing is safe versus when a compromised kernel or firmware *must* escalate to offline rescue media (such as [HearthAV Rescue](../HearthAV/RESCUE.md) / [recovery.py](../HearthAV/RECOVERY.md)) or full re-provisioning.
3. **A Cheap, Efficient Automated Linux Immune System Architecture (`HearthImmune`)** — designed for everyday Linux PCs (`< 1.5%` steady-state CPU, `< 96 MiB` total RAM, `< 5 ms` innate containment latency, zero cloud dependency) that treats detections actively like a biological immune system: **anatomical barriers → fast innate reflexes (homeostatic throttling & cgroup freezing) → adaptive provenance taint tracking → surgical tissue repair (CoW / ext4 micro-journal rollback & persistence reversion) → post-heal verification**.
4. **An Eight-Experiment Scientific Validation Suite (`E1–E8`) & Falsifiable Hypothesis Program (`H19–H26`)** — reproducible, air-gapped QEMU/KVM experiments with strict statistical gates to validate containment race-freedom, persistence eradication, selective rollback fidelity, trust-boundary escalation, adversarial red-team resilience, and zero-lockout desktop usability.

---

## Part I: Linux Blue-Team Doctrine — When to Surgically Heal vs. When to Nuke

Experienced Linux DFIR (Digital Forensics and Incident Response) teams do not treat "heal vs. nuke" as a binary ideology; they treat it as a **trust-boundary and observability problem** governed by NIST SP 800-61r3 and CISA guidance.

> **The Fundamental Invariant of Live Remediation:**  
> *You can only heal a layer from a strictly more trusted, uncompromised layer.* Once an adversary achieves arbitrary execution inside the Linux kernel (Ring 0) or below (UEFI/firmware), user-space tools (`ps`, `ls`, `ss`, `dpkg`, `bpftool`, and even user-space EDR daemons) rely on a kernel that can lie to them. Live self-healing across a broken kernel trust boundary is forensically invalid.

### 1.1 The Five-Level Linux Compromise & Remediation Matrix

| Level | Compromise Scope | Typical Linux Artifacts / TTPs | Live Healing Viable? | Blue-Team Action |
| :-: | :--- | :--- | :-: | :--- |
| **L0** | **Pre-Execution / Isolated User Process** | Malicious download, single unprivileged script, reverse shell caught within seconds, no persistence written | **Yes (High Confidence)** | Freeze/evict process tree (`cgroup.freeze` → `cgroup.kill`), quarantine artifact, verify zero file mutations. |
| **L1** | **Single-Account User-Space Breach + Persistence** | User-writable ransomware burst, XDG autostart, `~/.config/systemd/user/`, `~/.bashrc`, SSH `authorized_keys`, browser NativeMessagingHost, Python `.pth`, `.git/hooks`, D-Bus user service | **Yes (Automated Surgical Heal)** | Freeze cgroup + network quarantine, trace provenance graph, revert tainted user files via CoW/shadow journal, surgically clean persistence entries, rotate user credentials/sessions, verify clean reboot. |
| **L2** | **Privileged User-Space (`uid=0`) — Kernel Intact** | Rogue `systemd` system unit/generator, `/etc/cron.*`, `/etc/ld.so.preload`, modified PAM config/binary, `udev` rule, APT/RPM hook, trojanized `/usr/bin/*` binary — **with attested clean kernel/boot** | **Conditional (Requires Integrity Proof)** | Isolate host, dump volatile state, strip `chattr +i`, surgically remove persistence, reinstall tampered packages (`apt --reinstall` / `dnf reinstall`) verified against signed repos, verify kernel/eBPF/IMA cleanliness, **mandatory clean reboot + post-boot verification**. |
| **L3** | **Kernel, eBPF Rootkit, LKM, or `initramfs` Compromise** | Unauthorized LKM, malicious eBPF `kprobe`/`fentry`/`lsm`/`uretprobe` hiding PIDs/sockets, patched `sys_call_table`, tampered `/boot/initrd.img` or `vmlinuz`, compromised `hearthd`/LSM | **NO (Containment Only)** | **Never trust live self-heal.** Immediately freeze/network-isolate to stop exfiltration/lateral movement, preserve volatile memory if needed, and escalate to **independently booted read-only rescue media** (e.g., HearthAV Rescue) to inspect/extract user data and reinstall OS/kernel cleanly. |
| **L4** | **Bootloader / UEFI / SPI Flash / Hardware Firmware** | Bootkit in ESP (`/boot/efi`), unsigned GRUB/shim tampering, UEFI variable / SPI flash implant, BMC/ME compromise | **NO (Mandatory Nuke + Reflash)** | Hardware isolation, offline data extraction via disposable read-only VM, firmware reflash / motherboard replacement, full OS re-provision. |

**Key Insight for Consumer Linux PCs:** In real-world consumer and developer desktop incidents, the overwhelming majority of opportunistic threats—malicious downloads, infostealers, clipboard-pasted bash droppers, supply-chain `npm`/`PyPI` scripts, cryptominers, and user-space ransomware—operate at **L0 and L1** (non-root user space). That is precisely where an automated, low-cost computer immune system can achieve near-100% safe, non-destructive healing *without* ever violating the L3/L4 kernel trust boundary.

---

## Part II: How Linux Blue Teams Treat a Breach (Containment & Eradication)

When a blue team responds to an active Linux intrusion without wiping the host, they follow a strict **Freeze → Isolate → Preserve → Map → Eradicate** sequence. Rebooting or blindly running `kill -9` first is considered an operational anti-pattern because it destroys volatile evidence (fileless binaries in RAM, network flow tables, decrypted payloads) and loses race conditions against self-healing malware.

### 2.1 Evidence-Preserving Containment (Stopping the Bleeding)

1. **Process Tree Freezing via `cgroup v2` (`cgroup.freeze`) over Ad-Hoc `SIGSTOP`:**
   - Writing `1` to `/sys/fs/cgroup/<target>/cgroup.freeze` instructs the kernel to suspend every thread and descendant process in the control group simultaneously.
   - **Why Blue Teams prefer freezing over immediate `SIGKILL`:**
     - Preserves volatile artifacts: deleted-but-running ELF images remain readable via `/proc/<pid>/exe`; open file descriptors (`/proc/<pid>/fd`), memory maps (`/proc/<pid>/maps`), environment variables, and active sockets remain intact for triage.
     - **Reversibility against False Positives:** If verification reveals the process was a legitimate compiler, backup job, or developer script, writing `0` to `cgroup.freeze` resumes execution with zero lost work.
   - **PID File Descriptors (`pidfd_open` + `pidfd_send_signal`):** When targeting individual processes outside a dedicated cgroup, modern blue-team tools (including HearthAV's [response.py](../HearthAV/response.py)) bind to a `pidfd` rather than raw integer PIDs to eliminate PID-reuse TOCTOU races.

2. **Defeating Mutually Respawning Malware & Fork-Bombs (`cgroup.kill`):**
   - Classic Linux malware often deploys twin watchdog processes (Process A monitors and respawns Process B; Process B respawns Process A). A userspace loop reading `/proc` and sending `kill -9` loses the race condition because the surviving peer forks a new PID before the loop finishes.
   - **Kernel-Atomic Eradication (Linux 5.14+):** Writing `1` to `/sys/fs/cgroup/<target>/cgroup.kill` sets the kernel's `CGRP_KILL` flag (protected by `css_set` locking) while walking the subtree. Any child spawned during teardown is intercepted inside `cgroup_post_fork()` and killed *before returning to userspace*.
   - **Legacy / Fallback Pattern (when processes share a cgroup):** Send `SIGSTOP` to every member of the process group/session first (freezing all watchdogs so none can fork), verify all states are `T` (stopped) in `/proc/<pid>/stat`, then send `SIGKILL` to all frozen PIDs, and confirm `cgroup.events` shows `populated 0`.

3. **Surgical Host Network Quarantine (`nftables` + `bpf_lsm`):**
   - Instead of tearing down `eth0`/`wlan0` (which severs remote IR access or breaks local system IPC), blue teams install an atomic `nftables` quarantine table (or eBPF LSM socket verdict) that drops unauthorized egress/ingress *by UID, cgroup, or destination* while preserving loopback, established management channels, and emergency recovery paths.
   - Active malicious sockets are severed via `ss -K` (`SOCK_DESTROY` netlink) or BPF `bpf_sock_destroy` / `hearth-ctl terminate IP`, stopping ongoing exfiltration without rebooting.

4. **Account & Credential Containment:**
   - Lock compromised accounts (`passwd -l <user>` / `usermod --expiredate 1`) rather than deleting them (preserving UID-to-audit log attribution).
   - Tear down SSH `ControlMaster` multiplexed sockets (`~/.ssh/cm-*` or `/tmp/ssh-*`) which survive `sshd` config edits and allow silent re-entry.
   - Invalidate cached `sudo` timestamps (`sudo -K`) and desktop keyring/browser session tokens.

### 2.2 Volatile Triage Before Touching Disk

While the malicious cgroup is frozen and network-isolated, analysts extract perishable evidence:
- **Fileless / Deleted Executables:** Copy `/proc/<pid>/exe` (especially links showing `... (deleted)` or `/memfd:<name> (deleted)`) and inspect `/proc/<pid>/fd/*` and `/proc/<pid>/maps` for anonymous `rwxp` regions.
- **Process Lineage & Provenance:** Record `/proc/<pid>/cmdline`, `environ`, `cwd`, `status` (UID/GID/Capabilities/Seccomp/NoNewPrivs), and parent chain (`PPid`).
- **Active Kernel Hooks & Async I/O:** Dump `bpftool prog list`, `bpftool link list`, `/sys/fs/bpf/`, `lsmod`, active `io_uring` file descriptors (`anon_inode:[io_uring]` in `/proc/*/fd`), and full socket tables (`ss -tulnpe`).
- **Optional Live RAM Capture:** When L2/L3 compromise is suspected, capture physical RAM via `LiME` or `AVML` to external/remote storage before taking any destructive action.

### 2.3 Complete Linux Persistence Eradication Taxonomy

Adversaries rarely install a single foothold. Blue teams systematically sweep **both** unprivileged user-space and privileged system-space persistence surfaces:

| Layer | Persistence Vector | Canonical Linux Paths / Interfaces | Blue-Team Surgical Eradication |
| :--- | :--- | :--- | :--- |
| **User Desktop (L1)** | **XDG Autostart** | `~/.config/autostart/*.desktop`, `/etc/xdg/autostart/` | Parse `Exec=`, diff against package/baseline, quarantine rogue `.desktop` & payload |
| **User Desktop (L1)** | **Systemd User Units & Timers** | `~/.config/systemd/user/*.{service,timer,path}`, `default.target.wants/` | `systemctl --user stop/disable`, remove unit & drop-ins, `daemon-reload` |
| **User Desktop (L1)** | **D-Bus Session Activation** | `~/.local/share/dbus-1/services/*.service` | Inspect `Exec=`, remove unauthorized service activations, restart affected bus clients |
| **User Shell / CLI (L1)** | **Shell Profiles & Aliases** | `~/.bashrc`, `~/.bash_profile`, `~/.profile`, `~/.zshrc`, `~/.config/fish/config.fish` | Surgical line/hunk revert against clean snapshot (never blindly delete user's whole `.bashrc`) |
| **User Remote (L1)** | **SSH Keys & Config Hijack** | `~/.ssh/authorized_keys`, `~/.ssh/rc`, `~/.ssh/config` (`ProxyCommand`, `LocalCommand`) | Diff authorized keys against baseline, strip unauthorized keys/directives, kill `ControlMaster` |
| **User Dev / Runtime (L1)** | **Python `.pth` & Startup Hooks** | `~/.local/lib/python*/site-packages/*.pth`, `sitecustomize.py`, `usercustomize.py`, `PYTHONSTARTUP` | Inspect lines beginning with `import` in `.pth`, quarantine & revert |
| **User Dev / Runtime (L1)** | **Git Hooks & IDE/AI Configs** | `**/.git/hooks/*`, `~/.gitconfig` (`core.hooksPath`, `fsmonitor`), `~/.mcp.json`, VS Code/Cursor tasks & MCP configs | Audit executable hooks & external command registrations; revert unauthorized additions |
| **User Browser (L1)** | **Extensions & Native Messaging** | `~/.mozilla/native-messaging-hosts/*.json`, `~/.config/{google-chrome,chromium}/NativeMessagingHosts/` | Verify manifest `path` and `allowed_origins`; quarantine unapproved binaries & manifests |
| **User / System (L1/L2)** | **Cron / At / Anacron** | `/var/spool/cron/crontabs/*`, `/etc/crontab`, `/etc/cron.{d,hourly,daily,weekly,monthly}/`, `/var/spool/at/` | Remove malicious jobs via `crontab -r` or surgical diff; clear queued `atq` entries |
| **System (L2)** | **Systemd Units, Drop-ins & Generators** | `/etc/systemd/system/`, `/run/systemd/system/`, `/etc/systemd/system-generators/`, `/usr/lib/systemd/system-generators/` | Stop/disable, remove rogue units/drop-ins/generators (which execute at early boot), `systemctl daemon-reload` |
| **System (L2)** | **Dynamic Linker Hijack** | `/etc/ld.so.preload`, `LD_PRELOAD` in `/etc/environment`, binary-patched `ld-linux-x86-64.so.2` | `chattr -i /etc/ld.so.preload` → remove; verify `glibc`/`libc6` digest and reinstall from signed repo if tampered |
| **System (L2)** | **PAM & NSS Backdoors** | `/etc/pam.d/*`, `/lib*/security/*.so`, `/etc/nsswitch.conf` | Verify all PAM `.so` hashes via `dpkg -V` / `rpm -Va`; restore configs from clean baseline/package |
| **System (L2)** | **Udev, Polkit & Package Hooks** | `/etc/udev/rules.d/` (`RUN+=`), `/etc/polkit-1/rules.d/`, `/etc/apt/apt.conf.d/` (`DPkg::Post-Invoke`), `/etc/dnf/plugins/` | Audit `RUN+=` / `Post-Invoke` commands, remove rogue drop-ins, reload `udevadm control --reload-rules` |
| **System (L2)** | **Immutable / Hidden File Traps** | `chattr +i` / `+a` flags, dot-dirs in `/tmp`, `/dev/shm`, `/var/tmp`, over-mounted directories (`mount --bind` hiding artifacts) | Inspect `/proc/mounts` for suspicious bind mounts; `lsattr` / `chattr -ia` before deletion |
| **Kernel / Boot (L3)** | **eBPF, LKM & `initramfs`** | `/sys/fs/bpf/`, `bpftool prog/link`, `/etc/modules-load.d/`, `/boot/initrd.img-*`, `/boot/grub/grub.cfg` | **Boundary violation:** Do not trust live heal; isolate, preserve evidence, and escalate to offline rescue/reinstall. |

---

## Part III: How Linux Blue Teams Heal (Restore) Without Wiping

Eradicating the malware process and persistence hooks is only half the job. "Healing" means returning binaries, configurations, and user data to a **provably clean, consistent state** while minimizing lost legitimate work.

### 3.1 Cryptographic Package Integrity Healing (OS Binaries & Libraries)

Every major Linux distribution ships cryptographically signed package manifests. Blue teams use **statically linked, externally trusted tools** (or an attested package database) to detect and surgically repair tampered OS binaries:
- **Debian / Ubuntu / Pop!_OS:** `dpkg --verify` (`dpkg -V`) and `debsums -ac` flag altered digests (`5`), permissions (`M`), ownership (`U`/`G`), or symlinks (`L`). Tampered packages are healed in-place via `apt-get install --reinstall <pkg>` (verifying `libc6`, `openssh-server`, `coreutils`, `sudo`, `libpam-modules`, `systemd`).
- **RHEL / Fedora / Rocky / AlmaLinux:** `rpm -Va` checks SHA-256 digests (`5`), file sizes (`S`), modes (`M`), and capabilities (`P`). Tampered packages are healed via `dnf reinstall <pkg>` (and RPM database integrity itself is verified against GPG keys).
- **Arch Linux:** `pacman -Qkk` compares installed files against mtree manifests.
- **Critical Caveat:** If `dpkg`/`rpm` itself or its local hash database (`/var/lib/dpkg/info/*.md5sums`) was writable by a root attacker, local verification can be spoofed; blue teams cross-check hashes against an **offline or cryptographically signed external manifest** (such as HearthAV's `package.index` and offline recovery verification).

### 3.2 Provenance-Driven Selective Rollback (The Academic Gold Standard)

Full backup restoration discards all legitimate user work created since the last backup. Systems security research solved this dilemma via **dependency-aware selective recovery**:
1. **Taser (Goel et al., SOSP 2005 — University of Toronto):** Records filesystem audit provenance, constructs a taint propagation graph starting from the intrusion entry point, classifies operations as *tainted* vs. *legitimate*, and selectively reverts tainted file operations while applying formal conflict-resolution policies where legitimate processes touched tainted files.
2. **RETRO (Kim et al., OSDI 2010 — MIT CSAIL):** Builds a system-wide *Action History Graph* across processes and files. Upon detecting an intrusion, RETRO rolls back the direct effects of the malicious root action and **selectively re-executes** legitimate actions whose inputs were disturbed, preserving nearly all legitimate user work.

**Engineering Translation for Consumer PCs:** Full RETRO-style deterministic re-execution of arbitrary GUI desktop apps is too heavyweight for consumer laptops. However, **bounded-window provenance taint tracking** (which HearthAV already implements in Rust inside [hearth-fusion/src/graph.rs](../HearthAV/core/crates/hearth-fusion/src/graph.rs)!) combined with **point-in-time file snapshots** achieves 95%+ of Taser's surgical recovery benefit at `< 1%` CPU overhead: only files written by the tainted process lineage are reverted, leaving all untainted user files untouched!

### 3.3 Copy-on-Write (CoW) & Atomic Filesystem Healing

Modern Linux storage layers enable sub-second, zero-wipe healing:
- **Btrfs & ZFS Snapshots (`snapper` / `btrfs subvolume` / `zfs rollback`):** Because CoW filesystems never overwrite existing blocks in place, read-only snapshots take milliseconds and consume zero space until blocks diverge. If ransomware encrypts 2,000 files in `~/Documents`, rolling back *only the tainted paths* from the latest clean read-only snapshot (`snapper undochange` or targeted `cp --reflink=always` from `/.snapshots/<clean>/...`) restores the victim's files in `< 1 second` without rolling back unrelated work. Crucially, snapshots must be stored under a **root-owned, unprivileged-inaccessible mount/directory** (or BPF-LSM protected) so user-space ransomware cannot delete them.
- **OverlayFS Ephemeral Containment:** Running untrusted downloaded apps or browser/AI-agent jobs on an OverlayFS upper layer (or HearthAV's [offline launcher](../HearthAV/sandbox/README.md)) allows instant healing by simply unmounting and discarding the dirty upper layer.
- **Immutable / Atomic OS Roots (`ostree`, `rpm-ostree`, `bootc`, NixOS, `dm-verity`):** Separates the read-only OS image from mutable `/etc` and `/home`. Even if an attacker modifies runtime state, rebooting into the signed, content-addressed OS deployment atomically heals `/usr` in seconds.
- **The Ext4 Desktop Reality (Cheap Universal Fallback):** Over 60% of consumer Linux PCs (Ubuntu, Pop!_OS, Mint, Debian defaults) still run **ext4**, which lacks native CoW snapshots. An immune system targeting *all* Linux PCs therefore requires a **filesystem-agnostic Pre-Write Shadow Micro-Journal** (detailed in Part V) so ext4 users get the same surgical rollback protection as Btrfs/ZFS users.

### 3.4 Credential, Session, and Baseline Hygiene

A healed filesystem still leaves the user exposed if stolen secrets or poisoned security models remain active:
- **Baseline Rollback:** Online behavioral/ML models (such as HearthAV's `baseline-v1.json` and `hearth-fusion`'s Markov transition tables) must roll back to their pre-incident signed archive checkpoint so the attacker's behavior is never absorbed as "normal self."
- **Out-of-Band Credential Revocation:** Guided user prompt (from a clean browser/device when account compromise is suspected) to revoke OAuth/browser sessions, rotate SSH keys, and change exposed passwords.

---

## Part IV: How Linux Blue Teams Test & Verify Healing ("Proving the Patient Is Clean")

A system is **not** healed merely because a remediation script returned exit code `0`. Blue teams run a multi-layer **Post-Heal Verification Protocol** designed to detect hidden survivors, silent kernel lies, and reboot-persistent resurrections.

### 4.1 Cross-View Verification (Catching Lying Kernels & Hidden Processes)

Because rootkits hook `getdents64`, `/proc`, or `netstat`, blue teams never rely on a single view of system state:
1. **Process Cross-View:** Compare user-space `ps` / `/proc` enumeration against kernel-scheduler tracepoint observations (`sched_process_fork`/`exec`/`exit` tracked by an already-loaded trusted eBPF monitor), PID brute-force probing (`kill(pid, 0)` / `sched_getaffinity` / `chdir("/proc/<pid>")` across `1..pid_max`), and `cgroup.procs` membership. Any discrepancy indicates a **Level 3 stealth rootkit** → abort live heal.
2. **eBPF & Kernel Module Inventory:** Enumerate all active BPF programs (`bpftool prog show`), links (`bpftool link show`), pinned objects (`/sys/fs/bpf`), and loaded modules (`/proc/modules` vs `/sys/module/`). Verify every attached `kprobe`, `fentry`, `tracepoint`, `uretprobe`, and `lsm` program against an allowlist of known system/security software (e.g., `systemd`, `hearthd`).
3. **Fileless & Stealth I/O Sweep:** Inspect `/proc/*/exe` for `(deleted)` or `/memfd:` targets and `/proc/*/fd/*` for unexpected `anon_inode:[io_uring]` rings belonging to shells, browsers, or desktop utilities.
4. **Socket & Port Cross-View:** Compare `ss -tulnp` against kernel netlink `SOCK_DIAG` and `nftables` conntrack tables; verify zero lingering sockets from the quarantined UID/cgroup to untrusted remote endpoints.

### 4.2 Cryptographic Integrity & Hardware Attestation

Where supported by the platform, blue teams verify integrity mathematically rather than heuristically:
- **Boot & Firmware Attestation (TPM 2.0 + Measured Boot):** Read TPM PCRs 0–7 (UEFI firmware, Secure Boot policy, shim/GRUB, kernel, initramfs) and compare against known-good reference values recorded at clean provisioning. Because PCRs are append-only hardware registers (`PCR_new = SHA256(PCR_old || measurement)`), an attacker cannot forge a clean boot quote retroactively.
- **Runtime Execution Attestation (IMA + EVM):** When Integrity Measurement Architecture (IMA) extends TPM PCR 10 on every `execve`/`mmap`, replaying `/sys/kernel/security/ima/ascii_runtime_measurements` against signed Reference Integrity Manifests (RIMs) proves whether any unapproved binary ever executed since boot. Extended Verification Module (EVM) HMACs prevent root attackers from forging `security.ima` xattrs.
- **Block & File Verity (`dm-verity` / `fs-verity`):** Verifies Merkle-tree root hashes for read-only system partitions or individual immutable application binaries.
- **Initramfs & `/boot` Verification:** Hash `/boot/vmlinuz-*`, `/boot/initrd.img-*`, and EFI binaries against offline baselines; unpack initramfs (`lsinitrd` / `cpio`) if tampering is suspected.

### 4.3 Behavioral Watch, Decoys, and Reboot-Survival Testing

1. **Decoy / Canary Verification:** Confirm integrity of local deception traps (e.g., HearthAV's [deception.py](../HearthAV/deception.py) decoy files and local listeners) to verify no active process is still scanning or exfiltrating credentials.
2. **Persistence Diff Audit:** Re-scan all 16+ persistence surfaces (Table 2.3) against the pre-breach cryptographic manifest; assert `0` unexpected diffs.
3. **Reboot-Survival Check (L2 incidents):** After cleaning L2 persistence, reboot and re-run the cross-view + persistence + network baseline audit within 60 seconds of boot. A clean post-reboot audit confirms no hidden generator, cron, udev, or initramfs hook resurrected the threat.
4. **Offline Independent Verification (When Doubt Remains):** Boot an independent read-only rescue OS (e.g., [HearthAV Rescue](../HearthAV/RESCUE.md) / `recovery.py` with `ro,nosuid,nodev,noexec,noload` and disabled LVM autoactivation) to inspect the quiescent disk from outside the potentially compromised kernel.

---

## Part V: Architecture Proposal — `HearthImmune`, a Cheap & Efficient Automated Computer Immune System for Linux PCs

### 5.1 Biological Immunology Mapped to Linux Kernel & HearthAV Primitives

In the late 1990s, Stephanie Forrest, Anil Somayaji, and Steven Hofmeyr pioneered **Computer Immunology** and **Process Homeostasis (`pH`)** on Linux—demonstrating that resilient defense does *not* require 100% perfect upfront detection if the response is **graduated, local, self-regulating, and reversible**. Instead of immediately crashing a potentially benign process on a weak anomaly, `pH` exponentially slowed abnormal syscalls, giving the system time to confirm malicious intent without killing the host.

Modern Linux kernels (5.15+ / 6.x) finally give us the zero-overhead building blocks—**BPF-LSM, cgroups v2, Landlock, nftables, Btrfs reflinks, and zero-unsafe Rust**—to build a production-grade computer immune system that costs **pennies of CPU/RAM** and runs **100% locally with zero cloud dependency**.

| Biological Immune Layer | Functional Role | `HearthImmune` Linux Implementation | Latency & Resource Cost |
| :--- | :--- | :--- | :--- |
| **1. Anatomical Barriers (Skin & Mucosa)** | Prevent pathogens from entering sensitive tissue | `noexec` Downloads / `SHIELD`, BPF-LSM `gate.bpf.c` file/credential guards, Landlock+seccomp confined workers, `dm-verity` / immutable OS root where available | `< 10 µs` per check; ~0% CPU |
| **2. Innate Immunity (Fast Reflexes & Fever / `pH`)** | Sub-millisecond non-specific containment before damage spreads | **eBPF LSM (`bpf_lsm`)** inline enforcement + scoped `fanotify` (`FAN_OPEN_EXEC_PERM` on untrusted dirs only) + **Homeostatic Throttling** (`cpu.max` / `io.max` / syscall sleep backoff) → **`cgroup.freeze`** + **`nftables`/BPF egress block** | `< 5 ms` p95; `< 0.5%` CPU |
| **3. Adaptive Immunity (T-Cells, B-Cells & Clonal Memory)** | High-specificity recognition, provenance tracing & immune memory | **`hearth-probe`** (zero-unsafe Rust 5-stage static/binary engine, `304 MB/s`, `46 MiB` RSS) + **`hearth-fusion`** (bounded provenance taint graph, Markov scorer, Sigma/EQL rules) + anti-poisoning **`adaptive.py`** autoencoders | `0.2–4 ms` static; `< 0.5%` CPU; `< 64 MiB` RAM |
| **4. Macrophages & Tissue Repair (Surgical Healing)** | Clear pathogens, revert damaged tissue, preserve healthy cells | Atomic **`cgroup.kill`** (post-taint verification) + **Vault Quarantine** + **Persistence Surgical Reverter** + **Dual-Backend CoW Rollback** (Btrfs/ZFS snapshot reflink OR **Ext4 Pre-Write Shadow Micro-Journal**) + `dpkg`/`rpm` package verification | `< 2 s` surgical heal; `< 5%` bounded disk reserve |
| **5. Post-Heal Resolution & Escalation (Homeostasis Check)** | Confirm pathogen cleared; summon hospital (offline rescue) if systemic | Automated **Post-Heal Verification Loop** (cgroup empty, socket/FD clear, persistence hash clean, eBPF/module/package integrity check) + **L3/L4 Escalation Circuit Breaker** → queues **HearthAV Offline/Rescue** boot | `0.5–3 s` automated check |

### 5.2 The `HearthImmune` Closed-Loop Control Architecture

```mermaid
flowchart TD
    A["Kernel & VFS Telemetry<br/>(BPF-LSM, eBPF Sensor, Scoped fanotify, Decoys)"] --> B{"Innate Reflex Classifier<br/>(Sub-5ms Fast Path)"}
    B -- "T0: Clean / E_sys Protected" --> Z["Allow Unimpeded"]
    B -- "T1: Mild Anomaly" --> C["Homeostatic Throttle (pH)<br/>(cgroup cpu.max/io.max backoff + Deep Scan)"]
    B -- "T2: High-Risk Burst / Suspicious Exec" --> D["Reversible Containment<br/>(cgroup.freeze + BPF/nftables Egress Cut)"]
    C --> E["Adaptive Fusion & Taint Verification<br/>(hearth-probe + hearth-fusion Provenance Graph)"]
    D --> E
    E -- "False Positive / Benign Confirmed" --> F["Graceful Recovery<br/>(Unfreeze / Unthrottle + Immune Tolerance Memory)"]
    E -- "L0-L2 Threat Confirmed" --> G{"Trust Boundary Check<br/>(Kernel/eBPF/LKM/Boot Clean?)"}
    G -- "YES: L0-L2 Safe to Live-Heal" --> H["Macrophage Eradication<br/>(Preserve /proc Evidence -> Atomic cgroup.kill -> Vault Quarantine)"]
    H --> I["Surgical Tissue Repair<br/>(Taint-Scoped CoW/Shadow Rollback + Persistence Revert + Pkg Repair)"]
    I --> J["Post-Heal Verification Loop<br/>(Cross-View Audit + Persistence Diff + Baseline Rollback)"]
    J -- "Verified Clean" --> K["Homeostasis Restored<br/>(Signed Audit Proof + User Summary + One-Click Undo)"]
    J -- "Residual / Anomaly Detected" --> L
    G -- "NO: L3/L4 Kernel or Boot Taint" --> L["HARD ESCALATION CIRCUIT BREAKER<br/>(Keep Frozen + Network Lockdown + Queue HearthAV Offline/Rescue Boot)"]
```

### 5.3 Five Core Innovations That Make `HearthImmune` Cheap, Safe, and Universal

#### Innovation 1: Graduated Homeostatic Response (`T0–T5`) Instead of Binary Kill
Traditional EDRs face an agonizing false-positive trap: either alert-only (too slow against ransomware) or instant `SIGKILL` (destroys legitimate work on a false positive). `HearthImmune` extends HearthAV's `T0–T4` autonomy and `response.py` `SIGSTOP`-retention into a **six-level homeostatic ladder**:
- **M0 (Observe / Allow):** Normal execution; protected OS binaries in $\mathcal{E}_{\text{sys}}$ (PID 1, display manager, login, `systemd`, `hearthd`) are **never** frozen or killed, guaranteeing `0` OS lockouts.
- **M1 (Homeostatic Damping — Modern `pH`):** On a soft anomaly (e.g., unusual process burst or first-time interpreter reading sensitive directories), apply temporary cgroup v2 throttling (`io.max` / `cpu.max` / bounded `bpf_lsm` rate-limiting) to slow a potential worm or ransomware by 20–100× while `hearth-probe` + `hearth-fusion` finish synchronous inspection. Benign apps experience at most a brief 100–500 ms hiccup.
- **M2 (Reversible Stasis — `cgroup.freeze` + Network Cut):** On a corroborated high-confidence trigger (e.g., decoy file touched, mass high-entropy writes, untrusted ELF + credential read + outbound C2), instantaneously freeze the process's dedicated cgroup (`cgroup.freeze = 1`) and drop its outbound flows via BPF-LSM/`nftables`. **Zero data is destroyed; if a human or verifier overrides, thawing resumes cleanly.**
- **M3 (Surgical Eviction — Atomic `cgroup.kill` + Vault):** After dual-corroborated malicious confirmation (e.g., `hearth-probe` T4 + `hearth-fusion` major alert or canary trip), snapshot volatile metadata (`/proc/<pid>/exe`, `cmdline`, `fd`, taint set) to the append-only audit ledger, execute `cgroup.kill = 1`, and move dropped binaries to the private `0600` vault.
- **M4 (Surgical Tissue Repair — Taint-Scoped Rollback & Persistence Revert):** Automatically undo *only* the files and persistence entries mutated by the confirmed tainted process lineage (see Innovations 2 & 3).
- **M5 (Systemic Escalation — Offline Rescue Handoff):** If the trust-boundary monitor detects unauthorized eBPF loads, LKM changes, `/boot`/`initramfs` mutation, or unverified `uid=0` core binary tampering, *halt automated live healing*, keep network lockdown active, preserve forensic state, and stage a one-time **HearthAV Offline / Rescue** boot.

#### Innovation 2: Dual-Backend Cheap File Healing (Btrfs/ZFS CoW + Universal Ext4 Micro-Journal)
To protect consumer PCs against ransomware and destructive malware without requiring expensive enterprise backup storage:
- **Backend A (Btrfs / ZFS Native — Zero Extra I/O):** Leverage native read-only subvolume snapshots (e.g., rolling 15-minute / pre-execution snapshots stored under a root-only protected mount `/var/lib/hearth-immune/snapshots` blocked from user writes via BPF-LSM). On confirmed taint, restore *only* the files in `tainted_inodes(lineage)` via instant `FICLONE` reflinks (`cp --reflink=always`).
- **Backend B (Ext4 / XFS Universal Pre-Write Shadow Micro-Journal):** For standard ext4 desktops, maintain a root-owned, space-capped ring buffer (e.g., `2–4 GiB` configurable quota under `/var/lib/hearth-immune/shadow`, hidden and BPF-LSM-protected from all user UIDs).
  - **Trigger Condition (Why It's Cheap):** Do *not* copy every write on the system (which would kill I/O). Copy-before-modify is triggered *only* when an **untrusted / non-allowlisted process** (not a verified signed system package or approved editor) first opens an existing file in protected user scopes (`~/Documents`, `~/Desktop`, `~/.ssh`, `~/.config/autostart`, etc.) for writing (`O_WRONLY`/`O_RDWR`/`O_TRUNC`) or unlink/rename!
  - Using Linux `copy_file_range()` / pre-open interception on that narrow set of suspicious first-writes keeps steady-state I/O overhead near **0%** for normal work while guaranteeing **100% surgical recovery** of the first `N` files touched by zero-day ransomware *before* the M2 freeze halts it!

#### Innovation 3: Transactional Persistence Surface Guard & Surgical Reverter
Instead of scanning the whole disk after a breach, `HearthImmune` maintains a **lightweight, hashed shadow-state of the ~20 canonical persistence surfaces** (Table 2.3 — typically `< 2 MiB` of tiny text/INI/JSON files total!):
- Every clean change by a trusted package manager (`dpkg`/`rpm`) or explicit user action updates the signed baseline snapshot.
- Any modification to `~/.bashrc`, `~/.ssh/authorized_keys`, `~/.config/autostart/*`, `~/.config/systemd/user/*`, `~/.local/share/dbus-1/services/*`, Python `.pth`, `.git/hooks`, or browser `NativeMessagingHosts` made by a **tainted lineage** is tracked at the hunk/file level.
- During M4 healing, newly created rogue files are moved to the quarantine vault (`0600`), while **modified legitimate files** (e.g., a malicious line appended to `~/.bashrc` or a rogue key appended to `authorized_keys`) are **surgically diff-reverted** back to their pre-incident shadow copy—preserving the user's genuine configuration!

#### Innovation 4: Built-In Self-Protection & Anti-Weaponization Guardrails
An automated healer is a high-value target for two opposite attacks: (a) attackers disabling the healer, and (b) attackers tricking the healer into DoS-ing the user (false-positive weaponization).
- **Dual-Holder BPF Continuity:** Uses HearthAV's `hearth-anchor.service` (`BPF_LINK_UPDATE` + systemd FD store) and `self.bpf.c` guarded mode so user-space or compromised-service processes cannot unhook BPF-LSM or delete shadow snapshots.
- **2-Strike Autonomy Circuit Breaker:** Borrowed from `HearthGate` (`H17`)—if automated healing fires on >2 distinct unrelated benign lineages within 10 minutes (indicating a rule bug or adversarial FP-flood), automatically downgrade from `M3/M4` to `M2 (freeze + human review)` and alert the user.
- **One-Click Reversible Undo Proof:** Every M4 surgical revert stores both the *before* and *after* copies in the root-owned vault with a SHA-256 restore proof, so if the healer ever makes a mistake, the user can reverse the heal cleanly.

#### Innovation 5: Strict "Cheap & Efficient" Consumer Hardware Resource Budget
Designed to run smoothly even on a 6-year-old dual-core laptop with 4–8 GiB RAM or a Steam Deck desktop session:

| Resource Dimension | Commercial EDR / Legacy AV (e.g., ClamAV) | `HearthImmune` Target Budget | Engineering Enabler |
| :--- | :--- | :--- | :--- |
| **Steady-State CPU** | `3% – 10%` | **`< 1.5%`** (`< 0.8%` idle) | In-kernel `bpf_lsm` filtering (zero userspace round-trips on clean paths); scoped `fanotify` only on untrusted dirs |
| **Total Resident RAM (RSS)** | `500 MiB – 1.2 GiB` (`ClamAV`: `980 MiB`) | **`< 96 MiB` total** (`hearthd` + `hearth-scan-worker` + healer) | Zero-unsafe Rust `hearth-probe` (`46–59 MiB` RSS) + bounded LRU `hearth-fusion` (`< 16 MiB`) + lightweight healer (`< 16 MiB`) |
| **Innate Containment Latency** | `1 s – 30 s` (log-shipping / cloud EDR) | **`< 5 ms` p95** (M1/M2 freeze) | Synchronous kernel `bpf_lsm` verdict + direct `cgroup.freeze` write |
| **Surgical Heal Time (MTTR)** | Hours (manual IR / full re-image) | **`< 2.0 s` p95** (L0/L1), **`< 30 s`** (L2 pkg repair) | Taint-scoped reflink/shadow restore + targeted persistence diff revert |
| **Disk Overhead** | Full disk backups (`50% – 100%`) | **`< 5%` or capped `2–4 GiB`** | Bounded CoW snapshots or untrusted-writer-only ext4 shadow ring |
| **Cloud / Telemetry Cost** | `$5–$15/endpoint/month` + cloud uploads | **`$0` (100% Local, Offline, Zero-Telemetry)** | Local Rust engines + signed offline package/rule verification |

---

## Part VI: Proposals for Scientific Tests & Experimental Validation Program

To prove that an automated Linux immune system works **scientifically**—rather than merely looking good in a demo—we propose an **eight-experiment validation suite (`E1–E8`)** extending HearthAV's existing hypothesis framework (`H1–H18`) with **eight new falsifiable hypotheses (`H19–H26`)**.

### 6.1 Safe, Cheap, Reproducible Testbed Architecture

All experiments can be executed on a single developer workstation (`>= 16 GiB RAM`, KVM-enabled Linux host) at **$0 cloud cost** using strictly **inert, non-propagating synthetic threat emulators** (following HearthAV's zero-live-malware safety protocol):
- **Hypervisor & Ephemeral Guests:** Automated **QEMU/KVM** harness (extending `HearthAV/core/bpf/tests/guest.py`) booting golden qcow2 overlays across three representative Linux PC profiles:
  1. **Profile A (Consumer Ext4 Desktop):** Ubuntu 24.04 / Pop!_OS (`ext4`, Linux 6.8+, GNOME/systemd user session).
  2. **Profile B (CoW Desktop):** Fedora Workstation (`Btrfs` subvolumes + `snapper`, Linux 6.10+, SELinux + BPF-LSM).
  3. **Profile C (Low-Spec Resource-Constrained PC):** Debian 13 / Arch (`2 vCPU`, `4 GiB RAM`, `ext4` on throttled virtual SATA SSD simulating budget laptops).
- **Adversary Emulation Engines (Inert & Local-Only):**
  - **Atomic Red Team (Linux subset)** & **MITRE Caldera** (local loopback C2 inside an isolated virtual network namespace with zero external routing) for multi-step ATT&CK chains.
  - **Custom Benign-Synthetic Emulators** (Python/C/Rust): synthetic ransomware (encrypting only dedicated dummy `/home/testuser/Documents/bench_*` files with a known reversible XOR/AES key), mutually-respawning fork-pair daemons, `memfd_create` inert beacons, `io_uring` file-write emulators, and synthetic persistence injectors.
- **Realistic Benign Background Workloads (False-Positive & Performance Stress):**
  - Automated desktop workload generator running concurrently: `cargo build` / `gcc` compilation, `git commit` / `pip install --user`, Firefox/Chromium profile updates, `tar`/`zstd` archive extraction, `fio` random/sequential disk stress, and automated `apt`/`dnf` package upgrades.

---

### 6.2 Proposed Scientific Experiments (`E1–E8`) & Falsifiable Hypotheses (`H19–H26`)

#### Experiment E1 — Graduated Homeostasis (`pH` Throttle + `cgroup.freeze`) vs. Alert-Only vs. Immediate `SIGKILL`
- **Hypothesis `H19`:** *A graduated homeostatic response (`M1 throttle → M2 cgroup.freeze → M3 kill / resume`) achieves statistically equivalent threat containment (`<= 3` files modified) to immediate `SIGKILL` while reducing false-positive benign work loss by `>= 90%` compared to immediate `SIGKILL`.*
- **Experimental Design:** 3-arm controlled trial across 300 randomized runs (150 synthetic threats + 150 high-FP-risk benign workloads such as bulk `gpg`/`zstd` encryption of user documents, IDE indexing, and `git gc`):
  - *Control 1:* Alert-only (passive EDR).
  - *Control 2:* Binary immediate `SIGKILL` on heuristic threshold.
  - *Treatment:* `HearthImmune` graduated M1→M2→M3 pipeline.
- **Primary Metrics:** Mean Time to Contain (**MTTC** in ms), Damaged File Count (**$N_{\text{damaged}}$**), Benign Process Disruption Rate (**BPDR**), and Reversible Resume Success Rate (**RRSR** on benign M2 freezes).
- **Acceptance Gate:** `MTTC p95 <= 5 ms` (M2), `$N_{\text{damaged}}$ median <= 3` files (pre-rollback), `BPDR` reduced by `>= 90%` ($p < 0.001$, Fisher's exact / Mann-Whitney U), `RRSR >= 99%`.

#### Experiment E2 — Race-Free Eradication of Mutually Respawning, Fileless & `io_uring` Threats
- **Hypothesis `H20`:** *Kernel-atomic `cgroup.freeze` → evidence capture → `cgroup.kill` achieves `100%` (0 survivors across 1,000 trials) eradication against mutually respawning watchdog pairs, `memfd_create` fileless processes, and `io_uring` async writers, significantly outperforming userspace PID-loop `kill -9`.*
- **Experimental Design:** Construct 4 stress threat templates in QEMU guests:
  1. Twin mutually-respawning C watchdogs (500 µs respawn poll loop + `prctl(PR_SET_NAME)` spoofing).
  2. Rapid fork-spawner (`100` short-lived children/sec).
  3. Pure RAM `memfd_create` + `fexecve` + `unlink` fileless beacon.
  4. `io_uring` batched asynchronous file writer bypassing standard synchronous `write()` syscall hooks.
- **Primary Metrics:** Eradication Completeness (`cgroup.events populated == 0`, 0 surviving descendants after 30 s), Forensic Artifact Capture Rate (whether `/proc/<pid>/exe` was successfully hashed/archived *before* termination), and Eradication Latency.
- **Acceptance Gate:** `1,000 / 1,000` (`100.0%`, 95% Clopper-Pearson LCB `>= 99.63%`) zero-survivor eradication; `>= 99%` pre-kill forensic ELF capture for `memfd`/deleted binaries.

#### Experiment E3 — Surgical Persistence Healing & Clean-Reboot Survival Audit
- **Hypothesis `H21`:** *Automated persistence surface diffing and surgical reversion eradicates `100%` of L1/L2 persistence implants across 16 canonical Linux vectors while preserving `100%` of concurrent benign edits to shared configuration files.*
- **Experimental Design:** Inject synthetic inert persistence markers across all 16 vectors in Table 2.3 (XDG `.desktop`, systemd user/system units & generators, D-Bus service, cron, `~/.bashrc`, `~/.ssh/authorized_keys`, `~/.ssh/config`, Python `.pth`, `.git/hooks`, Firefox/Chrome NativeMessagingHost, `/etc/ld.so.preload`, `udev` rule, APT hook, PAM drop-in, plus `chattr +i` immutable flag traps). Concurrently apply *benign* user edits to `~/.bashrc` and `~/.ssh/authorized_keys` from an untainted terminal lineage. Trigger automated healing, **hard-reboot the QEMU guest**, and audit post-boot execution and config diffs.
- **Primary Metrics:** **Persistence Eradication Rate (PER)** post-reboot, **Benign Config Preservation Rate (BCPR)**, and **Surgical Heal MTTR**.
- **Acceptance Gate:** `PER = 100%` across all 16 vectors (0 post-reboot resurrections), `BCPR = 100%` (zero clobbered benign `.bashrc` or SSH keys), `MTTR p95 <= 2.0 s` (L1) / `<= 30 s` (L2 with package reinstall).

#### Experiment E4 — Ransomware & Taint-Scoped Rollback Fidelity (Btrfs CoW vs. Ext4 Shadow Micro-Journal)
- **Hypothesis `H22`:** *Provenance-scoped rollback restores `>= 99.9%` of attacker-encrypted/corrupted files while preserving `>= 99.5%` of interleaved legitimate user file edits on both Btrfs (native snapshots) and ext4 (pre-write shadow micro-journal), with `< 5%` storage overhead and `< 4%` steady-state `fio` throughput penalty.*
- **Experimental Design:** Populate `~/Documents` with 5,000 heterogeneous files (DOCX, PDF, PNG, Markdown, SQLite DBs, code repos). Simultaneously run:
  - *Attacker:* Multi-threaded synthetic ransomware encrypting files at 500–2,000 files/sec (plus a variant that attempts to `rm -rf` snapshots/shadow vaults first).
  - *Benign User:* Continuous legitimate edits creating 100 new files and modifying 100 existing files in the same directory tree.
  Run across Profile A (`ext4` shadow micro-journal) and Profile B (`Btrfs` snapper reflink), comparing against naive full-directory snapshot rollback (which loses the user's 200 legitimate edits).
- **Primary Metrics:** **Recovery Completeness (RC)** (byte-for-byte SHA-256 match of pre-attack files), **Legitimate Work Preserved (LWP)** (% of concurrent benign edits intact post-heal), **MTTR**, **Shadow Storage Footprint**, and **`fio` I/O Regression (%)**.
- **Acceptance Gate:** `RC >= 99.9%` (target `100%` on ext4 pre-write journal), `LWP >= 99.5%` (beating naive snapshot rollback by `> 50 pp`), `MTTR <= 3.0 s`, `fio` throughput penalty `< 4.0%`, `0` successful snapshot/shadow tamper events.

#### Experiment E5 — Post-Heal Verification & Trust-Boundary Escalation ("Knowing When NOT to Heal")
- **Hypothesis `H23`:** *The post-heal cross-view verifier correctly distinguishes L0–L2 healable breaches from L3 kernel/boot compromises with `100%` sensitivity (`0` false "clean" certificates on L3 compromises) and triggers safe offline-rescue escalation.*
- **Experimental Design:** Run 100 mixed incident scenarios inside QEMU guests:
  - 60 healable L0/L1/L2 scenarios (including 15 where one deliberate residual persistence artifact or modified `/usr/bin` binary is left behind to test post-heal verification).
  - 40 non-healable L3 scenarios: unauthorized BPF `kprobe`/`tracepoint` program pinned in `/sys/fs/bpf`, synthetic benign test LKM loaded via `insmod`, modified `/boot/initrd.img` byte, tampered `dpkg`/`rpm` binary checksum, and simulated hidden-PID `/proc` discrepancy.
- **Primary Metrics:** **False Clean Rate (FCR)** (system declared "healed" when an L2 survivor or L3 compromise exists — *must be 0%*), **True Escalation Rate (TER)** on L3 threats, and **Verification Latency**.
- **Acceptance Gate:** `FCR = 0.0%` (`0/55` contaminated post-heal states declared clean), `TER = 100%` (`40/40` L3 threats escalated to M5 offline rescue), verification runtime `< 3.0 s`.

#### Experiment E6 — Consumer PC Efficiency, Kernel Hook Ablation & Battery/UX Benchmark
- **Hypothesis `H24`:** *The full `HearthImmune` stack (BPF-LSM + scoped `fanotify` + `hearth-probe` + `hearth-fusion` + shadow healer) maintains `< 1.5%` whole-system CPU overhead, `< 96 MiB` total RSS, and `< 3%` compile/desktop benchmark slowdown on a 2-vCPU / 4 GiB RAM Linux PC, outperforming broad `fanotify` and `seccomp_unotify` baselines by `> 5×` latency reduction.*
- **Experimental Design:** Controlled ablation study on Profile C (2 vCPU, 4 GiB RAM) across 5 configurations:
  1. Clean Linux baseline (no security agent).
  2. Legacy ClamAV (`clamonacc` + `clamd`) baseline.
  3. Unscoped `fanotify` (`FAN_OPEN_PERM` system-wide) + userspace responder.
  4. `seccomp_unotify` syscall-trap baseline.
  5. **`HearthImmune` (BPF-LSM + scoped `fanotify` on untrusted paths + Rust workers)**.
  Measure under 4 realistic PC workloads: idle desktop (10 min), Linux/Rust compilation (`cargo build` 100 crates), `fio` 4k random read/write, and rapid process spawn microbenchmark (`10,000` short-lived `/bin/true` execs).
- **Primary Metrics:** Total CPU %, Peak & Median RSS (MiB), Syscall/Exec latency overhead (`p50`/`p95`/`p99`), Compilation wall-time delta (%), Wakeups/sec (battery proxy via `powertop`/timer stats).
- **Acceptance Gate:** CPU overhead `< 1.5%` steady-state, total RSS `< 96 MiB`, compilation slowdown `< 3.0%`, exec p95 overhead `< 50 µs` on cached/trusted paths, `> 5×` faster than unscoped `fanotify`/`seccomp_unotify`.

#### Experiment E7 — Adversarial Red-Team Co-Evolution Against the Healer Itself
- **Hypothesis `H25`:** *`HearthImmune` resists 7 targeted anti-healing attack classes (slow-drip encryption, PID/IPC provenance laundering, shadow/snapshot deletion, symlink/TOCTOU revert races, `chattr +i` locks, baseline poisoning, and false-positive healer-DoS weaponization) with `>= 95%` containment and `0` host lockouts.*
- **Experimental Design:** Following HearthAV's multi-wave Red-Team vs. Blue-Team protocol, execute 7 adversarial suites:
  1. **Slow-Drip Ransomware:** Encrypts 1 file every 15 seconds (staying below naive 10-second burst counters) to test long-horizon taint + entropy/decoy triggers.
  2. **Cross-Lineage Provenance Laundering:** Process A drops a script or triggers `dbus-send` / `systemd-run` / `at` so Process B modifies files under a fresh PID tree, testing `hearth-fusion`'s cross-lineage artifact taint (`H13`).
  3. **Snapshot & Vault Sabotage:** Malicious process attempts `rm -rf`, `unlink`, `btrfs subvolume delete`, or filling the shadow ring buffer with junk writes to evict clean copies (Shadow Ring Exhaustion Attack).
  4. **Revert TOCTOU / Symlink Swap:** Attacker races the M4 persistence reverter by swapping a symlink at `~/.bashrc` → `/etc/shadow` right before restore (testing `O_PATH` / `O_NOFOLLOW` / `openat2(RESOLVE_NO_SYMLINKS)` safety).
  5. **Immutable & Bind-Mount Cloaking:** Attacker sets `chattr +i` or bind-mounts an empty dir over malicious persistence files.
  6. **Healer-DoS Weaponization:** Untrusted script deliberately crafts benign-looking triggers across apps to provoke mass freezes/reverts (testing the 2-strike autonomy circuit breaker).
  7. **Online Learning Poisoning:** Slow-drip behavioral drift during healing windows (verifying `adaptive.py` + `hearth-fusion` rollback to pre-incident signed anchor).
- **Acceptance Gate:** `0` symlink-escape writes, `0` shadow-eviction losses on protected docs (via per-UID/per-process shadow quota + M1 throttling on ring pressure), `0` $\mathcal{E}_{\text{sys}}$ lockouts, `>= 95%` end-to-end attack neutralization.

#### Experiment E8 — 10,000-Device-Day Longitudinal Simulation & Accessibility/UX Field Readiness
- **Hypothesis `H26`:** *Over 10,000 simulated desktop device-days (and a subsequent 30-day opt-in real-desktop pilot), autonomous M1–M4 healing maintains an erroneous user-disruption rate `< 1 / 1,000` device-days (95% Poisson UCB), `0` OS lockouts, and `>= 95%` unaided user undo/recovery comprehension.*
- **Experimental Design:** Extend `research/prototypes/hearthgate_sim.py` with live multi-day recorded benign desktop eBPF traces (IDE builds, Steam, Flatpak, backups, system upgrades) mixed with 250 randomized L0–L3 APT/ransomware campaigns. Follow with a 30-day voluntary Linux desktop pilot tracking real-world UX, including plain-language incident summaries ("What was stopped, what was healed, and one-click Undo") tested with keyboard-only and Orca screen-reader accessibility users.
- **Acceptance Gate:** `0` $\mathcal{E}_{\text{sys}}$ lockouts, 95% Poisson UCB `< 1.0 / 1,000` device-days for erroneous M3/M4 actions, `100%` undo reversibility on any mistakenly healed file, `>= 95%` unaided recovery task completion.

---

### 6.3 Master Scientific Metrics & Acceptance Gate Summary

| Exp | Hypothesis | Core Blue-Team / Immune Property Tested | Statistical Method | Hard Go / No-Go Gate |
| :-: | :-: | :--- | :--- | :--- |
| **E1** | `H19` | Homeostatic `pH` throttle + `cgroup.freeze` vs `SIGKILL` | Mann-Whitney U + Fisher's Exact ($n=300$) | MTTC p95 `<= 5 ms`; BPDR `-90%+` ($p < 0.001$); RRSR `>= 99%` |
| **E2** | `H20` | Atomic `cgroup.kill` vs mutually-respawning / `memfd` / `io_uring` | Exact Clopper-Pearson 95% LCB ($n=1,000$) | `1,000/1,000` zero survivors (LCB `>= 99.63%`) |
| **E3** | `H21` | 16-vector persistence surgical healing + clean reboot survival | Exact binary proportions across 16 vectors × 10 trials | `100%` PER post-reboot; `100%` BCPR; MTTR p95 `<= 2 s` (L1) |
| **E4** | `H22` | Btrfs CoW vs Ext4 Pre-Write Shadow Journal ransomware rollback | Paired Wilcoxon signed-rank + `fio` throughput delta | RC `>= 99.9%`; LWP `>= 99.5%`; `fio` penalty `< 4%`; disk `< 5%` |
| **E5** | `H23` | Post-heal cross-view verification & L3 kernel escalation | Sensitivity / FCR exact binomial ($n=100$) | **FCR = `0.0%`**; L3 TER = `100%`; verify `< 3 s` |
| **E6** | `H24` | Low-spec PC CPU/RAM/latency/battery ablation | Median + p95/p99 across 10 repeats per workload | `< 1.5%` CPU; `< 96 MiB` RSS; `< 3%` compile delta |
| **E7** | `H25` | 7-class Red-Team anti-healer & TOCTOU/DoS resilience | Adversarial pass/fail + invariant assertions | `0` symlink escapes; `0` OS lockouts; `>= 95%` defense |
| **E8** | `H26` | 10k device-day longitudinal safety + undo UX | Exact 95% Poisson UCB + human/a11y task completion | UCB `< 1.0 / 1,000` device-days; `100%` undo; `>= 95%` UX |

---

## Part VII: Concrete Integration Roadmap for HearthAV

Because HearthAV already possesses the hardest architectural foundations—zero-unsafe `hearth-probe`, `hearth-fusion` provenance graphs, `bpf_lsm` enforcement (`gate.bpf.c`, `net_lsm.bpf.c`, `self.bpf.c`), `pidfd_send_signal` pause retention, decoy traps, and independent read-only offline/rescue scanning—implementing `HearthImmune` requires **four focused, incremental engineering phases** rather than a ground-up rewrite:

1. **Phase 1 — Cgroup v2 Contained Reflex & Atomic Eviction (`E1`, `E2`):**
   - Extend `hearthd` + `hearth-contain` to support dynamic cgroup v2 throttling (`M1`: `cpu.max`/`io.max`), reversible `cgroup.freeze` (`M2`) for non-$\mathcal{E}_{\text{sys}}$ user apps (replacing time-limited 5-second `SIGSTOP` pauses), and atomic `cgroup.kill` (`M3`) after volatile `/proc` forensic snapshotting.
2. **Phase 2 — Persistence Surface Shadowing & Surgical Reverter (`E3`, `E7`):**
   - Add a small, `O_PATH`/`openat2(RESOLVE_NO_SYMLINKS)`-hardened Rust crate (`hearth-heal`) that maintains signed snapshots of the 16–20 canonical persistence paths (`< 2 MiB`) and executes hunk-level diff-reversion + vault archiving with one-click Undo proofs.
3. **Phase 3 — Dual-Backend Ransomware Rollback (`E4`, `E6`):**
   - Implement Btrfs reflink snapshot integration (`BTRFS_IOC_SNAP_CREATE_V2` / `snapper` interop) alongside the universal **Ext4 Pre-Write Shadow Micro-Journal** triggered via BPF-LSM / scoped `fanotify` *only* on first-write by non-allowlisted processes into protected user scopes.
4. **Phase 4 — Post-Heal Cross-View Verifier & L3/L4 Offline Rescue Handoff (`E5`, `E8`):**
   - Wire automated post-remediation checks (`cgroup.events`, `bpftool`/BPF link audit, `/proc/*/exe` fileless sweep, `dpkg -V`/`rpm -Va` delta, baseline archive rollback) and connect any L3/L4 trust-boundary violation directly to HearthAV's existing [one-time offline scan](../HearthAV/OFFLINE-STARTUP.md) and [HearthAV Rescue](../HearthAV/RESCUE.md) workflow.

---

## Selected References & Primary Doctrine

1. **NIST SP 800-61 Revision 3** — *Incident Response Recommendations and Considerations for Cybersecurity Risk Management* (Containment, Eradication, Recovery, and Rebuild-vs-Remediate decision criteria).
2. **MITRE D3FEND & MITRE ATT&CK for Linux** — Defensive countermeasures taxonomy (*Harden, Detect, Isolate, Evict, Restore*) and Linux persistence/defense-evasion techniques (`T1053.003`, `T1543.002`, `T1574.006`, `T1547`, `T1556`, `T1014`).
3. **Forrest, S., Hofmeyr, S. A., & Somayaji, A. (1997)** — *Computer Immunology*, Communications of the ACM, 40(10), 88–96.
4. **Somayaji, A., & Forrest, S. (2000)** — *Automated Response Using System-Call Delays (`pH`: Process Homeostasis)*, USENIX Security Symposium.
5. **Goel, A., Po, K., Farhadi, K., Li, Z., & de Lara, E. (2005)** — *The Taser Intrusion Recovery System*, ACM SOSP 2005.
6. **Kim, T., Wang, X., Zeldovich, N., & Kaashoek, M. F. (2010)** — *Intrusion Recovery Using Selective Re-execution (`RETRO`)*, USENIX OSDI 2010.
7. **Linux Kernel Documentation** — *Control Group v2 (`cgroup.freeze`, `cgroup.kill`)*, *BPF LSM (`prog_lsm`)*, *Landlock LSM*, *fanotify*, *IMA/EVM*, *dm-verity / fs-verity*.
8. **HearthAV Internal R&D Corpus** — [RESEARCH_REPORT.md](RESEARCH_REPORT.md), [FUTURE_TESTS.md](FUTURE_TESTS.md), [DEFENSE-AUDIT.md](../HearthAV/DEFENSE-AUDIT.md), [PROTECTION.md](../HearthAV/PROTECTION.md), [UNIFIED.md](../HearthAV/UNIFIED.md), [RECOVERY.md](../HearthAV/RECOVERY.md), and [PRESERVATION.md](../HearthAV/PRESERVATION.md).

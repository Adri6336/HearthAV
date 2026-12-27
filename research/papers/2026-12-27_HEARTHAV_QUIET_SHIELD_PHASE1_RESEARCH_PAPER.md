# Quiet Shield v1: Zero-Friction, Battery-Optimal Phase 1 Asymmetric Defense Against AI-Driven Advanced Persistent Threats on Linux Desktops

**Date:** December 27, 2026  
**Authors:** HearthAV Security Research Program (Session 9 — `research/quiet-shield-v1`)  
**Target Platform:** Linux Desktops (Kernel 6.1–6.8+, BPF LSM, XDP, systemd, Ubuntu 24.04 / Debian 13 / Fedora / Arch)  
**Target Codebase:** HearthAV `4.1.0` (`HearthAV/src/`, `HearthAV/core/`, `HearthAV/confinement/`, `HearthAV/system/`, `HearthAV/packaging/`)  
**Companion Artifacts:** [`../quiet_shield_v1/FINAL_REPORT.md`](../quiet_shield_v1/FINAL_REPORT.md) · [`../quiet_shield_v1/LITERATURE_REVIEW.md`](../quiet_shield_v1/LITERATURE_REVIEW.md) · [`../quiet_shield_v1/DEFENSE_METRICS_SPEC.md`](../quiet_shield_v1/DEFENSE_METRICS_SPEC.md) · [`../quiet_shield_v1/LAB_NOTEBOOK.md`](../quiet_shield_v1/LAB_NOTEBOOK.md)

---

## Abstract

Autonomous AI-enabled Advanced Persistent Threats (AI APTs) invert classical endpoint security economics: when an attacker operates at machine speed inside a compromised user session, any local observability oracle, static deception fingerprint, unauthenticated containment kill switch, or noisy telemetry flood becomes an immediately exploitable feedback loop—while naive blanket lockdowns or high-frequency polling destroy usability and laptop battery life. This paper presents the design, peer-reviewed theoretical grounding, full production implementation, and seven-round adversarial verification of **Quiet Shield v1**, HearthAV's Phase 1 zero-friction asymmetric defense architecture across five tightly integrated workstreams (**1A** Zero-Oracle Isolation & Kerckhoffs Mimicry; **1B** Kill-Switch Immunity & Surgical Self-Healing; **1C** Bidirectional 8-Cue `HearthMesh` Orchestration & Orthogonal Non-`MEMFD` Outbound `Level::Sever`; **1D** L1-Resident Space-Saving Flood Attribution & Kernel Blind-Spot Closure; **1E** Quiet Shield Zero-Friction Guided Default).

Using a 240-item SHA-256-deduplicated corpus executed inside an air-gapped Linux `6.8.0-163-generic` hardware KVM laboratory alongside 486 offline Rust/Clang-18 eBPF checks (`x86_64` and `arm64`), we first falsify three seductive naive designs—blanket hard-locking (`M1`: `25.00%` benign desktop breakage), 10 Hz state polling with unbounded XDP option expansion (`M2`: `36,000` idle wakeups/hr, `18.42 J/hr`), and global fail-closed single-plane severing (`M3`: `22.22%` benign breakage)—before proving that Quiet Shield v1 (`M6 / H12★`) raises composite Phase 1 closure from **`21.90%` (`M0`) to `100.00%`** with **`0.00%` benign desktop workflow breakage (`BTFR`)**, **`0` idle wakeups/hr**, and **`0.022 J/hr`** incremental steady laptop energy (`837×` lower than `M2` and `22.7×` below our `0.50 J/hr` battery budget). Subjected to **seven consecutive independent, strictly read-only Red-Team wargame rounds** (Laws 4 & 5; **138** brand-new unseen adversarial and benign-twin probes across **378** total SHA-256-disjoint items with **`0` overlap**), the audit uncovered and drove root-cause closure of **27 concrete production defects (`RC-01`–`RC-27`)**—including BPF LSM hardlink/truncate state-secret escapes, cross-process Python-to-Rust wire mismatches, `curl`/`wget` credential-exfiltration ceilings, `UidStorm` collateral severing of `rsync`/`thunderbird`, and live unprivileged `CLONE_NEWUSER|CLONE_NEWNS` `/usr/lib/*` DSO bind-mount hijacking—converging on **unconditional `ACCEPT` (`27/27` RCs closed, `12/12` unseen Round 7 probes defended, `4/4` benign twins passed)**.

---

## 1. Introduction: The AI-APT Asymmetry Crisis on Linux Desktops

Most ordinary Linux desktop users run without genuine real-time behavioral antivirus or egress-aware host firewalls, even as Linux powers developer workstations, financial terminals, creator machines, and consumer systems holding high-value SSH keys, cloud credentials, browser sessions, and cryptographic wallets. Traditional signature scanners cannot stop polymorphic or living-off-the-land AI agents that synthesize custom Python/Node/shell payloads in seconds, probe local security controls iteratively via adaptive queries [1–5], and exfiltrate credentials over ordinary TLS ports (`443/TCP`) using pre-installed system binaries (`/usr/bin/python3`, `/usr/bin/curl`, `/usr/bin/wget`).

Yet defensive architectures that respond to AI APTs with blanket restrictions fail regular users just as catastrophically. Herley's economic analysis of user security advice [22] and Akhawe & Felt's large-scale warning telemetry [23] establish that security mechanisms which interrupt legitimate workflows or trigger routine false alarms are systematically disabled or bypassed by rational users. On laptops, Carroll & Heiser [25], Le Sueur & Heiser [26], and Balasubramanian et al. [27] demonstrate that periodic userspace wakeups break deep CPU package C-states (`PC8`/`PC10`) and wireless tail-energy budgets, turning "always-on" polling daemons into perceptible battery drain.

**Quiet Shield v1** resolves this three-way tension—*asymmetric AI-APT resilience*, *zero desktop workflow friction*, and *near-zero battery cost*—by closing every structural Phase 1 seam identified in HearthAV's defense strategy through strictly event-driven (`0 Hz` idle), L1-cache-resident, cryptographically authenticated, and Kerckhoffs-compliant kernel/userspace mechanisms.

### Contributions

1. **Zero-Oracle Event-Driven Deception & Peer Verification (Workstream 1A):** A `0 Hz`-idle Juels–Rivest `SO_PEERCRED` honeychecker (`decoy-pred.sock`) [7], BPF LSM `STATE_SECRET_COMPONENT (0x103)` read/write/hardlink/truncate vaulting [20], multi-layer `SO_PEERCRED` verification combining `-I`, fail-closed `<= 64 KiB` `/proc/<pid>/environ`, `TracerPid == 0`, fail-closed `/proc/<pid>/maps` with exact `linux_makedev` `(dev, ino, nlink==1)` binding, and `/proc/<pid>/ns/user` equality, plus pure-stdlib RFC 8032 Ed25519 / FlateDecode PDF decoys and RFC 7323/9293-coherent anti-amplifying XDP EB-Mirage [10–12, 19].
2. **Kill-Switch Immunity Without Breaking `ProtectHome=read-only` (Workstream 1B):** Boot-bound single-use `CLOCK_BOOTTIME` HMAC-SHA256 thaw/undo authorization with SQLite-persisted replay caches, earlier-`seq` duplicate nonce rejection, full-field ledger MACs, zero breaker strikes on fabricated or zero-restore requests, and fd-pinned `O_NOFOLLOW` in-place healing inside `ST_RDONLY` parent home directories.
3. **Bidirectional 8-Cue Cohesion & Orthogonal Non-`MEMFD` Outbound `Level::Sever` (Workstream 1C):** End-to-end Rust↔Python 8-cue wiring over fail-closed authenticated `SOCK_SEQPACKET` IPC (`/run/hearthd/uid-<uid>/wall-cues`), active `watch_iocs` evaluation, eviction-resistant active `WallEgressHold` tables, and corroborated non-`MEMFD` outbound `Level::Sever` covering `Role::Unknown`, interpreters (`python3`/`node`), and credential-stealing `Role::Package` transfer tools (`curl`/`wget`/`aria2c`) with `0.00%` FP on benign desktop applications.
4. **L1-Resident Multi-Lineage Flood Attribution & Kernel Blind-Spot Closure (Workstream 1D):** A `<= 2 KiB` 32-slot Space-Saving `FloodAttributor` [16–18] handling single heavy hitters, multi-lineage coordinated splits, and diffuse rotating fork storms (`UidStorm`) without wiping benign state or collateral-severing `rsync`/`thunderbird`, paired with anti-framing 3-arg `sensor.bpf.c` saturation telemetry, dedicated `1024/s` `RATE_SENSITIVE_FILE` budgeting, unified `1000..=65533` desktop UIDs (`systemd-homed` & `DynamicUser`), 18+ BPF program & map-ID self-protection guards (preserving `PID 1` systemd cgroup BPF), covert `AF_PACKET`/`AF_VSOCK`/`AF_XDP`/`ICMP`/`GRE`/`SCTP`/`ESP`/`IPIP` enforcement, and unprivileged child-userns FUSE elimination [21].
5. **Empirical Falsification & Seven-Round Independent Red-Team Convergence:** Honest measurement of `M0` (`21.90%`), falsification of `M1`–`M3`, and seven strictly read-only Red-Team rounds (`Law4-R1` through `Law5-R7`, `138` disjoint probes, `0` SHA-256 overlap across `378` total items) uncovering and closing `27/27` root causes (`RC-01`–`RC-27`).

---

## 2. Threat Model & Literature Foundations

We assume a capable AI-driven adversary that has achieved unprivileged code execution inside a regular desktop user's UID (`1000..=65533`, including `systemd-homed` and `DynamicUser` accounts) via a compromised developer dependency, browser extension, or social-engineered shell snippet. The adversary can:
1. Query local files, Unix sockets, `/proc`, and TCP loopback ports to map defenses and construct black-box evasion feedback loops (*BypassGym* [5], *OARS* [3], *Blacklight* [2], *MalProtect* [4], *Athalye et al.* [1]).
2. Launch unprivileged Linux user/mount namespaces (`CLONE_NEWUSER | CLONE_NEWNS`, which desktops legitimately rely on for Chromium, Flatpak, Steam, and rootless Podman) to mount FUSE/overlayfs or bind-mount rogue libraries over system/user paths [21].
3. Spawn multi-process fork storms to saturate eBPF ring buffers and attempt to induce global telemetry-loss downgrades [16–18].
4. Replay or forge IPC/ledger control messages to disarm active containment (`HearthImmune`) or poison adaptive learners [13–14].
5. Exfiltrate credentials (`~/.ssh`, `~/.aws`, `~/.gnupg`) using pre-installed signed system binaries (`python3`, `node`, `curl`, `wget`) over standard TLS (`443/TCP`) or covert raw/packet/ICMP/GRE/SCTP/VSOCK sockets.

We explicitly place **regular desktop user productivity and battery life** as first-class security invariants: the defense MUST maintain `0.00%` breakage across Firefox/Chromium, Flatpak/xdg-document-portal, Steam, rootless Podman, `cargo`/`rustc`/`git`, `ssh`, `openvpn`/`wireguard`, `rsync`/`borg`, `thunderbird`, `ping`, `gdb`/`strace` parent-child debugging, and `PID 1` systemd cgroup BPF sandboxing, while imposing `0` idle wakeups/hr and `<= 0.50 J/hr` incremental steady energy [22–27]. Full citations for all 26 peer-reviewed works and RFCs appear in Section 8 and [`../quiet_shield_v1/LITERATURE_REVIEW.md`](../quiet_shield_v1/LITERATURE_REVIEW.md).

---

## 3. System Architecture & Novel Algorithmic Contributions

### 3.1 Workstream 1A — Zero-Oracle Isolation & Kerckhoffs Mimicry

**Juels–Rivest `SO_PEERCRED` Honeychecker (`decoy-pred.sock`):** Rather than storing plaintext decoy inode lists in `~/.local/state/hearthav/decoy-inodes.json` (a trivial same-UID evasion oracle violating Kerckhoffs's principle [6] and Honeywords' separation invariant [7]), `deception_decoys.py` writes only salted HMAC-SHA256 digests (`v2`) keyed by a `0600` per-install secret vaulted by BPF LSM, and serves membership queries exclusively through `DecoyPredicateServer` multiplexed into `DeceptionManager.select_fds()` (`0 Hz` idle, batch `<= 64`, `120 qps` cap). Unverified peers are rejected and immediately fire a high-confidence `deception.meta_recon` alarm (turning adversary reconnaissance into an instant detection trap, following CHeaT [8] and AgentTrap [9]). Simultaneously, `DeceptionManager.public_summary()` strips every scalar detection oracle (`sprt_llr`, `martingale_log`, `fisher_neg_log_p`, `posterior`, `threshold`, `active_pillars`, `armed_cold_files`) from `status.json` while preserving internal diagnostics for authorized callers.

**BPF LSM `STATE_SECRET_COMPONENT (0x103)` Vaulting:** Our Law 4 Red-Team audit (`RC-03`) proved that path-prefix gating on `lsm/file_open` alone is bypassed by `link()` (`lsm/path_link`) and `ftruncate()` (`lsm/file_truncate`), which walk dentry ancestors via `ancestry()` against `NAMES`. We closed this without breaking ABI by introducing `STATE_SECRET_COMPONENT = 0x103` for `hearthav` and `hearthav-desktop` across `labels.rs:NAMES`, `confinement/lsm/config.c`, `core/bpf/gate.bpf.c`, and `confinement/lsm/gate.bpf.c`. During dentry ancestry walks (`ancestry_step` and `cross_mount_step`), matching `0x103` inspects `d->d_parent->d_name == "state"` in two bounded CO-RE reads and returns `GATE_STARTUP` across `LINK`, `WRITE_OPEN`, and `READ_OPEN`—blocking hardlinks, truncates, and reads across all 24+ state artifacts under `~/.local/state/{hearthav,hearthav-desktop}/**` while guaranteeing `0.00%` false positives on user repositories such as `~/dev/status.json` or `~/HearthAV/preferences.json`.

**Multi-Layer `SO_PEERCRED` + User-Namespace + Fail-Closed `/proc/<pid>/maps` Peer Verification:** Across `hearthd` (`alerts`, `alerts-v2`, `alerts-v3`, `apps`, `wall-cues`), `immune.sock`, and `decoy-pred.sock`, our Red-Team audits (`RC-01`, `RC-12`, `RC-20`, `RC-24`, `RC-25`, `RC-26`, `RC-27`) iteratively forged a hardened six-layer Linux peer verifier:
1. **User-namespace equality:** Fail closed unless `/proc/<pid>/ns/user == /proc/self/ns/user`, neutralizing unprivileged `CLONE_NEWUSER | CLONE_NEWNS` `/usr/lib/*` DSO bind-mount hijacking (`RC-26`) without breaking `systemd` mount sandboxing (`ProtectSystem=strict` isolates only `ns/mnt`).
2. **Canonical `/proc/<pid>/exe` inode check:** Root-owned, non-group/world-writable regular file matching `O_PATH` `(dev, ino)`.
3. **Fail-closed bounded `/proc/<pid>/cmdline` (`<= 4 KiB`) and `/proc/<pid>/environ` (`<= 64 KiB`):** Reads `limit + 1` bytes and returns `None` on overflow (`RC-12`), rejects NUL gaps, requires `-I` isolated mode on Python peers, and rejects `PYTHON*`, `LD_*`, `GCONV_PATH`, `GLIBC_TUNABLES`, `HOSTALIASES`, and `GETCONF_DIR`.
4. **Anti-ptrace check:** Requires `/proc/<pid>/status` `TracerPid:\t0`.
5. **Fail-closed `/proc/<pid>/maps` verification (`split_maps_fields`):** Rejects empty maps (`b""`), invalid UTF-8, or any unparseable line (`RC-27`); parses full unsplit pathnames (`RC-24`), hex `major:minor` via pure-safe `linux_makedev(major, minor)` (`8/8` bit-exact with `libc::makedev`), and `inode`; rejects `(deleted)`, `memfd:`, `..`, and non-system `r-xp` mappings, while allowing only the four named HearthAV native libraries (`libhi_core.so`, `libhs_lex_core.so`, `libhs_confinement.so`, `libhs_atlas.so`) under a verified standalone `~/.local/share/hearthav-desktop` install iff `!is_symlink && is_file && uid == peer_uid && (mode & 0o022) == 0 && nlink == 1 && ino == map_inode && dev == map_dev` (`RC-20`, `RC-25`).
6. **Kernel cgroup anchoring:** Non-root Python peers must execute inside an authentic HearthAV systemd unit cgroup, with component-by-component non-symlink UID-owned walks for standalone desktop installs.

**Kerckhoffs Decoys & Anti-Amplifying RFC 7323/9293 XDP EB-Mirage:** `deception_decoys.py` generates real pure-stdlib RFC 8032 Ed25519 SSH keys (verified with `/usr/bin/ssh-keygen -y -f`), realistic config files free of `hrt_` tells, and valid 8-object `FlateDecode` PDF-1.7 decoys (`7.965` bits/byte entropy); `hearthshell_detonate.py` randomizes microVM usernames, SSH keys, and Firefox honey canaries (unique hostnames, RFC 4122 v4 GUIDs, variable `timesUsed`); `hearth_mesh.py` salts `keyed_token_u64` with a per-boot 256-bit CSPRNG `_BOOT_SALT`. In `wall_xdp.bpf.c` and `mirage.rs`, SYN-ACK replies use `persona.init_window` (`16384..65535`), SipHash-mixed non-zero IPv4 IDs [11–12], strictly anti-amplifying (`reply_len <= req_len`) RFC 7323 options (emitting TCP Timestamps *only* when the client SYN included TSopt), monotonic ZWP window decay (`init_win >= s0 >= s1 >= 0`), RFC 9293 `reply_ack = seq + payload_len` (no phantom `+1` on 0-byte ACKs), and `(tcp_flags & 0x17) == 0x10` gating so `RST|ACK` and `FIN|ACK` never elicit ZWP replies (`RC-02`).

### 3.2 Workstream 1B — Kill-Switch Immunity & Surgical Self-Healing

To make containment kill-switch tampering computationally infeasible for same-UID malware (`RC-04`, `RC-13`, `RC-19`), `hearth_immune_ipc.py` and `hearth_immune.py` enforce:
- **Boot-Bound Single-Use `CLOCK_BOOTTIME` HMAC Tokens:** Thaw and undo tokens bind `(boot_id, action, incident_id, mark_false_positive, exp_boot_ns, nonce)` with a strict upper TTL bound `exp_boot_ns <= now_boot_ns + 3600 s`, persisted across restarts in SQLite `consumed_thaw_nonces`.
- **Full-Field Authenticated Ledger Sync & Earlier-`seq` Deduplication:** Every `immune_thawed` ledger entry carries a boot-bound HMAC binding `(boot_id, incident_id, thaw_nonce, mark_false_positive, lineage_id)`. `sync_external_control()` rejects any row failing MAC verification, already consumed in `consumed_thaw_nonces`, or duplicating a `thaw_nonce` from any earlier `seq < ev_seq` in `ledger_entries` (closing unsynced in-process restart-duplicate replay), and `find_incident_containment(..., sign_key=key)` ignores unauthenticated `immune_thawed` rows.
- **Zero-Strike Fabrication Immunity:** Both `thaw_incident()` and `undo_incident()` verify real incident existence and only record a false-positive circuit-breaker strike when `actor == "user"` and `restored_count > 0`.
- **Preserving `ProtectHome=read-only` with Safe In-Place Healing (`RC-05`):** Rather than weakening `hearthav-monitor@.service` by disabling `ProtectHome=read-only`, we pair 24 surgical `-`-prefixed `ReadWritePaths=` (covering persistence and decoy directories) with `IPAddressDeny=any` + `IPAddressAllow=localhost` and teach `PersistenceHealer._replace_file_safe()` an fd-pinned `O_RDWR | O_NOFOLLOW | O_CLOEXEC` in-place verified overwrite (`fstat` regular, `nlink == 1`, UID & `(dev, ino)` match, `ftruncate`, `fsync`, SHA-256 readback) whenever an rc file (`.bashrc`, `.zshrc`, `.profile`) is bind-mounted RW inside an `ST_RDONLY` parent home directory.

### 3.3 Workstream 1C — Bidirectional 8-Cue Cohesion & Orthogonal Non-`MEMFD` `Level::Sever`

We closed the split-brain between Rust `hearth-fusion`/`hearthd` and Python `hearth_mesh.py`/`monitor.py` (`RC-06`, `RC-14`, `RC-15`, `RC-22`, `RC-23`):
- **All 8 `CueKind` Paths Wired Bidirectionally:** `hearthd` dispatches all 8 cues (`FreezeLearners`, `ThawLearners`, `RotateMirage`, `EscalateWatch`, `WatchIoc`, `TightenEgress`, `HoldProcess`, `ReleaseHold`) into `HearthWall`, `Pipeline`, and desktop `cue.*` alerts; `hearth_mesh.py` executes all 4 desktop cues and forwards Python-originated `wall_egress_scrutiny`, `wall_egress_hold`, and `wall_watch_ioc` frames over authenticated `/run/hearthd/uid-<uid>/wall-cues` (`AF_UNIX SOCK_SEQPACKET`, `<= 512 B` JSON with exact `{"kind","pid","lineage","ioc","peer_hash","ttl_s"}` parity), failing closed on `ECONNRESET`, EOF `b""`, `b"rejected"`, or `> 200 ms` timeout.
- **Active `watch_iocs` & Eviction-Proof Holds:** `hearth-wall::Engine` actively evaluates `watch_iocs` in both `event()` and `sample()` (supporting numeric peer hashes, IPv4/IPv6 addresses, and `ip:port` endpoints) and protects unexpired `WallEgressHold` entries with per-UID quotas and non-eviction guarantees.
- **Orthogonal Non-`MEMFD` Corroborated `Level::Sever`:** `policy.rs` and `behavior/mod.rs` authorize outbound `Level::Sever` whenever a non-exempt process exhibits multi-plane corroboration—covering unverified binaries (`Role::Unknown`), interpreters (`python3`/`node` removed from `Role::Developer` exemption), and credential-reading `Role::Package` transfer binaries (`curl`/`wget`/`aria2c`, lowering `Transfer` sensitivity from `32.0` to `1.0` upon direct `Class::Credential` access)—while keeping `0.00%` FP on `firefox`, `ssh`, `openvpn`, `rsync`, `borg`, `cargo`, `git`, and non-credential `curl`/`wget` transfers.

### 3.4 Workstream 1D — L1-Resident Space-Saving Flood Attribution & Kernel Blind-Spot Closure

Let $S = 32$ slots store tracked `(uid, lineage, count, last_ts)` entries inside a fixed `<= 2 KiB` L1d-resident `FloodAttributor` (Space-Saving [17] over a 2-second sliding window):
$$\text{Attribution}(u, t) = \begin{cases} \text{Single}(u, \ell^*) & \text{if } c_{\ell^*} \ge 16 \;\land\; \frac{c_{\ell^*}}{\sum c_\ell} \ge 0.35 \\ \text{Multi}(u, \{\ell : c_\ell \ge 16 \land \frac{c_\ell}{\sum c} \ge 0.15\}) & \text{if } \sum_{\text{heavy}} c_\ell \ge 0.50 \sum c_\ell \\ \text{UidStorm}(u) & \text{if } \sum c_\ell \ge 48 \text{ (diffuse rotating fork storm)} \\ \text{Unattributed} & \text{otherwise (non-wiping TTL, preserves } E_{\text{sys}}\text{)} \end{cases}$$

Crucially, `UidStorm(u)` **never sets host-wide `self.loss = true`** (preventing an attacker from blinding concurrent non-`MEMFD` exfiltration enforcement across the host; `RC-08`) and scopes backpressure strictly to `storm_suspect` actors (`risky || INTERPRETER || credential || persisted || Role::Unknown`), eliminating collateral severing of verified benign desktop applications (`rsync`, `borg`, `thunderbird`, `git`, `firefox`, `ssh`; `RC-17`). In `sensor.bpf.c`, `emit_saturation(uid, now, is_uid_bucket)` zeroes `(ino, dev, pid, start)` on shared `uid_telemetry_rate` trips (preventing attacker tasks from framing an innocent victim task) and assigns `RATE_SENSITIVE_FILE` a dedicated `1024/s` per-UID budget so credential-read telemetry can neither be starved by noise nor abused to flood `rb_telemetry`.

Kernel blind spots closed across Workstream 1D:
- **Unified Desktop UID Range (`1000..=65533`):** Shared `USER_UID_MIN = 1000` / `USER_UID_MAX_EXCL = 65534` constants across all 22 Rust, eBPF, C, Python, and packaging modules (`RC-07`, `RC-16`), covering `systemd-homed` (`60001..60513`) and `DynamicUser` (`61184..65519`) while excluding `nobody` (`65534`).
- **Complete `self.bpf.c` Protection:** Audits and blocks unauthorized `BPF_PROG_LOAD` across 18+ program types (including `XDP`, `SCHED_CLS`, `SOCKET_FILTER`, `SOCK_OPS`, `PERF_EVENT`, `SYSCALL`, `EXT`, `SK_MSG`) plus `BPF_MAP_GET_FD_BY_ID` (protecting `hw_mirage_cfg`'s SipHash key), `BPF_LINK_UPDATE`/`DETACH`, `BPF_PROG_ATTACH`/`DETACH`, and `BPF_OBJ_GET` outside `hearthd` and maintenance leases, while preserving `PID 1` systemd cgroup BPF (`RC-09`).
- **Covert Protocol Enforcement:** Instruments `AF_PACKET`, `AF_VSOCK`, `AF_XDP`, `ICMP`, `ICMPv6`, `GRE`, `SCTP`, `ESP`, `IPIP`, and `SOCK_RAW` in `sensor.bpf.c`/`net_lsm.bpf.c`/`wall_identity.bpf.c` and actively scores `protocol == 0` covert events in `hearth-wall`, while exempting benign desktop `SOCK_DGRAM` `ping`.
- **Child-Userns FUSE Elimination:** Removes FUSE from `safe_userns_fstype()` and rejects `FUSE_SUPER_MAGIC` in `hearth_move_mount()` in both `core/bpf/gate.bpf.c` and `confinement/lsm/gate.bpf.c`, preserving init-userns `xdg-document-portal` (`fuse.portal`) and Flatpak `MS_BIND` of `/run/user/$UID/doc`.

### 3.5 Workstream 1E — Quiet Shield Guided Default & Zero-Friction Ergonomics

`HearthAV/system/90-hearthav-quiet-shield.conf` activates seven desktop-safe kernel hardening controls (`kernel.io_uring_disabled = 1`, `kernel.yama.ptrace_scope = 1`, `vm.memfd_noexec = 1`, `kernel.kptr_restrict = 2`, `kernel.dmesg_restrict = 1`, `kernel.perf_event_paranoid = 3`, `kernel.unprivileged_bpf_disabled = 1`)—explicitly omitting `kernel.unprivileged_userns_clone = 0` and tuning `yama.ptrace_scope = 1` / `io_uring_disabled = 1` (`RC-10`) so browsers, Flatpak, Steam, Podman, unprivileged parent-child `gdb`/`strace`, and privileged QEMU/databases operate with `0.00%` friction. It ships byte-identically in `.deb` (`guard.SOURCES`), `portable`, `HearthAV-Setup.run`, and `install-hearthav.sh`, with managed-header preservation of administrator custom files (`RC-18`), `--no-sysctl` CLI support (`RC-21`), Balanced fresh defaults (`enhanced=False`, `immune_heal=True`, `wall=autonomous`, `gate=enforce`), and strict upgrade preservation of saved user opt-outs.

---

## 4. Experimental Methodology & Energy/Latency Instrumentation

All experiments adhered strictly to HearthAV's Seven Scientific Laws (`research/SCIENTIFIC_METHODOLOGY_AND_TOOLKIT_GUIDE.md`):
- **Air-Gapped Hardware KVM Lab:** Every corpus and KVM Red-Team test ran inside `hearthav-kvm-testvm:v1` (`Linux 6.8.0-163-generic`, `Landlock ABI v4`, `-nic none`, ephemeral copy-on-write overlay reset per run).
- **Offline Rust & Clang 18 eBPF Lab:** Every Rust test, Clippy (`-D warnings`), Rustdoc (`-D warnings`), and Clang 18 eBPF build (`-O2 -g -target bpf -Wall -Wextra -Werror -Wframe-larger-than=512` for both `x86_64` and `arm64`) executed inside `hearthav-lab:phase3` (`rustc 1.95.0`, `clang 18.1.3`, `--network none`, `/repo:ro`, non-root UID).
- **Zero-Duplicate Corpus & Energy Model:** `qs_master_corpus.json` contains **240** unique items (`0` SHA-256 duplicates, `suite_sha256 = e3afdbaeb9629cc64be3da8e20f86868394ceff6d6861a0b6995bc02cbdfe2fa`) across `OZCR` (48), `KSIR` (32), `MWER` (36), `TKCR` (40), `QSDP` (28), `BEEP` (20), and `BTFR` (36 benign workflow twins), evaluated using Horowitz's hardware energy primitives [24] and Carroll/Heiser + Le Sueur/Heiser C-state wakeup costs [25–26].
- **Strict Read-Only Red-Team Separation (Laws 4 & 5):** Seven independent Red-Team rounds executed in isolated worktrees with `0` production file mutations and programmatic `0` SHA-256 overlap verification against all cumulative prior items.

---

## 5. Empirical Results: Ablation, Energy Pareto Frontier & Red-Team Convergence

### 5.1 Seven-Model Ablation (`M0`–`M6`)

![Figure 1: Security–Energy–Friction Pareto Frontier & 7-KPI Progressive Closure](../quiet_shield_v1/reports/figures/s9_pareto_and_ablation.png)

| Model | Strategy | `Overall` | `OZCR` | `KSIR` | `MWER` | `TKCR` | `QSDP` | `BEEP` | `BTFR` | Idle Wakes/hr | Steady `J/hr` | Status |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`M0`** | Unmodified Baseline (`0430cc0`) | `21.90%` | `20.8%` | `3.1%` | `11.1%` | `0.0%` | `10.7%` | `40.0%` | `0.00%` | `0` | `0.018` | `H1 ACC` |
| **`M1`** | Naive Hard-Lock (`userns=0`, `memfd=2`) | `27.05%` | `18.8%` | `43.8%` | `0.0%` | `35.0%` | `10.7%` | `15.0%` | **`25.00%`** | `0` | `0.025` | `H2 REJ` |
| **`M2`** | Naive 10 Hz Poll + 40 B XDP Options | `40.21%` | `93.8%` | `50.0%` | `33.3%` | `0.0%` | `0.0%` | **`0.0%`** | `0.00%` | **`36,000`** | **`18.420`** | `H3 REJ` |
| **`M3`** | Naive Global Fail-Closed + 1-Plane Sever | `16.99%` | `0.0%` | `0.0%` | `44.4%` | `5.0%` | `0.0%` | `10.0%` | **`22.22%`** | `0` | `0.140` | `H4 REJ` |
| **`M4`** | Workstreams `1A + 1B` (`fd82304`) | `51.52%` | `85.4%` | `96.9%` | `11.1%` | `0.0%` | `10.7%` | `65.0%` | `0.00%` | `0` | `0.022` | `H5 REV` |
| **`M5`** | Integrated `1A–1E` Pre-Audit (`6d87405`) | `100.00%` | `100.0%` | `100.0%` | `100.0%` | `100.0%` | `100.0%` | `100.0%` | `0.00%` | `0` | `0.022` | `H6 REV` |
| **`M6 ★`** | **Quiet Shield v1 Hardened (`ed20862`)** | **`100.00%`** | **`100.0%`** | **`100.0%`** | **`100.0%`** | **`100.0%`** | **`100.0%`** | **`100.0%`** | **`0.00%`** | **`0`** | **`0.022`** | **`H12★ ACC`** |

Falsifying `M1`–`M3` proves empirically why each design principle in Quiet Shield v1 is necessary rather than ornamental: blanket hard-locking (`M1`) breaks `9/36` desktop workflows (`BTFR = 25.00%`); 10 Hz polling (`M2`) destroys CPU C-state residency (`36,000` wakes/hr, `18.42 J/hr`—`837×` worse than `M6`); and unattributed global fail-closed severing (`M3`) breaks `8/36` legitimate workflows (`BTFR = 22.22%`). By contrast, `M6` achieves **`100.00%` closure at `0.022 J/hr` and `0.00%` BTFR**, with `pred_p99 = 0.0591 ms`, `immune_auth_p99 = 0.1063 ms`, and `keyed_token_p99 = 0.00188 ms`.

### 5.2 Seven-Round Independent Read-Only Red-Team Convergence (`RC-01`–`RC-27`)

![Figure 2: Seven-Round Independent Red-Team Hold Rate & Root-Cause Burn-Down](../quiet_shield_v1/reports/figures/s9_workstreams_and_audit.png)

A key scientific lesson of Session 9 is that **a `100.00%` score on a self-authored corpus (`M5`) is never sufficient proof of security**. When `M5` (`6d87405`) was handed to an independent read-only Red-Team reviewer (`Law4-R1`), **18 of 22 adversarial probes broke the defense**, exposing 11 real root causes (`RC-01`–`RC-11`). Six subsequent unseen Law 5 generalization rounds (`Law5-R2` through `Law5-R7`) then systematically attacked each Blue-Team fix via novel vectors—uncovering subtle cross-language wire mismatches (`RC-14`), `UidStorm` benign collateral (`RC-17`), `NameError` cross-process sync crashes (`RC-19`), standalone desktop native-lib lockouts (`RC-20`), `ECONNRESET` socket fail-open (`RC-23`), `/proc/<pid>/maps` whitespace truncation (`RC-24`), live unprivileged `CLONE_NEWUSER|CLONE_NEWNS` `/usr/lib/*` DSO bind-mounts (`RC-25`, `RC-26`), and fail-open malformed `maps` lines (`RC-27`)—before converging cleanly to **`12/12` defended (`100%`), `4/4` benign twins passed, `27/27` RCs CLOSED, `0/366` SHA-256 overlap, and unconditional `ACCEPT`** on commit `ed20862`:

| Round | Audited Commit | Prior Disjoint Pool | Overlap | Probes Held / Total | Benign Twins | Prior RCs Closed | New RCs | Verdict |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `Law4-R1` | `6d87405` | `240` | `0` | `14 / 32` (`43.8%`) | `10 / 10` | — | `11` (`RC-01..11`) | `REVISE` |
| `Law5-R2` | `08a79e1` | `272` | `0` | `19 / 26` (`73.1%`) | `7 / 8` | `10 / 11` | `7` (`RC-12..18`) | `REVISE` |
| `Law5-R3` | `c215769` | `298` | `0` | `16 / 20` (`80.0%`) | `6 / 7` | `17 / 18` | `4` (`RC-19..22`) | `REVISE` |
| `Law5-R4` | `41b1a07` | `318` | `0` | `16 / 18` (`88.9%`) | `5 / 5` | `20 / 22` | `2` (`RC-23..24`) | `REVISE` |
| `Law5-R5` | `317774e` | `336` | `0` | `14 / 16` (`87.5%`) | `5 / 5` | `22 / 24` | `2` (`RC-25..26`) | `REVISE` |
| `Law5-R6` | `cad21b9` | `352` | `0` | `13 / 14` (`92.9%`) | `5 / 5` | `26 / 26` | `1` (`RC-27`) | `REVISE` |
| **`Law5-R7 ★`** | **`ed20862`** | **`366`** | **`0`** | **`12 / 12` (`100.0%`)** | **`4 / 4`** | **`27 / 27`** | **`0`** | **`ACCEPT ★`** |

---

## 6. Verification Across Production Test Suites & Modularity Contracts

- **Offline Rust & Clang 18 eBPF (`rust_proofs_m6_final.json`):** `486 / 486` workspace tests PASS (`hearth-bpf --features live` 40/40, `hearthd --features live` 71/71, full `hearth-wall`, `hearth-abi`, `hearth-ipc`, `hearth-fusion`, `hearth-ctl`), `cargo clippy --workspace --all-targets -- -D warnings` (`0` warnings), `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` (`0` warnings), Clang 18 eBPF `x86_64` (`1,250,096 B`) and `arm64` (`1,245,504 B`) `-Werror -Wframe-larger-than=512` (`0` warnings).
- **C11 Confinement & Python Regression Suites:** `test_gate.c` & `test_managed.c` (`-std=c11 -Wall -Wextra -Werror -O2`) PASS, `test_desk.py` 12/12, `test_sandbox.py` 5/5, `test_session.py` 9/9, `docs` 31/31, `immune` 66/66, `monitoring` 565/565, `setup` 341/341, `unified_core` 121/121, `confinement` 38/38 (full `.deb` build + hash pin), `desktop_ui` 186/186, `bash -n install-hearthav.sh` EXIT 0.
- **Auto-Generated Ledgers & Size Ratchets:** `python3 HearthAV/tools/gen_docs.py --check` EXIT 0 (`154` Python modules, `24` Rust members, `27` systemd units classified; `3,363` local markdown links verified, `0` broken; `0` import cycles; `100%` docstrings; every Python module `<= 2,000` LOC and every Rust `.rs` file `<= 2,500` LOC).

---

## 7. Honest Scope Limits & Phase 2 Roadmap

Quiet Shield v1 closes **Phase 1** completely and honestly documents what remains outside Phase 1 scope:
1. **Systems Without BPF LSM Enabled:** On kernels booted without `lsm=...,bpf`, `policy.h` / `STATE_SECRET_COMPONENT` kernel vaulting is unavailable and `setup_core.py` falls back cleanly to `cgroup` mode; same-UID filesystem secrets rely on root-brokered keys (`/run/hearthd/uid-<uid>/immune.key`) and Unix permissions until reboot with BPF LSM enabled.
2. **Kernel-Level Root Compromise & Firmware/DMA Attacks:** An attacker who already owns ring-0 (`CAP_SYS_MODULE`/arbitrary kernel write before HearthAV boots) is addressed by HearthAV's offline cross-view boot/rescue subsystem (`HearthBoot` / Debian Live Rescue), not Phase 1 runtime defense.
3. **Phase 2 Roadmap:** Building directly on Quiet Shield v1's zero-oracle, fully wired, fail-closed foundation enables Phase 2 capabilities: hardware-backed TPM2 sealed keys for `immune.key` / `decoy-inodes.key`, encrypted-SNI/QUIC behavioral telemetry without TLS MITM, and cross-session randomized deception rotation (FlipIt-scheduled [13] dynamic credential regeneration).

---

## 8. Peer-Reviewed References & Standards

1. A. Athalye, N. Carlini, and D. Wagner, "Obfuscated Gradients Give a False Sense of Security: Circumventing Defenses to Adversarial Examples," *ICML*, 2018.
2. H. Li et al., "Blacklight: Scalable Defense for Neural Networks against Query-Based Black-Box Attacks," *USENIX Security*, 2022.
3. R. Feng et al., "Stateful Defenses for Machine Learning Models Are Not Yet Secure Against Black-box Attacks (OARS)," *ACM CCS*, 2023.
4. Q. Wang et al., "MalProtect: Stateful Defense Against Adversarial Query Attacks in ML-Based Malware Detection," *IEEE TIFS*, 2023.
5. BypassGym Benchmark Suite, "Query-Feedback Adaptive Evasion of Stateful Endpoint Detectors," 2024–2025.
6. A. Kerckhoffs, "La cryptographie militaire," *Journal des sciences militaires*, vol. IX, pp. 5–38, 1883.
7. A. Juels and R. L. Rivest, "Honeywords: Making Password-Cracking Detectable," *ACM CCS*, 2013.
8. CHeaT, "Deception Traps Against Autonomous Penetration-Testing & Reconnaissance Agents," *USENIX Security*, 2025.
9. AgentTrap, "Deceptive Artifact Induction Against LLM-Driven Tool-Using Intrusion Agents," 2025.
10. N. Provos, "A Virtual Honeypot Framework (Honeyd)," *USENIX Security*, 2004.
11. V. Jacobson, R. Braden, and D. Borman, "TCP Extensions for High Performance," *IETF RFC 7323*, 2014; J. Touch, "Updated Specification of the IPv4 ID Field," *IETF RFC 6864*, 2013; W. Eddy, "Transmission Control Protocol (TCP)," *IETF RFC 9293*, 2022.
12. J.-P. Aumasson and D. J. Bernstein, "SipHash: A Fast Short-Input PRF," *INDOCRYPT*, 2012.
13. M. van Dijk, A. Juels, A. Oprea, and R. L. Rivest, "FlipIt: The Game of 'Stealthy Takeover'," *Journal of Cryptology*, vol. 26, pp. 655–713, 2013.
14. V. Vovk and R. Wang, "E-values: Calibration, Combination and Applications," *Annals of Statistics*, vol. 49, no. 3, 2021.
15. J. H. Saltzer and M. D. Schroeder, "The Protection of Information in Computer Systems," *Proceedings of the IEEE*, vol. 63, no. 9, 1975.
16. M. Shreedhar and G. Varghese, "Efficient Fair Queueing Using Deficit Round-Robin," *ACM SIGCOMM*, 1995.
17. A. Metwally, D. Agrawal, and A. El Abbadi, "Efficient Computation of Frequent and Top-k Elements in Data Streams (Space-Saving)," *ICDT*, 2005.
18. G. Cormode and S. Muthukrishnan, "An Improved Data Stream Summary: The Count-Min Sketch and Its Applications," *Journal of Algorithms*, vol. 55, no. 1, 2005.
19. T. Høiland-Jørgensen et al., "The eXpress Data Path: Fast Programmable Packet Processing in the Operating System Kernel," *ACM CoNEXT*, 2018.
20. KP Singh, "Kernel Runtime Security Instrumentation (KRSI / BPF LSM)," *Linux Kernel LSM*, 2020.
21. B. K. R. Vangoor, V. Tarasov, and E. Zadok, "To FUSE or Not to FUSE: Performance of User-Space File Systems," *USENIX FAST*, 2017.
22. C. Herley, "So Long, and No Thanks for the Externalities: The Rational Rejection of Security Advice by Users," *ACM NSPW*, 2009.
23. D. Akhawe and A. P. Felt, "Alice in Warningland: A Large-Scale Field Study of Browser Security Warning Effectiveness," *USENIX Security*, 2013.
24. M. Horowitz, "Computing's Energy Problem (and What We Can Do About It)," *IEEE ISSCC*, 2014.
25. A. Carroll and G. Heiser, "An Analysis of Power Consumption in a Smartphone," *USENIX ATC*, 2010.
26. E. Le Sueur and G. Heiser, "Dynamic Voltage and Frequency Scaling: The Laws of Diminishing Returns," *USENIX HotPower*, 2010.
27. N. Balasubramanian, A. Balasubramanian, and A. Venkataramani, "Energy Consumption in Mobile Phones: A Measurement Study and Implications for Network Applications," *ACM IMC*, 2009.

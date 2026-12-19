# HearthAV Intrusion Detection, Behavioral Fusion & ML Resilience Audit

**Division**: Intrusion Detection, Fusion & ML Resilience — HearthAV Next-Gen R&D Organization  
**Audit Scope**: Local Behavioral Correlation, Provenance Graph, Statistical/ML Scoring, & Network LSM Enforcement  
**Audited Source Artifacts**:
- `HearthAV/core/crates/hearth-fusion/src/lib.rs`
- `HearthAV/core/crates/hearth-fusion/src/graph.rs`
- `HearthAV/core/crates/hearth-fusion/src/rules.rs`
- `HearthAV/core/crates/hearth-fusion/src/scorer.rs`
- `HearthAV/adaptive.py`
- `HearthAV/core/bpf/net_lsm.bpf.c`
- *Supporting cross-layer interfaces verified*: `checkpoint.rs`, `declarative.rs`, `packages.rs`, `sensor.bpf.c`, `hearth_maps.h`, `hearth_abi.h`, `isolation.h`, `sensor/event.h`, `behavior.py`

---

## Executive Summary

HearthAV's local fusion and adaptive architecture exhibits strong foundational security engineering: `#![forbid(unsafe_code)]`, strict categorical privacy boundaries (no paths/IPs/PII in ML models), Ed25519-signed checkpoints, kernel-verified `SCRIPT_HOST` tainting against `prctl(PR_SET_NAME)` spoofing, and a 24-hour quarantine delay with atomic lineage revocation for Markov training.

However, against a **patient, low-tempo Tier 3/4 Advanced Persistent Threat (APT)** operating without cloud telemetry or SOC oversight, our deep line-by-line audit uncovered **five systemic classes of architectural blind spots**—including two high-severity mathematical/logic flaws (`adaptive.py` variance-driven threshold saturation exceeding the theoretical loss ceiling `1.0`, and `net_lsm.bpf.c` TCP Fast Open `outbound == 0` Strict/Lockdown policy bypass) and a critical x86-64 IA32 compatibility syscall telemetry gap (`regs->cs != 0x33`).

### Summary Matrix of Critical Gaps

| ID | Category | Exact Code Location | Root Cause | APT Impact | Severity |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **G1** | LRU Eviction & State Erasure | `graph.rs:13-17, 30-78, 331-379, 461-475`; `hearth_maps.h:33-35` | Unweighted single-pool recency LRU + `PROCESS_IDLE=300s` self-discard destroys tainted `Process`/`Lineage`/`Artifact` state | Complete wipe of credential exposure, document burst, tactic history, and download origin via benign churn or 5m dormancy | **Critical** |
| **G2** | Fixed-Window Pacing Cliffs | `graph.rs:18-25, 139-162, 233-262`; `lib.rs:26, 97-121`; `rules.rs:7-8` | Hard temporal cutoffs (`2s`, `10s`, `30s`, `120s`, `300s`, `600s`, `900s`) with zero long-horizon integration | Multi-day APT kill chains, slow ransomware (1 doc / 5.1s), and 260ms-jittered automated agents achieve 0% detection | **Critical** |
| **G3** | Lineage & IPC Laundering | `graph.rs:386-417`; `sensor.bpf.c:15, 60-71, 86, 257-261, 541, 626`; `net_lsm.bpf.c:59, 105, 174-179, 230-248`; `event.h:30-35, 49-58` | Strict `real_parent` + same-UID tree; `AF_UNIX`, loopback IPC, `UID<1000` file/net/cred, IA32 compat syscalls, dual-mapped RX, and TFO `SENDMSG` gaps | Session brokers (`systemd --user`, D-Bus, `cron`), loopback/IPC relays, and IA32/TFO primitives sever provenance or bypass Strict egress policy | **Critical** |
| **G4** | Markov & Checkpoint Drift Manipulation | `scorer.rs:50, 110-164, 278-288, 340-399, 453-483`; `checkpoint.rs:72-104, 184-185, 554-559` | Coordinate-ascent sub-tail poisoning (`p >= 0.01`), `prune_half()` catastrophic forgetting at `LIMIT=3072`, 256-sample calibrator cushion, sawtooth drift resetting `streak`, and `recent[64]` dilution | Gradual baseline normalization of APT profiles and erasure of benign user history without triggering drift alerts | **High** |
| **G5** | Autoencoder Threshold Blinding & Unprotected Process Online SGD | `adaptive.py:48-53, 78-86, 106-111, 212-238, 308-334`; `behavior.py:637-642` | `mean + sigma * sqrt(variance)` can exceed `1.0` (strict mathematical upper bound of MSE on sigmoid `[0,1]` vectors); instant SGD (`lr=0.18`); no process group-cap/corroboration; fixed 3-window file slicing; global 60s alert suppression | Mathematical 0% TPR blinding of autoencoder via benign variance inflation; 75%+ uninspected regions in >16 KiB files | **Critical** |

---

## 1. LRU Eviction & Capacity-Pressure Vulnerabilities (`graph.rs`, `hearth_maps.h`)

### 1.1 Unprioritized Global `PROCESS_LIMIT = 16384` Eviction
In `graph.rs:13, 30-78, 319-325`, `Graph` maintains all active processes across **all enrolled UIDs** inside a single unweighted recency `Lru<ProcessKey, Process>` capped at `PROCESS_LIMIT = 16384`:

- **No risk-aware eviction priority**: `Lru::insert_new` (`graph.rs:64-72`) unconditionally pops `self.queue.pop_first()` (the globally least-recently-active process), making no distinction between a transient benign `/usr/bin/true` process and a high-risk, credential-exposed, download-originated, or `memfd`-tainted process.
- **Destructive discard semantics**: Upon eviction (`graph.rs:473-475`), `Self::discard(old)` (`graph.rs:331-337`) sets `old.lineage.exclude()` (revoking ML training) and **drops the `Process` struct and its `Arc<Mutex<Lineage>>`**. If the APT process is the sole holder of its lineage `Arc`, the entire `Lineage` state (`origin`, `exposure`, `documents` burst deque, `slow_burn_ts`, `ai_cadence`, `last_rule`, `potential`, `previous`) is deallocated.
- **Cold-recreation state wipe**: When the dormant APT process later resumes (e.g., to exfiltrate previously read credentials or write persistence), `Graph::begin()` (`graph.rs:361-426`) misses in `self.processes` and constructs a fresh `Process` with `known_birth = false`, zeroed `Activity`, `ephemeral = false`, and a clean `Lineage`. While `lib.rs:359` safely withholds ML training when `!proc.known_birth`, **all stateful deterministic and multi-tactic correlation is lost**:
  - `l.exposed(now)` becomes `false` $\implies$ `Rule::CredentialEgress` (`rules.rs:358`) and `Rule::CredentialDns` (`rules.rs:357`) fail to fire.
  - `l.documents` resets to empty $\implies$ `Rule::DocumentBurst` (`graph.rs:233-262`) restarts from 0.
  - `l.last_rule` resets to zeros $\implies$ `fused()` (`lib.rs:97-121`) loses prior tactics and synergy multipliers.
  - `proc.activity.{download, runtime_risk, signals}` and `proc.ephemeral` reset $\implies$ `Rule::Persistence`, `Rule::Memory`, `Rule::Interference`, and `Rule::Kernel` lose required preconditions.
- **Insufficient kernel-map backstop**: Although kernel `proc_lineage_map` (`hearth_maps.h:35`) holds 65,536 entries, it is *also* an unprioritized `BPF_MAP_TYPE_LRU_HASH` and does **not** record credential exposure, document burst counts, `last_rule`, `potential`, `ai_cadence`, or `activity.signals`. Furthermore, kernel `inputs` (`hearth_maps.h:34`) is only 8,192 entries and `origins` (`hearth_maps.h:33`) is 16,384 entries.

### 1.2 Implicit Self-Eviction via `PROCESS_IDLE = 300s` (Zero-Churn State Wipe)
An adversary does not even need to spawn 16,384 processes to erase its own `Process` and `Lineage` state. Look at `graph.rs:363-379`:
```rust
if e.ts.saturating_sub(p.seen) <= PROCESS_IDLE || still_exposed {
    p.seen = p.seen.max(e.ts);
    return p;
}
dormant = p.lineage.lock()...potential;
Self::discard(p);
```
If an APT process remains quiescent for **301 seconds** (`> PROCESS_IDLE`, when not inside an active credential exposure window), its very next syscall causes `Graph::begin()` to **self-discard `p`**, preserving *only* `potential` while wiping `activity.{download, interpreter, input, runtime_risk, signals}`, `ephemeral`, `origin`, `documents`, `last_rule`, `ai_speed_ts`, `slow_burn_ts`, and `external` (EQL state). Worse, in `graph.rs:386-390`, if a *parent* process was idle for `> 300s` before calling `fork()`, the `.filter(|p| recent(e.ts, p.seen, PROCESS_IDLE))` predicate **completely skips parent lookup**, preventing the child from inheriting even `potential`, `origin`, or `unsafe_lineage`.

### 1.3 `ARTIFACT_LIMIT = 16384` & `EXIT_LIMIT = 1024` Eviction
- **Artifact provenance flushing (`graph.rs:16, 427-471`)**: Any process where `from_source == true` (including standard browsers, downloaders, or any process with `l.origin != 0`, per `rules.rs:283-287`) writing or renaming 16,384 benign temporary files evicts every previously tracked artifact from both userspace `Graph::artifacts` (`16,384`) and kernel `origins` (`16,384`). Critically, `persistent: true` artifacts (`Class::Persistence`, `graph.rs:467`) share the exact same unweighted LRU and are evicted identically to temp files. Once evicted, executing a staged payload yields `known = false` (`graph.rs:444`), erasing `DOWNLOAD` provenance, `ephemeral`, and inherited `potential`.
- **Exit table flushing (`graph.rs:15, 339-354`)**: `EXIT_LIMIT = 1024` allows rapid short-lived process exits to flush delayed UDP packet verdict attribution and cooldown state.

---

## 2. Slow-and-Low APT Pacing vs. Hard Sliding/Correlation Windows

Every core behavioral detector in `hearth-fusion` and `sensor.bpf.c` relies on short, hard-cutoff windows without long-horizon integration. A patient APT pacing operations by minutes or hours systematically achieves **0% rule firing** across every stage:

| Detection Mechanism | Source Reference | Hard Cutoff / Rate | Exact Slow-and-Low Bypass Threshold | Resulting Failure Mode |
| :--- | :--- | :--- | :--- | :--- |
| **Credential Egress (Standard)** | `graph.rs:22`; `rules.rs:343-358` | `CREDENTIAL_WINDOW = 30s` | Delay network egress `> 30s` after `Open(Credential)` (for non-extended native/origin actors) | `l.exposed(now) == false`; zero `CredentialEgress` / `CredentialDns` cards |
| **Credential Egress (Extended)** | `graph.rs:23`; `rules.rs:348-358` | `TAINTED_CREDENTIAL_WINDOW = 600s` | Read credentials into RAM, sleep `601s`, then connect/exfiltrate | Both `still_exposed` and `PROCESS_IDLE` expire simultaneously; process is discarded and exfil is unseen |
| **Multi-Tactic Kill-Chain Fusion** | `lib.rs:26, 97-121, 451-453` | `FUSION_WINDOW = 300s (5m)` | Space distinct MITRE tactics by `>= 301s` (e.g., Persistence `w=2.5` at $t=0$, Kernel `w=1.5` at $t=301\text{s}$, C2/Threat `w=2.4` at $t=602\text{s}$) | `tactics` never exceeds `1`; synergy multiplier (`1.35x`, `+0.7`) never activates; `score < MAJOR_THRESHOLD (7.0)`; zero `fusion.major` |
| **Fast Document Burst** | `graph.rs:19, 252-260` | `5` distinct docs in `2s` (`2.5/s`) | Modify `< 5` distinct docs per `2s` | `BurstKind::Fast` never fires |
| **Slow Document Burst (Ransomware)** | `graph.rs:20-21, 240-251` | `25` distinct docs in `120s` (`0.208/s`) | Encrypt **1 document every 5.1s** (`<= 11.7` docs/min $\approx$ **705 docs/hr**, **16,900 docs/day**), OR split work across 2+ lineages | `BurstKind::Slow` never fires; `slow_burn_ts` stays 0; entire user home encrypted with zero alerts |
| **Automated / AI Cadence** | `graph.rs:24-25, 139-162`; `lib.rs:312-321` | `AI_CADENCE_WINDOW = 2s`, `AI_STEP_MAX_DT = 250ms` | Insert `>= 260ms` sleep/jitter between sensitive phases (or span 3 phases across `> 2.01s`) | `rapid_steps == 0` forever; `Rule::AiSpeedChain` never fires; disables `ai_speed` escalation in `single_tactic_major` (`lib.rs:429-444`) |
| **Memory / Interference / Kernel** | `rules.rs:7, 302-335, 365` | `MEMORY_WINDOW = 10s` | Space `memfd` $\to$ `mprotect`, `ptrace` $\to$ `vm_writev`, `io_uring` $\to$ `userns`, or `runtime_risk` $\to$ `Persistence` by `11s` | `seen(kind)` returns `false`; preconditions fail |
| **Download Copy Laundering** | `rules.rs:8, 287`; `sensor.bpf.c:261, 368` | `COPY_WINDOW = 10s` | Read downloaded file, sleep `11s`, write copy to new inode | New inode is never added to kernel `origins` or userspace `artifacts`; download provenance laundered |
| **Artifact Provenance Expiry** | `graph.rs:18, 433`; `sensor.bpf.c:254` | `ORIGIN_WINDOW = 900s (15m)` | Drop payload, wait `15m 1s`, then execute | `lookup()` and kernel `origins` expire (unless `Class::Persistence`); `DOWNLOAD_ORIGIN` and `ephemeral` cleared |
| **Declarative EQL Sequences** | `declarative.rs:194` | `maxspan` capped at `300s` | Pace EQL sequence stages `> 300s` apart | Even custom administrator EQL rules cannot bridge `> 5m` |

**Structural Compounding Effect**: Because `neural` surprise in `fused()` (`lib.rs:116`) is hard-capped at `4.0` and `lib.rs:419, 449-453` prohibits statistical evidence alone from raising `fusion.major`, any APT that stays below single-tactic escalation gates and paces multi-tactic steps by `301s` cannot be escalated even if statistical surprise is maximal.

---

## 3. PID / Lineage Laundering & Cross-Boundary Telemetry Gaps (`graph.rs`, `sensor.bpf.c`, `net_lsm.bpf.c`)

Both kernel `lineage()` (`sensor.bpf.c:59-83`) and userspace `Graph::begin()` (`graph.rs:386-417`) construct provenance strictly along the **`real_parent` fork tree within a single UID** (`p->uid == e->uid`). Any cross-process handoff, brokered execution, or uninstrumented kernel boundary severs lineage completely:

### 3.1 Session-Broker Execution Laundering (`systemd-run`, D-Bus, `cron`, `at`, User Services)
- **Invisible `AF_UNIX` outside Agent Zones**: In `net_lsm.bpf.c:230, 239-247` and `isolation.h:42-49`, `unix_zone(s)` returns `0` for all normal user-session processes (`zone == 0`). Meanwhile, `sensor.bpf.c:541` (`if (family != 2 && family != 10) return 0;`) ignores `AF_UNIX` entirely. Consequently, any tainted process communicating over `/run/user/$UID/bus` (D-Bus) or `/run/user/$UID/systemd/private` leaves **zero IPC telemetry**.
- **Clean-parent reparenting**: When Stage 1 requests transient execution via `systemd-run --user` / D-Bus activation / user service units, `systemd --user` forks Stage 2. Stage 2's `real_parent` is `systemd --user` (a long-lived, untainted, typically idle `> 300s` PID), giving Stage 2 a **brand-new untainted `Lineage`** (`origin=0`, `exposure=None`, `taint_flags=0`, `potential=0`).
- **Scheduled tasks (`cron`/`at`/timers)**: Even if creating a crontab triggers a single `Rule::Persistence` card (weight `2.5`, *not* in `single_tactic_major`), when `crond`/`atd` later spawns Stage 2 (especially after `ORIGIN_WINDOW = 15m` or across a root-to-user `setuid` boundary), lineage continuity is completely broken.

### 3.2 IPC, Loopback, Shared-Memory & File-Staging Handoff
- **Loopback TCP/UDP Blind Spot (`sensor/event.h:49-58`, `net_lsm.bpf.c:60, 105`)**: `socket_class()` returns `OTHER (0)` for **all** `127.0.0.0/8` and `::1` connections on any port other than `53`, and `service_verdict` returns `NORMAL` for non-external IPs. Thus, a credential-exposed Stage 1 process can transmit stolen secrets over `127.0.0.1:<port>` (or a local proxy/relay) to an untainted Stage 2 process with **zero telemetry emitted to `hearth-fusion`**; Stage 2 then exfiltrates externally with `l.exposed(now) == false`.
- **Shared tmpfs / `/dev/shm` / Regular File Credential Laundering**:
  - In `sensor.bpf.c:257`, `inputs` is **only** updated when `read && e->category == DOWNLOAD`—**never** when `e->category == CREDENTIAL`.
  - When Stage 1 reads a credential and writes it to `/tmp/blob` or `/dev/shm/blob` (`Class::Other`), `sensor.bpf.c:437` exits early (`if (e.category == OTHER) return 0;`)—emitting no `WRITE` event and recording no `origins` hint unless Stage 1 matches `origin_writer()`.
  - Even if an artifact *is* tracked in `Graph::artifacts`, `Graph::lookup()` (`graph.rs:437-441`) inherits `item.potential` **only on `Kind::Exec`**, never on `Kind::Open`, and `rules.rs:272-273` propagates `a.download` on `Open` only for interpreters (`a.interpreter != 0`), not native binaries.
- **`SCM_RIGHTS` Descriptor Passing, Pipes, FIFOs & SysV/POSIX SHM**: None of these IPC channels are hooked in `sensor.bpf.c` or `net_lsm.bpf.c` outside agent zones. Passing an open `memfd`, credential FD, or connected socket FD from a tainted process to an untainted process cleanly separates taint from egress/execution.

### 3.3 Critical Kernel Sensor & Network LSM Blind Spots
1. **x86-64 IA32 Compatibility Mode Syscall Bypass (`sensor.bpf.c:601-634`)**:
   - Line 626 executes `if (regs->cs != 0x33) return 0;`. On standard x86-64 desktop Linux distributions with `CONFIG_IA32_EMULATION=y`, 32-bit x86 processes (or compat-mode syscall transitions where `CS == 0x23`) **completely bypass the entire `tp_btf/sys_enter` hook**—rendering `memfd_create`, `execveat`, `ptrace`, `process_vm_writev`, `io_uring_setup`, `init_module`/`finit_module`, `unshare(CLONE_NEWUSER)`, `mmap`, `mprotect`, and `pkey_mprotect` 100% invisible!
2. **TCP Fast Open (`MSG_FASTOPEN`) Strict/Lockdown Egress Bypass (`net_lsm.bpf.c:59, 174-179`)**:
   - In `check_socket()` (`net_lsm.bpf.c:174-179`):
     ```c
     int outbound = kind == CONNECT ||
                    (sk->sk_protocol != 6 && sk->sk_protocol != 17) ||
                    (name && len && s->type == 2 && !sk->__sk_common.skc_num);
     ...
     int reason = blocked ? ISOLATION : verdict(&k,host,outbound && !renewal ? sk->sk_protocol : 0);
     ```
   - When an unconnected TCP (`s->type == 1`, `sk_protocol == 6`) socket connects via `sendto`/`sendmsg` with `MSG_FASTOPEN` and a destination `msg_name`, the kernel invokes `lsm/socket_sendmsg` (*not* `lsm/socket_connect`). Because `kind == SENDMSG`, `sk_protocol == 6`, and `s->type == 1`, **`outbound` evaluates to `0`**, causing `verdict()` to pass `protocol = 0` to `service_verdict()`, which immediately returns `NORMAL` at line 59 (`if (!protocol) return NORMAL;`). This bypasses **Strict and Lockdown outbound firewall rules** (while still checking blocklists/zones).
3. **File-Backed / Dual-Mapped `PROT_READ | PROT_EXEC` Blind Spot (`sensor/event.h:30-35`)**:
   - `memory_kind()` emits events only for `PROT_WRITE|PROT_EXEC` (`RWX`), `mprotect(..., PROT_EXEC)`, or `mmap(..., PROT_EXEC | MAP_ANONYMOUS)` (`ANON_EXEC`). Mapping a `memfd` or `/dev/shm` file once as `MAP_SHARED | PROT_READ | PROT_WRITE` (to write shellcode) and a second time as `MAP_SHARED | PROT_READ | PROT_EXEC` (no `PROT_WRITE`, no `MAP_ANONYMOUS`) returns `NUM_KINDS` and emits **zero memory-execution telemetry**.
4. **Privileged UID (`< 1000`) Telemetry Blindness (`sensor.bpf.c:15, 21-25, 86, 395-405`)**:
   - `monitored()` excludes all `uid < 1000 || uid >= 60000`. `privileged_audit()` admits only `memfd`/volatile `EXEC` and 5 raw syscalls—emitting **no** `FORK`, **no** `OPEN(Credential)`, **no** `WRITE(Persistence/Document)`, **no** `CONNECT`/`SENDMSG`, and **no** `lineage()`/`enrich()`. Post-escalation root implants or compromised system services operate largely outside `hearth-fusion`'s behavioral graph.
5. **Non-TCP/UDP Telemetry Suppression (`net_lsm.bpf.c:105, 111`)**:
   - Outside Strict/Lockdown (`reason == 0`), `network_event()` drops all non-STREAM/non-DGRAM (`SOCK_RAW`, ICMP, SCTP) events (`type != 1 && type != 2`), and `check_socket()` ignores non-INET families (`AF_PACKET`, `AF_NETLINK`, `AF_VSOCK`, `AF_XDP`). Furthermore, when `reason != 0` on non-TCP/UDP sockets, line 111 mislabels `e.protocol` as `17` (UDP).

---

## 4. Baseline Poisoning & Drift Manipulation (`scorer.rs`, `checkpoint.rs`, `adaptive.py`)

### 4.1 `HierarchicalMarkovScorer`, `Calibrator` & `checkpoint.rs` Weaknesses

Despite the 24-hour quarantine delay (`DELAY = 86400s`, `scorer.rs:401`) and `p_value >= 0.01` re-evaluation gate (`scorer.rs:453`), a patient APT can systematically compromise the Markov baseline through five distinct mechanisms:

1. **Factorized Coordinate-Ascent (Sub-Tail "Boiling-Frog") Poisoning (`scorer.rs:67-95, 110-140, 453`)**:
   - `HierarchicalMarkovScorer::predict()` sums 5 independent factor surprisals (`target`, `transition`, `activity_time`, `network`, `cadence`), where Tables 5 (`activity_time`), 6 (`network`), and 7 (`cadence`) are **conditionally independent of `target_class` and `transition`**.
   - With `Calibrator.windows[regime]` capped at `256` entries (`scorer.rs:375`) of weight 1, `p_value < 0.01` requires `1 + count(s >= raw) <= 2` (i.e., `raw_surprise` must exceed the 99.2nd percentile).
   - An APT can therefore shift **one marginal factor at a time** while holding the other 4 factors at maximally common benign values, keeping total `raw_surprise` comfortably below the 99th percentile (`p >= 0.01`) and triggering no deterministic rules (`unsafe_lineage == false`). After 24h each single-factor shift commits cleanly. Once `idle_regime=1 / night`, `net_class=8`, and automated `log_dt_bucket` have each been individually normalized across separate days, their **unseen joint combination** receives low surprisal across all 5 factors!
2. **Calibrator Window "Noise Cushion" & Secondary-Regime Monopolization (`scorer.rs:56-64, 340-399`)**:
   - Because each regime's calibration window holds only **256 samples** (FIFO, ~4.27 hours at 1 sample/min), injecting just **3 clean observations** near the 95th–98th percentile raises the empirical `p < 0.01` boundary to that level. Repeating incrementally shifts the entire 256-sample window upward.
   - Secondary regimes (`regime 3` = idle, `regime 2` = gaming, `regime 4` = pkg mgr, `regime 1` = `source`) leave the global fallback after only `MIN_REGIME_SAMPLES = 64` clean observations (`scorer.rs:342`). On quiet regimes (e.g., idle nighttime `regime 3`), an APT can monopolize 100% of the 256-sample window within days, drastically desensitizing anomaly detection during off-hours.
3. **`prune_half()` Catastrophic Baseline Forgetting (`scorer.rs:144-164, 278-288`)**:
   - All 8 tables share a tight global budget of `LIMIT = 3072` HashMap entries (`scorer.rs:50`). Because each unique `FactorizedEvent` inserts up to 16 entries (8 `(ctx, outcome)` + 8 `(ctx, TOTAL)`), cycling ~250–400 benign synthetic `(actor_role, parent_role, hour_bucket, log_dt_bucket, previous)` combinations repeatedly hits `LIMIT` and invokes `prune_half()`.
   - Each `prune_half()` call halves **every** count across the entire model (`count / 2`) and deletes zeroed entries. After $k$ prunings, legitimate baseline counts of magnitude $C$ decay to $\lfloor C / 2^k \rfloor$—erasing months of user behavioral history in days!
   - Furthermore, in `checkpoint.rs:184-185`, once `current_committed >= LIMIT / (TABLES * 2) = 192` (~3.2 hours of normal operation), `may_have_pruned` becomes `true` permanently, disabling count-monotonicity validation against frozen anchors.
4. **Three Independent Bypasses of `checkpoint.rs` Frozen-Anchor Drift Detection (`checkpoint.rs:72-104, 554-559`)**:
   - **Sawtooth / Sub-Threshold Pacing**: `Anchor::evaluate()` increments `streak` only when `difference >= 0.5 && difference >= self.previous + 0.1`, resetting `streak = 0` on any day this fails, and warns *only* at `streak == 3`. Pacing drift at `+0.08 nats/day` (or pausing every 3rd day) keeps `streak <= 2` indefinitely while anchors unconditionally rollover and **overwrite themselves with the poisoned model** at 7d, 30d, and 90d (`checkpoint.rs:556-558`).
   - **`recent[64]` Window Dilution**: `drift_against_frozen()` (`scorer.rs:317-321`) does *not* compare full probability tables; it evaluates only the **last 64 committed non-package-change events** (`learner.recent`, ~64 minutes of activity). Running normal traffic during the final hour before checkpoint persistence yields `difference ≈ 0.0`, completely hiding severe drift in other behavioral slices.
   - **Package-Grace Exclusion**: Observations committed during `packages.in_grace()` (1 hour post-package update) enter `learner.model` (`scorer.rs:455`) while being excluded from `learner.recent` (`scorer.rs:457`).
5. **1/Min Sampling Starvation & Telemetry-Loss Learning DoS (`scorer.rs:466-483`, `lib.rs:180-190`)**:
   - Because `Learner::observe()` admits at most 1 sample/minute across the entire UID, an attacker pacing benign events at 60s intervals can monopolize training slots.
   - Conversely, inducing a single `rb_telemetry` ringbuf drop once every `< 24h` emits `Kind::Loss` $\implies$ `learner.lost()` $\implies$ `self.pending.clear()`, permanently preventing any clean observation from maturing!

### 4.2 `adaptive.py` Autoencoder Mathematical & Architectural Vulnerabilities

1. **CRITICAL: Threshold Saturation Beyond the Theoretical Loss Ceiling (`threshold > 1.0` $\implies$ 0% TPR) (`adaptive.py:48-49, 53, 115, 212-216`)**:
   - Every input feature satisfies $x_i \in [0, 1]$ (`_check_vector`, line 115), and every decoder output uses a logistic sigmoid $y_i = \sigma(\cdot) \in (0, 1)$ (`activate`, line 166).
   - Therefore, for **any possible vector** $x \in [0, 1]^{12}$:
     $$\text{loss}(x) = \frac{1}{12} \sum_{i=1}^{12} (x_i - y_i)^2 < 1.0$$
   - Yet `Model::observe()` computes:
     $$\text{threshold} = \max\left(\text{floor},\ \mu + \sigma \sqrt{v}\right)$$
     with `MAX_MEAN = 0.25`, `MAX_VARIANCE = 0.15` ($\sqrt{v_{\max}} \approx 0.3873$), and $\sigma \in \{3.0, 4.0, 5.0\}$.
   - At maximum permitted statistics, `threshold` reaches **`1.412` (sensitive)**, **`1.799` (balanced)**, and **`2.186` (cautious)**! Even at moderate statistics ($\mu = 0.10, v = 0.051$ in `balanced` mode), $\text{threshold} = 0.10 + 4\sqrt{0.051} = 1.003 > 1.0$. Once inflated past `1.0`, **the autoencoder is mathematically incapable of ever raising an alert on any non-corroborated file or any process vector**!
2. **Instant Online SGD (`lr = 0.18`) & Unprotected `"process"` Model (`adaptive.py:222-238, 311-324`)**:
   - Unlike `scorer.rs`, `adaptive.py` has **zero quarantine delay**: clean non-outlier observations immediately update `mean`, `variance`, and weights at up to **64 samples/minute** (3,840/hr).
   - The `FILE_GROUP_LIMIT = 16`, feature-combination exclusion, and `corroborated` floor override (`adaptive.py:313-323`) apply **exclusively when `kind == "file"`**. The **`"process"` autoencoder has zero group caps, zero `corroborated` floor protection, and admits up to 64 identical process vectors/minute** (with unconstrained `executable_maps`, `read_delta`, `write_delta`, `sockets`, `threads` whenever `behavior.py:641-642` marks `safe = True`).
3. **Cold-Start Unfiltered Training (`adaptive.py:50, 217-222`)**:
   - While `self.samples < WARM (128)`, `outlier` is hardcoded `False` (`self.samples >= WARM and loss > threshold`), allowing arbitrary high-loss non-corroborated vectors to seed weights and inflate `mean`/`variance` during initialization or post-reset.
4. **Fixed 3-Window File Sampling & Corroboration Gaps (`adaptive.py:78-86, 106-111`)**:
   - For files `> 16 KiB`, `file_features()` reads only `data[:8192]`, `data[mid:mid+4096]`, and `data[-4096:]`. Over 75% of any 64 KiB+ binary/script is completely unexamined for both entropy and keyword indicators (`REMOTE`, `EXEC`, `SECRETS`, `PERSIST`, `DECODE`, `OUTBOUND`).
   - Non-executable shared libraries (`.so`, `executable=0, script=0`) always evaluate `_corroborated_file(x) == False`.
5. **Global Alert Suppression & Same-UID Key Co-location (`adaptive.py:145-162, 333`)**:
   - `now - self.last_alert.get(kind, -1000) >= 60` enforces a **global 60-second cooldown across all files or all processes** after a single decoy outlier alert.
   - `baseline-v1.key` is readable/owned by the same user UID (`st_uid == os.getuid()`), lacking privilege separation from same-UID user processes unless externally constrained by kernel file policy.

---

## 5. Novel Local Intrusion & Unknown-Threat Detection Architectures (Zero Cloud)

To defend Linux desktops and servers against patient Tier 3/4 APTs **entirely locally (no cloud telemetry, no SOC, strict privacy)**, we propose five synergistic architectural upgrades:

### 5.1 Risk-Tiered Provenance Graph & Compact Dormant Taint Sketch (`graph.rs`, `hearth_maps.h`)
- **Partitioned Userspace Cache**: Split `PROCESS_LIMIT` (16,384) and `ARTIFACT_LIMIT` (16,384) into:
  1. *Clean Ephemeral LRU* (12,288 slots, per-UID fair quota cap so one UID cannot starve others).
  2. *Risk-Pinned Priority Pool* (4,096 slots, **minimum-risk-score eviction** rather than recency) holding all processes/artifacts with `origin != 0`, `exposure.is_some()`, `potential > 0`, `taint_flags != 0`, `last_rule != 0`, or `persistent == true`.
- **Dormant Provenance Sketch (4 MiB RAM)**: When a risk-bearing process is idle `> 300s` or demoted under extreme pressure, never discard its security state. Demote a compact 64-byte summary `(uid, pid, start) -> {lineage_id, taint_flags, tactic_bitmap, cred_exposed_ts, decayed_potential, doc_cusum_state}` into a 65,536-entry Dormant Table (TTL 24h–7d) consulted transparently on `Graph::begin()`.
- **Split Kernel Maps**: Partition `proc_lineage_map` into an ephemeral LRU map and a dedicated `tainted_lineage_map` (`flags != 0 || zone != 0`) so benign fork storms cannot evict tainted kernel entries.

### 5.2 Multi-Timescale Kill-Chain Integrator, Sticky Credential Taint & Slow-Ransomware CUSUM
- **3-Timescale Exponential Kill-Chain Bank**: Replace the binary 300s `FUSION_WINDOW` with continuous exponential kernels per lineage and per `(uid, actor_inode)`:
  $$W_{\text{sym}}(t) = \max_{k \in \{\text{5m}, \text{2h}, \text{24h}\}} \alpha_k \sum_{r \in \text{RULES}} w_r \exp\!\left(-\frac{t - t_r}{\tau_k}\right)$$
  with tactic synergy retained across the 2h and 24h horizons (discounted by $\alpha_k \in \{1.0, 0.85, 0.70\}$).
- **Sticky Process-Lifetime Credential Taint**: Retain a sticky `cred_exposed` bit for the **entire lifetime of any process** that reads `Class::Credential` (paired with slow exponential decay $\tau = 12\text{h}$), rather than expiring at 30s/600s.
- **Multi-Horizon Distinct-Inode CUSUM (Page-Hinkley) for Slow Ransomware**: Track distinct modified `Class::Document` inodes per lineage **and** per `(uid, actor_inode)` **and** UID-wide via an incremental Page-Hinkley cumulative sum statistic $S_t = \max(0, S_{t-1} + (r_t - \mu_0 - \delta))$ over 10m, 1h, and 24h bins. Even 1 doc / 5.5s accumulates rapidly above typical human editing rates (1–5 distinct docs/hr).
- **Spectral / Coefficient-of-Variation (CV) Cadence Detector**: Replace `AI_STEP_MAX_DT = 250ms` with online Welford variance of log-inter-arrival times (`log_dt`) and a lightweight **periodogram / autocorrelation beacon score** across 10s–1h scales, detecting both jittered automated agents (300ms–5s) and slow C2 beaconing (e.g., 300s $\pm$ 10% jitter).

### 5.3 Cross-Boundary Causal Information-Flow Graph (CIFG) & Arch-Independent Kernel Hooks
- **Causal IPC & Session-Broker Bridging**:
  - Instrument `lsm/unix_stream_connect`, `lsm/unix_may_send`, `SCM_RIGHTS` FD transfers, named pipes/FIFOs, `/dev/shm` shared mappings, and **loopback TCP/UDP 4-tuple pairs** in eBPF (emitting compact causal edge frames *only* when at least one endpoint is tainted/credential-exposed, keeping steady-state overhead negligible).
  - Model known session brokers (`systemd --user`, `dbus-daemon`, `crond`, `atd`) as **temporal causal relays**: if tainted $P_1$ communicates with a broker socket or writes a user unit/cron entry and the broker spawns $P_2$ within $\Delta t$, attach a causal edge $P_1 \xrightarrow{\text{broker}} P_2$ propagating attenuated `taint_flags`, `cred_exposed`, and `potential`.
  - Propagate `CREDENTIAL` read taint into kernel `inputs` (alongside `DOWNLOAD`) so staged credential copies in `/tmp` or `/dev/shm` carry provenance across processes.
- **Kernel Sensor Hardening**:
  - Replace `tp_btf/sys_enter` (`regs->cs != 0x33`) with **architecture-independent LSM/fentry hooks** (`security_ptrace_access_check`, `process_vm_rw_core`, `io_uring_setup`, `shmem_file_setup`, `security_mmap_file`, `security_file_mprotect`, `security_kernel_module_request`), eliminating IA32 compat and dual-mapped `PROT_READ|PROT_EXEC` blind spots.
  - Fix `net_lsm.bpf.c:174-179` so `SENDMSG` with `name && len` on `SOCK_STREAM` (TCP Fast Open) sets `outbound = 1`.
  - Forward `sk_verdict_storage.bytes_out` (already computed at `net_lsm.bpf.c:214`!) into telemetry frames for local exfiltration-volume scoring.
  - Extend `privileged_audit()` to track credential opens, persistence writes, and external egress for root/service UIDs via an inode-pinned allowlist.

### 5.4 Poisoning-Resistant Conformal Martingales, Immutable Genesis Anchors & EWC Autoencoders
- **Immutable Genesis Anchor + Full-Table Jensen-Shannon Divergence (JSD)**:
  - Retain an **immutable Genesis checkpoint** (frozen once after initial clean warm-up, never auto-overwritten on 7d/30d/90d rollovers) alongside sliding anchors.
  - Replace `recent[64]` point-sample drift with exact **full-table Jensen-Shannon Divergence** $\text{JSD}(P_{\text{current}} \parallel P_{\text{genesis}})$ summed across all 8 Markov tables. Trigger immediate learning freeze and review alert whenever cumulative JSD exceeds threshold $\theta_{\text{JSD}}$—eliminating sawtooth streak resets and `recent` dilution.
- **Heavy-Hitter Space-Saving Eviction & Joint Interaction Table**:
  - Replace `prune_half()` with per-table quotas (expanded `LIMIT = 16384`) and minimum-frequency Space-Saving tail eviction, preserving high-mass benign baselines intact.
  - Add a **9th joint factor table** `(actor_role, target_class, net_class, idle_regime)` to defeat single-feature coordinate-ascent poisoning.
- **Power Conformal Test Martingale (Sub-Tail Anomaly Accumulation)**:
  - Instead of discarding all events with $p_i \ge 0.01$, feed conformal p-values per lineage into a **Vovk Power Betting Martingale** ($\epsilon = 0.7$):
    $$M_t = M_{t-1} \cdot \epsilon\, p_t^{\epsilon - 1}, \quad M_0 = 1$$
  - By Ville's Inequality, under exchangeability (benign traffic), $\mathbb{P}(\sup_t M_t \ge 1/\alpha) \le \alpha$. Yet a stealthy APT emitting 15 consecutive sub-tail events at $p_i = 0.05$ (none crossing `p < 0.01`) yields $\log_{10} M_{15} \approx 15 \log_{10}(0.7 \cdot 0.05^{-0.3}) \approx +3.5$ ($M_{15} > 3000$), cleanly flagging boiling-frog campaigns!
- **`adaptive.py` Hardening**:
  - **Eliminate threshold blinding**: Replace `mean + sigma * sqrt(variance)` with **Winsorized Median + MAD** over a 512-sample reservoir, hard-capped strictly at `threshold <= min(0.45, upper_cap)`.
  - **Add 24h quarantine + L2/EWC weight anchor regularization** ($\mathcal{L} = \|x-\hat{x}\|^2 + \lambda\|\theta - \theta_{\text{genesis}}\|^2$) and apply `GROUP_LIMIT`, feature gating, and `corroborated` floor uniformly to **both `"file"` and `"process"`** models.
  - **Stratified section sampling** (ELF `.text`/`.rodata`/`.data`/overlay + seeded random offsets) instead of fixed 3-window slices; replace global 60s alert cooldown with per-identity cooldown.

### 5.5 Local Weisfeiler-Lehman Provenance Motif Surprisal & Egress Asymmetry (Unknown-Threat Detection)
Even a zero-day APT using novel LOLBins and custom tooling that triggers **zero** deterministic `rules.rs` predicates must still construct a causal execution/dataflow subgraph. Locally—without paths, IPs, or cloud threat intelligence—`hearth-fusion` can compute **incremental 2-hop Weisfeiler-Lehman (WL-2) categorical subtree hashes** over the live Causal Information-Flow Graph:
- Each node carries only privacy-safe categorical labels (`actor_role`, `exec_origin`, `file_class`, `ipc_type`, `net_class`, `egress_size_bucket` derived from `sk_verdict_storage.bytes_out`).
- On each causal edge addition, update the 2-hop WL hash of the affected component in $O(\text{deg})$ time and score motif rarity against a local Count-Min / Heavy-Hitter baseline of benign host motifs, feeding motif p-values into the **Conformal Martingale**.
- Novel multi-hop zero-day patterns (e.g., `browser -> shm_write -> dbus_broker -> native_child -> cred_open -> loopback_relay -> high_ratio_egress`) immediately produce unseen WL-2 structural hashes + high `bytes_out` asymmetry, enabling local zero-day intrusion detection with zero signature dependency.

---

## 6. Falsifiable R&D Hypotheses (`H11..H15`)

### H11 — Risk-Tiered Provenance Graph & Dormant Taint Sketch vs. LRU Eviction
- **Hypothesis**: Replacing the single-pool unweighted `Lru` caches (`PROCESS_LIMIT=16384`, `ARTIFACT_LIMIT=16384`) and `PROCESS_IDLE=300s` discard path in `graph.rs` with a risk-tiered partitioned graph (12,288 clean ephemeral slots with per-UID fair quotas + 4,096 risk-pinned minimum-risk-eviction slots + a 65,536-entry 64-byte Dormant Provenance Sketch with 24h TTL) will preserve **$\ge 99.5\%$** of tainted/credential-exposed lineage and persistent-artifact detection state under $10\times$ capacity churn ($163,840$ benign noise spawns/writes) and 1-hour dormancy, while adding **$\le 5.0\text{ MiB}$** peak RAM and **$\le 10\%$** p99 `Pipeline::feed` latency overhead.
- **Test Method**: Deterministic replay benchmark feeding `Pipeline::feed_with_context` with 200 synthetic benign-structure APT kill-chain traces interleaved with $163,840$ benign process fork/exit storms, $163,840$ benign temp-file writes, and 301s–3600s idle gaps; compare baseline `graph.rs` vs. partitioned+dormant prototype on lineage survival rate, rule TPR, RSS memory, and p99 latency.
- **Target Metric**: Tainted-state survival $\ge 99.5\%$ (vs. $0\%$ baseline under $10\times$ churn); memory delta $\le 5.0\text{ MiB}$; p99 latency delta $\le 10\%$.

### H12 — Multi-Timescale Leaky-Bucket Fusion, Sticky Credential Taint & Account CUSUM vs. Slow-and-Low Pacing
- **Hypothesis**: Replacing hard cliff windows (`30s`/`600s` credential, `5m` fusion, `120s` slow-document, `2s`/`250ms` AI cadence) with a 3-timescale exponential kill-chain integrator ($\tau \in \{5\text{m}, 2\text{h}, 24\text{h}\}$), sticky process-lifetime credential taint, multi-horizon distinct-inode Page-Hinkley CUSUM, and IAT CV/spectral cadence scoring will raise detection TPR on slow-paced synthetic APT traces (301s–3600s inter-tactic spacing, 1 doc / 5.5s slow encryption, 300ms–5s jittered automated chains) from **$0\%$ to $\ge 92\%$** while maintaining a benign Linux desktop replay corpus FPR of **$\le 0.5\%$**.
- **Test Method**: Replay a synthetic Red-Team slow-and-low suite (300 traces spanning credential delay 31s–7200s, multi-tactic spacing 301s–14400s, slow encryption 1 doc/5.1s–15s, and jittered automation 260ms–5s) alongside 30 simulated days of benign Linux desktop/developer activity traces; measure per-scenario TPR, time-to-detect, and benign FPR.
- **Target Metric**: Slow-and-low suite TPR $\ge 92\%$ (slow ransomware TPR $\ge 95\%$ within 40 encrypted files); benign corpus FPR $\le 0.5\%$.

### H13 — Causal IPC/Broker-Bridge Provenance & Arch-Independent Kernel Hooks vs. Lineage Laundering
- **Hypothesis**: Implementing a local Causal Information-Flow Graph (CIFG) bridging `AF_UNIX`/D-Bus session brokers (`systemd --user`, `dbus-daemon`, `crond`), loopback TCP/UDP pairs, shared `/dev/shm`/tmpfs inodes, and `SCM_RIGHTS` transfers—combined with migrating `sensor.bpf.c` `sys_enter` checks to architecture-independent LSM/fentry hooks and fixing `net_lsm.bpf.c` TCP Fast Open `outbound` evaluation—will recover **$\ge 95\%$** of cross-boundary lineage-laundered kill chains and eliminate **$100\%$** of IA32-compat syscall and Strict-mode TCP Fast Open bypasses, with **$\le 150\text{ ns}$** median kernel hook overhead.
- **Test Method**: Controlled local verification harness running benign synthetic multi-stage broker/IPC handoff chains (D-Bus/`systemd-run --user`, loopback TCP relay, `/dev/shm` handoff, `SCM_RIGHTS` FD pass), benign 32-bit IA32 compat test binaries calling `memfd_create`/`mprotect`, and benign Strict-mode TCP Fast Open probes; measure lineage recovery TPR, policy enforcement rate, and `bpf_prog_test_run` / `perf` median hook latency.
- **Target Metric**: Cross-boundary lineage recovery $\ge 95\%$; IA32 & TFO bypass rate $0\%$; median eBPF hook overhead $\le 150\text{ ns}$.

### H14 — Genesis-Anchor JSD, Conformal Martingale & EWC-MAD Autoencoder vs. Baseline Poisoning & Drift
- **Hypothesis**: Hardening `scorer.rs`/`checkpoint.rs` with an immutable Genesis anchor, full-table JSD drift guard, Space-Saving eviction (replacing `prune_half()`), a 9th joint interaction table, and a Power Conformal Test Martingale ($\epsilon = 0.7$)—plus hardening `adaptive.py` with Winsorized MAD capped strictly $< 0.45$, 24h quarantine, EWC weight anchor regularization, process group caps, and stratified section sampling—will detect **$\ge 95\%$** of synthetic poisoning campaigns (coordinate-ascent sub-tail, sawtooth drift, `prune_half` forgetting, and autoencoder variance inflation) within 7 simulated days and bound post-poisoning TPR degradation to **$\le 5\%$** (eliminating the current $100\%$ autoencoder threshold blinding).
- **Test Method**: Multi-week accelerated simulation (30–90 simulated days) injecting 4 benign synthetic adversarial poisoning schedules against both `Pipeline` (Markov + Checkpoint) and `adaptive.Baseline` (File + Process models), followed by held-out synthetic anomaly probe evaluation; measure poisoning detection rate, time-to-freeze, and post-attack probe TPR vs. unhardened baseline.
- **Target Metric**: Poisoning detection TPR $\ge 95\%$ within $\le 7$ simulated days; post-poisoning anomaly TPR loss $\le 5\%$; autoencoder threshold strictly $< 0.45$ across all adversarial variance schedules; benign drift FPR $\le 1.0\%$/month.

### H15 — Local Weisfeiler-Lehman Provenance Motif Surprisal & Egress Asymmetry for Zero-Day Unknown Threats
- **Hypothesis**: An incremental, zero-cloud 2-hop Weisfeiler-Lehman (WL-2) categorical provenance motif scorer combined with `sk_verdict_storage.bytes_out` egress-asymmetry ratios integrated into a Conformal Martingale will achieve **$\ge 80\%$ TPR** on synthetic zero-day APT kill chains crafted to trigger **zero** deterministic `rules.rs` predicates, while sustaining a weekly benign FPR of **$\le 1.0\%$** and p99 per-event CPU latency of **$\le 50\,\mu\text{s}$**.
- **Test Method**: Construct a 100-trace benign synthetic "Zero-Rule-Hit" APT evaluation corpus (novel LOLBin/IPC/data-staging/exfil topologies that produce 0 hits in `rules.rs`) and evaluate alongside 30 days of multi-role benign Linux workstation traces (developer, browser, media, CI build); measure zero-day TPR, weekly benign FPR, memory footprint, and p99 scoring latency.
- **Target Metric**: Zero-rule-hit unknown-threat TPR $\ge 80\%$; benign weekly FPR $\le 1.0\%$; p99 CPU latency $\le 50\,\mu\text{s}$/event; zero cloud/PII dependencies.

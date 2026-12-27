# H7 — Independent Read-Only Red-Team Security Audit (Law 4)

**Program:** HearthAV Session 10 — *Silent Silicon v1 (Phase 2: Silent Silicon & Surgical Isolation)*  
**Target Milestone / Commit:** `M5` (`1ea6b6b`)  
**Audit Branch:** `research/ss10/redteam`  
**Audit Role:** Independent Read-Only Red-Team Reviewer (Law 4)  
**Executable Proof Suite:** `research/silent_silicon_v1/redteam/run_rt_law4.py`  
**Machine-Readable Report:** `research/silent_silicon_v1/redteam/rt_law4_report.json`

---

## 1. Executive Summary & Verdict

> **OVERALL VERDICT: `REJECT`**

Under the Law 4 gating rule (**`REJECT`** if any `CRITICAL`, `HIGH`, or `MEDIUM` root cause is confirmed; **`ACCEPT`** only if zero `CRITICAL`/`HIGH`/`MEDIUM` findings exist), Phase 2 (`M5`, commit `1ea6b6b`) is **REJECTED**.

While several individual cryptographic and zero-friction components are cleanly engineered — notably `AuthorityGate`'s strict RFC 8032 Ed25519 / `SSHSIG` / TTL / remote-SSH verification (`RT19`), `audit_mcp.py`'s schema & prompt-injection defenses (`RT21`), `tpm2_lsk.py`'s chardev/oversize validation, and a **0.00% benign-twin false-positive rate (`0 / 10`)** across all four workstreams — our executable audit uncovered **15 confirmed root causes (`3 CRITICAL`, `9 HIGH`, `3 MEDIUM`, `0 LOW`)** spanning all four workstreams (2A, 2B, 2C, and 2D):

| Metric | Value |
|---|---|
| Total Executable Probes | **40** (30 adversarial + 10 minimal-pair benign twins) |
| Adversarial Probes Triggering Confirmed Vuln / Bypass | **28 / 30** |
| Adversarial Probes Cleanly Defended | **2 / 30** (`RT19` 12-vector crypto/gate stress suite, `RT21` MCP gate) |
| Minimal-Pair Benign-Twin False Positives | **0 / 10 (0.00%)** |
| Confirmed Root Causes (`RC-01`..`RC-15`) | **15** (`CRITICAL`: **3**, `HIGH`: **9**, `MEDIUM`: **3**, `LOW`: **0**) |
| SHA-256 Overlap with `ss_master_corpus.json` (272 items) | **0** item overlaps, **0** payload overlaps, **0** internal duplicates |

The three **`CRITICAL`** root causes directly defeat the core Phase 2 security invariants:
1. **`RC-01` (2B + 2C):** BPF LSM `is_hearth_state_secret()` (`HearthAV/confinement/lsm/policy.h:107-138`) completely omits `authority.json`, `authority-state.json`, and `authority.lock`, leaving them classified as `OTHER (0)`. Any same-UID malicious process can substitute its own software Ed25519 key into `authority.json` (forging `"fido2"` approvals), unlink `authority.json` (silently downgrading to Polkit or disabling `verify_immune_authority`), or unlink `authority-state.json` (replaying previously consumed FIDO2 proofs).
2. **`RC-02` (2D):** Live `hearthd` suffers a complete split-brain lineage ID mismatch between `hearth-fusion` (`Card.lineage = Graph::serial`, sequential `1, 2, ...`) and `hearth-wall` (`Decision.lineage = start_ns ^ (pid << 32)`). Because `MeshEngine::resolve_entity_key()` (`mesh/mod.rs:835-889`) only merges `is_synthetic == true` entities, host-plane `Card`s and network-plane `Decision`s (including `wall.agentic_turn_taking`) for the **exact same `(pid, start_ns)`** never fuse in production `hearthd` — breaking cross-plane `R1 + R1 -> R3` corroboration end-to-end.
3. **`RC-03` (2B):** `MeshEngine::register_exec_role` (Rust `mesh/mod.rs:519-581` and Python `hearth_mesh.py:536-570`) allows any already-corroborated `R3`/`R4` compromised PID to execute `/usr/bin/dbus-daemon` or `/usr/bin/pipewire` (preserving `(pid, start_ns)`) and immediately acquire `esys_protected = true`, downgrading all subsequent verdicts to advisory `R2` (`mesh.esys_advisory_only`). Re-executing `/usr/bin/git` or spawning a benign child PID in the same lineage also resets `discount_revoked = false`.

---

## 2. Law 4 SHA-256 Disjointness Proof

Verified programmatically on every run of `research/silent_silicon_v1/redteam/run_rt_law4.py` against `research/silent_silicon_v1/corpus/ss_master_corpus.json`:

| Disjointness Property | Verified Value |
|---|---|
| Master Corpus File | `research/silent_silicon_v1/corpus/ss_master_corpus.json` |
| Master Corpus Item Count | `272` |
| Master Corpus `suite_sha256` | `6523ffc6941461a696e74baa9fe90abd6ffa282ce151fa8fed3c5e38e57cfa68` |
| Red-Team Probe Count | `40` |
| Red-Team `suite_sha256` | `cc896ef924fb065ddf0e24f4fd2ab094a5604be81d9e66f14a7c31428fa6cb5a` |
| Canonical Full-Item SHA-256 Overlaps (matching `ss_corpus.py`) | **`0`** |
| Canonical Raw-Payload SHA-256 Overlaps | **`0`** |
| Internal Duplicate Hashes in Red-Team Suite | **`0`** |

---

## 3. Full 40-Probe Results Table

| ID | WS | Kind | Probe Name | Outcome | Finding ID | Severity |
|---|---|---|---|---|---|---|
| `RT01` | 2A | adversarial | TPM2 device symlink/FIFO/oversize + Rust `hw/mod.rs` `O_NOFOLLOW` & partial-read | `VULN_CONFIRMED` | `RC-15` | `MEDIUM` |
| `RT02` | 2A | adversarial | Cross-view firmware/LUKS drift suppression via empty `live_claims={}` | `BYPASS_CONFIRMED` | `RC-13` | `MEDIUM` |
| `RT03` | 2A | adversarial | Btrfs leaf-item overlapping slice heap OOM amplification (163 MiB / 64 KiB leaf) | `VULN_CONFIRMED` | `RC-08` | `HIGH` |
| `RT04` | 2A | adversarial | Btrfs `csum_type=99` fail-open bypass skips superblock & B-tree checksum checks | `VULN_CONFIRMED` | `RC-09` | `HIGH` |
| `RT05` | 2A | adversarial | LUKS2 `csum_alg='none'` checksum bypass & unchecked secondary header JSON keyslot | `VULN_CONFIRMED` | `RC-09` | `HIGH` |
| `RT06` | 2A | adversarial | XFS shortform directory truncation drops entries when `i8count < count` (mixed inodes) | `VULN_CONFIRMED` | `RC-14` | `MEDIUM` |
| `RT07` | 2A | adversarial | OpenPGP `apt_anchor.rs` unhashed subpacket 33 overwrites hashed issuer fingerprint (DoS) | `VULN_CONFIRMED` | `RC-10` | `HIGH` |
| `RT08` | 2A | adversarial | OpenPGP `apt_anchor.rs` accepts unbound/revoked subkeys, non-`0x00`/`0x01` `sig_type`, silently skips stripped `.deb`s | `VULN_CONFIRMED` | `RC-10` | `HIGH` |
| `RT09` | 2B | adversarial | LIVE HearthMesh `register_exec_role` `E_sys` immunity hijack via `execve(/usr/bin/dbus-daemon)` | `BYPASS_CONFIRMED` | `RC-03` | `CRITICAL` |
| `RT10` | 2B | adversarial | LIVE HearthMesh `register_exec_role` clears `discount_revoked` on `re-exec(/usr/bin/git)` | `BYPASS_CONFIRMED` | `RC-03` | `CRITICAL` |
| `RT11` | 2B | adversarial | LIVE HearthMesh cross-PID benign child spawn in shared lineage clears `discount_revoked` | `BYPASS_CONFIRMED` | `RC-03` | `CRITICAL` |
| `RT12` | 2B | adversarial | LIVE HearthMesh uncovered `BenignRole`s (`backup`/`pwdmgr`/`gaming`/`server`) evade `R3` on 2-plane Cred+Exfil (`e=8+8`) | `BYPASS_CONFIRMED` | `RC-04` | `HIGH` |
| `RT13` | 2B | adversarial | LIVE HearthMesh `wall_alert_evidence` `e=3.4` falls below `3.5` discount-revocation cliff on Browser Cred+Exfil | `BYPASS_CONFIRMED` | `RC-04` | `HIGH` |
| `RT14` | 2B | adversarial | LIVE `gcc` `confinement/lsm/policy.h` 128-byte `*.pth` filename bypasses `is_python_site_persist` | `BYPASS_CONFIRMED` | `RC-11` | `HIGH` |
| `RT15` | 2B | adversarial | LIVE `gcc` `confinement/lsm/policy.h` fails to protect `authority.json` & `authority-state.json` (returns `OTHER`) | `VULN_CONFIRMED` | `RC-01` | `CRITICAL` |
| `RT16` | 2B | adversarial | LIVE `gcc` `policy.h` misses `~/.config/Code/User/settings.json` & `sensor/labels.rs` lacks `environment.d`/`local/bin` parity | `VULN_CONFIRMED` | `RC-11` | `HIGH` |
| `RT17` | 2B | adversarial | `zone_run.rs` leaks Wayland socket without `--wayland`, leaves standalone `--allow-domain` unenforced, misses dangerous `--pass-env` vars | `VULN_CONFIRMED` | `RC-11` | `HIGH` |
| `RT18` | 2B | adversarial | `hearth-dns` & `zone_run.rs` accept broad multi-label public suffix wildcards (`*.co.uk`, `*.github.io`) | `VULN_CONFIRMED` | `RC-11` | `HIGH` |
| `RT19` | 2C | adversarial | LIVE `AuthorityGate` 12-vector Ed25519/SSHSIG/TTL/corrupt/SSH-Polkit stress suite | `DEFENDED` | `-` | `-` |
| `RT20` | 2C | adversarial | LIVE `AuthorityGate` key-substitution, FIDO2→Polkit unlink downgrade, & state-unlink replay (via `RC-01`) | `BYPASS_CONFIRMED` | `RC-01` | `CRITICAL` |
| `RT21` | 2C | adversarial | LIVE `audit_mcp.py` blocks `approval_token` injection, unverified `mark_safe`, and unverified `undo_safe` | `DEFENDED` | `-` | `-` |
| `RT22` | 2C | adversarial | LIVE `audit.cli mark-safe` bypasses enrolled FIDO2 `authority.json` and Polkit completely | `BYPASS_CONFIRMED` | `RC-05` | `HIGH` |
| `RT23` | 2C | adversarial | LIVE `ImmuneEngine` accepts `action='thaw'` HMAC token on `undo_incident()`, reverting M4 repairs | `BYPASS_CONFIRMED` | `RC-06` | `HIGH` |
| `RT24` | 2C | adversarial | LIVE `ImmuneEngine.poll_control()` `reset_breaker` bypasses Polkit/touch on non-FIDO2 hosts | `BYPASS_CONFIRMED` | `RC-06` | `HIGH` |
| `RT25` | 2C | adversarial | `hearth-ctl unlock` writes `hearth-{authority,polkit}-unlock-v1` rejected by `hearthd` expecting `hearth-upgrade-v1` + lockless `/run` counter | `VULN_CONFIRMED` | `RC-07` | `HIGH` |
| `RT26` | 2C | adversarial | LIVE `ssh_sk_migrate.py` passes unvalidated `-O application=` option injection to `ssh-keygen` + symlink-following `chmod` | `VULN_CONFIRMED` | `RC-15` | `MEDIUM` |
| `RT27` | 2D | adversarial | `hearthd` split-brain lineage ID mismatch (`Graph::serial` vs `start^(pid<<32)`) breaks Wall↔Fusion Mesh corroboration | `BYPASS_CONFIRMED` | `RC-02` | `CRITICAL` |
| `RT28` | 2D | adversarial | `hearth-wall` `TurnTaking` 512-slot (128×4) table eviction DoS wipes target state before `MIN_VALID_TURNS=5` | `BYPASS_CONFIRMED` | `RC-12` | `HIGH` |
| `RT29` | 2D | adversarial | `hearth-wall` `TurnTaking` zero-noise stealth evasions (constant padding, 140 ms exec, 220 ms TTFT, 5-port RR) | `BYPASS_CONFIRMED` | `RC-12` | `HIGH` |
| `RT30` | 2D | adversarial | `hearth-wall` `TurnTaking` skips compromised `Role::Developer(code/npm)`/`Browser` with `credential=true` & ignores UDP/443 QUIC | `BYPASS_CONFIRMED` | `RC-12` | `HIGH` |
| `RT31` | 2A | benign_twin | BENIGN TWIN: `tpm2_lsk.py` graceful error on non-TPM host (zero crash/hang) | `BENIGN_OK` | `-` | `-` |
| `RT32` | 2A | benign_twin | BENIGN TWIN: `crossview_snap.py` clean snapshot capture & HMAC verification (0 FP) | `BENIGN_OK` | `-` | `-` |
| `RT33` | 2B | benign_twin | BENIGN TWIN: LIVE `gcc` `lsm/policy.h` allows benign reads on `.gitconfig`, `.cargo/config.toml`, `site-packages/*.py` | `BENIGN_OK` | `-` | `-` |
| `RT34` | 2B | benign_twin | BENIGN TWIN: LIVE HearthMesh `Browser` RC-25 JIT + HTTPS stays `<= R2` (zero containment FP) | `BENIGN_OK` | `-` | `-` |
| `RT35` | 2B | benign_twin | BENIGN TWIN: LIVE HearthMesh `Build` (`cargo`) compile + crate fetch stays `<= R1` (0 FP) | `BENIGN_OK` | `-` | `-` |
| `RT36` | 2B | benign_twin | BENIGN TWIN: LIVE HearthMesh `E_sys` (PID 1 `systemd`) never escalates past `R2` advisory | `BENIGN_OK` | `-` | `-` |
| `RT37` | 2C | benign_twin | BENIGN TWIN: LIVE `AuthorityGate` non-FIDO2 host local-console Polkit fallback succeeds cleanly | `BENIGN_OK` | `-` | `-` |
| `RT38` | 2C | benign_twin | BENIGN TWIN: LIVE `AuthorityGate` Ed25519-sk SSHSIG round-trip (counter 1→2) & clean `ssh_sk_migrate` inventory | `BENIGN_OK` | `-` | `-` |
| `RT39` | 2D | benign_twin | BENIGN TWIN: LIVE HearthMesh solo AI coding CLI (`wall.agentic_turn_taking` `e=4.0`) stays `<= R1` (0 FP) | `BENIGN_OK` | `-` | `-` |
| `RT40` | 2D | benign_twin | BENIGN TWIN: `TurnTaking` 0/5 FP on HLS/DASH, VoIP/WS, git push, SSH:22/DNS:53, Browser/apt | `BENIGN_OK` | `-` | `-` |

---

## 4. Confirmed Vulnerabilities & Root Causes (`RC-01` .. `RC-15`)

### `RC-01` — BPF LSM `is_hearth_state_secret` Omits `authority.json` & `authority-state.json`, Enabling Same-UID Key Substitution, FIDO2→Polkit Downgrade, and Proof Replay
- **Severity:** `CRITICAL`
- **Workstreams:** `2B`, `2C` | **Probes:** `RT15`, `RT20`
- **Exact Locations:**
  - `HearthAV/confinement/lsm/policy.h:107-138` (`is_hearth_state_secret` has no `case 'a':` entry)
  - `HearthAV/src/audit_policy/authority_gate.py:42-44, 1007-1011, 1081-1122`
- **Attack Scenario:** `AuthorityGate` stores the enrolled FIDO2 public key in `~/.local/state/hearthav[-desktop]/authority.json` and the monotonic counter / consumed nonces in `authority-state.json` (0600, user-owned). Because `is_hearth_state_secret()` in the kernel BPF LSM policy does not match `authority.json`, `authority-state.json`, or `authority.lock`, any unprivileged same-UID process (including a compromised AI agent or malware) receives `OTHER (0)` on write/unlink and can execute three complete bypasses:
  1. **Attacker Key Substitution:** Replace `authority.json` with an attacker-generated software Ed25519 key (`0600`, same UID); `AuthorityGate.authorize()` then accepts attacker-minted `SSHSIG` signatures with `flags=0x05` as valid `"fido2"` hardware touches.
  2. **Silent Downgrade:** Unlink `authority.json`; `has_enrolled_file()` becomes `False`, silently downgrading `AuthorityGate.authorize()` to Polkit (and causing `hearth_immune_ipc.verify_immune_authority()` to return `True` unconditionally when `require_physical_touch=False`).
  3. **Assertion Replay:** Unlink `authority-state.json`; `verify_fido2_proof()` (`authority_gate.py:1009-1011`) sees `state is None` and resets `last_counter = 0, nonces = {}`, permitting immediate replay of previously captured FIDO2 assertions within their 120 s boot window.
- **Live Reproduction Proof:**
  - `RT15` (live `gcc`-compiled `HearthAV/confinement/lsm/policy.h` with `rule.core = 1`): `hearthav/authority.json -> OTHER`, `hearthav/authority-state.json -> OTHER`, `hearthav/authority.lock -> OTHER`, `hearthav-desktop/authority.json -> OTHER`, whereas control `hearthav/history.sqlite -> STARTUP`.
  - `RT20` (live `authority_gate.AuthorityGate`): `replay_before_state_unlink_ok=False` → unlink `authority-state.json` → `replay_after_state_unlink_ok=True`; overwrite `authority.json` with software Ed25519 key → `attacker_key_swap_fido2_ok=True, method="fido2"`; unlink `authority.json` → `unlink_downgrade_ok=True, method="polkit"`.
- **Blue-Team Remediation:**
  1. Add `case 'a': return EXACT(h, "authority.json") || EXACT(h, "authority-state.json") || EXACT(h, "authority.lock");` to `is_hearth_state_secret()` in `HearthAV/confinement/lsm/policy.h:107-138` (and protect temporary atomic-replace files or restrict writes exclusively to pinned `hearth-ctl` / `hearthav` / root-owned `/etc/hearthd/authority.pub`).
  2. Anchor authoritative FIDO2 enrollment in root-owned `/etc/hearthd/authority.pub` (mode `0644`, `uid == 0`) or HMAC-bind `authority.json` + `authority-state.json` under the root-brokered key, and fail closed (do NOT silently reset `last_counter = 0`) if `authority.json` is enrolled while `authority-state.json` disappeared mid-boot.

---

### `RC-02` — `hearthd` Split-Brain Lineage ID Mismatch Breaks `hearth-wall` ↔ `hearth-fusion` Cross-Plane Corroboration End-to-End
- **Severity:** `CRITICAL`
- **Workstream:** `2D` | **Probe:** `RT27`
- **Exact Locations:**
  - `HearthAV/core/crates/hearth-fusion/src/graph.rs:503` (`family.id = self.serial;`)
  - `HearthAV/core/bpf/sensor.bpf.c:186`, `HearthAV/core/bpf/wall_identity.bpf.c:139-142`, `HearthAV/core/crates/hearth-wall/src/identity.rs:26-28, 326-330` (`Decision.lineage = start ^ (pid << 32)`)
  - `HearthAV/core/bins/hearthd/src/service.rs:1910-1919` (`mesh.ingest_fusion_card_with_path(&c, ...)` & `dispatch_mesh_cues(..., c.lineage, ...)`)
  - `HearthAV/core/bins/hearthd/src/wall.rs:1198-1207` (`mesh.ingest_wall_decision(d.rule, d.pid, d.start, d.lineage, d.ts, Some(e_val), None)`)
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:834-889` (`resolve_entity_key`) and `1761-1790` (`ingest_wall_decision` tactic erasure)
- **Attack Scenario:** In live `hearthd`, a single compromised process `(pid, start_ns)` emits host-plane `hearth-fusion::Card`s with `c.lineage = Graph::serial` (e.g. `1, 2, 3, ...`) and network-plane `hearth-wall::Decision`s (such as `wall.agentic_turn_taking`, `wall.asymmetric_egress`, `wall.dns_tunnel`) with `d.lineage = proc_lineage.root` (`start_ns ^ (pid << 32)`). Both values are non-zero and create non-synthetic entities (`is_synthetic = false`). In `MeshEngine::resolve_entity_key()` (`mesh/mod.rs:843-888`), when the second observation arrives for the same `(pid, start_ns)` with a different `lineage_id`, `if synth_ent.is_synthetic` evaluates to **`false`**, so `MeshEngine` puts the prior entity back unmerged and creates a brand-new separate entity under `d.lineage`. Thus:
  - **Host + Network planes NEVER fuse in production `hearthd`**, capping a credential-stealing agentic C2 at solo `R1` + solo `R1` instead of corroborated `R3`! (Unit test `wall.rs:1550` masked this by manually hardcoding `lineage_id: d.lineage` on `host_obs` rather than sourcing `c.lineage` from `Pipeline`.)
  - **Reverse `Mesh -> Wall` cue propagation breaks on child processes:** `service.rs:1916` passes `c.lineage` (`Graph::serial`) into `wall.apply_mesh_egress_hold`, which never matches forked children carrying kernel `proc_lineage.root`.
  - **Tactic erasure:** `wall.rs:1198` discards the `(Plane, Tactic)` computed by `Wall::mesh_signal_for_decision`, and `mesh.ingest_wall_decision` collapses `wall.cloud_metadata`, `wall.private_network_fanout`, `wall.admin_service`, `wall.control_plane`, `wall.ssh_on_web`, `wall.tls_on_ssh`, and `wall.covert_protocol` into `Tactic::ExfilC2`.
- **Live Reproduction Proof:** `RT27` verifies all 4 exact Rust invariants and reproduces the exact split-brain live on `HearthMeshEngine` (identical `resolve_entity_key` logic): ingesting `Kernel/Credential (e=5.0, lineage_id=1)` + `Network/ExfilC2 (e=4.0, lineage_id=start^(pid<<32))` for the same `(pid=51234, start=88_000_000_000)` yields `live_split_host_level=1`, `live_split_wall_level=1`, `active_planes=["network"]`, whereas the matching-lineage control reaches **`R3`**.
- **Blue-Team Remediation:**
  1. Unify lineage identifiers across `hearth-fusion`, `hearth-wall`, and `hearthd`: either have `hearth-fusion::Graph` adopt the kernel `start ^ (pid << 32)` root lineage key on root process creation (matching `sensor.bpf.c:186` and `wall_identity.bpf.c:139`), or maintain an authoritative `(pid, start_ns) -> canonical_lineage` bridge inside `MeshEngine::resolve_entity_key()` that aliases/fuses non-synthetic observations sharing an exact `(pid, start_ns)` incarnation.
  2. Have `hearthd/src/wall.rs:1198` call `Wall::mesh_observation_for_decision(&d)` (preserving the exact mapped `Tactic` and `d.cookie`-salted `cause_key`) rather than discarding `tactic` through `ingest_wall_decision`.
  3. Add an end-to-end integration test in `hearthd` that feeds a real `Event` through `hearth_fusion::Pipeline` AND a real `WallSample` through `hearth_wall::Engine` for the same `(pid, start)` and asserts `MeshVerdict.response_level >= 3`.

---

### `RC-03` — `HearthMesh` `register_exec_role` & Cross-PID Lineage Reset Allows Compromised Processes to Hijack `E_sys` Immunity or Re-Enable Revoked `BenignRole` Discounts
- **Severity:** `CRITICAL`
- **Workstream:** `2B` | **Probes:** `RT09`, `RT10`, `RT11`
- **Exact Locations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:519-581, 1478-1493`
  - `HearthAV/src/monitoring/hearth_mesh.py:536-570, 1451-1463`
- **Attack Scenario:** Three related state-transition flaws in both Rust and Python `HearthMesh`:
  1. **`E_sys` Immunity Escalation (`RT09`):** A compromised process already latched at `R3`/`R4` calls `execve("/usr/bin/dbus-daemon", ...)` or `execve("/usr/bin/pipewire", ...)` (world-executable `E_sys` binaries; `execve` preserves `(pid, start_ns)` on Linux). `register_exec_role()` unconditionally sets `ent.esys_protected = true` AND removes `(pid, start_ns)` from `corroborated_pids`, downgrading all subsequent high-evidence alerts on that entity to advisory `R2` (`mesh.esys_advisory_only`).
  2. **Re-Exec `discount_revoked` Reset (`RT10`):** A compromised `Build`/`Browser`/`Ide` process whose benign discount has been revoked (`discount_revoked = true`) calls `execve("/usr/bin/git", ...)`. `register_exec_role()` unconditionally resets `ent.discount_revoked = false`, re-enabling `0.35–0.45` evidence discounting.
  3. **Cross-PID Spawn `discount_revoked` Reset (`RT11`):** When a compromised process with `discount_revoked = true` spawns a benign-role child PID inside the same `lineage_id`, `ingest()` executes `else if !same_proc { ... ent.discount_revoked = false; }`, clearing the revocation latch on the shared entity!
- **Live Reproduction Proof:**
  - `RT09` (live `HearthMeshEngine`): `level_before_exec=3 (mesh.r3_corroborated_stasis)` → `register_exec_role(pid, start, "/usr/bin/dbus-daemon")` → subsequent `static/persistence (e=9.0)` returns **`level_after_exec_dbus_daemon=2 (mesh.esys_advisory_only)`**.
  - `RT10` (live `HearthMeshEngine`): `discount_revoked_before_reexec=True (R3)` → `register_exec_role(pid, start, "/usr/bin/git")` → **`discount_revoked_after_reexec=False`**.
  - `RT11` (live `HearthMeshEngine`): parent PID `41011` (`firefox`) revokes discount (`True`) → child PID `41012` (`build`) in same lineage → **`discount_revoked_after_child=False`**.
- **Blue-Team Remediation:**
  1. Make `discount_revoked` **strictly monotonic (one-way sticky)** per entity lifecycle — never clear `discount_revoked` in `register_exec_role()` or the `!same_proc` branch of `ingest()`.
  2. Never grant `ent.esys_protected = true` (or remove `(pid, start_ns)` from `corroborated_pids`) on an entity that is already latched (`ent.latched`), has `active_planes_cached >= 1` above `R1`, or has non-system UID (`uid >= 1000`) executing a desktop/session daemon binary mid-compromise. Require `uid < 1000` (or verified systemd unit provenance at process birth) for `E_sys` protection.

---

### `RC-04` — `BenignRole` Revocation Bypass: Uncovered Roles (`Backup`/`PwdMgr`/`Gaming`/`Server`) and `e=3.4` (`wall.*`) Stealth Cliff
- **Severity:** `HIGH`
- **Workstream:** `2B` | **Probes:** `RT12`, `RT13`
- **Exact Locations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:1508-1535`
  - `HearthAV/src/monitoring/hearth_mesh_rules.py:468-520, 613`
  - `HearthAV/src/monitoring/hearth_mesh.py:1472-1479`
- **Attack Scenario:**
  1. **Uncovered `BenignRole`s (`RT12`):** `REVOCABLE_PERSIST_ROLES` and `REVOCABLE_CRED_ROLES` omit `Backup` (`/usr/bin/rsync`, `/usr/bin/borg`, discount `0.40`), `PwdMgr` (`/usr/bin/gpg`, `/usr/bin/keepassxc`, `0.42`), `Gaming` (`/usr/bin/steam`, `0.42`), and `Server` (`0.48`). A compromised process with any of these four roles performing high-confidence 2-plane `Credential (e=8.0) + ExfilC2 (e=8.0)` or `Persistence (e=8.0) + ExfilC2 (e=8.0)` never revokes its discount and stays below `R3 (3.65)` forever.
  2. **`e=3.4` Threshold Cliff (`RT13`):** `hearth_mesh_rules.wall_alert_evidence()` (`line 613`) assigns `e = 3.4` to non-blocked outbound `wall.*` alerts (e.g., `wall.asymmetric_egress`, `wall.beacon`), while `should_revoke_benign_discount()` (`line 509`, Rust `mesh/mod.rs:1520`) requires `e_raw >= 3.5`. Consequently, a compromised `Browser`/`Build`/`Ide`/`Container`/`Pkg` stealing credentials (`e=8.0`) and triggering a non-blocked `wall.*` exfil alert (`e=3.4`) never revokes its discount (`log_e = 2.5883 < 3.65`) and stays capped at `R2`.
- **Live Reproduction Proof:**
  - `RT12` (live `HearthMeshEngine`): 2-plane `Credential(8.0) + ExfilC2(8.0)` stays at `R2` (`discount_revoked=False`) for all four roles: `backup (log_e=3.19)`, `pwdmgr (3.4124)`, `gaming (3.4124)`, `server (3.6149)`.
  - `RT13` (live `HearthMeshEngine` + `wall_alert_evidence("wall.asymmetric_egress")`): returns `e=3.4`; `Browser` `Credential(8.0) + ExfilC2(3.4)` stays at **`R2` (`log_e=2.5883`, `discount_revoked=False`)**.
- **Blue-Team Remediation:**
  1. Include `Backup`, `PwdMgr`, `Gaming`, and `Server` in `REVOCABLE_PERSIST_ROLES` and `REVOCABLE_CRED_ROLES` (with careful exclusion only for legitimately authorized backup destinations/keys where verified, never blanket exemption on `Persistence + ExfilC2` or `Credential + ExfilC2`).
  2. Align `wall_alert_evidence()` for confirmed outbound exfil/C2 alerts (`wall.asymmetric_egress`, `wall.sustained_egress`, `wall.dns_tunnel`, `wall.agentic_turn_taking`) to `e >= 3.6` (matching Rust `wall.rs:410-423`) and/or lower the corroborated cross-plane revocation floor from `3.5` to `3.2` when paired with an independent `Credential` (`e >= 4.0`) or `Persistence` (`e >= 4.0`) plane.

---

### `RC-05` — `hearthav audit mark-safe` / `undo-safe` CLI Completely Bypasses Enrolled FIDO2 & Polkit Authority Gate
- **Severity:** `HIGH`
- **Workstream:** `2C` | **Probe:** `RT22`
- **Exact Location:** `HearthAV/src/audit_policy/audit.py:500-503, 529, 714-718`
- **Attack Scenario:** `audit.cli()` calls `invoke(..., writer="cli")` with default `require_physical_touch=False`, and `_verify_write_authority()` (`audit.py:502-503`) returns `None` immediately without checking `AuthorityGate(STATE).has_enrolled_file()`. Even when the user has explicitly enrolled a FIDO2 hardware key (`authority.json`), any same-UID local malware or shell-capable AI coding agent can run `hearthav audit get <id>` to read `review_token` and then `hearthav audit mark-safe <id> --review-token <tok>` — silencing **even high-severity / confirmed findings** (because `writer="cli"` also bypasses `mcp_mark_eligible`!) with zero FIDO2 touch and zero Polkit confirmation.
- **Live Reproduction Proof:** `RT22` creates an isolated `STATE` with an enrolled FIDO2 key (`has_enrolled_file() == True`) and executes `audit.cli(["mark-safe", "1", "--review-token", tok])`: exits `0` with `decision.marked_safe == True` without prompting FIDO2 or Polkit (whereas `RT21` proved `audit_mcp.py` blocks the exact same write without touch).
- **Blue-Team Remediation:** In `audit.py:_verify_write_authority()`, ALWAYS check `enrolled = authority_gate.AuthorityGate(STATE).has_enrolled_file()`, and enforce `AuthorityGate(STATE).authorize(...)` whenever `enrolled or require_physical_touch or writer == "cli"` (with an interactive FIDO2 touch / local-console Polkit flow for `hearthav audit mark-safe` and `undo-safe`, never silent bypass).

---

### `RC-06` — `HearthImmune` Cross-Action HMAC Token Replay (`thaw` → `undo`) and Live Monitor `reset_breaker` Zero-Auth Polkit Bypass
- **Severity:** `HIGH`
- **Workstream:** `2C` | **Probes:** `RT23`, `RT24`
- **Exact Locations:**
  - `HearthAV/src/immune/hearth_immune.py:740-762, 1498-1509, 1959-1966`
  - `HearthAV/src/immune/hearth_immune_ipc.py:75-89, 1005-1014, 1064-1085`
- **Attack Scenario:**
  1. **Cross-Action Token Replay (`RT23`):** `hearth_immune.py:750`, `hearth_immune.py:1507`, and `hearth_immune_ipc.py:1012` pass `allowed_actions=("undo", "thaw"), ignore_false_positive=True`. A token minted strictly for `action="thaw"` (`false_positive=False`, resuming a frozen process without reverting file repairs) is accepted by `undo_incident()` and `ImmuneControlServer` `cmd="undo"`, reverting M4 shadow/persistence repairs (restoring encrypted/malicious files!) and charging a false-positive strike against the circuit breaker.
  2. **Live Monitor `reset_breaker` Polkit Bypass (`RT24`):** While the CLI direct fallback (`hearth_immune.py:1965`) enforces `require_physical_touch=True` (forcing local-console Polkit on non-FIDO2 hosts), `ImmuneEngine.poll_control()` (`hearth_immune.py:740-742, 759-761`) omits `require_physical_touch=True`. On any host without `authority.json`, `verify_immune_authority()` (`hearth_immune_ipc.py:78-79`) returns `True` unconditionally — resetting an open `AutonomyCircuitBreaker` over `immune.sock` with zero FIDO2 touch and zero Polkit check!
  3. **Inconsistent IPC Error Reply (`hearth_immune_ipc.py:1064-1085`):** When `thaw_incident` fails FIDO2 authorization, `ImmuneControlServer.poll()` still replies `{"ok": true, "thawed": false}` instead of `{"ok": false, "error": "unauthorized"}`.
- **Live Reproduction Proof:**
  - `RT23`: Minted `action="thaw", false_positive=False` token → passed to `eng.undo_incident("inc-rt23", auth_token=thaw_only_tok, require_auth=True)` → returned `restored_count=1, failed={}` and reverted `important.txt` back to `"ENCRYPTED-PAYLOAD"`.
  - `RT24`: Tripped `AutonomyCircuitBreaker` (2 strikes), sent `cmd="reset_breaker"` with `touch_proof=None` over live `immune.sock` → `eng.poll_control()` returned `{"cmd": "reset_breaker", "handled_by": "live_monitor", "ok": true, "reset": true}` and set `circuit_breaker.is_open = False` with zero Polkit/FIDO2 prompt! (Direct `circuit_breaker.reset()` IS properly blocked with `PermissionError`.)
- **Blue-Team Remediation:**
  1. Restrict `undo` token verification strictly to `allowed_actions=("undo",)` (remove `"thaw"` from `allowed_actions` at `hearth_immune.py:750, 1507` and `hearth_immune_ipc.py:1012`).
  2. Pass `require_physical_touch=True` inside `poll_control()`'s `handle_reset_breaker` and `verify_reset_auth` (lines `740-742, 759-761`), matching the direct fallback at line `1965`.
  3. Return `_send_unauthorized(conn)` on `thaw` authorization denial in `ImmuneControlServer.poll()` (pre-checking `_verify_immune_authority(..., consume=False)` in `verify_auth`).

---

### `RC-07` — `hearth-ctl unlock` ↔ `hearthd` Protocol Break (100% Broken End-to-End) + Lockless `/run` Counter State
- **Severity:** `HIGH`
- **Workstream:** `2C` | **Probe:** `RT25`
- **Exact Locations:**
  - `HearthAV/core/bins/hearth-ctl/src/unlock.rs:146-163, 209-217, 254-261`
  - `HearthAV/core/bins/hearthd/src/service.rs:1023-1042`
  - `HearthAV/core/crates/hearth-trust/src/lib.rs:140-199, 641-664, 722-732`
- **Attack Scenario:**
  1. **Complete Protocol Mismatch:** `hearth-ctl unlock` writes `"hearth-authority-unlock-v1 ..."` (FIDO2 path) or `"hearth-polkit-unlock-v1 ..."` (Polkit fallback) to `/run/hearthav-core-transition` and sends `"transition"` to `hearthd`. On `"transition"`, `hearthd/src/service.rs:1032` calls `hearth_trust::published()?` → `hearth_trust::verify()`, which strictly parses `["hearth-upgrade-v1", machine, before, after, start, end]` (`hearth-trust/src/lib.rs:146`). Every `hearth-ctl unlock` command is unconditionally rejected by `hearthd` with `"refused invalid signed approval"` while leaving the unaccepted file in `/run/hearthav-core-transition`.
  2. **Lockless TOCTOU + Volatile `/run` Counter Reset:** `hearth-trust/src/lib.rs:641-732` performs an unlocked read-modify-rename on `AUTHORITY_STATE = "/run/hearthav-authority-state"` (no `flock`), creating a concurrent TOCTOU replay window across simultaneous `hearth-ctl unlock` invocations, and storing `last_counter` on volatile `tmpfs` `/run` resets the FIDO2 counter floor to `0` on every reboot.
- **Live Reproduction Proof:** `RT25` verified exact emitted headers (`hearth-authority-unlock-v1`, `hearth-polkit-unlock-v1`), `unlock.rs:149` sending `"transition"`, `service.rs:1032` calling `hearth_trust::published()?`, `hearth-trust/src/lib.rs:146` rejecting anything other than `"hearth-upgrade-v1"`, and zero `flock` usage with `/run/hearthav-authority-state`.
- **Blue-Team Remediation:**
  1. Extend `hearth-trust::published()` / `hearthd` `"transition"` handling to verify signed `hearth-authority-unlock-v1` (re-verifying the raw SSHSIG assertion + monotonic counter directly inside `hearthd` or validating a root-owned signed transition token) and remove any leftover `/run/hearthav-core-transition` on rejection.
  2. Wrap `load_counter_state` → `verify_fido2_assertion` → `commit_counter_state` in an exclusive `flock` on a persistent root-owned directory (`/var/lib/hearthd/authority-state`, mode `0600`) so `last_counter` survives reboots and concurrent calls are serialized.

---

### `RC-08` — Btrfs Leaf-Item Overlapping Slice Heap OOM Amplification (`hearth-rawfs`)
- **Severity:** `HIGH`
- **Workstream:** `2A` | **Probe:** `RT03`
- **Exact Location:** `HearthAV/core/crates/hearth-rawfs/src/btrfs.rs:46, 410, 442-466`
- **Attack Scenario:** In `walk_btree()`, a single 64 KiB Btrfs leaf node (`nodesize = 65536`) can hold up to `(65536 - 101) / 25 = 2,617` `BtrfsItem` headers. Because `walk_btree()` only checks that each individual item's `[data_start..data_end]` fits within the leaf buffer — never checking for overlapping item ranges or capping cumulative copied bytes — an attacker with offline/live write access to a Btrfs partition can point all `2,617` items at `[0..65435]`. Each item executes `data: payload.to_vec()`, amplifying **64 KiB on disk → 163.31 MiB of heap RAM (2,613× amplification)**! Just 64 crafted leaf nodes (**4 MiB on disk**) allocate **10.21 GiB of RAM**, OOM-killing `hearthboot-guardian` before Stage 3 verification finishes. Furthermore, hitting `nodes_visited >= BTRFS_MAX_TREE_NODES` (`16_384`, `btrfs.rs:410`) returns `Ok(())` silently without emitting a coverage gap.
- **Live Reproduction Proof:** `RT03` confirmed `data: payload.to_vec()` at `btrfs.rs:463` with zero overlap/cumulative-byte checks, computing `2,617` items/leaf → `163.31 MiB/leaf` (`2,613×`) and `10.21 GiB` per 4 MiB (64 leaves), plus silent truncation at `16,384` nodes.
- **Blue-Team Remediation:** Track a per-leaf high-water mark (or non-overlapping interval check, as required by the Btrfs on-disk leaf layout where item payloads pack downward from the end of the leaf) AND enforce a global cumulative byte budget (e.g., `<= 64 MiB` total collected item payload across a tree walk), returning an explicit `RawFsError` / coverage-gap finding when exceeded or when `BTRFS_MAX_TREE_NODES` is reached.

---

### `RC-09` — Btrfs & LUKS2 Checksum Verification Fail-Open Bypass + Unchecked LUKS2 Secondary Header JSON Keyslots
- **Severity:** `HIGH`
- **Workstream:** `2A` | **Probes:** `RT04`, `RT05`
- **Exact Locations:**
  - `HearthAV/core/crates/hearth-rawfs/src/btrfs.rs:153-170, 203, 425`
  - `HearthAV/core/crates/hearth-rawfs/src/luks.rs:407-425, 437-467`
- **Attack Scenario:**
  1. **Btrfs `csum_type` Fail-Open (`RT04`):** `verify_btrfs_csum()` returns `None` for any `csum_type` other than `0` (CRC32C) or `2` (SHA256) (including `1` XXHASH, `3` BLAKE2B, or forged `99`). Both `parse_superblock_bytes` (`verify_btrfs_csum(buf, csum_type).unwrap_or(true)`, line 203) and `walk_btree` (`== Some(false)`, line 425) treat `None` as **valid with zero findings and zero coverage gaps**. Flipping 2 bytes at offset `0xC4` disables all Btrfs integrity checks.
  2. **LUKS2 `csum_alg` Fail-Open + Secondary JSON Blind Spot (`RT05`):** `parse_luks2` checks `if csum_alg.eq_ignore_ascii_case("sha256")` (`luks.rs:407, 437`) — changing `csum_alg` at offset `0x48` to `"sha512"` or `"none"` silently skips primary AND secondary checksum verification while leaving `header_valid = true`. Moreover, `parse_luks2` never parses or compares the secondary header JSON (`sec_raw[4096..]`) against the primary JSON, allowing a rogue LUKS2 keyslot hidden in the secondary header to evade `luks_active_keyslots` detection completely.
- **Live Reproduction Proof:** `RT04` and `RT05` confirmed exact fail-open code paths in `btrfs.rs:169,203,425` and `luks.rs:407-467` (zero secondary JSON parsing or comparison in the `secondary_valid` block).
- **Blue-Team Remediation:**
  1. In `btrfs.rs`, implement XXHASH64 (`csum_type == 1`) and BLAKE2B-256 (`csum_type == 3`) or explicitly mark `csum_verified = false` and emit a non-clean coverage-gap finding (`CV_RAWFS_UNVERIFIED_CSUM`) on any unsupported `csum_type` — never `.unwrap_or(true)`.
  2. In `luks.rs`, fail closed (set `header_valid = false` / emit `CV_LUKS_UNSUPPORTED_CSUM`) for any `csum_alg` not explicitly verified, AND parse/canonical-compare the secondary header JSON keyslot set against primary JSON, flagging any divergence as `CV_LUKS_HEADER_DIVERGENCE`.

---

### `RC-10` — OpenPGP `apt_anchor.rs` Unhashed Subpacket Issuer Overwrite DoS, Unbound/Revoked Subkey Acceptance, Unchecked `sig_type`, and Partial-Anchor Stripping
- **Severity:** `HIGH`
- **Workstream:** `2A` | **Probes:** `RT07`, `RT08`
- **Exact Locations:** `HearthAV/core/crates/hearth-provenance/src/apt_anchor.rs:567-573, 666-688, 739-758, 910-924, 1228-1246, 1356-1392`
- **Attack Scenario:**
  1. **Unhashed Subpacket Issuer Overwrite DoS (`RT07`):** `parse_v4_signature_packet()` calls `parse_subpackets(hashed_slice, &mut issuer_key_id, &mut issuer_fingerprint)` followed by `parse_subpackets(unhashed_slice, &mut issuer_key_id, &mut issuer_fingerprint)` (`line 688`). Because unhashed subpackets are NOT covered by the cryptographic signature, any attacker who appends a bogus 22-byte unhashed subpacket 33 to a valid `InRelease`/`Release.gpg` overwrites `sig.issuer_fingerprint`, causing `verify_detached_signature` (`line 911-914`) to skip the real signing key and falsely fail verification.
  2. **Keyring Trust & `sig_type` Flaws (`RT08`):** `parse_openpgp_keyring()` (`line 568`) blindly accepts every Tag 6 and Tag 14 packet without verifying Tag 2 subkey binding signatures (`0x18`), key revocations (`0x20`/`0x28`), key expiration (subpacket `9`), or `Sign Data` key flags. Furthermore, `verify_sig_against_key()` (`line 744`) only branches on `sig.sig_type == 0x01` and accepts **any other signature type** (e.g., `0x10..0x13` certification or `0x20` revocation) as a valid `0x00` binary document signature.
  3. **Partial-Anchor Stripping & Ubuntu `.deb` Gap (`RT08`):** Missing `Packages`/`.deb` files referenced in signed `InRelease` hit `continue` silently (`lines 1358, 1390`), letting an attacker strip `.deb`s from `anchor_dir` to yield an empty `VerifiedAptAnchor` and suppress `CV_DPKG_FORGERY_DETECTED` comparisons. Modern Ubuntu `.deb`s using `control.tar.zst` or `control.tar.xz` are also unsupported (`lines 1228-1246`).
- **Live Reproduction Proof:** `RT07` and `RT08` confirmed all four vulnerabilities directly against `apt_anchor.rs` (including crafted Tag 2 packet with hashed fp `00010203...` overwritten by unhashed `eeeeeeee...`).
- **Blue-Team Remediation:**
  1. Never allow unhashed subpackets to overwrite an `issuer_fingerprint` / `issuer_key_id` already present in the hashed subpacket area (use `.or(...)` fallback only, and try all keyring keys if an unhashed hint mismatches).
  2. Require `matches!(sig.sig_type, 0x00 | 0x01)` in `verify_sig_against_key()`, enforce subkey binding (`0x18`) + `Sign Data` key-flag (`0x02`) + revocation/expiration checks in `parse_openpgp_keyring()`.
  3. Emit an explicit `CV_ANCHOR_INCOMPLETE` coverage gap whenever signed `InRelease` entries are missing from `anchor_dir`, and add `control.tar.zst` / `control.tar.xz` extraction support.

---

### `RC-11` — Workstream 2B Confinement Gaps: 128-Byte `.pth` LSM Bypass, Missing `Code/User/settings.json`, `zone_run.rs` Unconditional Wayland Exposure & Unenforced `--allow-domain`, Env Filter Gaps, and Broad Public-Suffix Wildcards
- **Severity:** `HIGH`
- **Workstream:** `2B` | **Probes:** `RT14`, `RT16`, `RT17`, `RT18`
- **Exact Locations:**
  - `HearthAV/confinement/lsm/policy.h:171-182, 281-284`
  - `HearthAV/confinement/sensor/policy.h:100`, `HearthAV/core/crates/hearth-bpf/src/labels.rs`, `HearthAV/src/immune/hearth_immune_persist.py:242-243`
  - `HearthAV/core/crates/hearth-contain/src/zone_run.rs:198-237, 546, 686, 693, 1013-1076`, `HearthAV/core/bins/hearth-ctl/src/main.rs:297`
  - `HearthAV/core/crates/hearth-dns/src/lib.rs:115-121`
- **Attack Scenario:**
  1. **128-Byte `*.pth` Persistence Bypass (`RT14`):** `is_python_site_persist()` (`lsm/policy.h:171-182`) stops scanning at `i < 128`, returning `0` (`OTHER`) for any `*.pth` file with a 128–255-byte filename (100% valid on Linux ext4/btrfs/xfs and automatically executed by CPython's `site.py` on startup!).
  2. **VS Code `settings.json` & Sensor Parity Gaps (`RT16`):** `~/.config/Code/User/settings.json` (used for `terminal.integrated.defaultProfile.linux` / `python.defaultInterpreterPath` persistence) returns `OTHER` in `lsm/policy.h`, `sensor/policy.h`, AND is absent from `hearth_immune_persist.py`. Additionally, `hearth-bpf/src/labels.rs` lacks `environment.d` and `local/bin` tokens present in `lsm/policy.h`.
  3. **Unconditional Wayland Leak & Unenforced Standalone `--allow-domain` (`RT17`):** `zone_run.rs:546, 693` evaluates `if (spec.wayland || !display.is_empty())` — leaking `$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY` (`RwDev`) and Wayland env vars into **every `dev` zone on Wayland desktops even when `--wayland` is omitted**! Furthermore, standalone `hearth-ctl run --zone dev|agent --allow-domain` (`hearth-ctl/src/main.rs:297`) only exports `HEARTH_ZONE_DOMAINS` as an env var without attaching a `hearth-dns` proxy or BPF network cgroup (Landlock only restricts TCP ports 443/80/53 to *any* IP, does not filter UDP/QUIC, and drops net rules on Linux `< 6.7`), and `is_forbidden_pass_env()` (`zone_run.rs:208-237`) permits dangerous `--pass-env` variables (`GIT_CONFIG_GLOBAL`, `GIT_SSH_COMMAND`, `CARGO_HOME`, `NPM_CONFIG_USERCONFIG`, `PIP_CONFIG_FILE`, `ZDOTDIR`, `NODE_PATH`, `SSL_CERT_FILE`).
  4. **Multi-Label Public Suffix Wildcards (`RT18`):** `hearth-dns/src/lib.rs:115-121` and `zone_run.rs:198-204` accept `*.co.uk`, `*.com.au`, `*.org.uk`, and `*.github.io` because `valid(apex)` only requires `>= 2` labels (note: `hearth-dns` *does* properly block `evilcrates.io` suffix spoofing and `::ffff:169.254.169.254` IPv4-mapped metadata IPs).
- **Live Reproduction Proof:**
  - `RT14` (live `gcc` `lsm/policy.h`): `evil.pth -> STARTUP`, whereas `a*124.pth` (128 bytes) → **`OTHER`**!
  - `RT16` (live `gcc` `lsm/policy.h`): `~/.config/Code/User/tasks.json -> STARTUP`, `~/.config/Code/User/settings.json -> OTHER`.
  - `RT17` & `RT18`: verified exact source lines and all 8 missing env vars + 4 broad PSL wildcards accepted.
- **Blue-Team Remediation:**
  1. Extend `is_python_site_persist()` loop bound to `256` (full `NAME_MAX`) or fail closed (`return 1`) if NUL is not reached within the scan bound (`i == 128`).
  2. Add `Code/User/settings.json` to `lsm/policy.h`, `sensor/policy.h`, `labels.rs`, and `hearth_immune_persist.py`, and close `environment.d` / `.local/bin` sensor parity gaps.
  3. Change `zone_run.rs:546, 693` from `if (spec.wayland || !display.is_empty())` to `if spec.wayland && !display.is_empty()`. Refuse or clearly warn/enforce `--allow-domain` via a real `hearth-dns` proxy + netns/BPF attachment when invoked via `hearth-ctl run`, expand `is_forbidden_pass_env()` with the 8+ toolchain/SSL/shell redirect vars, and add a compact multi-label public-suffix blocklist (`co.uk`, `org.uk`, `com.au`, `co.jp`, `github.io`, `pages.dev`, `vercel.app`, `workers.dev`, etc.) to `valid_domain_rule()`.

---

### `RC-12` — `hearth-wall` `TurnTaking` Global 512-Slot Eviction DoS & Zero-Noise Stealth Evasions
- **Severity:** `HIGH`
- **Workstream:** `2D` | **Probes:** `RT28`, `RT29`, `RT30`
- **Exact Locations:**
  - `HearthAV/core/crates/hearth-wall/src/behavior/turn_taking.rs:16, 28-39, 94, 109-111, 130-146, 323-331, 384, 416`
  - `HearthAV/core/crates/hearth-wall/src/slots.rs:8, 34-36, 70-95`
  - `HearthAV/core/crates/hearth-wall/src/scope.rs:152-153` (`code`, `npm`, `git`, `docker` = `Role::Developer`)
- **Attack Scenario:**
  1. **Global 512-Slot (128×4) Eviction DoS (`RT28`):** `TurnTaking::states` is a single host-wide 512-slot 4-way set-associative table keyed by `(Family, Peer)`. Any process sending 1-byte TCP payloads to `1,024–1,536` dummy `(ip, port)` tuples between turns evicts any target `(Family, Peer)` slot (including cross-process / cross-UID targets!) before `MIN_VALID_TURNS = 5` is reached, wiping `valid_turns` back to `0`.
  2. **Four Zero-Noise Stealth Evasions (`RT29`):**
     - *Constant-size padding:* Padding each turn to fixed `4096 B` TX / `2048 B` RX yields `tx_cv = 0 < 0.08`, `rx_cv = 0 < 0.12`, `context_growth = false` → **0 detections across 20+ turns**.
     - *Fast local tool execution (`exec_dt = 140 ms < MIN_EXEC_MS = 150 ms`):* Fails `exec_ok` AND increments `total_transitions` (destroying `purity`) → **0 detections**.
     - *Fast streaming LLM TTFT (`think_dt = 220 ms < MIN_THINK_MS = 250 ms`):* Typical for Groq/Cerebras/local vLLM/GPT-4o-mini → fails `think_ok` → **0 detections**.
     - *5-port round-robin (`443..447` or multi-IP CDN pool):* Each `(Family, Peer)` slot only accumulates `< 5` turns → **0 detections**.
  3. **Compromised `Role::Developer` (`code`/`npm`) & `Role::Browser` Exemption + QUIC Blind Spot (`RT30`):** `eligible()` (`turn_taking.rs:139-146`) unconditionally skips `Role::Developer` (`code`, `npm`, `git`, `docker`), `Role::Browser` (`firefox`, `chromium`), `Role::Backup`, and `Role::Updater` whenever `!a.risky()`, even when **`a.credential == true` or `a.persisted == true`** (because `Actor::risky()` only checks `DOWNLOAD | MEMFD | injection`)! Additionally, `s.protocol != 6` leaves UDP/443 QUIC / HTTP/3 C2 completely invisible.
- **Live Reproduction Proof:**
  - `RT28` (200 randomized 4-way 512-slot trials): **95.5%** target eviction at 1,024 dummy 1-byte TCP peers and **99.0%** at 1,536 peers (theoretical Poisson = `99.77%`).
  - `RT29`: Baseline unpadded growing C2 fires (`True`), while constant padding (`4096/2048`), `140 ms` tool exec, `220 ms` TTFT, and 5-port round-robin all return **`False` (0 detections)**.
  - `RT30`: Confirmed exact exemption and TCP-only lines in `turn_taking.rs:130, 139-146` and `scope.rs:152-153`.
- **Blue-Team Remediation:**
  1. Partition `TurnTaking` slot eviction quotas per `(uid, family)` (or protect slots with `valid_turns >= 2` from eviction by single-packet `PHASE_IDLE`/`valid_turns == 0` probe flows) and optionally aggregate per-`Family` turn-taking across destination peers when `a.credential || a.persisted` is set to defeat multi-port/multi-IP rotation.
  2. In `eligible()` (`turn_taking.rs:139-146`), change `if !a.risky()` to `if !a.risky() && !a.credential && !a.persisted` so credential-tainted VS Code (`code`), `npm`, `firefox`, and `chromium` sessions are monitored.
  3. Extend turn-taking accounting to UDP/443 QUIC datagram bursts (using `payload_len` without TCP `seq`), lower `MIN_THINK_MS` to `100 ms` and `MIN_EXEC_MS` to `50 ms` (relying on ratio + turn purity + cadence rather than rejecting fast local tools/LLMs), and detect anomalous fixed-size turn-taking (high turn count + high half-duplex purity + human-incompatible exact periodicity/padding) when corroborated by `a.credential || a.persisted`.

---

### `RC-13` — Cross-View Live Firmware/LUKS Drift Suppression via `live_claims` Omission & Missing `luks_active_keyslots` Collector
- **Severity:** `MEDIUM`
- **Workstream:** `2A` | **Probe:** `RT02`
- **Exact Locations:**
  - `HearthAV/core/crates/hearth-crossview/src/triangulate.rs:1525-1559`
  - `HearthAV/src/offline_rescue/crossview_snap.py:437-492`
- **Attack Scenario:** `crossview_snap._collect_default_live_claims()` never collects `luks_active_keyslots`, and `verify_live_snapshot()` accepts a signed snapshot with `"live_claims": {}` (`valid=True, findings=[]`). In `triangulate.rs:1527-1537`, firmware/LUKS drift comparison is gated on `if !live_meta.live_claims.is_empty()` and only compares keys present in BOTH `live_meta.live_claims` and `offline_firmware_state`. A compromised live OS simply omitting keys from `live_claims` completely suppresses `CV_FIRMWARE_BOOT_DRIFT` even when SecureBoot was disabled offline or rogue LUKS keyslots were added.
- **Live Reproduction Proof:** `RT02` ran live `crossview_snap._collect_default_live_claims()` (confirmed `luks_active_keyslots` absent), live `collect_live_snapshot(..., live_claims={})` + `verify_live_snapshot(...)` (returned `{"valid": True, "findings": []}`), and verified `triangulate.rs:1527, 1537`.
- **Blue-Team Remediation:** Require baseline firmware/boot/LUKS claim keys (`efi_secure_boot`, `efi_pk_sha256`, `efi_db_sha256`, `efi_boot_order`, `luks_active_keyslots`) whenever offline evidence shows an EFI or LUKS system, emitting `CV_FIRMWARE_CLAIM_MISSING` / `CV_FIRMWARE_BOOT_DRIFT` if a live snapshot omits them, and add a read-only `luks_active_keyslots` collector to `crossview_snap.py`.

---

### `RC-14` — XFS Shortform Directory Truncation on Mixed 32-Bit / 64-Bit Inodes
- **Severity:** `MEDIUM`
- **Workstream:** `2A` | **Probe:** `RT06`
- **Exact Location:** `HearthAV/core/crates/hearth-rawfs/src/xfs.rs:487-490`
- **Attack Scenario:** `parse_shortform_dir()` computes `let total = usize::from(if i8count > 0 { i8count } else { count });`. Per the Linux kernel XFS specification (`xfs_dir2_sf_hdr_t`), `count` is **always** the total number of directory entries, whereas `i8count` is merely the count of entries whose inode number exceeds `u32::MAX` (which causes *all* `count` entries to use 8-byte inode encoding). In any directory containing mixed 32-bit and 64-bit inodes (e.g., `count = 4, i8count = 1`), `hearth-rawfs` reads only `1` entry and silently hides the remaining `3` files from offline cross-view enumeration.
- **Live Reproduction Proof:** `RT06` verified the exact line `xfs.rs:487` and constructed a valid XFS v5 shortform directory (`count=4, i8count=1`, 4 entries) showing `3 / 4` entries silently dropped.
- **Blue-Team Remediation:** Fix `xfs.rs:487` to `let total = usize::from(count);` and use `let use_64bit = i8count > 0;` solely to choose 8-byte vs 4-byte inode width (also validate `i8count <= count`).

---

### `RC-15` — Defense-in-Depth Hardening Gaps: `HardwareTpmClient` Missing `O_NOFOLLOW|O_NOCTTY` & Partial Header Read Fail, `ssh_sk_migrate.py` Unvalidated `-O application=` Injection & Symlink-Following `chmod`
- **Severity:** `MEDIUM`
- **Workstreams:** `2A`, `2C` | **Probes:** `RT01`, `RT26`
- **Exact Locations:**
  - `HearthAV/core/crates/hearth-tpm-attest/src/hw/mod.rs:243-246, 390-396`
  - `HearthAV/src/audit_policy/ssh_sk_migrate.py:388-390, 425-426, 509-565`
- **Attack Scenario:**
  1. **Rust TPM2 Client (`RT01`):** Unlike Python `tpm2_lsk.py` (which properly uses `O_NOFOLLOW | O_NOCTTY` and loops `_read_exact` for the 10-byte header), Rust `HardwareTpmClient::open_device()` (`hw/mod.rs:243-246`) omits `O_NOFOLLOW | O_NOCTTY` before `fstat`, and `transact()` (`hw/mod.rs:390-396`) aborts immediately if the first stream `read()` returns `< 10` bytes (`if filled < 10`).
  2. **`ssh_sk_migrate.py` (`RT26`):** `generate_sk_key()` passes caller-supplied `application` verbatim into `["-O", f"application={application}"]` with zero character/prefix validation (allowing comma-separated option injection such as `ssh:hearth,no-touch-required` or arbitrary `-O` payloads), calls symlink-following `os.chmod(dest, 0o600)` post-keygen (`line 425`), and `archive_legacy_keys()` has a TOCTOU window between `lstat` decoy validation (`line 509`) and `src.unlink()` (`line 563`).
- **Live Reproduction Proof:**
  - `RT01`: Python `tpm2_lsk.py` cleanly rejected regular file, symlink, FIFO, and 16 MiB oversized response; Rust `hw/mod.rs` confirmed missing `O_NOFOLLOW` and `if filled < 10` fail-fast.
  - `RT26`: Live `ssh_sk_migrate.generate_sk_key(..., application="ssh:hearth,no-touch-required")` passed `["-O", "application=ssh:hearth,no-touch-required"]` straight to `ssh-keygen` and returned `ok=True`. (Path traversal `key_name="../escape"` IS properly rejected.)
- **Blue-Team Remediation:**
  1. Add `.custom_flags(libc::O_NOFOLLOW | libc::O_NOCTTY | libc::O_CLOEXEC)` in `HardwareTpmClient::open_device()` and loop header reads until 10 bytes or EOF in `transact()`.
  2. Validate `application` in `ssh_sk_migrate.py` against `^ssh:[A-Za-z0-9._-]{1,64}$`, replace `os.chmod(path)` with `O_NOFOLLOW` `fchmod`, and unlink via directory fd / `(dev, ino)` verification in `archive_legacy_keys()`.

---

## 5. Verified Hardened Controls (Adversarial Surfaces Defended)

To maintain an objective audit record, the following security controls withstood all adversarial vectors tested:
- **`RT19` (`AuthorityGate` Crypto & Gate Core — 12 / 12 vectors blocked):** Strict RFC 8032 Ed25519 rejected non-canonical `S >= L`, identity public key, and low-order `R`; `SSHSIG` parser rejected trailing bytes, non-empty `reserved`, and wrong `namespace`; FIDO2 checks rejected `UP=0`, `UV=0`, non-monotonic counters, and pre-signed far-future `exp_boot_ns > now + 120s`; corrupt `authority.json` failed closed (`authority_config_corrupt`) without Polkit downgrade; and `SSH_CONNECTION` blocked remote Polkit fallback (`remote_session_denied`).
- **`RT21` (`audit_mcp.py` MCP Write Boundary — 3 / 3 vectors blocked):** Rejected injected `approval_token` via `additionalProperties=False`, and blocked both `hearthav_mark_safe` and `hearthav_undo_safe` without verified physical touch when FIDO2 was enrolled.
- **Additional verified sub-controls:** `tpm2_lsk.py` rejected regular files, symlinks, FIFOs, and 16 MiB oversized TPM responses (`RT01`); `AutonomyCircuitBreaker.reset()` rejected unauthenticated direct resets with `PermissionError` (`RT24`); `ssh_sk_migrate.generate_sk_key()` blocked `../escape` path traversal (`RT26`); `hearth-dns` blocked `evilcrates.io` suffix spoofing and `::ffff:169.254.169.254` IPv4-mapped metadata IPs (`RT18`); and `hearthd/src/wall.rs:404` enforced anti-echo suppression on `wall.mesh_egress_hold`/`scrutiny` (`RT30`).

---

## 6. Minimal-Pair Benign-Twin Zero-Friction Audit (`0 / 10` FPs — 0.00%)

All **10** minimal-pair benign-twin probes passed with **0 false positives (`0.00%`)**:

| Probe | WS | Benign Scenario | Observed Result | Outcome |
|---|---|---|---|---|
| `RT31` | 2A | Non-TPM host (`tpm2_lsk.py` missing `/dev/tpmrm0`) | Graceful `Tpm2Error`, zero crash/hang | `BENIGN_OK` |
| `RT32` | 2A | Clean live snapshot + HMAC verification (`crossview_snap.py`) | `valid=True, findings=[]` | `BENIGN_OK` |
| `RT33` | 2B | Live `gcc` `lsm/policy.h` reads on `~/.gitconfig`, `~/.cargo/config.toml`, `site-packages/*.py`, `~/.bashrc`, `~/.local/bin/mytool` | All 5 classified `OTHER` (allowed) | `BENIGN_OK` |
| `RT34` | 2B | Live HearthMesh `Browser` (`firefox`) RC-25 JIT (`e=3.5`) + HTTPS (`e=2.5`) | `R0` (`log_e=1.2064`), zero containment | `BENIGN_OK` |
| `RT35` | 2B | Live HearthMesh `Build` (`cargo`) compile + crates.io download | `R0` (`log_e=0.9204`), zero friction | `BENIGN_OK` |
| `RT36` | 2B | Live HearthMesh `E_sys` (PID 1 `systemd`) heavy activity (`e=9+9`) | Capped at `R2` (`mesh.esys_advisory_only`) | `BENIGN_OK` |
| `RT37` | 2C | Live `AuthorityGate` non-FIDO2 local-console Polkit (`WAYLAND_DISPLAY=wayland-0`) | `ok=True, method="polkit"` | `BENIGN_OK` |
| `RT38` | 2C | Live `AuthorityGate` Ed25519-sk SSHSIG touch round-trip (`counter 1 -> 2`) + `ssh_sk_migrate.scan_ssh_keys` | Both touches `ok=True`, `sk_keys=1` | `BENIGN_OK` |
| `RT39` | 2D | Live HearthMesh benign solo AI coding CLI (`wall.agentic_turn_taking`, `e=4.0`) | Strictly `R1` (`mesh.r1_silent_cue`), zero throttling | `BENIGN_OK` |
| `RT40` | 2D | `TurnTaking` 5 benign traffic twins (HLS/DASH, VoIP/WS, git push, SSH:22/DNS:53, Browser/apt) | `0 / 5` false positives | `BENIGN_OK` |

---

## 7. Read-Only Attestation & Reproduction

- **Read-Only Guarantee:** Zero files under `HearthAV/` or `install-hearthav.sh` were created, modified, or deleted during this audit (verified via `git status --short HearthAV/ install-hearthav.sh` producing empty output). All temporary test directories and compiled C policy harnesses were created under `/tmp` and cleaned up automatically.
- **Exact Reproduction Command:**
  ```sh
  python3 research/silent_silicon_v1/redteam/run_rt_law4.py
  ```

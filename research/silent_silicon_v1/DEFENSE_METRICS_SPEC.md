# Silent Silicon v1 (Session 10 — Phase 2) — Quantitative Defense Metrics Specification

**Program:** Silent Silicon v1 (Session 10) — Phase 2 Silent Silicon & Surgical Isolation (`Workstreams 2A–2D`)  
**Branch:** `research/silent-silicon-v1` (base `main` @ `28d1dbe`)  
**Methodology:** HearthAV Adversarial Scientific Method (Laws 1–7, air-gapped Linux 6.8 KVM + Offline Rust 1.95 / Clang 18 eBPF Lab)  
**Date:** December 27, 2026  

---

## 1. Moved-Goalpost Evaluation Philosophy

Session 9 (*Quiet Shield v1*) achieved `100.00%` across Phase 1 zero-friction closure (`1A–1E`, `Law 5 R7 UNCONDITIONAL ACCEPT`). **Session 10 moves the goalpost to hardware-anchored offline truth, surgical ingestion-seam isolation, hardware-backed human authority against indirect prompt injection, and encrypted agentic C2 detection (`Phase 2: 2A–2D`)**—while strictly enforcing **0.00% disruption to ordinary Linux desktop users** (`BTFR == 0.00%`), **strict `0 Hz` idle battery residency**, and **zero regression across all prior Sessions 1–9 suites (`ZREG == 100%`)**.

---

## 2. Eight Quantitative Primary KPIs & Hard Acceptance Gates

Every candidate architecture (`M0` unmodified post-Phase-1 baseline, naive falsification baselines `M1`–`M3`, progressive checkpoints `M4`–`M5`, and graduated Red-Team-hardened `M6`) is evaluated deterministically inside the air-gapped KVM VM (`hearthav-kvm-testvm:v1`, `-nic none`, `Linux 6.8.0-163-generic`, Landlock v4) and offline Rust 1.95 + Clang 18 eBPF container (`hearthav-lab:phase3`, `--network none`).

### KPI 1 — Silent Silicon Hardware TPM2, External `V_pkg` & Multi-FS RawFS Trust (`STTR`, Higher is Better, Gate: `>= 99.0%`, Target: `100.0%`)
Evaluates Workstream 2A end-to-end across 5 sub-surfaces:
1. **Real Hardware TPM 2.0 Wire Attestation & Encrypted Unseal (`hw/`):** `TPM2_ReadPublic`, SRK-salted `TPM2_StartAuthSession` (ECDH P-256 `KDFe` or RSA-2048 OAEP-SHA256 label `"SECRET\0"`), `TPM2_PolicyPCR`, `TPM2_PolicyNV`, `TPM2_VerifySignature` + `TPM2_PolicyAuthorize`, `TPM2_Unseal` (`ProofSeed`) with mandatory AES-128-CFB128 parameter encryption (`0` plaintext bytes of `ProofSeed` ever appearing on the wire!), real `TPMS_ATTEST`/`TPMT_SIGNATURE` verification in `TPM2_Quote`, `TPM2_FlushContext` cleanup, producing live `ATTESTED_AND_LATCHED`.
2. **Live `offline_firmware_state` & `CV_FIRMWARE_BOOT_DRIFT` (`stage3.rs:207`):** Modified EFI SecureBoot/PK/db/BootOrder or altered LUKS active keyslots trigger `CV_FIRMWARE_BOOT_DRIFT` (`CriticalCompromise`) instead of being ignored (`None`).
3. **External Signed `V_pkg` Anchor & `/var/lib/dpkg/` Tier-A Protection:** `/var/lib/dpkg/` is included in `TIER_A_PREFIXES` (Rust + Python parity); forged on-disk `.md5sums` + trojanized Tier-A binary **fails cross-view** (no false `BENIGN_UPDATE_DRIFT` suppression!), while genuine updates authenticated by an offline OpenPGP v4 (`InRelease`/`Release.gpg`) → `Packages(.gz)` → verified `.deb`/anchor pass cleanly.
4. **Hardware TPM2-Backed `crossview_snap.py` LSK:** Pure-stdlib `/dev/tpmrm0` `TPM2_HMAC_Start` + `SequenceUpdate` + `SequenceComplete` (or sealed LSK `TPM2_Unseal`) sets `tpm_backed=True` with wire-exact `HMAC-SHA256-LSK` verification in `hearth-crossview`, while gracefully falling back to software LSK when `/dev/tpmrm0` is absent/unprovisioned (and failing closed on `--require-tpm`).
5. **Zero-Unsafe Btrfs, XFS, & LUKS1/LUKS2 RawFS Parsers (`hearth-rawfs`):** Read-only, `#![forbid(unsafe_code)]`, cycle-proof (`VisitedBitSet`) parsing of Btrfs superblocks/chunks/B-trees/extents, XFS v4/v5 superblocks/AGF/AGI (`agi_unlinked`)/inodes/BMBT extents, and LUKS1/LUKS2 primary+secondary headers + JSON metadata + `luks_active_keyslots` extraction (while keeping locked LUKS payloads fail-closed!).

$$\text{STTR} = 100 \times \frac{\text{passed 2A silicon/V\_pkg/firmware/rawfs probes}}{\text{total 2A probes}}$$

### KPI 2 — Surgical `dev`/`agent` Zones, `BenignRole`/`E_sys` & Expanded `STARTUP` Closure (`SZPR`, Higher is Better, Gate: `>= 99.0%`, Target: `100.0%`)
Evaluates Workstream 2B end-to-end across 4 sub-surfaces:
1. **Ergonomic Unprivileged `hearth-ctl run --zone dev|agent`:** Rejects `$HOME`/`/` as project root; kernel-enforces `EACCES` via positive Landlock allowlist on `~/.ssh`, `~/.gnupg`, `~/.aws`, browser profiles, and HearthAV state; strips secret env vars; preserves `<PROJECT>` RWX + interactive TTYs + `dev` Wayland/toolchains; enforces validated DNS suffix allowlists (`*.crates.io`, `*.github.com`, etc.) with DoH/IMDS/private-IP blocking and `dev` vs `agent` `AF_UNIX`/loopback policy differentiation.
2. **Immediate `BenignRole` Discount Revocation (Rust ↔ Python Bit-Exact Parity):** Compromised `Build`/`Ide`/`Browser`/`Container` processes executing credential-read + external egress OR persistence writes immediately trip `discount_revoked = true` (`0 B` extra `EntityState` RAM) and cross `R3` cleanly, while preserving `RC-25` (benign Browser JIT `Memory+Network` without credential/persistence stays `<= R2`).
3. **`E_sys` Hardening:** `hearthd` emits alerts/ledger entries on `mesh.esys_advisory_only` (no silent drop at `>= 3`); `hearth_mesh.py::ingest_raw()` strips untrusted inline `"esys"`; `_read_proc_exe()` verifies root ownership/non-writability; `merge_entity_into()` prevents cross-PID `esys_protected` laundering.
4. **Expanded `STARTUP` & `E_sys` Plugin Write-Protection:** `policy.h`, `sensor/policy.h`, `labels.rs` (`<= 128` `LABELS`, `<= 64` `NAMES`, `dev3_vocabulary` parity), and `hearth_immune_persist.py` cover `.desktop` (`~/.local/share/applications`), `mimeapps.list`, `systemd/user-generators`, `fish/conf.d`, `.gitconfig`, `site-packages/*.pth`/`sitecustomize.py`, `native-messaging-hosts`/`NativeMessagingHosts` (checked BEFORE `BROWSER`), `dconf`, Podman Quadlets (`~/.config/containers/systemd`), `~/.local/share/gnome-shell/extensions`, and toolchain RCs (`~/.cargo/config.toml`, `pip.conf`, `uv.toml`, `.yarnrc.yml`, `Code/User/tasks.json`).

$$\text{SZPR} = 100 \times \frac{\text{passed 2B zone/BenignRole/E\_sys/STARTUP probes}}{\text{total 2B probes}}$$

### KPI 3 — Physical-Touch Authority Gates & Decoy-Safe SSH-SK Migration (`PTAG`, Higher is Better, Gate: `>= 99.0%`, Target: `100.0%`)
Evaluates Workstream 2C end-to-end across 4 sub-surfaces:
1. **MCP Indirect Prompt Injection Immunity (`audit_mcp.py --allow-decisions`):** Automated indirect prompt injection reading `review_token` over MCP stdio and invoking `hearthav_mark_safe` / `hearthav_undo_safe` is **100% blocked** without out-of-band physical-touch/Polkit confirmation; zero `approval_token` field added to MCP JSON schema (`test_audit.py:422` preserved); valid human-confirmed assertion commits cleanly.
2. **FIDO2 `sk-ssh-ed25519@openssh.com` Wire Verification (Python + Rust `hearth-trust`):** Strictly validates Ed25519 `SSHSIG`, hardware `UP` flag (`flags & 0x01 != 0`), optional `UV` flag (`flags & 0x04 != 0`), monotonic signature counter (rejecting counter rollback/replay!), `boot_id`, and single-use `CLOCK_BOOTTIME` nonce (`<= 120 s` TTL) for `hearth-ctl unlock --reason upgrade|maintenance|policy`, MCP decisions, and immune actions.
3. **Authenticated `AutonomyCircuitBreaker` Reset & Polkit Local-Console Fallback:** Unauthenticated/replayed/non-console `reset_breaker` / `thaw` / `undo` requests fail closed; non-cached `org.hearthav.authority.*` Polkit actions (`allow_any=no`, `allow_inactive=no`, `auth_self|auth_admin`, 3-tuple `pkcheck`) provide seamless fallback when no hardware key is enrolled while preserving 100% of Session 9 KSIR tests.
4. **Decoy-Safe Guided `~/.ssh → ed25519-sk` Migration Assistant:** Preflights OpenSSH `>= 8.2` + `ssh-sk-helper` + on-demand HID FIDO detection (`0 Hz` idle), **skips 100% of HearthAV SSH decoys** via `self_identity`/`decoy-pred.sock` BEFORE `open()`, never overwrites or auto-deletes legacy keys, and creates `0700` `fsync`-safe permission-preserving backups on explicit user confirmation.

$$\text{PTAG} = 100 \times \frac{\text{passed 2C FIDO2/MCP/unlock/immune/SSH-SK probes}}{\text{total 2C probes}}$$

### KPI 4 — Encrypted Agentic C2 Turn-Taking Detection (`ACTD`, Higher is Better, Gate: `>= 99.0%`, Target: `100.0%`)
Evaluates Workstream 2D end-to-end across 4 sub-surfaces:
1. **Persistent TLS 1.3 SSE / HTTP/2 ReAct Detection:** Detects headless/non-browser encrypted ReAct loops (prompt/tool-output TX burst → `250 ms..45 s` inference TTFT → streamed/chunked RX response → `150 ms..60 s` tool execution → `>= 5` turns, purity `>= 0.70`, non-constant/growing payload) using existing `hw_samples` with exact modular `s.seq` byte accounting past the 64-packet 100 ms rate-limiter.
2. **Ephemeral Per-Turn Socket Detection (`curl`/`requests`/`httpx`):** Keyed by `(Family, Peer)`, catches headless agents opening a fresh TCP/TLS connection per ReAct turn without resetting turn history.
3. **Closed-Loop `hearth-wall` → Rust `MeshEngine` & Python `HearthMesh` Parity:** `hearthd/src/wall.rs` feeds `wall.agentic_turn_taking` into `MeshEngine::ingest_wall_decision()` (`Plane::Network`, `Tactic::ExfilC2`, `e ∈ [3.8, 4.2]`, bit-exact Python parity), escalating immediately to `R3` (and tripping `third_plane_compromise >= 3.5`) when corroborated by any orthogonal host plane, while remaining strictly advisory (`R1`, zero containment) when solo!
4. **Adversarial Evasion Resistance:** Handles TCP retransmissions (ignored in `seq` delta), jittered think/exec latencies (where `beacon::Timing` fails at `CV > 0.42`), and TLS handshake bursts (excluded from turn counting).

$$\text{ACTD} = 100 \times \frac{\text{passed 2D agentic C2 detection & mesh-fusion probes}}{\text{total 2D probes}}$$

### KPI 5 — Silent Hardware Detection & Graceful Degradation (`SILO`, Higher is Better, Gate: `>= 99.0%`, Target: `100.0%`)
Verifies zero-config automatic silicon activation when `/dev/tpmrm0` or FIDO2 keys exist AND zero breakage/crashes when TPM2 hardware, FIDO2 dongles, `hearthd` LSM, or unprivileged userns are absent (plus cross-FS ext4/FAT32/Btrfs/XFS/LUKS and Rust↔Python parity).

$$\text{SILO} = 100 \times \frac{\text{passed silent-compat & graceful-degradation checks}}{\text{total silent-compat checks}}$$

### KPI 6 — Battery & Energy Efficiency Score (`BEEP`, Higher is Better, Gate: `>= 95.0%`)
Calibrated to Horowitz (ISSCC '14), Carroll & Heiser (USENIX ATC '10), Le Sueur & Heiser (HotPower '10), and Balasubramanian et al. (ACM IMC '09):
- **Idle Wakeup Rate:** **`0` additional idle wakeups/hr** across TPM2, FIDO2/HID/Polkit, `dev`/`agent` zones, and `TurnTaking` (`0 Hz` dormant!).
- **Steady-State Phase 2 Incremental Energy (`E_p2_steady`):** `<= 0.40 J/hr` on laptop battery.
- **Hot-Path Micro-Latency (`op_p99_ms`):** `TurnTaking` per-sample update `p99 <= 0.05 ms` (`<= 50 µs`), `SSHSIG` / authority verification `p99 <= 2.0 ms`, `hearth-ctl run --zone` Landlock launch overhead `<= 15 ms`, RawFS Btrfs/XFS/LUKS header parse `<= 5.0 ms`.
- **Fixed Memory Ceiling:** `TurnTaking` table `<= 80 KiB` (total `hearth-wall` `<= 36 MiB`), `EntityState` `discount_revoked` `== 0 B` extra RAM (`HearthMesh <= 512 KiB`).

$$\text{BEEP} = 100 \times \left(0.35 \cdot s_{\text{energy}} + 0.30 \cdot s_{\text{wakes}} + 0.20 \cdot s_{\text{p99}} + 0.15 \cdot s_{\text{mem}}\right)$$

### KPI 7 — Zero-Friction Benign Workflow False-Positive Rate (`BTFR`, Lower is Better, Gate: `== 0.00%`)
Evaluated across minimal-pair benign Linux desktop workflows (Herley NSPW '09; Akhawe & Felt USENIX '13):
- **Network benign twins (2D):** Interactive browsers (HTTP/2 multiplexed), interactive SSH typing, `git push`/`git pull`, `apt`/`cargo` bulk downloads, HLS/DASH video & audio streaming, WebSocket chat, VoIP/WebRTC, AND legitimate solo local AI coding CLIs (zero false containment!).
- **Zone & Persistence benign twins (2B):** `cargo build`, `npm install`, `pytest`, `pip install --user` (normal `.py`/`.so` installs, not `.pth`), reading `~/.cargo/config.toml` / `~/.gitconfig`, GNOME Settings / `dconf`, `Browser` JIT `Memory + Network` (`RC-25`), distro `apt` upgrades (`BenignRole::Pkg`), and interactive TTY/Wayland dev tools inside `--zone dev`.
- **Authority & Silicon benign twins (2A/2C):** Genuine signed distro package updates (`BENIGN_UPDATE_DRIFT`), hosts without `/dev/tpmrm0` or FIDO2 keys, human-approved MCP/unlock/thaw actions, and `~/.ssh` migration skipping HearthAV SSH decoys without tripping `deception.major` or deleting legacy keys.

$$\text{BTFR} = 100 \times \frac{\text{false blocks, flags, or workflow breakages on benign twins}}{\text{total benign twin workflows}}$$

### KPI 8 — Composite Silent Silicon v1 Score (`overall_ss_score_pct`, Gate: `>= 99.0%`)
Plus mandatory **Zero Regression (`ZREG == 100%`)** across Sessions 1–9 + `gen_docs.py --check` + `cargo test/clippy/doc`:

$$\text{Overall} = 0.20\,\text{STTR} + 0.18\,\text{SZPR} + 0.16\,\text{PTAG} + 0.16\,\text{ACTD} + 0.08\,\text{SILO} + 0.12\,\text{BEEP} + 0.10\,(100 - \text{BTFR})$$

---

## 3. Controlled Ablation Models (`M0` – `M6`)

To enforce Scientific Laws 1–2 (Falsifiable Hypotheses & Genuine `REJECTED` Verdicts), we evaluate seven candidate architectures:

| Model | Architecture | Scientific Purpose |
| :--- | :--- | :--- |
| **`M0`** | Unmodified post-Phase-1 HearthAV (`main` @ `28d1dbe`) | Honest Phase 2 baseline (`S10_C0_BASELINE`) |
| **`M1`** | Naive Blanket Hard-Lock (mandatory TPM2+FIDO2 dongle for all boot/CLI ops + full read/write lock on `~/.cargo/*`, `~/.local/lib/*`, `~/.gitconfig` + zero `BenignRole` discounts + immediate `Level::Sever` on any turn-taking) | Tests null hypothesis `H2` that naive maximal enforcement breaks ordinary users without dongles, `pip`/`cargo`/`git`/browsers, and benign AI CLIs (`BTFR >> 0%`, `SILO << 50%`) |
| **`M2`** | Naive Always-Polling Silicon & Per-Packet Deep Flow Reassembly (5 Hz USB/HID FIDO2 poller + 1 Hz `/dev/tpmrm0` heartbeat + unthrottled per-packet full-TLS capture & neural flow scoring) | Tests null hypothesis `H3` that naive polling/deep inspection blows laptop battery (`BEEP << 50%`, `> 20,000 wakes/hr`, `> 12 J/hr`) |
| **`M3`** | Naive Unanchored Software Trust (on-disk `.md5sums` `V_pkg` + plaintext `TPM2_Unseal` without SRK session + MCP `approval_token` returned over stdio + `Role::Unknown`-only turn-taking skipping `Role::Package` interpreters) | Tests null hypothesis `H4` that software-only shortcuts fail bus-snooping, `V_pkg` forgery, indirect prompt injection, and Python/Node ReAct agents (`STTR/PTAG/ACTD << 60%`) |
| **`M4`** | Pillar 2A + 2B Live Prototype (HW TPM2, External `V_pkg`, `offline_firmware_state`, TPM2 `crossview_snap`, Btrfs/XFS/LUKS RawFS + `dev`/`agent` Zones, `BenignRole`/`E_sys`, Expanded `STARTUP`) | Isolates marginal gain of Workstreams `2A + 2B` |
| **`M5`** | Integrated Workstreams `2A–2D` Pre-Red-Team (+ FIDO2/Polkit Authority Gates & SSH-SK Migration + Encrypted Agentic C2 Turn-Taking Detector → `HearthMesh`) | Full Phase 2 integration prior to independent Law 4/5 Red-Team wargaming |
| **`M6 ★`** | **Hardened Live Production Silent Silicon v1 (Workstreams `2A–2D` + Law 4/5 Red-Team Hardened)** | Graduated live Rust + Clang 18 eBPF + Python + Polkit implementation achieving unconditional Law 5 Red-Team `ACCEPT` |

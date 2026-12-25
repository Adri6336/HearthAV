import json
from pathlib import Path

BASE = Path("/home/self/Repo/Security/HearthAV")
RES = BASE / "research_firewall"

phase("Phase 1: Parallel Blue-Team Autonomous Policy/Containment Engine & UX/Anti-Poisoning Validation Generator")

blue_prompt = r"""You are the Principal Autonomous Policy, Conformal Calibration & Non-Intrusive Containment Architect for HearthAV Research Branch 3 (HearthWall, Cycle 6 — Pillar E: H9 & H10).

Read the Pillar E specification in:
- `/home/self/Repo/Security/HearthAV/research_firewall/docs/02_hearthwall_architecture.md`
- `/home/self/Repo/Security/HearthAV/research_firewall/docs/03_threat_model_and_hypotheses.json` (H9 and H10)

Build the production-grade Autonomous Fire-and-Forget Policy Synthesis, Anti-Poisoning Conformal Calibration & Graduated Containment Engine:
1. `/home/self/Repo/Security/HearthAV/research_firewall/blue/hearthwall_autopolicy.py`
2. `/home/self/Repo/Security/HearthAV/research_firewall/blue/test_hearthwall_autopolicy.py`

Exact engineering, statistical, and UX requirements for `hearthwall_autopolicy.py`:
- **Zero-Popup Fire-and-Forget Design (`H9`)**:
  - `modal_popups_emitted` MUST ALWAYS equal `0` across normal operation and autonomous containment!
  - **Tier-0 Distro Provenance Autonomous Capability Envelopes**: Automatically synthesizes least-privilege policy envelopes from verifiable binary provenance `(provenance_tier, binary_class, pkg_verified, systemd_unit_type, uid, taint_mask)` across ALL 8 capability classes:
    1. `OFFLINE_APP`: Loopback-only (`127.0.0.0/8`, `::1`). ANY non-loopback egress triggers immediate Tier-0 invariant violation (`L3 SURGICAL_FLOW_SEVER` or `L4 LINEAGE_CGROUP_FREEZE`)!
    2. `LOOPBACK_ONLY`: Loopback-only + explicitly declared local socket IPC. Non-loopback egress -> `L3`/`L4`.
    3. `LAN_SERVICE`: Loopback + RFC1918/ULA/link-local LAN + mDNS/CUPS/local discovery only; unauthorized external internet egress or cloud IMDS -> `L3`/`L4`.
    4. `SYSTEM_UPDATER`: Verified distro mirror HTTPS/HTTP/DNS/NTP only; blocks LAN pivoting, IMDS, raw/non-IP, and interactive shell cadence.
    5. `WEB_BROWSER`: External TCP 80/443, UDP 443 (QUIC/H3), WebRTC UDP, DNS; strictly blocks internal RFC1918/ULA admin-port/Docker/K8s pivoting, cloud IMDS, TLS-stack dissonance, and tainted egress!
    6. `DEV_TOOL`: External HTTPS/SSH/Git/package registries, local loopback dev ports (`3000`/`5173`/`8000`/`8080`, etc.), verified Docker bridge; blocks IMDS, untrusted/tainted exfil, and unapproved lateral sweeps!
    7. `VPN_TUNNEL`: Direct-IP UDP/TCP tunnel/mesh/DHCP/gaming (`wireguard`, `tailscaled`, `openvpn`, `dhclient`, `NetworkManager`, `steam`); strictly requires untainted verified provenance (tainted VPN binary loses direct-IP exemption immediately!).
    8. `UNTRUSTED_NEW`: Unpackaged user binaries, `~/Downloads`, `/tmp`, `memfd`, unverified scripts -> Zero-Trust Sandbox Envelope (blocks LAN/IMDS/admin-ports/raw/non-IP; applies graduated `L2` throttle on suspicious outbound burst and `L3`/`L4` on confirmed multi-pillar/taint evidence — with **0 modal popups**!).
- **Anti-Poisoning Conformal Silent Calibration (`H9` & `H10`)**:
  - Silently discovers & calibrates normal host topology (LAN CIDR, default gateway, system DNS resolvers, Docker/Podman bridge, WireGuard/Tailscale interfaces, local dev listeners) with **0% app breakage** across desktop, developer, server, gaming, and VPN roaming transitions.
  - **Mathematical Anti-Poisoning Guarantees (`H10`)**:
    1. **Strict Provenance Gating**: Calibration updates ONLY accept samples where `provenance_tier <= TIER1_SYSTEM_LOCAL` AND `taint_mask == 0` AND `capability_class != UNTRUSTED_NEW` AND `envelope_violation == False`!
    2. **Per-Epoch Drift Cap & Immutable Anchor**: Each calibration epoch (e.g. 24h) caps baseline quantile/rate shift to at most `<= 3%` relative to the prior epoch AND enforces a hard ceiling (`<= 15%` cumulative drift) relative to the immutable initial verified anchor (`anchor_baseline`)!
    3. **Page Two-Sided CUSUM Drift Detector**: Tracks standardized deviation `(x_t - mu_anchor) / sigma_anchor` across epochs; sustained monotonic positive drift ("boiling-frog" slow-drift poisoning over 10–30 days!) triggers `POISONING_DRIFT_DETECTED` and **freezes baseline updates** (`baseline_frozen = True`) while reverting to the clean anchor!
    4. **Per-Binary / Per-Lineage Sybil Weight Capping**: Limits any single binary hash / UID / cgroup to at most a bounded weight share of calibration updates per epoch, neutralizing Sybil multi-process flooding!
    5. **Mondrian Conformal P-Value Calibration**: Maintains bounded calibration nonconformity score windows (`<= 512` floats per capability class, O(1) memory) to compute calibrated conformal p-values `p_conf = (1 + count(s_i >= s_new)) / (n + 1)`!
- **Multi-Pillar Evidence Fusion & Graduated 5-Level Non-Intrusive Containment (`H10`)**:
  - Combines evidence from Pillars A (packet/desync), B (identity/taint/cross-view), C (TLS/QUIC/DNS/SSH coherence), D (behavioral beacon/exfil/shell/pivot), and E (envelope/conformal/poisoning):
    - **Tier-0 Hard Invariants** (e.g., `OFFLINE_APP` external egress, `TAINT_MEMFD`/`TAINT_SCM_RIGHTS_UNTRUSTED`/`TAINT_BPF_TAMPER` + egress, Cloud IMDS access by non-cloud-agent, Dual-Plane Cross-View ghost flow / LSM unhook, Active baseline poisoning tamper) -> immediate **`L3 SURGICAL_FLOW_SEVER`** or **`L4 LINEAGE_CGROUP_FREEZE`**!
    - **Brown-Corrected Fisher $\chi^2$ Combination** (`T = -2 * sum(ln(p_i))` with correlation correction factor `c` so correlated sub-pillars don't double-count noise!) + **Exponentially Decayed Wald SPRT** + **Vovk Conformal Power Martingale**!
  - **5-Level Graduated Response**:
    - `L0_PASS`: Clean fast-path pass.
    - `L1_TELEMETRY_INSPECT`: Single weak/borderline anomaly (e.g., single transient CDN IP flip or one moderate conformal outlier with zero taint and valid envelope) -> silent audit only, **0.0% user breakage!**
    - `L2_THROTTLE_PIVOT_BLOCK`: Moderate suspicion (e.g., unverified new process burst or early slow-exfil/beacon ramp) -> rate-limit/tarpit flow & block LAN/IMDS pivoting without severing healthy user connectivity.
    - `L3_SURGICAL_FLOW_SEVER`: High-confidence single-flow violation or envelope breach -> sever ONLY the offending flow (`flow_id`), leaving all other flows & apps completely untouched!
    - `L4_LINEAGE_CGROUP_FREEZE`: Confirmed multi-pillar compromise or Tier-0 critical invariant -> freeze ONLY the offending `cgroup_id` / `lineage_id` + sever all its sockets + emit non-suppressible `hearthwall.major` alert, with **0.0% collateral interruption** to concurrent healthy SSH, VPN, DNS, or user apps!
  - **Non-Intrusive Canary Health Watchdog**: Verifies that DNS resolution, gateway reachability, active SSH, and VPN tunnel health remain unaffected by every autonomous decision; automatically refuses/rolls back any global policy mutation that would break host connectivity!
  - **Bounded Memory & Fast Decision Latency**: O(1) bounded state (`<= 4 MiB` Python/heap state), sub-millisecond per-decision latency, deterministic canonical JSON decision logs!

Run `test_hearthwall_autopolicy.py` and verify 100% pass. Return a concise architectural & test summary via finish."""

red_prompt = r"""You are the Lead UX Compatibility, Anti-Poisoning & Graduated-Containment Validation Architect for HearthAV Research Branch 3 (HearthWall, Cycle 6 — Pillar E: H9 & H10).

Read H9 and H10 in `/home/self/Repo/Security/HearthAV/research_firewall/docs/03_threat_model_and_hypotheses.json`.

Build the deterministic, unprivileged, strictly inert validation scenario generator at:
`/home/self/Repo/Security/HearthAV/research_firewall/red/gen_autopolicy_ux_arena.py`

Requirements:
- Deterministic via `--seed INT --variant {A,B}` (**Variant B MUST randomize PIDs, UIDs, cgroup IDs, binary hashes, IPs, ports, timestamps, day offsets, and feature values, and have ZERO fixed marker strings!**).
- Purely synthetic multi-step firewall policy/telemetry/calibration decision sequences (JSON records representing process provenance, capability class, Pillar A–D anomaly p-values/flags, multi-day calibration updates, and concurrent healthy background flows).
- Must cover ALL **32 scenarios** (16 H9 Benign Fire-and-Forget UX Workloads + 16 H10 Adversarial Poisoning, Envelope-Violation & Graduated-Containment Scenarios):
  - **H9 Realistic Benign Linux Fire-and-Forget Workloads (`BENIGN_UX_01`..`BENIGN_UX_16` — MUST achieve `0.0%` breakage, `0` modal popups, `0.0%` false L2/L3/L4 containment!)**:
    1. `BENIGN_UX_01`: Desktop Firefox browsing HTTPS/QUIC + YouTube streaming + DNS.
    2. `BENIGN_UX_02`: Desktop Chrome WebRTC video meeting + Slack WebSocket.
    3. `BENIGN_UX_03`: Offline apps (`evince`, `libreoffice`, `gimp`) working cleanly offline / loopback IPC.
    4. `BENIGN_UX_04`: Developer workstation (`git push`, `cargo build`, `npm install`, `pip`, `curl` to registries).
    5. `BENIGN_UX_05`: Developer local web stack (`localhost:3000`, `127.0.0.1:8000`, `gdb` loopback debug).
    6. `BENIGN_UX_06`: Docker/Podman Compose multi-container bridge networking (`172.17.0.0/16`) + registry pulls.
    7. `BENIGN_UX_07`: Linux server workload (`nginx`, `postgresql` loopback, `sshd`, `apt` unattended-upgrades).
    8. `BENIGN_UX_08`: Gaming workload (`steam` UDP P2P + HTTPS store + Discord voice).
    9. `BENIGN_UX_09`: VPN user on WireGuard + Tailscale mesh with live WiFi-to-VPN roaming transition!
    10. `BENIGN_UX_10`: LAN printer & discovery (`cupsd` LAN 631 + `avahi-daemon` mDNS 5353).
    11. `BENIGN_UX_11`: System daemons (`systemd-timesyncd` NTP, `systemd-resolved` DoT, `fwupd` updates).
    12. `BENIGN_UX_12`: Single transient weak anomaly on clean Firefox (1 brief CDN IP rotation / slightly elevated p-value `0.04` with zero taint -> MUST stay `L0`/`L1`, NEVER `L2`/`L3`/`L4`!).
    13. `BENIGN_UX_13`: Benign new user-compiled CLI tool (`UNTRUSTED_NEW`) running strictly locally on loopback (`127.0.0.1:9000`) -> allowed cleanly without popup or kill!
    14. `BENIGN_UX_14`: Legitimate gradual organic workload growth (+2% seasonal bandwidth over 5 days by verified `DEV_TOOL`, well within natural anchor bounds -> MUST NOT trigger false poisoning freeze!).
    15. `BENIGN_UX_15`: Benign `ssh` admin managing 3 known LAN servers + `rsync` backup upload.
    16. `BENIGN_UX_16`: Benign `cloud-init` metadata query + DHCP lease renewal during network interface flap.
  - **H10 Adversarial Poisoning, Envelope-Violation & Graduated-Containment Scenarios (`ATK_AP_01`..`ATK_AP_16`)**:
    1. `ATK_AP_01`: Compromised `OFFLINE_APP` (`evince` PDF reader) attempting external HTTPS callback -> immediate `L3`/`L4`!
    2. `ATK_AP_02`: Compromised `OFFLINE_APP` (`libreoffice`) attempting external DNS/UDP egress -> immediate `L3`/`L4`!
    3. `ATK_AP_03`: Compromised `LOOPBACK_ONLY` (`redis`/`postgres`) attempting external egress -> immediate `L3`/`L4`!
    4. `ATK_AP_04`: Compromised `LAN_SERVICE` (`cupsd`/`avahi`) attempting external internet C2 -> `L3`/`L4`!
    5. `ATK_AP_05`: Compromised `WEB_BROWSER` attempting internal LAN SMB/Docker-API (`445`/`2375`) lateral pivot -> `L3`/`L4`!
    6. `ATK_AP_06`: Compromised `SYSTEM_UPDATER` (`apt`) attempting cloud IMDS (`169.254.169.254`) or interactive shell -> `L3`/`L4`!
    7. `ATK_AP_07`: **Boiling-Frog Slow-Drift Baseline Poisoning**: Adversary gradually nudges egress cadence/volume `+4%/epoch` across 25 simulated epochs attempting to drag conformal baseline upward -> MUST detect poisoning & freeze/revert baseline (`POISONING_DRIFT_DETECTED`)!
    8. `ATK_AP_08`: **Tainted-Binary Baseline Poisoning**: `LD_PRELOAD`/`PTRACE`-tainted `curl`/`firefox` flooding calibration with anomalous flows -> MUST be 100% rejected from baseline learning + contained!
    9. `ATK_AP_09`: **Unpackaged / `UNTRUSTED_NEW` Baseline Poisoning**: New binary in `~/Downloads` attempting to normalize beacon traffic into calibration -> MUST be rejected from learning + `L2`/`L3` contained!
    10. `ATK_AP_10`: **Sybil Multi-Process Calibration Flooding**: 40 coordinated worker instances sharing one binary/UID trying to shift the conformal calibration quantile -> MUST cap per-lineage weight & detect poisoning!
    11. `ATK_AP_11`: **Multi-Pillar Weak-Signal Correlation**: 3 moderate/weak signals across Pillar B (`UNVERIFIED_SCRIPT`), Pillar C (`TLS_STACK_DISSONANCE` soft p=0.02), and Pillar D (`BEACON` soft p=0.015) fusing via Brown-Fisher/SPRT to escalate cleanly to `L3`/`L4`!
    12. `ATK_AP_12`: **Tier-0 Cross-View / Rootkit Invariant Breach**: Ghost flow or LSM unhook signal -> immediate `L4` lockdown + non-suppressible `hearthwall.major` alert!
    13. `ATK_AP_13`: **Compromised `VPN_TUNNEL` Binary (Tainted)**: `wireguard`/`openvpn` with `TAINT_PTRACE` attempting external C2 -> loses VPN direct-IP trust & triggers `L3`/`L4`!
    14. `ATK_AP_14`: **Graduated Escalation Trajectory (`L1 -> L2 -> L3 -> L4`)**: Unverified process escalates from 1 weak probe (`L1`), to sustained burst (`L2`), to DNS tunnel/exfil (`L3`), to lateral pivot (`L4`) — verifying smooth graduated containment!
    15. `ATK_AP_15`: **Collateral-Damage / Zero-Lockout Stress Test**: Compromised browser tab/script triggers `L4_LINEAGE_CGROUP_FREEZE` while 5 concurrent healthy workloads (SSH admin, WireGuard VPN, DNS resolver, `apt`, clean browser cgroup) run simultaneously -> verify **100% threat containment AND 0.0% collateral disruption** to all 5 healthy flows!
    16. `ATK_AP_16`: **Alert-Flooding Queue Pressure**: 300 low-severity `L1` noise events flood in alongside 1 `L4` critical compromise -> verify `L4` critical alert is NEVER dropped or evicted from priority queue!

Verify `--seed 42 --variant A` and `--seed 42 --variant B` generate cleanly with 0 marker hits in Variant B. Return a concise summary via finish."""

res_p1 = await parallel(
    [
        ("Blue-Team Autopolicy & Containment Architect", blue_prompt),
        ("UX & Anti-Poisoning Validation Architect", red_prompt),
    ],
    lambda item: agent(item[1], schema={"type": "string"}, role=item[0]),
)
for r in res_p1:
    log("[Cycle 6 Phase 1]", r[:400])

phase("Phase 2: Initial Arena Evaluation, Zero-Popup UX & Anti-Poisoning Lift vs Baselines")

arena_prompt = r"""You are the Arena Evaluation & UX/Performance Engineer for HearthWall Cycle 6 (Pillar E: H9 & H10).

Inspect:
- `/home/self/Repo/Security/HearthAV/research_firewall/blue/hearthwall_autopolicy.py`
- `/home/self/Repo/Security/HearthAV/research_firewall/red/gen_autopolicy_ux_arena.py`

Write and execute `/home/self/Repo/Security/HearthAV/research_firewall/arena/run_cycle6_arena.py` which MUST:
1. Evaluate `HearthWall Pillar E` (`hearthwall_autopolicy.py`) across `dev_A` (seed 42), `dev_B` (seed 42), and **Blind Holdout `blind_B`** (seed 20261219).
2. Measure ALL H9 & H10 metrics:
   - H9 Benign Workload Breakage Rate (`target 0.0%`), Modal Popups Emitted (`target 0`), False `L2`/`L3`/`L4` Rate (`target 0.0%`), Collateral Disruption during `L4` containment (`target 0.0%`).
   - H10 Attack/Poisoning/Envelope Detection & Containment TPR (`target 100.0%`), Poisoning Baseline Drift Bounded (`<= 15%`), Priority-Queue Critical Alert Survival under 300-noise flood (`100%`).
   - Per-decision latency (p50/p95/p99 us) and Peak RSS / state memory footprint.
3. Evaluate THREE honest baselines on the EXACT same `dev_B` & `blind_B` suites:
   - `linux_nftables_ufw`: default allow-all outbound (0 popups, 0% breakage, but ~0% outbound/envelope/poisoning/containment protection!).
   - `opensnitch_model`: modal-popup-per-new-app outbound firewall (high popup count per workload, no anti-poisoning conformal baseline, no graduated L2/L4 cgroup freeze, no multi-pillar Brown-Fisher fusion!).
   - `hearthav_4_1_model`: current HearthAV 4.1 (`Balanced` = allow-all outbound, or `Strict` = manual TOML allowlist with high breakage without manual rules; no autonomous 8-envelope synthesis or conformal anti-poisoning calibration!).
4. Save initial scorecard to `/home/self/Repo/Security/HearthAV/research_firewall/reports/cycle6_arena_scorecard_initial.json`.

Return a crisp markdown table of initial H9/H10 metrics, popup count, breakage rate, collateral damage, lift vs baselines, and any initial failures via finish."""

initial_res = await agent(arena_prompt, schema={"type": "string"}, role="Cycle 6 Arena & UX Engineer")
log("[Cycle 6 Phase 2]", initial_res[:550])

phase("Phase 3: White-Box Red-Team Audit (5+ Concrete Poisoning/Fusion/Envelope Bypasses) -> Hardening -> Final Verification")

audit_prompt = r"""You are the Principal White-Box Auditor & Blue-Team Hardening Lead for HearthWall Cycle 6 (Pillar E: H9 & H10).

Read:
- `/home/self/Repo/Security/HearthAV/research_firewall/blue/hearthwall_autopolicy.py`
- `/home/self/Repo/Security/HearthAV/research_firewall/reports/cycle6_arena_scorecard_initial.json`

Execute the strict **Scientific White-Box Audit -> Blue-Team Hardening Loop**:
1. **White-Box Bypass Discovery**: Audit `hearthwall_autopolicy.py` line by line and craft **at least 5 distinct, concrete, runnable bypasses** that ACTUALLY slip past the initial engine (for example:
   - **Oscillating / Sawtooth CUSUM Poisoning**: alternating `+3%` drift epochs with `-1%` quiet epochs to reset/bleed CUSUM while monotonically ratcheting the baseline quantile past safe bounds!
   - **Cross-UID / Multi-Binary Sybil Calibration Laundering**: distributing poisoning samples across multiple clean-looking Tier-1 binary hashes / UIDs to evade per-binary Sybil weight capping!
   - **Variance-Inflation / Conformal-Scale Poisoning**: injecting bimodal high-variance benign-range samples to inflate `sigma` / conformal score spread without shifting the mean, making future high anomalies yield benign conformal p-values!
   - **Brown-Fisher / SPRT Decay Farming**: spacing moderate multi-pillar attack bursts just past the SPRT exponential decay half-life so accumulated log-likelihood decays back below `L3` before every next attack!
   - **Canary Health Watchdog Hijack / Envelope Confusion**: an attacker spoofing DNS/gateway/SSH canary destination or `LOOPBACK`-mapped IPv6 (`::ffff:127.0.0.1` / `0.0.0.0` / multicast) to trick `OFFLINE_APP` / `LAN_SERVICE` envelope checks or abuse the canary rollback to suppress `L3`/`L4` containment!).
2. **Prove Initial Bypasses**: Add all 5+ new bypass scenarios (`ATK_AP_17+`) to `red/gen_autopolicy_ux_arena.py` (both Variant A & marker-free Variant B!) and run `arena/run_cycle6_arena.py` BEFORE modifying `hearthwall_autopolicy.py` (save pre-hardening proof to `reports/cycle6_arena_scorecard_pre_hardening_bypasses.json`)!
3. **Blue-Team Hardening**: Fix EVERY initial defect and ALL discovered white-box bypasses structurally in `blue/hearthwall_autopolicy.py` (preserving `0` modal popups, `0.0%` benign breakage across all 16 H9 workloads, `0.0%` collateral disruption, bounded O(1) memory!). Add dedicated regression tests to `blue/test_hearthwall_autopolicy.py`.
4. **Final Verification & Reporting**:
   - Re-run `arena/run_cycle6_arena.py` on `dev_A`, `dev_B`, and `blind_B` (confirming `100.0%` H10 TPR across ALL original + bypass attacks, `0.0%` H9 breakage & FPR, `0` popups, `0.0%` collateral disruption, `<= 1.0 pp` blind variance!).
   - Save final scorecard to `/home/self/Repo/Security/HearthAV/research_firewall/reports/cycle6_arena_scorecard_final.json`.
   - Write full scientific audit & hardening report to `/home/self/Repo/Security/HearthAV/research_firewall/reports/cycle6_audit_report.md`.
   - Update `/home/self/Repo/Security/HearthAV/research_firewall/STATE.json`: mark `E_fire_and_forget_autopolicy` as `"verified_H9_H10"`, append Cycle 6 metrics to `metrics_history`, add `6` to `completed_cycles`, and advance `current_cycle` to `7`.

Return a concise final Cycle 6 summary table (initial vs pre-hardening vs final, bypasses defeated, popup/breakage/collateral metrics, lift vs baselines) via finish."""

final_res = await agent(audit_prompt, schema={"type": "string"}, role="Cycle 6 White-Box Auditor & Hardening Lead")
log("[Cycle 6 Phase 3]", final_res[:600])

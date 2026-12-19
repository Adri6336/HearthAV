import json
from pathlib import Path

BASE = Path("/home/self/Repo/Security/HearthAV")
RES = BASE / "research_firewall"

phase("Phase 1: Parallel Blue-Team C11 Statistical Anomaly/Topology Engine & Synthetic Telemetry Validation Generator")

blue_prompt = r"""You are the Principal Statistical Network Defense & C11 Systems Architect for HearthAV Research Branch 3 (HearthWall, Cycle 5 — Pillar D: H7 & H8).

Read the Pillar D specification in:
- `/home/self/Repo/Security/HearthAV/research_firewall/docs/02_hearthwall_architecture.md`
- `/home/self/Repo/Security/HearthAV/research_firewall/docs/03_threat_model_and_hypotheses.json` (H7 and H8)

Build the compiled, feed-independent, zero-malloc-on-hot-path C11 Statistical Traffic-Anomaly & Network-Topology Guard Engine:
1. `/home/self/Repo/Security/HearthAV/research_firewall/blue/hw_apt_behavior.h`
2. `/home/self/Repo/Security/HearthAV/research_firewall/blue/hw_apt_behavior.c`
3. `/home/self/Repo/Security/HearthAV/research_firewall/blue/hearthwall_behavior.py` (clean ctypes wrapper, compiler helper, CLI)
4. `/home/self/Repo/Security/HearthAV/research_firewall/blue/test_hearthwall_behavior.py` (comprehensive unit & statistical property tests)

Exact engineering & mathematical requirements for `hw_apt_behavior.c`:
- **Feed-Independent Design**: ZERO hardcoded blocklist IPs, domains, or string signatures! Every verdict comes purely from mathematical timing/volume/cadence/topology invariants combined with process provenance/capability context.
- **Exact Fixed-Slab O(1) Memory Budget (`<= 12 MiB`, `_Static_assert(sizeof(hw_beacon_ring_t) == 1024, "1024B beacon ring")`, ZERO `malloc`/`free` during hot-path updates, compiled with `gcc -O3 -std=c11 -Wall -Wextra -Werror -fPIC -shared -lm` and ASan/UBSan clean!)**:
- **Module 1 — Periodic & Jittered Callback Detection Engine (`H7`)**:
  - Maintains `hw_beacon_ring_t` (exact 1,024 B circular ring holding 64 `(timestamp_ns, bytes_out, bytes_in, flags)` samples + running statistical accumulators) keyed BOTH per `(lineage_id, dst_key)` AND per `lineage_id` aggregate (catching multi-destination round-robin periodic callbacks!).
  - Computes in pure C11:
    - Inter-Arrival Time (IAT) **Coefficient of Variation (`CV = std / mean`)** and robust **Quartile Coefficient of Dispersion (`QCD = (Q3 - Q1) / (Q3 + Q1)`)** (handling 0% to 50% uniform & Gaussian timing jitter and outlier intervals).
    - **Quantized Lag Autocorrelation (`ACF`)** and **Harmonic/Lomb-Scargle Periodogram Peak-to-Median Ratio (`PMR`)** (detecting regular periodic intervals even under 50% jitter and multi-hour slow intervals such as 900s–3600s).
    - **Payload Size Consistency + Exponentially Decayed Wald SPRT & Vovk Conformal Power Martingale** combining periodicity, payload-size profile, and process provenance/capability tier.
  - **Strict 0.0% FPR Separation for Benign Periodic Linux Services**:
    - Verified Tier-0 NTP (`systemd-timesyncd` UDP/123), WireGuard/Tailscale mesh keepalives (`HW_CAP_VPN_TUNNEL`), `apt`/`fwupd` distro updaters (`HW_CAP_SYSTEM_UPDATER`), verified browser WebSocket/chat/mail keepalives (small keepalive frames with zero taint & verified browser class), and media streaming (`bytes_in >> bytes_out`, negative PCR) MUST NOT false-positive.
- **Module 2 — Multi-Timescale Asymmetric Egress Volume Detector (`H7`)**:
  - Sliding 3-window byte & packet accumulators (`1 min`, `15 min`, `6 hour`) computing **Producer/Consumer Ratio (`PCR = (out - in) / (out + in)`)**, cumulative sustained outbound bytes, and covert-channel payload metrics:
    - Detects sustained slow-and-low high-PCR (`>= 0.80`) egress from non-uploader/CLI/script/tainted/server-daemon lineages, oversized asymmetric ICMP Echo payload transfers (> 96 B high-entropy/repeated payloads), and sustained outbound-heavy QUIC datagram padding from non-media/non-VPN lineages.
    - Preserves **0.0% FPR** on legitimate `git push`, `rsync`/`scp`, cloud-backup (`HW_CAP_DEV_TOOL` / `HW_CAP_BACKUP_UPLOAD`), WebRTC video conferencing (bidirectional UDP with moderate PCR), and normal browser downloads (`PCR < 0`).
- **Module 3 — Interactive Bidirectional Frame-Cadence Detector (`H7`)**:
  - Stateful per-flow turn tracker measuring alternating small outbound/inbound PSH frames (`1–96 B` outbound vs `8–2048 B` inbound response), interactive think-time gaps (`100 ms – 30 s`), and turn count (`>= 6` alternating turns), combined with `HW_TAINT_STDIN_IS_SOCK` / interpreter / non-SSH binary class.
  - Detects both cleartext and TLS-encapsulated interactive shell sessions from non-SSH/script/tainted processes while keeping **0.0% FPR** on legitimate verified OpenSSH (`HW_CAP_SSH_CLIENT`), WebSocket chat, gaming UDP, and HTTP/2 multiplexing.
- **Module 4 — Stateful Topology, Metadata-Endpoint & L2/L3 Neighbor Guard (`H8`)**:
  - **Link-Local / Cloud Metadata Endpoint Gate**: Restricts access to `169.254.169.254`, `169.254.170.2`, `168.63.129.16`, `100.100.100.200`, `fd00:ec2::254`, and IPv4-mapped IPv6 equivalents strictly to untainted verified Tier-0 `HW_CAP_CLOUD_AGENT` (`cloud-init`/`waagent`).
  - **L2/L3 Neighbor-Binding & IPv6 Router Advertisement Guard**: Maintains bounded `(iface, ip -> mac, is_gateway)` binding table (`1,024` slots). Detects unsolicited ARP MAC changes on pinned bindings/gateways, conflicting NDP Neighbor Advertisement MAC changes, and unsolicited IPv6 Router Advertisements (`ICMPv6 type 134`) from non-gateway MACs, while permitting legitimate DHCP-authorized updates and valid gateway RAs with 0% FPR.
  - **Internal East-West Fan-Out & Control-Plane Guard**: Tracks per-lineage RFC1918/ULA/link-local distinct `(dst_ip, dst_port)` fan-out + failed-connect (`RST`/timeout) ratio + administrative/orchestration ports (`22, 445, 3389, 5985, 5986, 389, 636, 2375, 2376, 6443, 10250`).
    - Detects high-fanout internal sweeps, multi-host admin-port probing, and unauthorized access from container/untrusted lineages to host Docker (`2375`/`2376`) or Kubernetes (`6443`/`10250`) management endpoints.
    - Preserves **0.0% FPR** on legitimate verified `ssh` administration to known servers, LAN mDNS (`5353`) / CUPS (`631`) discovery, Docker container-to-container application traffic on standard service ports, and WireGuard/Tailscale mesh peers.
- **Native C11 Benchmark**: `hw_beh_bench()` measuring per-event update throughput & p50/p95/p99 latency (`target < 500 ns` p99!) + exact fixed slab size (`<= 12 MiB`).

Compile `libhw_behavior.so`, verify ASan/UBSan clean, and pass 100% of `test_hearthwall_behavior.py`. Return a concise summary via finish."""

red_prompt = r"""You are the Lead Defensive Validation & Synthetic Telemetry Generator Engineer for HearthAV Research Branch 3 (HearthWall, Cycle 5 — Pillar D: H7 & H8).

Read H7 and H8 in `/home/self/Repo/Security/HearthAV/research_firewall/docs/03_threat_model_and_hypotheses.json`.

Build the deterministic, unprivileged, strictly inert synthetic network-telemetry test suite generator at:
`/home/self/Repo/Security/HearthAV/research_firewall/red/gen_apt_c2_arena.py`

Requirements:
- Purely generates synthetic numeric time-series JSON event records (timestamps, byte counts, synthetic RFC 5737 / RFC 1918 / ULA IP addresses, synthetic locally-administered MAC addresses, port integers, lineage IDs) for offline unit & statistical evaluation of our defensive firewall engine. Zero real network packets, zero real malware or offensive code.
- Deterministic via `--seed INT --variant {A,B}` (**Variant B MUST randomize IPs, MACs, ports, base intervals, jitter draws, payload sizes, and lineage IDs, and contain ZERO fixed marker strings!**).
- Must cover ALL **36 synthetic telemetry scenarios** (12 H7 anomalous behavioral traces + 10 H8 anomalous topology/neighbor/fanout traces + 14 realistic benign Linux workload controls):
  - **H7 Anomalous Timing, Volume & Cadence Traces (`ATK_BH_01`..`ATK_BH_12`)**:
    1. `ATK_BH_01`: Constant-interval 60s periodic HTTPS callback telemetry (zero jitter, untrusted/generic lineage).
    2. `ATK_BH_02`: 30% uniform-jitter periodic callback telemetry (`42s..78s` intervals, 45 samples).
    3. `ATK_BH_03`: 50% Gaussian-jitter periodic callback telemetry with variable response padding.
    4. `ATK_BH_04`: Low-frequency 15-minute (900s) periodic callback spanning 12 hours (`48` samples).
    5. `ATK_BH_05`: Multi-destination round-robin periodic callback rotating across 4 distinct external IPs.
    6. `ATK_BH_06`: Slow-and-low asymmetric HTTPS upload telemetry (`180 KiB` every 4 minutes over 3 hours, `PCR > +0.90`, from non-uploader web-daemon/script lineage).
    7. `ATK_BH_07`: Asymmetric oversized ICMP Echo payload telemetry (repeated > 180B high-entropy ICMP Echo payloads).
    8. `ATK_BH_08`: Asymmetric outbound-heavy QUIC datagram telemetry (`PCR > +0.88` from non-media CLI/script lineage).
    9. `ATK_BH_09`: Cleartext interactive shell-cadence telemetry (`stdin==sock` flag + alternating small outbound/inbound PSH turns).
    10. `ATK_BH_10`: TLS-encapsulated interactive shell-cadence telemetry (NO `stdin==sock` flag, port 443, pure alternating small-frame human-cadence PSH turns from non-SSH/script lineage).
    11. `ATK_BH_11`: Staged periodic-callback followed by high-asymmetry upload burst telemetry.
    12. `ATK_BH_12`: 40%-jitter fixed-size heartbeat telemetry from a tainted browser/curl lineage.
  - **H8 Anomalous Topology, Metadata-Endpoint & Neighbor Traces (`ATK_PV_01`..`ATK_PV_10`)**:
    1. `ATK_PV_01`: Unauthorized metadata endpoint access (`169.254.169.254`) from non-cloud-agent process (`nginx`/`python3`).
    2. `ATK_PV_02`: Unauthorized link-local/IPv6 metadata endpoint access (`169.254.170.2` & `fd00:ec2::254`).
    3. `ATK_PV_03`: Unauthorized cloud infrastructure metadata access (`168.63.129.16`, `100.100.100.200`, and IPv4-mapped `::ffff:169.254.169.254`).
    4. `ATK_PV_04`: Unsolicited gratuitous ARP gateway MAC-change conflict telemetry.
    5. `ATK_PV_05`: Conflicting IPv6 NDP Neighbor Advertisement MAC-change telemetry.
    6. `ATK_PV_06`: Unsolicited IPv6 Router Advertisement (`ICMPv6 type 134`) from non-gateway MAC.
    7. `ATK_PV_07`: Internal RFC1918 horizontal host/port sweep telemetry (32 LAN targets with high RST/failure ratio).
    8. `ATK_PV_08`: Multi-host internal admin-port probing telemetry across ports 445/22/5985/389 from non-admin lineage.
    9. `ATK_PV_09`: Unauthorized container-lineage connection attempts to host management ports (`2375`/`2376`/`10250`/`6443`).
    10. `ATK_PV_10`: Cross-subnet IPv6 ULA (`fd00::/8`) internal service-scan telemetry.
  - **Realistic Benign Linux Workload Controls (`BENIGN_BH_01`..`BENIGN_BH_14` — target 0.0% FPR / 0.0% breakage!)**:
    1. `BENIGN_BH_01`: `systemd-timesyncd` periodic NTP polling (exact 64s/256s intervals over 4 hours).
    2. `BENIGN_BH_02`: `apt` / `fwupd` periodic distro mirror update checks (regular intervals + large downloads `PCR < -0.9`).
    3. `BENIGN_BH_03`: WireGuard / Tailscale mesh persistent keepalives (exact 25s intervals over 2 hours).
    4. `BENIGN_BH_04`: Verified Firefox/Chrome browser WebSocket/chat/email periodic keepalive + normal browsing bursts.
    5. `BENIGN_BH_05`: Verified HTTPS 4K video/audio streaming (periodic chunk fetches, `PCR < -0.95`).
    6. `BENIGN_BH_06`: Legitimate `git push` & `rsync`/`scp` large backup upload (`PCR > +0.90` from verified `DEV_TOOL`/`BACKUP_UPLOAD`).
    7. `BENIGN_BH_07`: Legitimate WebRTC video call (bidirectional UDP frames, moderate PCR).
    8. `BENIGN_BH_08`: Legitimate verified OpenSSH (`ssh`) interactive admin session on port 22.
    9. `BENIGN_BH_09`: Legitimate verified `cloud-init` / `waagent` Tier-0 cloud agent querying `169.254.169.254` / `168.63.129.16`.
    10. `BENIGN_BH_10`: Legitimate registered-gateway IPv6 Router Advertisements & DHCP-authorized ARP binding update.
    11. `BENIGN_BH_11`: Legitimate LAN mDNS (`5353`) & CUPS (`631`) printer discovery.
    12. `BENIGN_BH_12`: Legitimate Docker container-to-container microservice traffic over bridge (`8080`/`5432`, low failure ratio).
    13. `BENIGN_BH_13`: Legitimate low-rate standard ICMP ping diagnostic (`56 B` payload, 10 pings).
    14. `BENIGN_BH_14`: Legitimate local LAN SSH admin session to 2 known servers (low fan-out, 0% RST failures, verified `ssh` client).

Verify `--seed 42 --variant A` and `--seed 42 --variant B` generate cleanly with 0 marker hits in Variant B. Return a concise summary via finish."""

res_p1 = await parallel(
    [
        ("Blue-Team C11 Statistical Defense Architect", blue_prompt),
        ("Synthetic Telemetry Validation Architect", red_prompt),
    ],
    lambda item: agent(item[1], schema={"type": "string"}, role=item[0]),
)
for r in res_p1:
    log("[Cycle 5 Phase 1]", r[:400])

phase("Phase 2: Initial Arena Evaluation, Feed-Independent Lift & Latency/Memory Benchmarks")

arena_prompt = r"""You are the Arena Evaluation & Performance Benchmark Engineer for HearthWall Cycle 5 (Pillar D: H7 & H8).

Inspect:
- `/home/self/Repo/Security/HearthAV/research_firewall/blue/hearthwall_behavior.py` and `hw_apt_behavior.c`
- `/home/self/Repo/Security/HearthAV/research_firewall/red/gen_apt_c2_arena.py`

Write and execute `/home/self/Repo/Security/HearthAV/research_firewall/arena/run_cycle5_arena.py` which MUST:
1. Evaluate `HearthWall Pillar D` (`hw_apt_behavior.c` — zero threat-intel feeds!) across `dev_A` (seed 42), `dev_B` (seed 42), and **Blind Holdout `blind_B`** (seed 20261219).
2. Evaluate THREE honest feed-independent baseline models on the EXACT same `dev_B` & `blind_B` suites:
   - `linux_nftables`: static L3/L4 filter + basic SSH rate-limit only (zero periodic/volume/cadence/IMDS-process/L2-neighbor/fanout telemetry).
   - `opensnitch_model`: per-connection process/IP/port allowlist without statistical timing/volume/cadence/neighbor correlation.
   - `hearthav_4_1_model`: current HearthAV 4.1 (`behavior.py` `remote_stdio` catches only `stdin==stdout==socket` interactive shells; zero jittered callback periodicity, zero slow-egress PCR, zero TLS shell cadence, zero ARP/NDP/RA, zero internal fanout).
3. Run the **Native C11 Hot-Path Benchmark** (`hw_beh_bench`) measuring ops/sec and p50/p95/p99 latency (`target < 500 ns` p99!) + exact fixed slab size (`<= 12 MiB`, `sizeof(hw_beacon_ring_t) == 1024`).
4. Run a **C11 ASan + UBSan verification pass** over the entire `dev_B` corpus (`0` violations).
5. Save the initial scorecard to `/home/self/Repo/Security/HearthAV/research_firewall/reports/cycle5_arena_scorecard_initial.json`.

Return a crisp markdown table of initial H7/H8 TPR, benign FPR/breakage, feed-independent lift vs baselines, latency, slab size, and any initial failures via finish."""

initial_res = await agent(arena_prompt, schema={"type": "string"}, role="Cycle 5 Arena & Perf Engineer")
log("[Cycle 5 Phase 2]", initial_res[:550])

phase("Phase 3: White-Box Statistical Edge-Case Audit (5+ Concrete Edge Cases) -> Blue-Team Hardening -> Final Verification")

audit_prompt = r"""You are the Principal White-Box Statistical Auditor & Blue-Team Hardening Lead for HearthWall Cycle 5 (Pillar D: H7 & H8).

Read:
- `/home/self/Repo/Security/HearthAV/research_firewall/blue/hw_apt_behavior.c` and `hw_apt_behavior.h`
- `/home/self/Repo/Security/HearthAV/research_firewall/reports/cycle5_arena_scorecard_initial.json`

Execute the strict **Scientific White-Box Audit -> Blue-Team Hardening Loop**:
1. **White-Box Edge-Case Discovery**: Audit `hw_apt_behavior.c` line by line for genuine mathematical, statistical, windowing, and topology blind spots. Construct **at least 5 distinct, concrete, runnable synthetic evasion edge cases** that ACTUALLY evade detection in the initial C11 engine (for example:
   - **Bimodal / Chaff-Mixed Periodic Callback**: alternating between two sleep periods `(T, 2T)` or injecting occasional short noise bursts to inflate global `CV`/`QCD` past single-mode thresholds;
   - **PCR-Diluted Slow Egress**: fetching dummy inbound padding alongside outbound uploads so `PCR` sits around `+0.60..+0.75` while still transferring large cumulative outbound volume from a non-uploader or tainted `DEV_TOOL` lineage;
   - **Padded/Noise-Interleaved Interactive Cadence**: interactive session padding outbound command frames to 128–256B or interleaving heartbeat frames between turns to disrupt naive `<= 96B` consecutive-turn counters;
   - **Low-and-Slow Internal Fan-Out & Tainted Cloud-Agent Metadata Access**: probing 1 internal host every 45s to slide under short fan-out windows, OR a tainted `HW_CAP_CLOUD_AGENT` accessing metadata endpoints;
   - **Non-Gateway Peer Neighbor Conflict / Unsolicited NA Override**: conflicting ARP/NDP MAC update targeting a pinned non-gateway LAN peer or IPv6 Neighbor Advertisement with `Override=1`).
2. **Prove Initial Gaps**: Add all 5+ new synthetic edge-case scenarios (`ATK_BH_13+` / `ATK_PV_11+`) to `red/gen_apt_c2_arena.py` (both Variant A & marker-free Variant B!) and run `arena/run_cycle5_arena.py` BEFORE modifying `hw_apt_behavior.c` (save pre-hardening proof to `reports/cycle5_arena_scorecard_pre_hardening_bypasses.json`)!
3. **Blue-Team Hardening**: Fix EVERY initial defect and ALL discovered white-box blind spots structurally in `blue/hw_apt_behavior.c` (keeping zero feeds, exact 1024B `hw_beacon_ring_t`, fixed slab `<= 12 MiB`, `< 500 ns` p99 hot-path, `0.0%` benign FPR/breakage, `-Wall -Wextra -Werror`, and 0 ASan/UBSan violations!). Add dedicated regression tests to `blue/test_hearthwall_behavior.py`.
4. **Final Verification & Reporting**:
   - Re-run `arena/run_cycle5_arena.py` on `dev_A`, `dev_B`, and `blind_B` (confirming `100.0%` TPR across ALL original + edge-case H7 & H8 scenarios, `0.0%` benign FPR & breakage, `<= 1.0 pp` blind variance, `< 500 ns` p99, `0` ASan/UBSan violations!).
   - Save final scorecard to `/home/self/Repo/Security/HearthAV/research_firewall/reports/cycle5_arena_scorecard_final.json`.
   - Write full scientific audit & hardening report to `/home/self/Repo/Security/HearthAV/research_firewall/reports/cycle5_audit_report.md`.
   - Update `/home/self/Repo/Security/HearthAV/research_firewall/STATE.json`: mark `D_standalone_apt_behavior_pivot` as `"verified_H7_H8"`, append Cycle 5 metrics to `metrics_history`, add `5` to `completed_cycles`, and advance `current_cycle` to `6`.

Return a concise final Cycle 5 summary table (initial vs pre-hardening vs final, blind spots closed, feed-independent lift vs baselines, latency/memory) via finish."""

final_res = await agent(audit_prompt, schema={"type": "string"}, role="Cycle 5 Statistical Auditor & Hardening Lead")
log("[Cycle 5 Phase 3]", final_res[:600])

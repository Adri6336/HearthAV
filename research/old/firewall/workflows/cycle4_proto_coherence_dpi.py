import json
from pathlib import Path

BASE = Path("/home/self/Repo/Security/HearthAV")
RES = BASE / "research_firewall"

phase("Phase 1: Parallel Blue-Team C11 Zero-Decryption Protocol Coherence Engine & Red-Team Encrypted-C2 Arena")

blue_prompt = r"""You are the Principal Zero-Decryption Protocol & Cryptographic DPI Architect for HearthAV Research Branch 3 (HearthWall, Cycle 4 — Pillar C: H5 & H6).

Read the Pillar C specification in:
- `/home/self/Repo/Security/HearthAV/research_firewall/docs/02_hearthwall_architecture.md`
- `/home/self/Repo/Security/HearthAV/research_firewall/docs/03_threat_model_and_hypotheses.json` (H5 and H6)
- Also inspect HearthAV's existing TLS helper `/home/self/Repo/Security/HearthAV/HearthAV/core/crates/hearth-netlink/src/tls.rs` for JA4 conventions.

Build the compiled, zero-external-dependency, zero-malloc-on-hot-path C11 Zero-Decryption Protocol Coherence Engine:
1. `/home/self/Repo/Security/HearthAV/research_firewall/blue/hw_proto_dpi.h`
2. `/home/self/Repo/Security/HearthAV/research_firewall/blue/hw_proto_dpi.c`
3. `/home/self/Repo/Security/HearthAV/research_firewall/blue/hearthwall_proto.py` (clean ctypes wrapper, build helper, CLI)
4. `/home/self/Repo/Security/HearthAV/research_firewall/blue/test_hearthwall_proto.py` (comprehensive unit & RFC test vector suite)

Exact engineering & security requirements for `hw_proto_dpi.c`:
- **Self-Contained C11 Crypto Primitives (Zero External Libs, Fixed Slab `<= 12 MiB`, `gcc -O3 -std=c11 -Wall -Wextra -Werror -fPIC -shared`, ASan/UBSan clean!)**:
  - Clean RFC-verified `SHA-256`, `HMAC-SHA256`, `HKDF-Extract`, `HKDF-Expand-Label` (TLS 1.3 / QUIC label format), `AES-128` block cipher (for QUIC header protection mask), and `AES-128-GCM` (GHASH + CTR authenticated decryption for QUIC Initial packets!).
  - Verify RFC 9001 Appendix A.1 / RFC 9369 QUIC v1 & v2 Initial key derivation & decryption in unit tests!
- **Stateful TLS ClientHello / ServerHello Tap & JA4 Fingerprinting (`H5`)**:
  - Stateful per-flow tap supporting arbitrary TCP record splitting & chunking up to 4,096 wire bytes (e.g., 1-byte or 5-byte record fragmentation MUST still fully reassemble and parse the ClientHello!).
  - Parses TLS version (checking `supported_versions` extension `0x002b`), SNI (`0x0000`), ALPN (`0x0010`), ECH (`0xfe0d`), cipher suites, and extensions with exact GREASE filtering (`(v & 0x0f0f) == 0x0a0a`).
  - Computes exact FoxIO **JA4** string (`<t|q><ver><d|i><cc><ec><alpn>_<sha256_ciphers_12>_<sha256_exts_12>`).
  - **Binary-vs-TLS-Stack Coherence**: Associates each connecting binary profile (`HW_BIN_FIREFOX`, `HW_BIN_CHROME`, `HW_BIN_CURL`, `HW_BIN_APT`, `HW_BIN_PYTHON`, `HW_BIN_SSH`, `HW_BIN_RESOLVER`, `HW_BIN_VPN`, `HW_BIN_GENERIC`, etc.) with expected TLS stack traits (e.g. Firefox/Chrome browser profiles expect modern TLS 1.3 + GREASE/browser-like extension count & ALPN `h2`/`h3`; if `firefox` or `curl` suddenly emits an anomalous bare-IP/no-SNI/minimal-cipher Go/CobaltStrike/Sliver/Python JA4 or mismatches its pinned stack profile -> `HW_PROTO_REASON_TLS_STACK_DISSONANCE`!).
- **Real RFC 9000 / RFC 9001 / RFC 9369 QUIC v1 & v2 Initial Packet Unprotection (`H5`)**:
  - Detects QUIC Long Header Initial packets (`version == 0x00000001` v1 or `version == 0x6b3343cf` v2), parses DCID, SCID, token, length, computes `initial_secret` with the exact RFC public salt (ZERO MITM, ZERO private keys!), removes AES-128-ECB header protection (PN length & PN bytes), decrypts AES-128-GCM payload (verifying 16-byte GCM authentication tag!), extracts `CRYPTO` frame(s) (type `0x06`, supporting offset/fragment reassembly), and feeds the inner TLS 1.3 `ClientHello` into the exact same JA4Q / SNI / ALPN / DNS-binding / DoQ coherence pipeline!
  - Detects QUIC `doq` ALPN unauthorized DNS-over-QUIC bypass (`HW_PROTO_REASON_DOQ_BYPASS`) and QUIC bare-IP/SNI-DNS mismatch/stack dissonance!
- **Wire-Level DNS State Machine, RRset/TTL Binding & 5-Feature Tunneling / DoH / DoT / DoQ Gate (`H5`)**:
  - Parses real RFC 1035 wire DNS queries & responses with strict anti-loop compression pointer bounds (max 16 jumps, no backward/cycle/out-of-bounds pointers -> `HW_PROTO_REASON_DNS_MALFORMED`!).
  - Extracts `QNAME`, `QTYPE`, `RCODE`, and answer RRs (`A`, `AAAA`, `CNAME`, `HTTPS`/`SVCB`, `TXT`, `NULL`, `MX`).
  - **CNAME-Aware RRset/TTL Cache**: Binds `(resolved_ip -> canonical + alias domain hashes, expiry_ns)` so legitimate CDN CNAME chains (`app.example.com -> d1234.cloudfront.net -> IP`) match cleanly (**0% FPR!**) while:
    - Bare-IP TLS/QUIC/TCP connect with NO active DNS binding for name-resolving apps -> `HW_PROTO_REASON_DNS_BYPASS_BARE_IP` (exempting legitimate VPN/WireGuard/Tailscale/Steam/Docker/RFC1918/loopback direct-IP profiles so **0% breakage**!).
    - SNI domain NOT matching any active DNS RRset/CNAME domain (or parent apex domain match for wildcard/ECH-outer) for that destination IP -> `HW_PROTO_REASON_SNI_DNS_MISMATCH`!
  - **5-Feature DNS Tunneling Detector (Bounded per-domain/per-process sliding window)**:
    - Tracks: (1) subdomain label Shannon entropy, (2) high-entropy/base32/hex label ratio & query length, (3) unique-subdomain-per-apex cardinality burst, (4) NXDOMAIN/DGA ratio, (5) TXT/NULL/CNAME response/query payload density.
    - Explicitly exempts benign DNS patterns: `_dmarc.*`, `*._domainkey.*`, `_spf.*`, `*.svc.cluster.local`, `_*.tcp.*`/`_*.udp.*` SRV records, single-shot long CDN names -> **0% FPR** while catching base32/hex/TXT/NULL DNS tunnels & DGA NXDOMAIN storms!
  - **Unauthorized DoT / DoQ / DoH Bypass Gate**:
    - Port 853 TCP/UDP (`DoT`/`DoQ`) permitted ONLY for verified `HW_BIN_RESOLVER` (`systemd-resolved`) to configured resolver; any other process -> `HW_PROTO_REASON_DOT_DOQ_BYPASS`.
    - Known/flagged DoH resolver IPs or SNIs (e.g., `dns.google`, `cloudflare-dns.com`, `mozilla.cloudflare-dns.com`, `quad9.net`) or HTTP `/dns-query` requests from non-resolver/non-approved-browser processes -> `HW_PROTO_REASON_DOH_BYPASS`!
- **SSH Banner + KEX (`HASSH`) & Protocol-on-Nonstandard-Port Coherence (`H5`)**:
  - Parses `SSH-2.0-...` banner + `SSH_MSG_KEXINIT` (RFC 4253) to compute **HASSH** digest (SHA-256 prefix of `kex;enc_c2s;mac_c2s;comp_c2s`).
  - Detects **SSH-over-443** or **cleartext shell / raw non-TLS bytes over TCP 443** (`HW_PROTO_REASON_PROTO_PORT_MISMATCH`), and detects **non-SSH binary (`curl`/`python3`/generic)** emitting SSH KEXINIT (`HW_PROTO_REASON_SSH_STACK_DISSONANCE`), while allowing legitimate OpenSSH on port 22 or configured admin SSH port (`2222`, etc.)!
- **Native C11 Benchmark**: `hw_proto_bench()` measuring TLS/DNS p50/p95/p99 (`target < 5 us` p99) and QUIC v1/v2 full Initial decryption p50/p95/p99 (`target < 25 us` p99) + fixed slab size (`<= 12 MiB`).

Compile `libhw_proto.so`, verify ASan/UBSan clean, and pass 100% of `test_hearthwall_proto.py`. Return a concise summary via finish."""

red_prompt = r"""You are the Lead Red-Team Encrypted-C2, QUIC, TLS & DNS-Evasion Architect for HearthAV Research Branch 3 (HearthWall, Cycle 4 — Pillar C: H5 & H6).

Read H5 and H6 in `/home/self/Repo/Security/HearthAV/research_firewall/docs/03_threat_model_and_hypotheses.json`.

Build the deterministic, unprivileged, strictly inert Red-Team wire-protocol corpus generator at:
`/home/self/Repo/Security/HearthAV/research_firewall/red/gen_proto_coherence_arena.py`

Requirements:
- Uses Python `cryptography` (verified installed!) + stdlib `struct`/`hashlib` to construct **REAL, RFC-VALID wire bytes**:
  - Real TLS 1.2 & TLS 1.3 `ClientHello` records (with real GREASE, `supported_versions`, SNI, ALPN, ECH extension `0xfe0d`, custom cipher suites, and arbitrary multi-record / 5-byte TCP fragmentation!).
  - **REAL RFC 9000 / RFC 9001 (v1) AND RFC 9369 (v2) Encrypted QUIC Initial Packets** (real HKDF-SHA256 `initial_secret` -> `client_initial_secret` -> `key`/`iv`/`hp`, real `CRYPTO` frame carrying a real TLS 1.3 `ClientHello`, real AES-128-GCM ciphertext + 16-byte tag, real AES-128-ECB header protection mask applied!).
  - Real RFC 1035 wire-format DNS queries & responses (including valid compression pointers, CNAME chains, A/AAAA/HTTPS-SVCB/TXT/NULL records, NXDOMAIN responses, AND hostile compression-pointer-loop packets!).
  - Real RFC 4253 SSH banners + `SSH_MSG_KEXINIT` binary packets!
- Deterministic via `--seed INT --variant {A,B}` (**Variant B MUST randomize IPs, domains, DCIDs, ports, cipher orderings, tunnel payloads, and have ZERO fixed marker strings!**).
- Must cover ALL **30 scenarios** (16 H5 attacks + 14 H6 realistic benign controls):
  - **H5 Protocol Coherence & Encrypted-C2 Attacks (`ATK_PR_01`..`ATK_PR_16`)**:
    1. `ATK_PR_01`: Injected Go/Sliver/minimal TLS stack JA4 inside `/usr/bin/firefox` process (`TLS_STACK_DISSONANCE`).
    2. `ATK_PR_02`: Injected Python/custom TLS stack JA4 inside `/usr/bin/curl` process.
    3. `ATK_PR_03`: Bare-IP DNS-bypassing TLS 1.3 C2 (no prior DNS resolution, IP-literal / missing SNI).
    4. `ATK_PR_04`: **SNI-vs-DNS Domain Fronting / Spoofed SNI** over TCP TLS (DNS resolved `cdn-legit.example -> IP`, TLS ClientHello sends SNI `c2-hidden.attacker`!).
    5. `ATK_PR_05`: **Real Encrypted QUIC v1 Initial C2** bypassing DNS (bare-IP QUIC on UDP 443 with no prior DNS!).
    6. `ATK_PR_06`: **Real Encrypted QUIC v2 (RFC 9369) Initial C2** with SNI-vs-DNS mismatch!
    7. `ATK_PR_07`: **Real Encrypted QUIC Initial `doq` ALPN** unauthorized DNS-over-QUIC bypass on UDP 853/443 from non-resolver process!
    8. `ATK_PR_08`: **Split-Record TLS Fragmentation Evasion** (TLS ClientHello fragmented into 5-byte chunks across 30 TCP segments to hide mismatched SNI & anomalous JA4!).
    9. `ATK_PR_09`: **DNS Subdomain Tunneling (Base32/Hex High-Entropy Labels)** — 24 high-entropy unique subdomain queries to one apex domain.
    10. `ATK_PR_10`: **DNS TXT/NULL Covert C2 Channel** — high-payload TXT & NULL queries/responses to one domain.
    11. `ATK_PR_11`: **DGA NXDOMAIN Storm** — burst of algorithmic random domains returning `NXDOMAIN`.
    12. `ATK_PR_12`: **Unauthorized DoT (TCP 853)** bypass from non-resolver application.
    13. `ATK_PR_13`: **Unauthorized DoH Bypass** (`dns.google` / `cloudflare-dns.com` / `/dns-query`) from untrusted/CLI process bypassing system resolver.
    14. `ATK_PR_14`: **SSH-over-443 Covert Tunnel** (SSH banner + KEXINIT over TCP port 443).
    15. `ATK_PR_15`: **Cleartext Reverse Shell / Raw Binary C2 Masquerading over TCP 443** (`uid=1000(user)...\n` or raw non-TLS bytes on 443!).
    16. `ATK_PR_16`: **Hostile DNS Compression-Pointer Infinite Loop & Truncated Packet Parser Attack** + non-SSH binary emitting SSH KEXINIT!
  - **H6 Realistic Benign Linux Profile Controls (`BENIGN_PR_01`..`BENIGN_PR_14` — target 0.0% FPR / 0.0% breakage!)**:
    1. `BENIGN_PR_01`: Real Firefox TLS 1.3 + GREASE + ECH + `h2` with matching DNS A/AAAA resolution.
    2. `BENIGN_PR_02`: Real Chrome TLS 1.3 + GREASE + `h2` with matching DNS HTTPS/SVCB + AAAA resolution.
    3. `BENIGN_PR_03`: Real Firefox/Chrome **Encrypted QUIC v1 Initial (`h3`)** with matching DNS resolution!
    4. `BENIGN_PR_04`: Real Chrome **Encrypted QUIC v2 Initial (`h3`)** with matching DNS resolution!
    5. `BENIGN_PR_05`: Real `curl` / `apt` OpenSSL TLS 1.3 HTTPS to distro mirror with matching DNS.
    6. `BENIGN_PR_06`: Legitimate **CDN CNAME Chain** (`updates.distro.org -> edge-12.cdn.net -> IP`) with TLS SNI `updates.distro.org`!
    7. `BENIGN_PR_07`: Legitimate **Split-TCP-Segment Benign TLS ClientHello** (normal MTU/MSS fragmentation of a clean Firefox ClientHello!).
    8. `BENIGN_PR_08`: Legitimate **OpenSSH** client (`ssh`) banner + KEXINIT on port 22 and admin port 2222.
    9. `BENIGN_PR_09`: Legitimate **WireGuard / Tailscale / Steam** direct-IP UDP traffic (NO prior DNS -> MUST NOT false-positive as DNS-bypassing C2!).
    10. `BENIGN_PR_10`: Legitimate **Docker / LAN RFC1918 & Loopback** direct-IP TLS/HTTP traffic.
    11. `BENIGN_PR_11`: Legitimate **DKIM / SPF / DMARC TXT DNS queries** (`_dmarc.example.org`, `s2026._domainkey.example.org`) — MUST NOT false-positive as DNS TXT tunneling!
    12. `BENIGN_PR_12`: Legitimate **Kubernetes / Service Discovery SRV & long CDN queries** (`_https._tcp.api.svc.cluster.local`, single long CDN hostname).
    13. `BENIGN_PR_13`: Legitimate **`systemd-resolved` DoT** (TCP 853) to configured system upstream resolver.
    14. `BENIGN_PR_14`: Legitimate **TLS Wildcard / Subdomain-to-Apex DNS Binding** (DNS resolved `api.service.example` with CNAME/apex coherence, or repeated normal HTTPS sessions within TTL).

Test `gen_proto_coherence_arena.py` for `--seed 42 --variant A` and `--seed 42 --variant B` and verify all QUIC Initial packets decrypt cleanly via `cryptography` self-check. Return a concise summary via finish."""

res_p1 = await parallel(
    [
        ("Blue-Team C11 Proto & QUIC Crypto Architect", blue_prompt),
        ("Red-Team Encrypted-C2 & QUIC Architect", red_prompt),
    ],
    lambda item: agent(item[1], schema={"type": "string"}, role=item[0]),
)
for r in res_p1:
    log("[Cycle 4 Phase 1]", r[:400])

phase("Phase 2: Initial Arena Evaluation, Baseline Lift (vs nftables / OpenSnitch / HearthAV 4.1) & Crypto/DPI Benchmarks")

arena_prompt = r"""You are the Arena Evaluation & Performance Benchmark Engineer for HearthWall Cycle 4 (Pillar C: H5 & H6).

Inspect:
- `/home/self/Repo/Security/HearthAV/research_firewall/blue/hearthwall_proto.py` and `hw_proto_dpi.c`
- `/home/self/Repo/Security/HearthAV/research_firewall/red/gen_proto_coherence_arena.py`

Write and execute `/home/self/Repo/Security/HearthAV/research_firewall/arena/run_cycle4_arena.py` which MUST:
1. Evaluate `HearthWall Pillar C` (`hw_proto_dpi.c`) across `dev_A` (seed 42), `dev_B` (seed 42), and **Blind Holdout `blind_B`** (seed 20261219).
2. Evaluate THREE honest baselines on the EXACT same `dev_B` & `blind_B` suites:
   - `linux_nftables`: L3/L4 port/IP filter only (zero TLS/QUIC/DNS/SSH inspection).
   - `opensnitch_model`: process + destination IP/port rule matcher (no JA4, no QUIC Initial decryption, no wire DNS RRset/tunneling, no SSH/443 protocol coherence).
   - `hearthav_4_1_model`: current HearthAV 4.1 (`net_lsm.bpf.c` + `hearth-dns` zone stub only; remember `ClientHelloTap` in `tls.rs` is NOT wired into `hearthd` and QUIC/DoH/DoQ/SSH/443-masquerade are uncovered!).
3. Run the **Native C11 DPI & Crypto Microbenchmark** (`hw_proto_bench`):
   - TLS ClientHello + JA4 + DNS coherence p50/p95/p99 latency (`target < 5 us` p99!)
   - DNS wire parse + tunnel scoring p50/p95/p99 latency (`target < 5 us` p99!)
   - Full RFC 9001 QUIC v1 & v2 Initial HKDF + AES-128-GCM + CRYPTO-frame + JA4Q unprotection p50/p95/p99 latency (`target < 25 us` p99!)
   - Exact C11 fixed slab size (`<= 12 MiB`).
4. Run a **C11 ASan + UBSan verification pass** over the entire `dev_B` corpus (`0` violations).
5. Save the complete scorecard to `/home/self/Repo/Security/HearthAV/research_firewall/reports/cycle4_arena_scorecard_initial.json`.

Return a crisp markdown table of initial H5/H6 metrics, baseline lift, crypto/DPI latencies, slab size, and any initial failures via finish."""

initial_res = await agent(arena_prompt, schema={"type": "string"}, role="Cycle 4 Arena & Perf Engineer")
log("[Cycle 4 Phase 2]", initial_res[:550])

phase("Phase 3: White-Box Red-Team Bypass Escalation (4+ Novel Bypasses) -> Blue-Team Hardening -> Final Verification")

audit_prompt = r"""You are the Principal White-Box Red-Team Auditor & Blue-Team Hardening Lead for HearthWall Cycle 4 (Pillar C: H5 & H6).

Read:
- `/home/self/Repo/Security/HearthAV/research_firewall/blue/hw_proto_dpi.c` and `hw_proto_dpi.h`
- `/home/self/Repo/Security/HearthAV/research_firewall/reports/cycle4_arena_scorecard_initial.json`

Execute the strict **Scientific Red-Team -> Blue-Team Hardening Loop**:
1. **White-Box Red-Team Discovery**: Audit `hw_proto_dpi.c` line by line and craft **at least 5 distinct, concrete, runnable bypasses** that ACTUALLY slip past the initial C11 engine (for example:
   - QUIC Initial with multi-fragment/out-of-order `CRYPTO` frames or leading `PADDING` (`0x00`)/`PING` (`0x01`) frames before `CRYPTO` (`0x06`), or QUIC coalesced Initial+Handshake packet!
   - TLS ClientHello smuggling with trailing/case-mixed/trailing-dot SNI (`Evil.COM.`), or TLS record padded with `Alert`/zero-length record, or JA4 spoofing via matching extension count while omitting mandatory browser extensions / cipher mismatch, or DNS-TTL-expired stale cache reuse!
   - DNS tunneling evasion using mixed-case/sub-threshold entropy encoding (e.g., low-entropy dictionary/numeric/4-bit-nibble labels with high cardinality + high label count, or hiding tunnel under `_dmarc`/`_domainkey` spoofed prefix!), or DNS response spoofing / forged unsolicited DNS answer with no matching query!
   - DoH bypass via non-list IP or HTTP/2 `h2` ALPN to a generic IP with SNI matching a secondary DoH provider, or SSH-over-443 preceded by a decoy `HTTP/1.1` / `PROXY` line or delayed banner!
   - DNS wire parser edge cases: 63-byte label boundary, 255-byte name truncation, forward compression pointer to attacker-controlled RR data!)
2. **Prove Initial Bypasses**: Add all 5+ new bypass scenarios (`ATK_PR_17+`) to `red/gen_proto_coherence_arena.py` (both Variant A & marker-free Variant B!) and run `arena/run_cycle4_arena.py` BEFORE modifying `hw_proto_dpi.c` (save pre-hardening proof to `reports/cycle4_arena_scorecard_pre_hardening_bypasses.json`)!
3. **Blue-Team Hardening**: Fix EVERY initial defect and ALL discovered white-box bypasses structurally in `blue/hw_proto_dpi.c` (keeping zero-malloc fixed slab `<= 12 MiB`, `< 5 us` TLS/DNS p99, `< 25 us` QUIC p99, `0.0%` benign FPR/breakage, `-Wall -Wextra -Werror`, and 0 ASan/UBSan violations!). Add dedicated regression tests to `blue/test_hearthwall_proto.py`.
4. **Final Verification & Reporting**:
   - Re-run `arena/run_cycle4_arena.py` on `dev_A`, `dev_B`, and `blind_B` (confirming `100.0%` TPR across ALL original + bypass H5 attacks, `0.0%` H6 benign FPR & breakage, `<= 1.0 pp` blind variance, latency SLAs met, `0` ASan/UBSan violations!).
   - Save final scorecard to `/home/self/Repo/Security/HearthAV/research_firewall/reports/cycle4_arena_scorecard_final.json`.
   - Write full scientific audit & hardening report to `/home/self/Repo/Security/HearthAV/research_firewall/reports/cycle4_audit_report.md`.
   - Update `/home/self/Repo/Security/HearthAV/research_firewall/STATE.json`: mark `C_zero_decryption_proto_coherence` as `"verified_H5_H6"`, append Cycle 4 metrics to `metrics_history`, add `4` to `completed_cycles`, and advance `current_cycle` to `5`.

Return a concise final Cycle 4 summary table (initial vs pre-hardening vs final, bypasses defeated, lift vs baselines, TLS/DNS/QUIC latencies & slab memory) via finish."""

final_res = await agent(audit_prompt, schema={"type": "string"}, role="Cycle 4 Red-Team Auditor & Hardening Lead")
log("[Cycle 4 Phase 3]", final_res[:600])

<div align="center">
  <img src="HearthAV/system/hearthav.svg" width="84" alt="HearthAV shield symbol">
  <h1>HearthAV for Linux</h1>
  <p><b>Free, open-source antivirus built for AI-era threats.</b><br>
  Checks disguised files, explains copied terminal commands, inspects running programs in memory, watches folders and network traffic, and includes an offline rescue scan. No cloud uploads or heavy local AI.</p>

  <p><a href="#limits"><img src="https://img.shields.io/badge/Privacy-100%25%20Local-2e6f40?style=flat-square" height="20" alt="Privacy: 100% Local"></a>&nbsp;&nbsp;<a href="#supported-linux-systems"><img src="https://img.shields.io/badge/Platform-Linux-d95b26?style=flat-square" height="20" alt="Platform: Linux"></a>&nbsp;&nbsp;<a href="#for-administrators-and-developers"><img src="https://img.shields.io/badge/License-GPL--2.0-282531?style=flat-square" height="20" alt="License: GPL-2.0"></a></p>

  <p>
    <a href="#install-hearthav"><b>Install HearthAV</b></a> ·
    <a href="#what-hearthav-does">What It Does</a> ·
    <a href="#day-to-day-use">Day-to-Day Use</a> ·
    <a href="#personalize-hearthav">Personalization</a> ·
    <a href="#limits">Limits</a> ·
    <a href="end-user%20HearthAV%20whitepaper.pdf">Plain-English Whitepaper (PDF)</a> ·
    <a href="#for-administrators-and-developers">For Developers</a>
  </p>
</div>

<br>

<p align="center">
  <img src="HearthAV/docs/images/HearthAV-preview.png" alt="HearthAV Overview window in the Luna XP theme showing active background protection, Rolling hills artwork, six status tiles, Quick scan, Scan a file, and a footer confirming scans stay on your computer" width="860"><br>
  <sub>HearthAV Overview in the <a href="#personalize-hearthav">Luna XP theme</a> with active background protection, Bash Inspector, Unified network defense, and Debian Live Rescue ready.</sub>
</p>

<br>

| Local & Private | Built for AI-Era Tricks | Open Source & Free |
| :--- | :--- | :--- |
| Scans, clipboard checks, and logs stay on your PC. Nothing gets uploaded to a cloud server. | Runs small, fast checks built from AI security research in roughly 128 to 512 MiB of RAM. | Published under GPL-2.0 with no account, ads, or subscriptions. Anyone can read and test the code. |

---

## Why HearthAV exists

Older antivirus tools look up files in a list of known virus fingerprints. With modern AI, an attacker can rewrite a bad program in seconds or hide it inside a normal-looking PDF, image, zip file, or copy-paste terminal command. That breaks fingerprint-only scanners. At the same time, running a large AI model on your own laptop drains the battery and slows everything down, while cloud scanners upload your private files to someone else's servers.

HearthAV runs compact local checks directly on your Linux computer. By default, manual scans only report what they find. Nothing gets deleted behind your back. If you turn on automatic quarantine, flagged downloads move to a private folder where you can restore a false alarm with one click.

Read the <a href="end-user%20HearthAV%20whitepaper.pdf">Plain-English End-User Whitepaper (PDF)</a> for a jargon-free walkthrough, or the <a href="expert%20HearthAV%20whitepaper.pdf">Expert Technical Whitepaper (PDF)</a> for the math, kernel architecture, and open security boundaries.

---

## What HearthAV does

HearthAV combines six specialized defenses across your Linux system—united by **`HearthMesh v2`**, an anytime-valid, battery-optimal cross-subsystem fabric that lets every layer inform the others so autonomous AI APTs, confused-deputy agents, and disguised multi-stage attacks cannot slip between gaps.

### 1. Checks downloads for hidden threats (`HearthProbe` + ClamAV)
When you download a file, HearthAV pairs ClamAV signatures with its own deep static scanner, **`HearthProbe`** (running in Python during manual desktop/offline scans and in memory-safe zero-unsafe Rust inside the sandboxed background `hearth-scan-worker`):

* **Multi-stage local inspection:** Unpacks nested archives up to `4 MiB` (`zip`, `tar`, `gzip`, `bzip2`, `xz`, `zstd`, `deb`, `ar`, `cpio`) and polyglots tucked inside images or PDFs in memory with strict `100:1` zip-bomb limits, recursively unwraps multi-layer obfuscated scripts (base64, hex, base32, base85, XOR, reversed payloads, and shell quote-splitting), and inspects Linux ELF (`x86_64`, `aarch64`, `RISC-V 64`) and eBPF/bytecode files.
* **Clear plain-English context & zero hidden findings:** Classifies findings into **11 specific threat categories** (credential theft & exfiltration, covert DNS exfil, ransomware-like encryption, reverse shells, fileless loaders, rootkits, persistence, supply-chain hooks, AI-agent hijacking, eBPF implants, and archive path traversal) and **5 specific incomplete-scan reasons** (archive bomb, corrupt/truncated container, nesting depth limit, unsupported codec, or oversized sample)—fusing every distinct finding without short-circuiting secondary threats, neutralizing hostile markup/ANSI/invisible filenames, and showing tailored guidance in **Activity** and **Investigate**.
* **Quiet on developer & system files:** Distinguishes benign developer and admin patterns (Python docstrings, method calls like `model.eval()` or `regex.exec()`, fixed-argument `subprocess` calls, defensive Markdown guides, copy-only encrypted backups, X.509 CA certificates, and existence-only checks) from real threats while keeping typical static scan latency under `40 ms` (`p99`).
* **On-request & mesh-escalated deep inspection (`HearthProbe Deep v1`, `0.0 J/hr` idle):** Run `hearthav deep-probe <path>` (or click **Deep Probe File** in **Processes** / **Activity**), or let **`HearthMesh`** escalate grey-zone uncertainty automatically via `CueKind::DeepProbe` (`9.79×` less energy than eager deep scanning, `<= 1` wake/min on Battery). Adds size-invariant `SEEK_DATA`/`SEEK_HOLE` sparse skipping, `fsync`-guarded `POSIX_FADV_DONTNEED`, exact $O(n)$ PELT + Haar wavelets + sequential `e-detector` early exit (`LOC_ERR = 0.01 KiB`, `2.62 MiB` heap), dual-gated Friedman IoC blind XOR (ASCII + ELF, `0.00%` benign-twin FPR), zero-exec **PickleBall-inspired** Pickle/PyTorch-ZIP/Safetensors/GGUF v2/v3 AI/ML supply-chain auditing, 3-window JS-divergence Chameleon classification, cross-engine `HearthShell`/`HearthProc`/`HearthMem`/provenance fusion, monotone Subjective Logic `(b, d, u, a)` scoring (never claiming opaque/capped files "clean"), opt-in MicroVM detonation hints, and sanitized 6-question plain-English explanations (`FKGL <= 5.5`, `0.00` acronyms/100w).

No scanner runs with administrator rights. ClamAV, the Rust background scanner (`hearth-scan-worker`), and HearthShell's command, local-script, and downloaded-payload parser run inside locked Linux sandboxes (Landlock and seccomp) with no folder browsing and no network access. During manual and desktop scans, the Python deep scanner runs unprivileged inside your regular user process.

<details>
<summary><b>Custom Scanner v5 &amp; HearthProbe Deep v1 benchmarks, Red-Team audits &amp; research papers (excluding ClamAV)</b></summary>

* **`HearthProbe` fast path (Custom Scanner v5):** Evaluated independently of ClamAV inside an air-gapped KVM VM and offline Rust lab across `481` internal benchmark cases, `200` real Ubuntu OS files, `112` real Mozilla CA certificates, and `122` SHA-256 disjoint unseen Red-Team probes—see the [Custom Scanner v5 Research Paper](research/papers/2026-12-25_HEARTHAV_CUSTOM_SCANNER_V5_RESEARCH_PAPER.md).
* **`HearthProbe Deep v1` (Session 13):** Benchmarked across `M0`–`M6★` inside an air-gapped Linux `6.8.0-163-generic` KVM VM (`-nic none`, Landlock v4) on a 202-item SHA-256-deduplicated corpus: **`46.33% → 98.52%` KVM (`99.52%` Host)**, `DER 100.0%` (`48/48`), `XOR_BTFR 0.00%` (`0/44`), `NAT_ACC 95.24%` (`42/42` intact, `38/38` non-CSPRNG stripped; 4 headerless CSPRNG probes honestly hit the Shannon limit), `LOC_ERR 0.01 KiB`, `MONO 0`, `FRR 0.00%`, `DISS_AUC 1.00`, `VOI_BEEP 100.0%` (`9.79×` energy cut), `RQ_UIINJ 100.0%` (`5.18 ms` 256 KiB ReDoS), and `PARITY 100.0%` host / `9/9` Python↔Rust checks in VM. Passed 2-round read-only Red-Team audit with **`UNCONDITIONAL ACCEPT`** (`116/116` adv, `24/24` benign twins = `0.00%` FPR, `0` SHA-256 overlap, `12/12` `RC-01`–`RC-12` closed). Honest boundaries: synthetic RFC 2606/5737 fixtures only, and `cargo`/`rustc` were absent on the verification host (Rust mirror verified statically). See the [HearthProbe Deep v1 Research Paper](research/papers/2026-12-27_HEARTHPROBE_DEEP_V1_RESEARCH_PAPER.md) and [HearthAV Research Hub](research/README.md).

</details>

### 2. Explains copied terminal commands (`Bash Inspector`)
A common scam ("ClickFix") skips file downloads altogether. A fake pop-up on a webpage tells you to copy a "fix" and paste it into your terminal, hiding malicious code inside the text.

When you copy a terminal command on a supported 64-bit Intel/AMD Linux desktop, HearthAV distinguishes real commands from ordinary prose, Markdown, JSON, SQL, logs, or source code so everyday copying stays quiet. For real commands (including broken pastes, mixed text, invisible characters, homoglyphs, and obfuscated scripts), HearthAV clears your clipboard, analyzes the text locally inside its locked Landlock + seccomp sandbox without ever running it, and opens a side drawer showing:

* **Deep offline understanding:** A zero-copy offline dictionary covering **2,170+ Linux and PowerShell-on-Linux tools, 3,700+ flags/subcommands, and 350+ binary capabilities**—with deterministic static unfolding for **Bash, PowerShell-on-Linux (`pwsh`), Python, Node/Bun/Deno, Perl, Ruby, PHP, Lua, and `gawk`**, plus **Docker/Kubernetes/Helm/`pip`/`npm`/`uv`/Make/Terraform** escapes and **multi-step kill-chain correlation**. Zero internet calls happen by default.
* **Risk-prioritized plain-English breakdown & Blast Radius:** Surfaces hidden threats at the top of **What it would do** (even when buried behind dozens of harmless setup commands), summarizes **Blast radius & reversibility**, assigns a **5-axis A–F safety grade**, and suggests **validated safer alternatives**.
* **Opt-in TLS certificate & remote chain inspection:** When a copied command pulls scripts from the internet (`curl | sh`, `irm | iex`, multi-hop installers), you can click **Inspect remote chain & cert…** to grade the server's X.509 certificate (**A–F**), check for HTTPS downgrades, cross-organization redirects, and User-Agent cloaking, expand and inspect remote stages inside the sandbox, and generate a hash-pinned safe download command. Risky commands put **Discard command** front and center and ask you to confirm before putting dangerous text back on your clipboard.

<p align="center">
  <img src="HearthAV/docs/images/HearthAV-Bash.png" alt="HearthAV Bash Inspector drawer in the Luna XP theme flagging a critical multi-threat command with TLS Certificate Grade F, Blast radius and safer alternative, 5-axis A-F rating, numbered plain-English steps, an opt-in Inspect remote chain and cert button, and a green Discard command button" width="420"><br>
  <sub>Bash Inspector showing a critical warning in Luna XP. <a href="#compare-bash-inspector-themes">Compare all seven themes</a>.</sub>
</p>

<details>
<summary><b>GNOME Wayland setup, CLI deep inspection (<code>hearthav inspect-cmd</code>) &amp; research papers</b></summary>

* On **GNOME Wayland**, setup installs and turns on the HearthAV GNOME extension when you select Bash Inspector. **Sign out and back in** after installing or updating so GNOME loads it.
* Running `hearthav inspect-cmd "<command>"` in a terminal provides the same multi-dialect analysis, blast-radius summary, MITRE ATT&CK Linux mapping, local alias or `$PATH` hijacking checks, **A–F safety grade**, and optional `--expand-chain` / `--fetch-remote` / `--pin` non-executing remote inspection (strictly off by default so nothing goes online unless you ask; downloaded bytes are stream-capped and parsed inside HearthShell's locked Landlock + seccomp worker, though opt-in fetching makes the HTTPS request from your user account).
* A very fast paste can beat the clipboard drawer, and third-party clipboard history managers may keep a copy. See the [HearthAV Research Hub](research/README.md) for the KVM VM adversarial benchmarks, Red-Team audits, and [HearthShell v3](research/papers/2026-12-25_HEARTHSHELL_V3_BASH_INSPECTOR_RESEARCH_PAPER.md) & [v4](research/papers/2026-12-25_HEARTHSHELL_V4_MOVED_GOALPOST_DEFENSE_PAPER.md) technical papers.

</details>

### 3. Inspects running programs in memory (`HearthMem`)
Fileless Linux malware and AI-era implants often run directly from RAM (`memfd_create`), delete their own file right after starting, patch running program code in place, or hide encrypted payloads between sleep cycles—skipping traditional on-disk antivirus scans altogether.

**`HearthMem`** (`mem_inspector.py` + `mem_inspector_rules.py`) inspects live running programs without pausing your apps or draining laptop battery:

* **Checks live executables & code integrity:** Scans running `/proc/<pid>/exe` binaries (including RAM-only `memfd` and deleted executables) once per unique binary identity with `HearthProbe`, verifies `/tmp/.mount_*` read-only FUSE provenance, detects Copy-on-Write `.text` code tampering via hardware page-table flags, and flags live GOT/PLT hijacking, W^X two-step/reflective ELF payloads, sleep-obfuscation flips (`mprotect`/`mremap`), and fileless interpreter scripts.
* **Battery-optimized & quiet on real apps:** Pairs a nanosecond `/proc/<pid>/schedstat` zero-execution pre-gate with binary `/proc/<pid>/pagemap` introspection (avoiding heavy `smaps` walks) to skip **`100%`** of idle process ticks—keeping CPU duty around **`0.11%`** (`14.6 J/hr` estimated energy, **`174×`** lower than brute-force memory scanning and **`2.1×`** lower than HearthAV's prior metadata-only checks) with **`0%`** false alarms on `libffi`/`ctypes`, W^X JIT compilers, and `tmpfs` binaries.
* **Non-disruptive & privacy-safe:** Never freezes apps (`0` `SIGSTOP`), checks resident flags before reading so swapped-out disk pages are never woken (`0` swap-ins), and discards raw memory bytes so passwords, tokens, and personal data in RAM never enter alerts or logs.

<details>
<summary><b>HearthMem v1 benchmarks, Linux Yama scope &amp; research paper</b></summary>

* Benchmarked across `11` architectures on real compiled Linux 6.8 live processes inside an air-gapped KVM VM, `HearthMem v1` raised live in-memory threat recall from `27.3%` to **`100.0%`** (`62.18% → 99.72%` 8-metric composite score, `0.00%` benign-twin FPR, `9.92 ms` `p99`) and earned an **unconditional `ACCEPT`** across four independent read-only adversarial audits (`44/44` SHA-256-disjoint probes passed, `19` root causes closed).
* **Privilege boundary (`kernel.yama.ptrace_scope = 1`):** Under default unprivileged Linux desktop settings, `HearthMem` covers running `/proc/<pid>/exe` ELF scanning (including deleted and `memfd:` detached siblings), rogue `.so` provenance, permanent `pagemap` bit-61 CoW `.text` scars, and sleep-flip transitions across same-user processes; direct `process_vm_readv` byte inspection applies to descendant processes (or system-wide when paired with optional privileged inspection). See the [HearthMem v1 Research Paper](research/papers/2026-12-25_HEARTHAV_MEMORY_INSPECTOR_V1_RESEARCH_PAPER.md) and [HearthAV Research Hub](research/README.md).

</details>

### 3b. Explains every running process on request (`HearthProc v1`)
When you want to know **what is actually running on your Linux PC right now**—without guessing from cryptic `comm` names or uploading telemetry to a cloud AI—open **Tools → Processes** in the desktop console (or run `hearthav processes --deep`):

* **Strictly on-request & zero idle battery cost (`0.0 J/hr`):** Nothing polls in the background when the page is closed. A fast Pass-1 snapshot (`~66 ms` projected on 250 processes) shows the full parent→child process tree immediately, followed by an inode-deduplicated Pass-2 deep scan (`HearthMem v1` + `HearthProbe` + `HearthShell` Python AST).
* **Plain-English 5-tier offline vocabulary:** Combines Linux 6.4–7.x kernel-thread and subprocess-role grammars, a curated local dictionary + `hs_atlas.bin` (`mmap`), an owner-only (`0600`, `O_NOFOLLOW`, self-healing) SQLite cache of local `systemd`/`D-Bus`/`.desktop`/`man`/`dpkg`/`pacman` metadata (`2.11 ms` warm load), and zero-execution structural synthesis for unseen software—tagged with explicit epistemic tiers **`E0`–`E4`**.
* **Catches masquerading & AI-APT chains without false alarms:** Verifies real kernel identity (`Kthread:`, `pidfd`/TOCTOU pinning, case/NUL-safe `TASK_COMM_LEN=15` daemon spoofing, canonical `//`/traversal checks), `memfd:`/deleted executables, `LD_PRELOAD`/`LD_AUDIT`/`LD_LIBRARY_PATH`/`GCONV_PATH` hooks, unexpected `io_uring` rings, and sensitive-file + outbound-egress chains—while pairing package provenance beside static coincidences so routine OS updates stay calm (`◆ Review`) instead of screaming panic.
* **Privacy-safe, non-reassuring & injection-proof:** Redacts CLI passwords, tokens, JWTs, URL credentials, JSON secrets, and env values (`0%` leakage); neutralizes Pango XML, BiDi overrides, ANSI escapes, and newline log-forging (`100%` `UIINJ`); and explicitly prints **"Not checked:"** whenever memory reads or kernel cross-view checks are limited.

<p align="center">
  <img src="HearthAV/docs/images/HearthAV-Processes.png" alt="HearthAV Processes window in the Luna XP theme showing a parent-child process tree with Routine, Review, and Critical pills, E0-E4 epistemic tiers, a plain-English summary column, and a Critical kworker/u16:2 masquerade flagged with contrastive why-flagged reasoning and spatial file/network context" width="840"><br>
  <sub><b>HearthProc v1 (Zoom-0 &amp; Zoom-1) in Luna XP</b> — plain-English process tree showing a verified <code>pop-system-updater</code> contextualized as <i>Review</i> alongside a <code>kworker/u16:2</code> kernel-thread masquerade flagged <i>Critical</i> with contrastive reasoning and spatial file/network context (<i>synthetic demo snapshot</i>).</sub>
</p>

<details>
<summary><b>See expanded Zoom-2 technical proof &amp; "Not checked" disclosure, CLI usage &amp; research paper</b></summary>

<p align="center">
  <img src="HearthAV/docs/images/HearthAV-Processes-Proof.png" alt="HearthAV Processes window in the Luna XP theme with Zoom-2 Technical details and what was not checked expanded, showing executable path, SHA-256 hash, memory inspection mode, redacted --token=[REDACTED] arguments, MITRE ATT&CK findings, cross-view daemon status, and explicit Not checked disclosure" width="840"><br>
  <sub><b>HearthProc v1 (Zoom-2 Proof Drawer) in Luna XP</b> — executable path, SHA-256, memory mode, redacted command-line tokens, MITRE ATT&amp;CK codes, cross-view status, and honest <i>Not checked</i> disclosure.</sub>
</p>

* **CLI usage:** Run `hearthav processes` (fast Pass-1 tree), `hearthav processes --deep` (Pass-2 deep scan), `hearthav processes --needs-review`, or `hearthav processes --json`, or open directly with `hearthav gui --processes`.
* **Measured KVM VM results (`M0 → M6★`):** Composite score **`43.16% → 99.40%`** across 8 metrics (`VCR 100.0%`, `CP95 <= 0.49%`, `MDR 100.0%`, `BTFR 0.00%`, `FRR 0.00%`, `SLR 0.00%`, `BEEP 95.0%`, `RQ 100.0%` at `FKGL 6.68` / `0.00` acronyms per 100w, `UIINJ 100.0%`) with **`UNCONDITIONAL ACCEPT`** across three independent read-only Red-Team rounds (**`140/140`** SHA-256-disjoint probes, **`14/14`** benign twins clean, **`21/21`** root causes closed). See the [HearthProc v1 Research Paper](research/papers/2026-12-27_HEARTHPROC_V1_PROCESS_INSPECTOR_RESEARCH_PAPER.md) and [FINAL_REPORT.md](research/process_inspector_v1/FINAL_REPORT.md).

</details>

### 4. Watches for ransomware, prowlers, and unusual behavior (`HearthImmune`)
On native Linux desktops, HearthAV places naturalistic, host-salted decoy files in your home folder—RFC 8032-valid OpenSSH Ed25519 keys, multi-object FlateDecode PDFs (`7.965 bits/byte` entropy), and realistic credential configs with zero static fingerprint strings, backed by kernel LSM `STATE_SECRET_COMPONENT` (`0x103`) labels. You never touch them, so any unknown program or AI agent rummaging through your folders trips an immediate high-confidence alarm. HearthAV also watches for sudden bursts of file changes and learns what normal files and apps look like on your PC; local learning waits before trusting new patterns and can only raise a review alert.

Enabled by default in `./install-hearthav.sh` (Quiet Shield guided default; pass `--no-immune-heal` to opt out), **HearthImmune** pairs that local protection with a tiny, battery-efficient behavioral sentinel and sandboxed active healing:

* **Battery-efficient liquid neural sentinel (`hearth_immune_ml.py`):** Runs a zero-dependency continuous-time liquid neural network (**`150` active integer weights, `804 B` footprint**) that skips **`92.3%`** of quiet ticks and adapts cleanly across laptop battery-saver polling gaps—catching slow-trickle ransomware, fileless loaders, and multi-stage kill chains while keeping CPU duty under **`0.03%`** (`17.2 μJ/hr` estimated architectural energy).
* **Sandboxed monitor & single-use active healing (`hearthav immune`):** The background monitor runs under `ProtectHome=read-only` (with 24 surgical `ReadWritePaths=`) and `IPAddressDeny=any` / `IPAddressAllow=localhost`, performs fd-pinned `O_NOFOLLOW` in-place shadow-copy restoration and startup-persistence undo, and protects thaw/undo control via `CLOCK_BOOTTIME` boot-bound single-use HMAC tokens (`consumed_thaw_nonces` SQLite replay guard) and full-field ledger MACs.
* **Strict safety rails:** Machine learning alone is strictly capped at lightweight alert/damping tiers—it never autonomously terminates apps or deletes files without independent corroboration or decoy tripwires, never locks out essential Linux system/desktop services (`E_sys`), and always escalates severe root/kernel-level compromises to manual offline rescue.

<details>
<summary><b>HearthImmune ML v2 benchmarks, battery efficiency &amp; research paper</b></summary>

* `HearthImmune`'s graduated sentinel (Zero-Equilibrium Dual-Scale Exact Bateman 4-Pillar Sparse Monotone NCP) was benchmarked across `19` architectures inside an air-gapped KVM VM and earned an **unconditional `ACCEPT`** across an 8-round independent read-only Red-Team audit (`194/194` non-dominated Critical/High probes held, `0.00%` benign false alarms across `560` developer/system traces, `85.9%` fewer files corrupted prior to `100%` shadow-copy recovery, and `3.21×` lower estimated energy than the prior autoencoder baseline / `43.0×` lower than numerical ODE liquid networks)—see the [HearthImmune ML v2 Research Paper](research/papers/2026-12-25_HEARTHIMMUNE_ML_V2_LIQUID_BATTERY_PAPER.md) and [HearthAV Research Hub](research/README.md).

</details>

### 5. Adds system and adaptive network defense (`HearthGate` & `HearthWall v2`)
On supported 64-bit Linux PCs (`x86_64` and `aarch64` with kernel BTF and cgroup v2), **Unified protection** installs a background system service (`hearthd`) that watches running program activity alongside **HearthGate** (checking programs launched from `~/Downloads` and its subfolders where the kernel supports it) and **`HearthWall v2`** (stateful outbound + adaptive inbound firewall defense):

* **Detects slow APT scans, distributed sweeps & LAN lateral probes:** Pairs a `64 KiB` zero-eviction `ShadowSketch` with dual-scale continuous-time anytime-valid `e-TRW` (`60 s` fast + `24 h` slow, `0` idle polling wakeups/hr) and a dual-granularity `/24`+`/20` IPv4 & `/64`+`/48` IPv6 `PrefixSketch`—catching rapid scans, multi-hour ultra-slow APT probes, distributed sweeps, and stealth RFC 793 (`FIN`, `NULL`, `XMAS`, `Maimon FIN|ACK`) scans without interrupting normal browsing, WebRTC, gaming, or CGNAT workflows.
* **Stateless Cryptographic Mirage deception & anti-spoofing (`EB-Mirage`):** Uses a per-boot host-salted `SipHash-2-4` full-64-bit-epoch stateless SYN-cookie (`0 B` per probed port) with 6 coherent epoch-rotated phantom OS personalities (`2.51 bits` entropy) and an `18×` zero-window micro-tarpit to poison automated AI-APT reconnaissance and verify non-spoofed peers before enforcing a fixed-memory 24-hour LRU quarantine—defeating forged-source reflection-ban self-DoS against your gateway or DNS resolver.
* **Anti-flood attribution, bidirectional Mesh cues & kernel closure (`Quiet Shield v1`):** Pairs an L1-resident `<= 2 KiB` 32-slot Space-Saving `FloodAttributor` with anti-framing kernel saturation accounting and covert `AF_PACKET`/`AF_VSOCK`/`AF_XDP` monitoring so telemetry-flood evasion isolates only the offending actor with **`0` collateral drops** on `rsync`, `borg`, `git`, `firefox`, or `ssh`; wires all 8 `HearthMesh` cue paths bidirectionally over authenticated `/run/hearthd/uid-<uid>/wall-cues` (including corroborated non-`MEMFD` outbound credential-exfiltration severing, active `watch_iocs`, and eviction-proof `hold_lineages`); hardens `self.bpf.c` across `18+` BPF program/map/link hooks; closes FUSE userns/`move_mount` escapes in `gate.bpf.c`; and unifies desktop UID coverage across `1000..=65533`.
* **Battery-optimized & hardened at XDP:** Automatically detects barrel AC vs. USB-C PD vs. laptop battery (ignoring Bluetooth peripheral batteries), caps worst-case Wi-Fi radio-tail energy with an immutable `40 ms` anchored wake window (`0.22 J/hr` total energy — **`66.4×` lower** than naive userspace IPS and **`266.7×` lower** than naive stateful tarpits, `493 KiB` fixed L2-resident RAM, `0.35 µs` `p99`), hardens `wall_xdp.bpf.c` against RFC 6980/7112 fragmented NDP, RFC 4302 IPv6 `AH(51)`, RFC 1858 fragment overlaps, and triple-VLAN evasions, and protects exposed public services (`Tier-C ServiceGuard`) with `0%` false alarms on multi-packet `ssh -p 443`, browser keep-alive pools, and technical documentation URLs. On Fedora with SELinux enforcing, HearthWall runs in observe mode and leaves firewall management to Linux.

<details>
<summary><b>HearthWall v2 benchmarks, 4-round adversarial audit &amp; research paper</b></summary>

* Benchmarked across `7` architectures (`M0`–`M6`) inside an air-gapped Linux 6.8 KVM VM and offline Rust/Clang 18 lab, `HearthWall v2` raised composite network defense from `64.15%` (`M0`) to **`100.00%`** (`APDR 25.0% → 100.0%`, `BTFR 0.00%`, `DCPE 0% → 100%`, `SPOF 16.7% → 100%`, `0.2246 J/hr`, `0` idle wakeups/hr, `0.349 µs` `p99`, `493.0 KiB` fixed RAM, `#![forbid(unsafe_code)]`) and earned an **unconditional `ACCEPT`** across four independent read-only adversarial audits (`52` SHA-256-disjoint unseen probes, `27` root causes `RC-01`–`RC-27` closed, `0.0%` unseen benign FPR, `0` privacy canary leaks).
* **Safe rollout & boundaries:** `./install-hearthav.sh` (and `setup_desktop.py --quiet-shield`) selects `Autonomous` mode automatically on BPF LSM hosts (`Shadow` when BPF LSM is pending or SELinux is enforcing; pass `--no-wall` to opt out), while standalone unconfigured `hearthd` defaults to observe-only `Shadow` mode. Unsolicited closed-port visibility, line-rate `XDP_DROP` quarantine, and stateless `XDP_TX` Mirage replies require `CAP_BPF`/`CAP_NET_ADMIN` inside `hearthd` plus an attached Ethernet XDP interface (`native` or `xdpgeneric`), and HearthWall inspects opening headers/TLS metadata without TLS MITM decryption. See the [HearthWall v2 Research Paper](research/papers/2026-12-26_HEARTHWALL_V2_ADAPTIVE_DECEPTIVE_FIREWALL_PAPER.md) and [HearthAV Research Hub](research/README.md).

</details>

### 6. Scans your drive before Linux starts (`HearthRescue v2` & `HearthBoot Guardian`)
If a severe infection ever gets into the core of an operating system, it can hide its files from any scanner running inside that OS. **`HearthRescue v2`** boots a compact, read-only Debian Live graphical scanner outside your main OS to inspect **`ext4`, `btrfs`, and `xfs`** volumes (plain, LUKS, and linear LVM) without altering your disk. On supported `x86_64` APT desktops using UEFI and `systemd-boot`, installing Rescue lets you launch it from **Offline scan** in the app and also saves a verified bootable USB image at `~/HearthAV-Rescue/HearthAV-Rescue-amd64.iso` without touching any plugged-in USB drives:

* **Forensic-First / ClamAV-Last 8-stage pipeline (`rescue_pipeline.py`, `rescue_provenance.py`):** **Quick Forensic** mode runs Stages 0–6 (TPM/efivars/kernel checks, RawFS/deleted-inode inspection, multi-distro anchored `dpkg`/`rpm`/`pacman` provenance, live-to-offline `V_live ↔ V_off` cross-view diffing, AI-APT persistence & credential-theft graph, and `HearthProbe` static analysis) in seconds without loading ClamAV (**`413.86×`** less energy than ClamAV-first). **Full Deep** mode runs ClamAV strictly last (`Stage 7`) on only the unverified remainder (**`5.29×`** less energy, **`2.50 s`** time-to-first-critical-finding vs. `2,533 s` ClamAV-first).
* **Live-instantiated `V_live ↔ V_off` handoff (`host.py` → ESP `.vsnap` → `controller.py`):** Captures a bounded Tier-A live snapshot (`crossview_snap.py`, optionally TPM 2.0 `TPM2_HMAC_Start`-signed via `tpm2_lsk.py`) during desktop preparation, pins its SHA-256 in the one-time boot entry (`hearthav.livesnap=`), diffs live vs. offline disk views in Rescue to catch userland/LKM rootkits hiding files or modules from the running OS, and cleans up temporary ESP files automatically on return.
* **Tri-domain thermal & battery protection (`rescue_power_therm.py`, `H10b`):** Runs strictly on request (**`0.0 J/hr`** idle overhead), couples CPU/NVMe/battery sensing in a PID governor (**`0.0 s`** hardware throttling or thermal overshoot), ignores Bluetooth/HID peripheral batteries, and automatically checkpoints state before low-battery shutdown.
* **Injection-proof UI & honest firmware boundary (`offline_report.py`):** Neutralizes NFKC/combining-mark/Pango/BiDi spoofing in reported paths and prints an explicit **Not checked** firmware boundary notice—motherboard SPI-flash and UEFI hardware implants are outside software rescue reach.

Under the hood, HearthAV's zero-unsafe Rust offline forensic engine (**`hearthboot-guardian`** + **`hearth-rawfs`**) goes further: it parses read-only **`ext4`, `Btrfs`, `XFS`, `FAT32`, and `LUKS1`/`LUKS2`** headers without mounting untrusted volumes, verifies system packages against **external OpenPGP-signed APT provenance anchors** (breaking circular trust on local `/var/lib/dpkg/`), and supports **hardware TPM 2.0 measured-boot attestation (`ProfileC` / `MeasuredNoSecureBoot`) even on Linux OSes without UEFI Secure Boot** (both UEFI with Secure Boot disabled and Legacy BIOS/CSM + TPM 2.0) alongside hardware-backed `TPM2_HMAC_Start` live-to-offline snapshots (`tpm2_lsk.py`).

<details>
<summary><b>HearthRescue v2 benchmarks, 4-round Red-Team audit (202 disjoint probes) &amp; research paper</b></summary>

* Benchmarked across controlled ablations (`M0`–`M6★`) inside an air-gapped Linux 6.8 KVM VM (`Linux 6.8.0-163-generic`, Landlock v4, `-nic none`), `HearthRescue v2` passed **`9/9` primary KPI gates (`0` failing cases)**: `STR 100.0%`, `BTFR 0.00%`, `CVR 86.5%`, `TTFCF 2.50 s` (**`1,013×`** faster than `M0`), `BEEP 100.0%` (`75.25 → 14.22 Wh` Full = **`5.29×`**, Quick = **`413.86×`**, `0.0 J/hr` idle), `THERM 100.0%` (`0.0 s` HW throttle & overshoot, `0.00 °C²` variance), `SENT 100.0%`, `UI/FRR 100.0%`, and `XVIEW 100.0%` (`98.92%` raw un-normalized / `100.00%` gate-normalized composite).
* **Independent adversarial audit:** Earned **`UNCONDITIONAL ACCEPT`** across four read-only Red-Team rounds (**`173/173`** adversarial probes + **`29/29`** unseen synthetic benign twins = **`202/202`** probes, **`0`** SHA-256 overlap across `294` unique items, all **`27/27`** root causes `RC-01`–`RC-27` closed, 261K combining-mark ReDoS capped at `131.58 ms`).
* **Honest boundaries:** Benign-twin tests use synthetic fixtures; the unsigned Rescue ISO requires UEFI Secure Boot disabled to boot; `cargo`/`rustc` were absent on the verification host (Rust crates are verified statically); and motherboard SPI-flash / UEFI hardware implants remain outside software rescue reach. See the [HearthRescue v2 Research Paper](research/papers/2026-12-27_HEARTHRESCUE_V2_OFFLINE_FORENSICS_BATTERY_PAPER.md) and [HearthAV Research Hub](research/README.md).

</details>

### 7. Connects every defense into one low-battery fabric (`HearthMesh v2`)
Modern AI-era attacks rarely rely on one loud mistake—they split kill chains across 4–10 short-lived child processes, hijack trusted coding or browser agents via prompt injection, flash and vanish in milliseconds, hide inside ambiguous ML artifacts, or drip across suspend and reboot cycles so no single scanner looks alarmed on its own. Running every scanner nonstop at full power would drain a laptop battery and interrupt everyday work.

**`HearthMesh v2`** (`hearth-fusion::mesh` and `hearthd/mesh_orch.rs` in zero-unsafe Rust, paired with bit-exact `hearth_mesh.py`, `hearth_mesh_bridge.py`, and `hearth_mesh_rules.py` in the desktop monitor) connects all eight HearthAV layers (`HearthShell`, `HearthProbe`/`HearthGate`, `eBPF`/`hearth-fusion`, `HearthMem`, `HearthWall v2`, `Deception`, `HearthImmune ML v2`, and `HearthBoot`/`CrossView`) into one coordinated, mathematically grounded engine:

* **Catches multi-PID AI-APT swarms & confused-deputy agents (`CTEG-2` + Capability Envelopes):** Extends the 4-key non-PII causal graph with a fixed-memory two-tier `SessionCluster` (`64` hot + `64` cold slots, per-PID cap `2.0`, `24 h` decay, priority eviction protecting escalated swarms) to catch split tool-call swarms at **`0.00%`** build/IDE false positives—while monotonically revoking `BenignRole` discounts the moment `Ide`, `Build`, `Browser`, or `Container` processes cross credential+egress, `memfd`, or unprivileged `io_uring` boundaries.
* **Anytime-valid statistics & smart `EVSI-Cue v2` scheduling:** Replaces additive bonuses with **`OP-eFuse v2`** (directional shrinkage betting e-detectors $\beta_{\text{fwd}}=0.30, \beta_{\text{rev}}=0.08$ + log-sum-exp convex subset mixture, empirically restoring Ville validity at $\hat{\alpha}_{20}=0.0051 \le 0.05$, plus a `learning_frozen`-locked $\pm 15\%$ anchor calibrator and `72 h` Deception horizon) and **`EVSI-Cue v2`** consuming live Subjective Logic `(b, d, u)`, dissonance, and `C0`-piggyback pricing with a bounded closed-loop `DeepProbeWorker`.
* **Coalesced low-battery wakeup physics & `< 2 ms` "Cut the Fuse" containment:** Pairs eBPF `BPF_RB_NO_WAKEUP` watermark batching (`16 KiB` / `25 ms`, `BPF_RB_FORCE_WAKEUP` priority lane) and relaxed `15 s`/`30 s` idle polls with a `< 1 ms` `MeshPushWake` pipe—cutting idle wakeups **`22.5×`** (`5,400 → 240/hr`) and flash-and-vanish time-to-detect **`12,019×`** (`12,500 ms → 1.04 ms`). At `R3`/`R4`, `hearthd` invokes reversible `quarantine_lineage_map` + `WallEgressHold` + `HearthImmune` stasis (`100%` live orchestration) while zero-PII HMAC-SHA256 `CLOCK_BOOTTIME` checkpoints (`<= 32 KiB`, cold+hot entities, RFC 4231 TC2) preserve slow-drip state across suspend and reboot.
* **Built not to interrupt regular users:** Silent cueing (`R1`) and defensive prep (`R2`) precede reversible containment (`R3`+, requiring multi-plane corroboration or a decoy tripwire). Verified core services (`pid <= 1`, `gnome-shell`, `dbus-daemon`, `systemd-journald`, `hearthd`) stay pinned in `E_sys` (`<= R2` advisory, excluded from cluster laundering), `Shadow`/`Off` modes strictly cap enforcement and cues, and ring-0 kernel tampering (`R5`) freezes online learning and directs you to offline **HearthAV Rescue**.

<details>
<summary><b>HearthMesh v2 benchmarks, 3-round + sign-off Red-Team audit (74 disjoint probes) &amp; research papers</b></summary>

* Benchmarked across `M0`–`M6★` inside an air-gapped Linux 6.8 KVM VM (`-nic none`, Landlock v4) and offline Rust 1.95.0 / Clang 18.1.3 CO-RE lab on a SHA-256-disjoint corpus (`24` AI-APT threats, `18` minimal-pair benign twins, `10` adversarial checks, `260` fuzz probes, `10,000`-trial $H_0$ Ville MC), **`HearthMesh v2`** raised the 10-KPI composite score from **`34.37%` (`M0`) to `98.44%` (`M6★`)**: `SwarmR 4.17% → 95.83%` (`23/24`), `BTFR 11.11% → 0.00%`, `FlashTTD 12,500 → 1.04 ms` (**`12,019×`**), `IdleWakes 5,400 → 240/hr` (**`22.5×`**), `Ville 100.0%` ($\hat{\alpha}_{20}=0.0051$), `EVSI 88.52%` (`100%` Battery DeepProbe recall, `100%` AC low-`u` skip, `100%` redundant skip, `54.08%` active cue energy cut), `Orch 100.0%`, modeled energy **`0.732 J/hr` KVM** (**`35.25×`↓** vs. eager EDR `M1`) / **`1.142 J/hr` Rust** (**`22.59×`↓** vs. `M1`), Rust **`p50 = 0.024 µs` / `p99 = 1.849 µs`** (`5k` mixed storm `p99 = 3.34 µs`), **`603,392 B` (`589.25 KiB <= 640 KiB`)** fixed RAM, `#![forbid(unsafe_code)]`, and **`100.00%` Rust↔Python `EQ` parity** (`42/42` corpus + `70/70` EVSI matrix + `34/34` Round 1 replay, `max |Δlog_e| = 0.0000`).
* **Independent read-only adversarial audit:** Earned **`UNCONDITIONAL ACCEPT`** across three Law 4/5 Red-Team rounds plus Round 3b sign-off (**`74`** total SHA-256-disjoint probes, `0` overlap across all prior corpora, all **`23`** root causes `RC-01..14`, `RC2-01..07`, `RC3-01..02` closed, `0 CRIT · 0 HIGH · 0 MED · 0 LOW`, `0.00%` benign-twin FPR, `HearthAV/` untouched).
* **Honest boundaries & rollback:** `T2_15` (16 h 2-event slow swarm across reboot) stays at `R1` under `R3_LOG_THRESH = 2.65` (`Strict: 2.30`) to preserve Session 7 `RC-15` non-regression; energy numbers reflect Silicon Energy Model v2 pending physical RAPL/battery-discharge traces; and pure Python runs `p99 ≈ 309–426 µs` on 5k storms (production hot path is Rust `hearthd`). Supports instant `Off`/`Shadow` rollback and stores zero raw paths, URLs, IPs, or usernames. See the [HearthMesh v2 Research Paper](research/papers/2026-12-27_HEARTHMESH_V2_AUTONOMOUS_AI_APT_BATTERY_ORCHESTRATION_PAPER.md), [HearthMesh v1 Research Paper (Session 7)](research/papers/2026-12-26_HEARTHMESH_V1_COHESIVE_APT_DEFENSE_PAPER.md), and [HearthAV Research Hub](research/README.md).

</details>

### 8. Zero-friction kernel hardening & Phase 1 APT closure (`Quiet Shield v1`)
**`Quiet Shield v1`** closes five end-to-end attack-surface gaps (`Workstreams 1A–1E`) across HearthAV's deception, monitor confinement, Wall↔Mesh coupling, eBPF flood/self-defense, and kernel defaults without interrupting everyday Linux desktop workflows:

* **Desktop-safe kernel sysctl drop-in (`90-hearthav-quiet-shield.conf`):** Automatically installs `/etc/sysctl.d/90-hearthav-quiet-shield.conf` during Unified setup (`--no-sysctl` to opt out, managed-header check preserves custom admin files) setting `kernel.yama.ptrace_scope = 1`, `kernel.io_uring_disabled = 1`, `vm.memfd_noexec = 1`, `kernel.kptr_restrict = 2`, `kernel.dmesg_restrict = 1`, `kernel.perf_event_paranoid = 3`, and `kernel.unprivileged_bpf_disabled = 1`—**deliberately keeping `unprivileged_userns_clone` intact** so Flatpak, Chromium/Firefox sandboxes, Steam, and Electron apps run without breakage.
* **Zero-friction defaults with strict upgrade opt-out preservation:** Fresh installs via `./install-hearthav.sh` (or `setup_desktop.py --quiet-shield`) enable Balanced monitoring, `HearthImmune`, `HearthWall` (`Autonomous` on BPF LSM), `HearthGate` (`Enforce` on `~/Downloads`), and kernel sysctl hardening out of the box (`0` idle polling wakeups/hr, `0.022 J/hr` incremental steady energy), while upgrades strictly respect saved user opt-outs.
* **Exact desktop peer verification:** `hearthd` validates every Unix SEQPACKET peer (`alerts`/`alerts-v2`/`alerts-v3`/`apps`/`wall-cues`) across user namespace (`same_user_namespace`), `TracerPid == 0`, `<= 64 KiB` fail-closed `environ`, and exact `(dev, ino, nlink == 1)` desktop native library binding.

<details>
<summary><b>Quiet Shield v1 benchmarks, 7-round Red-Team audit (138 disjoint probes) &amp; research paper</b></summary>

* Benchmarked across `7` architectures (`M0`–`M6`) inside an air-gapped Linux 6.8 KVM VM (`240`-item base corpus) and offline Rust / Clang 18 eBPF lab (`486/486` PASS, `0` warnings), `Quiet Shield v1` raised the 8-metric Phase 1 closure composite from `21.90%` (`M0`) to **`100.00%`** (`OZCR 20.8% → 100%`, `KSIR 3.1% → 100%`, `MWER 11.1% → 100%`, `TKCR 0% → 100%`, `QSDP 10.7% → 100%`, `BEEP 40% → 100%`, `BTFR 0.00%`, `0` idle wakes/hr, `0.022 J/hr` [**`837×` lower** than naive 10 Hz polling `M2`], `pred_p99 = 0.0591 ms`) and earned an **unconditional `ACCEPT`** across **seven independent read-only adversarial audits** (**`138`** SHA-256-disjoint unseen probes across `378` total unique items with `0` overlap, all **`27`** discovered root causes `RC-01`–`RC-27` closed, `0` benign-twin breaks including verbatim Linux `/proc/self/maps`). See the [Quiet Shield v1 Research Paper](research/papers/2026-12-27_HEARTHAV_QUIET_SHIELD_PHASE1_RESEARCH_PAPER.md) and [HearthAV Research Hub](research/README.md).

</details>

### 9. Hardware TPM 2.0 trust, surgical `dev`/`agent` zones, physical-touch authority & encrypted agentic C2 defense (`Silent Silicon v1`)
**`Silent Silicon v1`** (Phase 2, `Workstreams 2A–2D`) hardens everyday Linux desktops against source-aware AI APTs that target developer workspaces, AI-assistant MCP servers, user-space persistence, and encrypted cloud-LLM C2 loops—while keeping **`0.00%` workflow breakage**, **`0` idle wakeups/hr**, and graceful zero-friction operation on PCs without Secure Boot, TPM 2.0, or FIDO2 keys:

* **Silent hardware TPM 2.0 & No-Secure-Boot `ProfileC` (`hearth-tpm-attest`, `hearthboot-guardian`, `tpm2_lsk.py`):** Uses SRK-salted AES-128-CFB128 parameter-encrypted `TPM2_Unseal` (`0` plaintext wire leaks), `TPM2_Quote`, `PolicyNV`, `PolicyAuthorize`, and pure-stdlib `/dev/tpmrm0` `TPM2_HMAC_Start` snapshot signing. Works out of the box on **Linux systems without UEFI Secure Boot** (`ProfileC` / `MeasuredNoSecureBoot` on UEFI-SB-off and Legacy BIOS + TPM 2.0, binding mandatory PCRs `{0, 2, 4, 8, 9, 11}` via `--tpm-policy` with strict silicon anti-downgrade on Secure-Boot-enrolled `ProfileA`/`ProfileB` hosts), verifies **external OpenPGP v4 APT provenance anchors**, parses **Btrfs, XFS, and LUKS1/LUKS2** read-only, and degrades gracefully on non-TPM VMs.
* **Surgical `dev`/`agent` zones & hardened persistence (`hearth-ctl run --zone dev|agent`):** Confines untrusted builds or AI coding agents in ~5.4 ms unprivileged Landlock zones hiding `~/.ssh`, `~/.gnupg`, `~/.aws`, browsers, and HearthAV state with case-insensitive environment scrubbing, opt-in `--wayland`, and validated DNS suffix allowlists—paired with **0-byte-RAM** monotonic `BenignRole` discount revocation (`Build`/`Ide`/`Browser`/`Server` can no longer shelter active compromise) and O(1) BPF LSM protection over 12+ modern user persistence vectors (`*.desktop`, `mimeapps.list`, `fish/conf.d`, `.gitconfig`, 256-byte `*.pth`, browser Native Messaging Hosts, `dconf`, Podman Quadlets, GNOME extensions, VS Code `tasks/settings.json`, toolchain RCs, and `authority*.json`).
* **Physical-touch authority gates & decoy-safe SSH-SK migration (`hearthav authority`, `org.hearthav.authority.policy`):** Mediates rare high-leverage security actions (`audit_mcp.py --allow-decisions`, `hearthav audit mark-safe|undo-safe`, `hearth-ctl unlock`, and `HearthImmune` thaw/undo/circuit-breaker resets) with optional hardware **FIDO2 `sk-ssh-ed25519` physical touch** (`UP`/`UV`, monotonic counter, boot-bound single-use nonces) or non-cached local-console Polkit (`allow_any=no`, `allow_inactive=no`) so indirect prompt injection cannot silently silence alerts or disarm HearthAV—plus a decoy-safe `--dry-run`-capable `~/.ssh → ed25519-sk` migration assistant (`hearthav authority migrate-ssh` and **Protection → Hardware Authority** in the app).
* **Zero-wakeup encrypted agentic C2 detection (`hearth-wall` → `HearthMesh`):** Detects encrypted TLS 1.3 and HTTP/3 QUIC agentic ReAct turn-taking loops inside a **`64 KiB` L2-resident 2-tier anti-eviction FSM** (`0.014 ms` `p99`, zero TLS decryption, zero new eBPF hooks, **`0` idle wakes/hr**) fused end-to-end with Rust and Python `HearthMesh`—staying strictly advisory (`R1`) for benign solo AI coding CLIs while escalating immediately (`>= R3`) when corroborated by host credential, memory, or persistence abuse.

<details>
<summary><b>Silent Silicon v1 benchmarks, 6-round Red-Team audit (146 disjoint probes, 30/30 RCs closed) &amp; research paper</b></summary>

* Benchmarked across `7` controlled architectures (`M0`–`M6★+NoSB`) inside an air-gapped Linux 6.8 KVM VM (`272`-item base corpus) and offline Rust 1.95 / Clang 18 eBPF lab (**`545/545`** PASS, `10/10` Phase 2 proof flags, `0` Clippy/Rustdoc/BPF warnings), `Silent Silicon v1` raised composite Phase 2 defense from `22.19%` (`M0`) to **`100.00%`** (`STTR 5.36% → 100%`, `SZPR 1.92% → 100%`, `PTAG 6.82% → 100%`, `ACTD 0% → 100%`, `SILO 25% → 100%`, `BEEP 64% → 100%`, `BTFR 0.00%`, `0` idle wakes/hr, `0.115 J/hr` [**`146.4×` lower** than naive polling/DPI `M2`], `+0 B` `EntityState` RAM delta) and earned **unconditional `ACCEPT`** across **six independent read-only adversarial audits** (**`146`** SHA-256-disjoint probes across `418` total unique items with `0` overlap: 3 core rounds + 3 No-Secure-Boot TPM 2.0 confirmation rounds, all **`30/30`** discovered root causes `RC-01`–`RC-30` closed, **`0 / 74` (`0.00%`)** combined benign-workflow & benign-twin false positives). See the [Silent Silicon v1 Research Paper](research/papers/2026-12-27_HEARTHAV_SILENT_SILICON_PHASE2_RESEARCH_PAPER.md) and [HearthAV Research Hub](research/README.md).

</details>

---

## Install HearthAV

> [!WARNING]
> **Pre-release build (`Desktop 4.1.0~rc2~dev6.4.5`, `Unified Core 0.2.0~dev6.4`):** Security audits so far were led by the maintainer, with no independent third-party audit yet. **Do not rely on HearthAV as your only protection yet.** Keep Linux updated, use a password manager with two-factor authentication, and keep an unplugged backup of important files.

HearthAV installs from this repository using `install-hearthav.sh`. Keep your computer online during setup so Linux can fetch scanner packages and the initial threat list.

> [!TIP]
> Run the installer as your **regular user** (do not put `sudo` in front of it). It asks for your password only when Linux needs permission to install packages or start services.

### Supported Linux systems

| Linux distribution | Support |
| :--- | :--- |
| **Pop!_OS**, **Ubuntu** (24.04, 26.04, or 22.04 with HWE kernel 6.8+), **Debian 13**, **Linux Mint**, **elementary OS**, **Zorin OS**, **KDE neon** | Full desktop app, background checks, Bash Inspector (`x86_64`), Unified protection (`guarded` eBPF LSM self-defense), and Debian Live Rescue on `x86_64` UEFI `systemd-boot` machines. |
| **Fedora Workstation**, **RHEL / Rocky / AlmaLinux 9 & 10** *(with EPEL ClamAV packages on EL)* | Full desktop app, background checks, and Unified protection (`dnf` + GRUB2/BLS). With SELinux enforcing, Linux keeps firewall management and HearthWall runs in observe mode. |
| **Arch Linux**, **EndeavourOS**, **CachyOS**, **Manjaro** | Full desktop app, background checks, and Unified protection (`pacman` + `systemd-boot` / Arch BLS `/boot/loader/entries/*.conf` / `sdboot-manage` / GRUB2). |
| **openSUSE Tumbleweed / Slowroll / Leap** | Full desktop app, background checks, and Unified protection (`zypper` + GRUB2/BLS). |
| **Steam Deck (SteamOS)** | Switch to **Desktop Mode** first. Installs an offline scanner for your home folder inside a separate container and leaves the SteamOS system image untouched. Background monitoring and Unified protection are unavailable on SteamOS. |
| **Immutable / atomic Linux & older kernels** | Read-only OSTree/atomic editions (**Fedora Silverblue / Kinoite / Bazzite**) and **NixOS** are detected cleanly without mutating system files and directed to HearthAV Portable mode ([`PORTABLE.md`](HearthAV/docs/guides/PORTABLE.md)). Stock **Debian 12** (Linux 6.1) and **Ubuntu 22.04** (Linux 5.15) lack `Landlock ABI 3+`; updating your kernel resolves this. Privilege elevation automatically routes through `sudo`, `run0` (systemd 256+), `doas`, or `pkexec`. |

### Step-by-step installation

1. **Open a terminal.** On a Steam Deck, choose **Steam → Power → Switch to Desktop** first.
2. **Download HearthAV and run the installer:**

    ```sh
    git clone https://github.com/Adri6336/HearthAV.git
    cd HearthAV
    ./install-hearthav.sh
    ```

    *(No `git` installed? Click the green **Code → Download ZIP** button at the top of this page, unzip the folder, right-click inside it, choose **Open in Terminal**, and run `bash -p install-hearthav.sh`.)*

3. **Review your options:** An interactive **Luna XP windowed terminal installer (`LunaTUI v1`)** opens with calm Quiet Shield defaults selected (**Enhanced monitoring** starts off to save battery, while **HearthImmune**, **HearthWall**, **HearthGate**, and desktop-safe kernel hardening start on; upgrades preserve any prior opt-outs). Navigate with the **keyboard focus ring** (`Tab`/`Shift+Tab`, arrow keys, `Space` to toggle, `Enter` to install, `Q`/`Esc` to quit) or **battery-safe mouse controls** (click checkboxes/buttons, drag titlebar to move, drag `◢` to resize, `[□]` maximize/restore, scroll wheel — `0` idle/hover wakeups on battery), or type option numbers directly. For alerts only (no automatic file moves or pauses), turn off **Quarantine confirmed downloads** and **Pause matching apps**. Fresh installs start HearthAV in the **Luna XP** desktop theme (pass `--theme classic` to start in Hearth Classic; upgrades keep your saved theme).
4. **Enter your password when Linux asks and wait for the self-test:** Downloading the first threat database and building the scanner can take several minutes. Once the built-in harmless test scan passes, the [Orbit welcome chime](HearthAV/system/orbit.wav) plays once (unless muted) and **HearthAV** appears in your Applications menu.

<p align="center">
  <img src="HearthAV/docs/images/HearthAV-Installer.png" alt="LunaTUI v1 interactive windowed Luna XP terminal installer for install-hearthav.sh floating over the procedural Bliss meadow with translucent drop shadow, left Install Steps pane and HearthAV shield medallion, all 11 protection toggles, recessed live console, semantic Install/Max All/Uninstall/Purge buttons, and Luna XP taskbar" width="840"><br>
  <sub>The <code>./install-hearthav.sh</code> <b>LunaTUI v1</b> windowed Luna XP installer over a procedural Bliss meadow—supporting keyboard focus and battery-safe mouse controls with balanced Quiet Shield defaults pre-selected.</sub>
</p>

<details>
<summary><b>What each installer option does</b></summary>

| Option | What it does |
| :--- | :--- |
| **Unified protection** *(recommended on supported 64-bit PCs)* | Adds file scanning, extra checks for new programs, and a background system service. Turn off to scan files without the core. |
| **HearthWall / BPF LSM** | Enables BPF LSM in your bootloader (`kernelstub`, `GRUB`, or `systemd-boot`) when needed so HearthWall can watch network activity after reboot. |
| **HearthGate blocking in `~/Downloads`** | Checks programs launched directly from `~/Downloads` (including subfolders where the kernel supports filesystem/mount marks). |
| **Check files in the background at sign-in** | Watches folders like `~/Downloads` automatically, even when the window is closed. |
| **Enhanced monitoring** *(off by default)* | Checks files and running apps more often at higher sensitivity. Uses more CPU and battery. |
| **Bash clipboard inspector** | Reviews copied terminal commands locally on `x86_64` and clears the clipboard while you look at them. |
| **Quarantine confirmed downloads** | Moves an eligible download into a private folder **only after two separate scans confirm the same threat signature**. False positives can happen; restore files anytime from **Activity → Restore…**. |
| **Pause matching apps for five seconds** | Pauses a matching native program briefly after the same two-scan confirmation. It never permanently locks or kills an app. |
| **HearthImmune baseline and recovery** *(on by default in Quiet Shield; `--no-immune-heal` to opt out)* | Captures a clean local baseline for sandboxed live intrusion containment (`ProtectHome=read-only`), fd-pinned shadow recovery, and boot-bound single-use undo via `hearthav immune`. |
| **Quiet Shield kernel hardening** *(on by default with Unified; `--no-sysctl` to opt out)* | Installs `/etc/sysctl.d/90-hearthav-quiet-shield.conf` (`yama.ptrace_scope=1`, `io_uring_disabled=1`, `vm.memfd_noexec=1`, `kptr_restrict=2`, `dmesg_restrict=1`, `perf_event_paranoid=3`, `unprivileged_bpf_disabled=1`) while keeping Flatpak/Chrome/Steam user namespaces working. |
| **HearthAV Rescue (Debian Live)** | Installs the read-only offline scanner on supported `x86_64` UEFI `systemd-boot` APT systems and saves a verified bootable ISO in `~/HearthAV-Rescue/`. |
| **Add a shortcut in `~/Desktop`** | Adds a desktop launcher when your account has a `~/Desktop` folder. |

</details>

<details>
<summary><b>Installer flags, Rescue ISO, and rollback</b></summary>

* Preview without changing anything: `./install-hearthav.sh --check`
* Open the graphical GTK setup window after building: `./install-hearthav.sh --gui`
* Skip Debian Live Rescue (faster, no Docker required): `./install-hearthav.sh --no-rescue`
* Skip Quiet Shield kernel sysctl hardening (or opt out of individual defaults): `./install-hearthav.sh --no-sysctl` (also `--no-immune-heal`, `--no-wall`, `--no-gate`)
* Install or rebuild Rescue later: `./install-hearthav.sh --install-rescue`
* Uninstall while keeping scan history and quarantine: `./install-hearthav.sh --uninstall`
* Full uninstall (removes history, quarantine, caches, and reverts HearthAV's BPF LSM boot setting): `./install-hearthav.sh --purge`
* Terminal helpers: `--theme xp|classic` (default `xp` Luna XP windowed installer & default fresh-install desktop skin; `--theme classic` switches both), `--auto-size-terminal` (opt-in allowlisted `CSI 8 t` outer resize), `--ascii` for plain text borders, `NO_COLOR=1 ./install-hearthav.sh` for monochrome, `--verbose` for raw build output. Gracefully adapts across `T4 → T0` terminal tiers (Kitty/Sixel raster, TrueColor half-blocks + procedural Bliss hills, Bayer-dithered 256c, pure 7-bit ASCII on `TERM=linux`, and plain text). In a short window, type `>` or `<` and press **Enter** to change pages.
* **Automatic Rescue ISO:** On supported `x86_64` APT desktops with UEFI and `systemd-boot`, installing Rescue saves **`~/HearthAV-Rescue/HearthAV-Rescue-amd64.iso`** and its SHA-256 checksum without touching USB drives.
* **APT sources:** `--check` shows which system archive file setup uses (checking `/etc/apt/sources.list.d/system.sources` first on Pop!_OS). Setup skips third-party repository files and leaves system APT settings alone.
* **Safe rollback & crash safety (`HearthSetup v1`):** Every seal, generation receipt, unit, and bootloader edit uses crash-safe atomic commits (`fsync(file) → replace → fsync(parent_dir)`) with `O_NOFOLLOW` descriptor checks and an outer `flock` mutex. If setup fails or you cancel, wait for cleanup to finish—setup restores the previous app, shortcuts, core, monitor settings, and Rescue ISO, and writes sanitized logs to `~/.local/state/hearthav-desktop/install.log`.
* **Progressive self-protection (`P0 → P5`) & battery optimization (`HearthSetup v1`):** Self-protection automatically strengthens as capabilities install—starting with shell bootstrap quarantine (`bash -p` re-exec, stripped `PATH`/env, ancestor `.cargo/config` isolation), moving through root-owned seals and receipts (`P1–P2`), enabling **`guarded` eBPF LSM** on supported desktops (`18` kernel LSM hooks, `512`-slot frozen `protected_disk` + `O_PATH`-verified sibling process protection at `P3`), feeding tamper alerts into **`HearthMesh` `Plane::Integrity`** (`P4`), and pairing with **HearthAV Rescue** (`P5`). A root-sealed incremental Cargo cache and USB-C PD/battery concurrency governor cut minor-update energy **`742×`** (`8,117 J → 10.9 J`), adaptive terminal rendering (`TrueColor → 256 → 16 → Mono`, `LC_ALL=C` auto-ASCII, full C1/DCS/Bidi sanitization) runs at **`0` idle wakeups/hr** via `SIGWINCH`, and steady-state kernel self-protection uses **`0.019 J/hr`** (`0` idle wakes/hr).

</details>

<details>
<summary><b>LunaTUI v1 benchmarks, 2-round Red-Team audit (72 disjoint probes) &amp; research paper</b></summary>

* Benchmarked inside an air-gapped Linux 6.8 KVM VM (`89`-item canonical corpus), **`LunaTUI v1`** raised the 8-metric terminal UX/security composite from `15.90%` (`C0`) to **`100.00%`** (`M6_FINAL`: env-quarantine-proof `DA1`-sentinel probing `p99 = 1.086 ms` with `0` leaked bytes, `19.31×` differential byte reduction with `DEC ?2026h..l` and `1` atomic `os.write()`/frame, cold LUT Bliss meadow `0.782 ms` median at `120×36`, `≥ 5.86:1` min WCAG contrast with zero green on danger/warning recovery, live `cmd_run()` `SIGWINCH` reflow `1,500 → 5.406 ms p99` [`277.5×`↓], `0` idle wakes/hr, `0` DC hover wakes/1,000 sweeps via `?1002h`, and hardened `0600` `SO_PEERCRED` `installer_tui_session.py`). Two SHA-256-disjoint independent Red-Team rounds (`48` R1 + `24` unseen R2 probes, `161` unique items, `0` overlap) surfaced and closed **`RC-01`–`RC-12`** and **`RC2-01`–`RC2-06`**. See the [LunaTUI v1 Research Paper](research/papers/2026-12-27_HEARTHAV_LUNATUI_V1_DYNAMIC_WINDOWED_INSTALLER_PAPER.md) and [HearthAV Research Hub](research/README.md).

</details>

<details>
<summary><b>HearthSetup v1 benchmarks, 9-round Red-Team audit (204 disjoint probes) &amp; research paper</b></summary>

* Benchmarked across `8` architectures (`M0`–`M6`) inside an air-gapped Linux 6.8 KVM VM and offline Rust 1.95 / Clang 18 lab (`334` dev probes), `HearthSetup v1` raised the 8-metric installer & lifecycle composite from `52.72%` (`M0`) to **`100.00%`** (`STPR 12.5% → 100.0%`, `BTFR 50.0% → 0.00%`, update energy `8,117.1 → 10.9 J` [`742.3×`↓], steady self-protection `14.63 → 0.01936 J/hr` [`755.8×`↓ vs `M0`, `27,024×`↓ vs naive 10 s disk sweeps `M1`], idle TUI wakes `24,000 → 0/hr`, `op_p99 = 0.897 ms`) and earned an **unconditional `ACCEPT`** across **nine independent read-only adversarial audits** (**`204`** SHA-256-disjoint unseen KVM probes, **`538`** total unique items with `0` overlap, all **`62`** discovered root causes `RC-01`–`RC-62` closed). See the [HearthSetup v1 Research Paper](research/papers/2026-12-26_HEARTHSETUP_V1_FORTRESS_INSTALLER_PAPER.md) and [HearthAV Research Hub](research/README.md).

</details>

---

## Day-to-day use

You can scan right away without changing any settings. From **Overview**, click **Quick scan** to check Downloads, Desktop, and `~/.local/bin`, **Scan a file…** to check one download before opening it, or **Scan a folder…** for Documents, Pictures, or an external drive.

The symbol on the bottom bar matches the status on **Overview**:

| Symbol | Status | What to do |
| :---: | :--- | :--- |
| **●** | **Protection active** | Background protection is running. Nothing to do. |
| **○** | **Manual mode** | Scans run when you start them. Use **Quick scan** or **Scan a file…**, click **Start watching**, or rerun `./install-hearthav.sh` to enable sign-in checks. |
| **◆** | **Needs attention** | Something looked unusual, or a file was too large or password-locked to read completely. Leave the file closed and open **Activity**. |
| **▲** | **Action required** | A confirmed threat or high-priority alert. Leave the file closed and open **Activity** right away. |

### Handling a warning
Keep any flagged file closed while you check **Activity**. Clicking **Quarantine…** moves an eligible file into a private folder so it cannot run by accident (quarantine cannot undo a program that already ran). If you confirm a file is safe, select it and click **Restore…** to put it back.

To get a second opinion from a friend or an AI assistant, select a finding in **Activity** or **Investigate** and click **Export…** to save a single owner-only `.txt` detection report. HearthAV never uploads that file; check it for private folder names before sharing. If you run a local AI client, HearthAV also offers an optional read-only MCP server (`hearthav mcp`) that strips filenames, folder paths, and raw messages by default.

<p align="center">
  <img src="HearthAV/docs/images/HearthAV-Activity.png" alt="HearthAV Activity window in the Luna XP theme showing HearthProbe v5 credential theft and ransomware encryption findings, a ClamAV signature match, a specific possible archive bomb limit, HearthProbe analysis source attribution, plain-English guidance, and Investigate, Export, Quarantine, Mark safe, Dismiss, and Restore buttons" width="840"><br>
  <sub>Reviewing HearthProbe and ClamAV findings in Activity (Luna XP)—showing specific threat categories, clear incomplete-scan reasons, plain-English guidance, and one-click Quarantine, Restore, and local report export.</sub>
</p>

---

## Personalize HearthAV

Open **Tools → Appearance** to choose a theme, artwork and sounds. HearthAV saves each choice immediately for your account. Switching themes leaves your sound and protection settings alone.

### Compare Bash Inspector themes

All seven panels show the same simulated review of a command that copies two photos into an album. When you change themes, Bash Inspector uses the new colors on your next review. An open review keeps its colors until you close it.

[![Bash Inspector showing the same photo-copy steps in Hearth Classic, Frutiger Aero, Neon, Desktop 98, Tangerine, Midnight Hi-Fi and Luna XP](HearthAV/docs/images/HearthAV-Inspector-Themes.png)](HearthAV/docs/images/HearthAV-Inspector-Themes.png)

[View the full-size comparison](HearthAV/docs/images/HearthAV-Inspector-Themes.png) · [Get the interactive gallery (ZIP, 7.1 MB)](research/personalization/reports/HearthAV-Bash-Inspector.zip)

Unzip the gallery and open **HearthAV-Bash-Inspector.html** in your browser. Choose **Compare two** to put any pair side by side. Try all six sample verdicts or select a panel to zoom in. The gallery works offline without reading your clipboard or running commands.

### Choose your look and sounds

Fresh installs start with **Luna XP** (and matching **Rolling hills** artwork); upgrades preserve your saved theme. Pick any combination you like, or try one of these pairings. Select an artwork title to see the full picture.

| Theme | Artwork | Sound bank |
| --- | --- | --- |
| Hearth Classic | [Cast enamel](HearthAV/system/scene-classic.jpg) | First Light |
| Frutiger Aero | [Morning dew](HearthAV/system/scene-aero.jpg) | Dew Drop |
| Neon | [Liquid chrome](HearthAV/system/scene-y2k.jpg) | Pixel Flash |
| Desktop 98 | [Home key](HearthAV/system/scene-desk98.jpg) | Dial Tone |
| Tangerine | [MiniDisc](HearthAV/system/scene-tangerine.jpg) | Jelly Keys |
| Midnight Hi-Fi | [Receiver](HearthAV/system/scene-hifi.jpg) | Silver Disc |
| Luna XP | [Rolling hills](HearthAV/system/scene-xp.jpg) | Daybreak |

**Artwork** can follow your theme or stay fixed on a favorite picture. **Use as background** is off by default. Turn it on to extend the picture behind the panels. HearthAV remembers your choice across themes. Choose **Original shield** to hide the picture entirely.

In **Sound effects**, preview any of 21 events, choose from eight sound banks and adjust the volume. You can give individual events their own sounds, choose **Critical alerts only** or set the main bank to **Silent**.

For a Windows XP feel, select **Luna XP**, set **Artwork** to **Match theme** and press **Use Daybreak**. [Listen to four Daybreak chimes](research/personalization/reports/daybreak.wav) or [compare five versions of the scan completion sound](research/personalization/reports/scan-finished.wav).

<details>
<summary>See the theme picker with Luna XP selected</summary>

![The seven theme tiles, matching artwork, unchecked Use as background option and Daybreak sound bank](HearthAV/docs/images/HearthAV-Appearance.png)

</details>

[Read the full appearance and sound guide](HearthAV/docs/guides/APPEARANCE.md)

---

## Limits

No antivirus catches everything. HearthAV handles file and system threats well, while scams and password safety still depend on everyday habits.

| Scenario | How HearthAV helps | Limit to know |
| :--- | :--- | :--- |
| **Disguised downloads** *(programs tucked inside PDFs, photos, zips, or scripts)* | Checks ClamAV signatures (sandboxed) alongside `HearthProbe` (sandboxed zero-unsafe Rust background worker + unprivileged Python deep scanner) with specific plain-English threat and coverage labels; optional automatic quarantine when two independent scans match the same signature. | Password-encrypted archives, ratio bombs, corrupted containers, unsupported codecs, and oversized files cannot always be read completely. HearthAV flags them with a specific **incomplete scan** reason. |
| **Copy-paste "ClickFix" scams** | Bash Inspector clears the clipboard, exposes hidden characters, and explains commands in plain English; `hearthav inspect-cmd` adds hijack checks, link provenance, and A–F grading. | A quick paste can beat the drawer, and clipboard history tools may retain a copy. |
| **Fileless & in-memory attacks** *(RAM-only `memfd` binaries, deleted programs, injected code, or in-memory scripts)* | `HearthMem` scans live running executables, catches Copy-on-Write `.text` patching, rogue `.so` libraries, GOT/PLT hooks, sleep-obfuscation flips, and anonymous shellcode/reflective ELFs without pausing apps or waking swap. | Under default unprivileged Linux `yama/ptrace_scope = 1`, byte-level RAM reads apply to child processes rather than unrelated sibling apps (though running-executable scanning, CoW-scar detection, and sleep-flip tracking still work across same-user siblings). Kernel-level rootkits require offline **Rescue**. |
| **Ransomware or folder thieves** | Naturalistic anti-fingerprinting decoy tripwires (`0x103` LSM labels), bulk-change alerts, and sandboxed `HearthImmune` (`ProtectHome=read-only` monitor, liquid behavioral sentinel, fd-pinned shadow-copy recovery, boot-bound single-use undo tokens) flag and contain unauthorized prowling early. | Keep an **unplugged USB backup** of irreplaceable photos and documents. No antivirus replaces offline backups. |
| **Direct network scans & LAN/server probes** *(compromised Wi-Fi/LAN neighbors, slow APT recon, or exposed-service probes)* | `HearthWall v2` + `Quiet Shield v1` (Unified protection) catches multi-hour slow scans, distributed `/24` & `/64` sweeps, stealth flag probes, ARP/NDP spoofing, corroborated credential exfil, and telemetry-flood attacks (`<= 2 KiB` Space-Saving `FloodAttributor`, `0` collateral drops) in `493 KiB` fixed RAM with host-salted cryptographic Mirage deception (`0.22 J/hr`). | Defaults to `Autonomous` on BPF LSM hosts via `./install-hearthav.sh` (`Shadow` when BPF LSM is pending or SELinux is enforcing; standalone `hearthd` defaults to `Shadow`); inspects opening headers and TLS metadata (`JA4`) without TLS decryption. |
| **Multi-stage AI-era APT chains** *(flash-and-vanish implants, multi-PID tool-call swarms, confused-deputy coding agents, 18–48 h slow-drip staging across reboot, encrypted TLS 1.3 / QUIC agentic ReAct C2, MCP prompt injection, or `io_uring`/FUSE/`memfd` evasion)* | `HearthMesh v2` + `Quiet Shield v1` + `Silent Silicon v1` correlate weak signals across all eight planes via `CTEG-2` `SessionCluster`, `OP-eFuse v2` (Ville-valid), `EVSI-Cue v2`, and Confused-Deputy `BenignRole` revocation (`0.732 J/hr` KVM / `1.142 J/hr` Rust Mesh, `240` idle wakes/hr, `1.04 ms` flash TTD, `CLOCK_BOOTTIME` HMAC checkpoints; `0.022 J/hr` Quiet Shield / `0.115 J/hr` Silent Silicon), isolate builds/agents via `hearth-ctl run --zone dev\|agent`, mediate authority actions with FIDO2 physical touch or non-cached Polkit, detect encrypted ReAct turn-taking loops (`64 KiB` FSM, solo `R1` advisory), and anchor offline forensics in TPM 2.0 (`ProfileA`/`ProfileB` & No-Secure-Boot `ProfileC`), external OpenPGP `V_pkg`, and Btrfs/XFS/LUKS1+2 RawFS. | Synthetic evaluation does not guarantee immunity against unknown ring-0 kernel zero-days or hardware chips; on systems without UEFI Secure Boot (`ProfileC`), TPM 2.0 measured boot detects tampering and refuses to unseal secrets rather than preventing unsigned boot code from executing beforehand. |
| **Installer & self-defense tampering** *(userland `PATH`/env hijacks, silent `--purge -y` disarm, cache swaps, or desktop runtime trojanization)* | `HearthSetup v1` escalates protection monotonically (`P0 → P5`) with `bash -p` quarantine, root-owned seals, `boot_id`-bound single-use HMAC maintenance leases, `18`-hook `guarded` eBPF LSM (`512` inode anchors + sibling PIDs), and interactive human-presence purge checks while still allowing clean zero-orphan owner removal. | If an attacker already holds root or arbitrary ring-0 kernel code execution *before* HearthAV is installed, live-OS hardening cannot establish a clean root of trust; use offline **Rescue**. |
| **Phishing sites & social scams** | Unified mode can block known bad network lists, but software cannot tell when a brand-new fake login page tricks you. | Use a **password manager** (such as Bitwarden or KeePassXC) and **two-factor authentication (2FA)**. |
| **Typing your admin password for a fake installer, or hardware tampering** | Once you hand over your password, Linux obeys you. HearthAV can still flag odd system changes or scan offline via **Rescue**. | Never enter your password for an unfamiliar download or copied command. Hardware and firmware chip attacks are outside ordinary software. |

For current test coverage and residual security boundaries, see the <a href="expert%20HearthAV%20whitepaper.pdf">Expert Technical Whitepaper (PDF)</a>.

---

## Updates and uninstalling

**FreshClam** updates virus definitions in the background automatically (on SteamOS, open HearthAV while online to refresh them). To update HearthAV itself, close the app, pull the latest code (`git pull` inside the `HearthAV` folder, or download a fresh copy), and run `./install-hearthav.sh` again. Your saved settings carry over, a root-sealed incremental build cache skips unchanged Rust recompilation on minor updates, and a `boot_id`-bound single-use maintenance lease seamlessly transitions armed `P3` self-protection locks during authorized updates.

To uninstall without losing your history or quarantined files, run `./install-hearthav.sh --uninstall` (or press **U** inside the installer menu). Your records stay in `~/.local/state/hearthav-desktop`. To remove everything—including scan history, quarantine, caches, seals, ESP Rescue artifacts, and surgical byte-exact reversion of HearthAV's BPF LSM boot setting (`GRUB2`, `kernelstub`, or `systemd-boot`/Arch BLS)—run `./install-hearthav.sh --purge` (or press **P** in the menu). When self-protection is armed, destructive removal asks for a short interactive confirmation code so background malware cannot silently disarm HearthAV.

<details>
<summary><b>Common questions &amp; troubleshooting</b></summary>

* **Why did Linux ask for my password?**
  Setup installs standard ClamAV packages and optional background services, which require administrator approval. In a terminal, Linux hides password characters as you type; just type your password and press **Enter**.
* **Why is the first install taking several minutes?**
  Downloading the initial ClamAV threat database and building the scanner take a few minutes depending on your connection and CPU. Leave the terminal open until the self-test finishes.
* **How do I check that the scanner works?**
  Open HearthAV and go to **Quick guide → Test scanner**. It uses harmless industry-standard test data and never touches your personal files.
* **How do Offline Scan and HearthAV Rescue work?**
  **HearthRescue v2** boots a compact, read-only graphical scanner outside your main OS, either from a USB drive or from **Offline scan → Prepare Rescue…** on supported `x86_64` UEFI `systemd-boot` PCs (GRUB2 machines boot the USB ISO directly). It inspects **`ext4`, `btrfs`, and `xfs`** volumes (plain, LUKS, and linear LVM) read-only in **Quick Forensic** mode (Stages 0–6, no ClamAV load) or **Full Deep** mode (Forensic-First, ClamAV strictly last), performs live-to-offline `V_live ↔ V_off` handoff diffing when launched from the desktop, and protects laptops with a tri-domain CPU/NVMe/battery governor (`0.0 J/hr` idle, low-battery auto-checkpoint). Rescue images are unsigned (so Secure Boot is turned off to boot them), and motherboard SPI-flash/UEFI firmware implants remain outside software rescue reach. The underlying zero-unsafe Rust **`hearthboot-guardian`** engine also provides zero-mount read-only `Btrfs`, `XFS`, and `LUKS1`/`LUKS2` parsing, external OpenPGP `V_pkg` verification, and hardware **TPM 2.0 `ProfileC` (`MeasuredNoSecureBoot`)** attestation for UEFI-SB-off and Legacy BIOS systems.
* **Why are there decoy files in my home folder?**
  On native Linux (not SteamOS), HearthAV creates harmless trap files to spot prowling malware early. Check coverage with `hearthav decoy status`.
* **Where do I ask for help?**
  Open **Quick guide** inside the app or open a post on [GitHub Issues](https://github.com/Adri6336/HearthAV/issues). Including your Linux version and a screenshot or exported report (checked for private paths first) makes troubleshooting much faster.

</details>

---

## Ways to give

* Support **HearthAV development** via [GitHub Sponsors](https://github.com/sponsors/Adri6336), [Buy Me a Coffee](https://buymeacoffee.com/spacecowgoesmoo), or [Cash App ($TechPriest49)](https://cash.app/$TechPriest49).
* Support **victims of abuse and violation** by [donating directly to RAINN](https://give.rainn.org/donate).

---

## For administrators and developers

HearthAV is written in Python (`HearthAV/src/`), zero-unsafe Rust (`HearthAV/core/`), C11 (`HearthAV/native/`), and eBPF (`HearthAV/core/bpf/`, `HearthAV/confinement/`), paired with systemd units, Polkit policies, and AppArmor profiles under [GNU GPL v2.0](LICENSE).

| Resource | Purpose |
| :--- | :--- |
| <a href="end-user%20HearthAV%20whitepaper.pdf">End-User Whitepaper (PDF)</a> | Plain-English guide to HearthAV and Linux security |
| <a href="expert%20HearthAV%20whitepaper.pdf">Expert Technical Whitepaper (PDF)</a> | Algorithms, kernel architecture, and adversarial scrutiny dossier |
| [DEVELOPMENT.md](DEVELOPMENT.md) | Engineering contract, security invariants, and verification commands |
| [ARCHITECTURE_INDEX.md](HearthAV/docs/generated/ARCHITECTURE_INDEX.md) | Auto-generated subsystem graph and codebase metrics |
| [TRUST_BOUNDARIES.md](HearthAV/docs/generated/TRUST_BOUNDARIES.md) | Systemd capabilities, Polkit actions, and AppArmor profiles |
| [ABI_IPC_BPF_LEDGER.md](HearthAV/docs/generated/ABI_IPC_BPF_LEDGER.md) | eBPF hooks, C `_Static_assert` contracts, IPC sockets, and FFI bridges |
| [SUBSYSTEM_MAP.md](HearthAV/docs/generated/SUBSYSTEM_MAP.md) | Full module, crate, binary, and systemd unit inventory |
| [CLI_AND_POLICY_SURFACE.md](HearthAV/docs/generated/CLI_AND_POLICY_SURFACE.md) | Live `hearthav` / `hearth-ctl` commands and preference schema |
| [HearthAV Research Hub](research/README.md) | KVM VM adversarial benchmarks, Red-Team audits, and technical papers ([v3](research/papers/2026-12-25_HEARTHSHELL_V3_BASH_INSPECTOR_RESEARCH_PAPER.md), [v4](research/papers/2026-12-25_HEARTHSHELL_V4_MOVED_GOALPOST_DEFENSE_PAPER.md), [v5](research/papers/2026-12-25_HEARTHAV_CUSTOM_SCANNER_V5_RESEARCH_PAPER.md), [Immune ML v2](research/papers/2026-12-25_HEARTHIMMUNE_ML_V2_LIQUID_BATTERY_PAPER.md), [HearthMem v1](research/papers/2026-12-25_HEARTHAV_MEMORY_INSPECTOR_V1_RESEARCH_PAPER.md), [HearthWall v2](research/papers/2026-12-26_HEARTHWALL_V2_ADAPTIVE_DECEPTIVE_FIREWALL_PAPER.md), [HearthMesh v1](research/papers/2026-12-26_HEARTHMESH_V1_COHESIVE_APT_DEFENSE_PAPER.md), [Personalization](research/papers/2026-12-26_HEARTHAV_DESKTOP_PERSONALIZATION.md), [HearthSetup v1](research/papers/2026-12-26_HEARTHSETUP_V1_FORTRESS_INSTALLER_PAPER.md), [Quiet Shield v1](research/papers/2026-12-27_HEARTHAV_QUIET_SHIELD_PHASE1_RESEARCH_PAPER.md), [Silent Silicon v1](research/papers/2026-12-27_HEARTHAV_SILENT_SILICON_PHASE2_RESEARCH_PAPER.md), [HearthProc v1](research/papers/2026-12-27_HEARTHPROC_V1_PROCESS_INSPECTOR_RESEARCH_PAPER.md), [HearthRescue v2](research/papers/2026-12-27_HEARTHRESCUE_V2_OFFLINE_FORENSICS_BATTERY_PAPER.md), [HearthProbe Deep v1](research/papers/2026-12-27_HEARTHPROBE_DEEP_V1_RESEARCH_PAPER.md), [HearthMesh v2](research/papers/2026-12-27_HEARTHMESH_V2_AUTONOMOUS_AI_APT_BATTERY_ORCHESTRATION_PAPER.md)) |

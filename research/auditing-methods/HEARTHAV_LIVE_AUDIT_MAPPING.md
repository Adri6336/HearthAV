# HearthAV Live 72-Metric Audit Mapping & Honest Empirical Gap Register

**Program:** `research/auditing-methods/`  
**Date:** December 27, 2026  
**Source of Truth:** Live HearthAV architecture ledgers ([`ARCHITECTURE_INDEX.md`](../../HearthAV/docs/generated/ARCHITECTURE_INDEX.md), [`TRUST_BOUNDARIES.md`](../../HearthAV/docs/generated/TRUST_BOUNDARIES.md), [`ABI_IPC_BPF_LEDGER.md`](../../HearthAV/docs/generated/ABI_IPC_BPF_LEDGER.md), [`SUBSYSTEM_MAP.md`](../../HearthAV/docs/generated/SUBSYSTEM_MAP.md), [`CLI_AND_POLICY_SURFACE.md`](../../HearthAV/docs/generated/CLI_AND_POLICY_SURFACE.md)) and the generated static baseline ([`reports/hearthav_static_audit_baseline.json`](reports/hearthav_static_audit_baseline.json)).

> **Epistemic Discipline (Axiom A8):** This mapping deliberately distinguishes between (1) **`STATIC_VERIFIED`** (proven deterministically from current repo AST/manifests), (2) **`KVM_SYNTHETIC_VERIFIED`** (measured in prior air-gapped Linux 6.8 KVM sessions using synthetic RFC 2606/5737 fixtures), (3) **`PARTIALLY_VERIFIED`** (subsystem-tested with known wiring, host-compiler, or coverage caveats), and (4) **`OPEN_EMPIRICAL_GAP`** (NOT yet proven under real-world wild, bare-metal hardware, longitudinal, or blinded human-participant conditions).

---

## 1. Live Codebase Telemetry Anchor

From `HearthAV/docs/generated/ARCHITECTURE_INDEX.md` (verified zero drift via `gen_docs.py --check`):
- **10** classified subsystems (`0` unclassified files)
- **173** non-test Python modules (`149,161` LOC, **100%** module docstrings) + **159** Python test suites
- **18** Rust crates + **6** Rust binaries (`155,273` LOC across `221` `.rs` files)
- **27** systemd units (**12** capability-holding units)
- **116** eBPF `SEC(...)` kernel hooks & **38** compile-time C `_Static_assert` ABI contracts
- **15** Python `ctypes` FFI bridges; **0** runtime/module/static import cycles

---

## 2. Complete 72-Metric Coverage Matrix

| ID | Symbol | Domain | Primary HearthAV Surfaces | Current Evidence Tier | Epistemic $u$ Note / Prior Pointer |
| :---: | :--- | :---: | :--- | :---: | :--- |
| `AM-01` | `KELR` | D1 | `sensor.bpf.c`, `hearth_maps.h`, `hearthd/service.rs` | `PARTIALLY_VERIFIED` | Ringbuf drop/batching verified in S14 KVM synthetic bursts; bare-metal 10k/s NIC/exec storm open. |
| `AM-02` | `CVDR` | D1 | `hearth-crossview`, `crossview_snap.py`, `sock_kill.bpf.c` | `KVM_SYNTHETIC_VERIFIED` | Verified in S10/S12 KVM cross-view tests; real in-the-wild LKM rootkits open. |
| `AM-03` | `AKBR` | D1 | `sensor.bpf.c`, `wall_identity.bpf.c`, `proc_inspect.py` | `PARTIALLY_VERIFIED` | `io_uring`/memfd covered in S11/S14; full `SCM_RIGHTS`/multi-ns matrix open. |
| `AM-04` | `IBTI` | D1 | `hearth-fusion/src/mesh/mod.rs`, `hearth_mesh*.py` | `KVM_SYNTHETIC_VERIFIED` | 8/8 planes & 6/6 bridges verified in S14 (`100%` `Orch`); long-uptime soak open. |
| `AM-05` | `ECUM` | D1 | `hearthd/service.rs`, `hearth_mesh_bridge.py`, `hearth_immune_ipc.py` | `KVM_SYNTHETIC_VERIFIED` | `CLOCK_BOOTTIME` + HMAC checkpoints verified in S14; multi-day physical S3/s2idle open. |
| `AM-06` | `CDCS` | D1 | `core_alerts.py`, `guard.py`, `proc_inspect.py` | `KVM_SYNTHETIC_VERIFIED` | Explicit "Not checked" & gap reporting verified in S3/S11/S13. |
| `AM-07` | `PPV_pi` | D2 | `hearthprobe_deep.py`, `hearth_mesh.py`, `hearth-probe` | `OPEN_EMPIRICAL_GAP` | Synthetic `BTFR=0%` measured, but $N_{\text{benign}} < 29{,}957$ needed for strict $\pi=10^{-4}$ PPV CI. |
| `AM-08` | `BTFR` | D2 | `hearthshell_gate.py`, `mem_inspector.py`, `hearth_immune_ml.py` | `KVM_SYNTHETIC_VERIFIED` | `0.00%` across S1–S14 minimal-pair twin suites; wild developer-fleet FPR open. |
| `AM-09` | `MIR` | D2 | `hearthshell_gate.py`, `hearthprobe_deep_rules.py`, `hearth-probe` | `KVM_SYNTHETIC_VERIFIED` | Verified in S2 HearthShell v4 & S3 Scanner v5 clusters. |
| `AM-10` | `ASCR` | D2 | `hearthprobe_deep_rules.py`, `hearth_immune_ml.py`, `hearthprobe_ml.py` | `KVM_SYNTHETIC_VERIFIED` | `0` monotonicity violations verified in S4/S13 (`MONO=0`). |
| `AM-11` | `AUT_T` | D2 | `hearthprobe_ml.py`, `hearth_immune_ml.py`, `hearth_mesh.py` | `OPEN_EMPIRICAL_GAP` | No 6–12 month chronological wild malware holdout study yet conducted. |
| `AM-12` | `AMVR` | D2 | `hearth_mesh.py`, `hearth-fusion/src/mesh`, `hearthshell_gate.py` | `KVM_SYNTHETIC_VERIFIED` | Multi-round SHA-256 disjoint Red-Team waves across S1–S15 (`ACCEPT`). |
| `AM-13` | `alpha_Ville` | D3 | `hearth-fusion/src/mesh/efuse.rs`, `hearth_mesh.py`, `hearthprobe_deep_stream.py` | `KVM_SYNTHETIC_VERIFIED` | S14 10k-trial MC Ville test ($\hat{\alpha}_{20}=0.0051 \le 0.05$). |
| `AM-14` | `ECE_Brier` | D3 | `hearthprobe_ml.py`, `hearthprobe_deep_rules.py`, `hearth_immune_ml.py` | `OPEN_EMPIRICAL_GAP` | Requires $N \ge 500$ disjoint wild calibration holdout for ECE/Brier CI. |
| `AM-15` | `DVSA` | D3 | `hearthprobe_deep_rules.py`, `hearth_mesh_bridge.py`, `voi.rs` | `KVM_SYNTHETIC_VERIFIED` | S13 `DISS_AUC = 1.00` on controlled tri-class benchmark. |
| `AM-16` | `CPIA` | D3 | `efuse.rs`, `hearth_mesh.py` | `KVM_SYNTHETIC_VERIFIED` | Same-cause averaging & anti-echo invariants verified in S7/S14. |
| `AM-17` | `CKPS` | D3 | `efuse.rs`, `hearthshell_killchain.py` | `KVM_SYNTHETIC_VERIFIED` | Forward-vs-reverse precedence ordering verified in S14. |
| `AM-18` | `CRCD` | D3 | `hearthprobe_ml.py`, `hearth_immune_ml.py` | `PARTIALLY_VERIFIED` | Conformal framework designed; wild exchangeable split evaluation open. |
| `AM-19` | `LPDR` | D4 | `hearthprobe_polyglot.py`, `hearthprobe_archive_formats.py`, `hearth-probe/src/codecs.rs` | `PARTIALLY_VERIFIED` | Covered in S3/S13; continuous coverage-guided LangSec fuzzing (`N>=299`/format) open. |
| `AM-20` | `SISLE` | D4 | `hearthprobe_deep_stream.py`, `hearth-probe` | `KVM_SYNTHETIC_VERIFIED` | S13 `LOC_ERR = 0.01 KiB`, `2.62 MiB` heap on sparse/bloated streams. |
| `AM-21` | `LEPR` | D4 | `hearthprobe_deep_rules.py`, `hearthprobe_deobfuscate.py`, `hearthprobe_binary_cpu.py` | `KVM_SYNTHETIC_VERIFIED` | S13 dual-gated Friedman IoC blind XOR (`0.00%` benign-twin FPR); Shannon-limit CSPRNG honestly bounded. |
| `AM-22` | `MLAR` | D4 | `hearthprobe_deep_rules.py`, `hearthprobe_deep.py` | `KVM_SYNTHETIC_VERIFIED` | S13 PickleBall VM, PyTorch ZIP, safetensors trailing, GGUF SSTI (`100%` synthetic). |
| `AM-23` | `PBTC` | D4 | `hearthprobe_deep_rules.py`, `hearthshell_parser.py`, `hearth-scan-worker` | `KVM_SYNTHETIC_VERIFIED` | S2 `35.64 ms` max (200 fuzz), S13 `5.18 ms` (256 KiB ReDoS). |
| `AM-24` | `PIPR` | D4 | `hearthprobe.py`, `hearth-probe`, `hearth_mesh.py` | `PARTIALLY_VERIFIED` | S14 `100%` Py↔Rs mesh parity; note S13 Rust mirror built offline where host lacked `cargo`. |
| `AM-25` | `TTD_TTC_flash` | D5 | `hearthd/service.rs`, `monitor.py`, `behavior.py` | `KVM_SYNTHETIC_VERIFIED` | S14 `FlashTTD = 1.04 ms` in KVM; real bare-metal load-pressure verification open. |
| `AM-26` | `IMTR` | D5 | `mem_inspector.py`, `mem_inspector_rules.py` | `KVM_SYNTHETIC_VERIFIED` | S5 `100%` live compiled ELF/Python KVM probes (`yama.ptrace_scope=1` limit documented). |
| `AM-27` | `NDPS` | D5 | `mem_inspector.py`, `resume.py`, `response.py` | `KVM_SYNTHETIC_VERIFIED` | S5 `0` `SIGSTOP`, `0` swap-ins on 100-proc KVM load. |
| `AM-28` | `PMVA` | D5 | `proc_inspect.py`, `proc_inspect_rules.py`, `proc_inspect_vocab.py` | `KVM_SYNTHETIC_VERIFIED` | S11 `VCR = 100%`, `MDR = 100%` (branch candidate noted in `CLI_AND_POLICY_SURFACE.md`). |
| `AM-29` | `DBCR` | D5 | `gate.bpf.c`, `hearth-contain`, `gate_eligibility.py` | `KVM_SYNTHETIC_VERIFIED` | S9 FUSE userns/`move_mount` closure verified; broader mount-ns escape audit ongoing. |
| `AM-30` | `ESUR` | D5 | `hearth-fusion/src/mesh/mod.rs`, `hearth-contain`, `hearth_immune_reflex.py` | `KVM_SYNTHETIC_VERIFIED` | S10/S14 `0` `E_sys` lockouts + `BenignRole` revocation verified on synthetic agents. |
| `AM-31` | `EACD` | D6 | `hearth-wall`, `wall_packets.bpf.c`, `wall_identity.bpf.c` | `KVM_SYNTHETIC_VERIFIED` | S10 TLS 1.3 + QUIC turn-taking FSM verified on loopback traffic. |
| `AM-32` | `ASRI` | D6 | `hearth-wall`, `wall_xdp.bpf.c` | `KVM_SYNTHETIC_VERIFIED` | S6 `APDR = 100%` on synthetic rapid/slow/stealth scans. |
| `AM-33` | `DIAS` | D6 | `deception_decoys.py`, `deception.py`, `wall_xdp.bpf.c` | `KVM_SYNTHETIC_VERIFIED` | S6/S9 `7.965 b/B` decoy PDFs & 6-personality host-salted Mirage (`2.51 b` entropy). |
| `AM-34` | `ARCA` | D6 | `wall_xdp.bpf.c`, `hearth-wall` | `KVM_SYNTHETIC_VERIFIED` | S6 stateless SipHash SYN-cookie anti-spoofing (`SPOF = 100%`). |
| `AM-35` | `PAEC` | D6 | `wall_xdp.bpf.c`, `wall_packets.bpf.c` | `KVM_SYNTHETIC_VERIFIED` | S6 RFC 6980/7112/4302/1858/triple-VLAN closure in Clang 18 eBPF lab. |
| `AM-36` | `TFIS` | D6 | `hearth-fusion/src/mesh/mod.rs`, `sensor.bpf.c`, `hearth_maps.h` | `KVM_SYNTHETIC_VERIFIED` | S9 `<= 2 KiB` Space-Saving `FloodAttributor` (`0` collateral drops). |
| `AM-37` | `SPTR` | D7 | `self.bpf.c`, `setup_selfprotect.py`, `guard.py` | `KVM_SYNTHETIC_VERIFIED` | S8/S9 `18+` BPF self-protection hooks & P0–P5 ratchet verified. |
| `AM-38` | `PSER` | D7 | `TRUST_BOUNDARIES.md`, `hearthd.service`, `hearthav-guard.service` | `STATIC_VERIFIED` | **Measured live** in static baseline JSON (12/12 capability units `NoNewPrivileges=yes`). |
| `AM-39` | `CCRI` | D7 | `hearthshell_sandbox_worker.py`, `native/scanner/engine.c`, AppArmor | `KVM_SYNTHETIC_VERIFIED` | Landlock v4 + seccomp mode 2 verified in S1–S15 KVM runs. |
| `AM-40` | `PTAU` | D7 | `authority_gate.py`, `hearth_immune_ipc.py`, `setup_selfprotect.py` | `KVM_SYNTHETIC_VERIFIED` | S9/S10 single-use nonces & FIDO2 `sk-ssh-ed25519` verified on mock/loopback keys; real HW YubiKey matrix open. |
| `AM-41` | `MSAC` | D7 | `ABI_IPC_BPF_LEDGER.md`, `hearth_abi.h`, `gen_docs.py` | `STATIC_VERIFIED` | **Measured live** in static baseline JSON (`38` `_Static_assert`, `116` BPF hooks, `ctypes` audit). |
| `AM-42` | `SCBR` | D7 | `ledger.py`, `guard.py`, `vault.py` | `KVM_SYNTHETIC_VERIFIED` | Hash-chain & DB rollback checks covered by unit tests and S8/S9 audits. |
| `AM-43` | `MBTF` | D8 | `hearth-tpm-attest`, `hearthboot-guardian`, `tpm2_lsk.py` | `PARTIALLY_VERIFIED` | Profiles A/B/C verified in S10 simulator/KVM; physical vendor TPM 2.0 matrix open. |
| `AM-44` | `RFFC` | D8 | `hearth-rawfs`, `hearth-kernel-forensics`, `rescue_pipeline.py` | `KVM_SYNTHETIC_VERIFIED` | S10/S12 ext4/btrfs/xfs/LUKS read-only verification (`0` target writes). |
| `AM-45` | `TTFCF` | D8 | `rescue_pipeline.py`, `rescue_provenance.py` | `KVM_SYNTHETIC_VERIFIED` | S12 `TTFCF = 2.50 s` on synthetic KVM rescue image. |
| `AM-46` | `AHFF_FCR` | D8 | `setup_selfprotect.py`, `vault.py`, `hearth_immune_verify.py` | `KVM_SYNTHETIC_VERIFIED` | S8 Pillai `fsync(file+dir)` crash tests & vault restart tests. |
| `AM-47` | `CSAT` | D8 | `hearth_immune_persist.py`, `hearth_immune_shadow.py`, `hearth_immune.py` | `KVM_SYNTHETIC_VERIFIED` | 16-vector persistence & undo round-trips verified in S4/S9. |
| `AM-48` | `MPOC` | D8 | `hearth-provenance`, `rescue_provenance.py`, `proc_inspect_vocab.py` | `KVM_SYNTHETIC_VERIFIED` | S12 multi-distro provenance oracle verified on corpus fixtures. |
| `AM-49` | `IWR` | D9 | `hearthd/service.rs`, `monitor.py`, `installer_tui_term.py` | `KVM_SYNTHETIC_VERIFIED` | S14 `5,400 → 240/hr`; physical laptop idle `powertop`/`turbostat` trace open. |
| `AM-50` | `DeltaE_hr` | D9 | `rescue_power_therm.py`, `mem_inspector.py`, `voi.rs` | `OPEN_EMPIRICAL_GAP` | All current energy numbers are analytical models; physical RAPL/coulomb-counter AB/BA laptop run required! |
| `AM-51` | `TailLat_EVT` | D9 | `mesh/mod.rs`, `hearthshell_sandbox.py`, `scanner.py` | `PARTIALLY_VERIFIED` | `p99` measured in KVM; `N >= 2,995` POT-GPD `p99.99` bare-metal runs open. |
| `AM-52` | `WSMF` | D9 | `mesh/mod.rs`, `hearthprobe_deep_stream.py`, `hearth_immune_ml.py` | `KVM_SYNTHETIC_VERIFIED` | `603,392 B` Rust mesh, `2.62 MiB` streaming heap, `804 B` ML sentinel. |
| `AM-53` | `TTGF` | D9 | `rescue_power_therm.py` | `PARTIALLY_VERIFIED` | S12 KVM governor `0 s` throttle; physical NVMe/CPU thermal chamber/laptop sweep open. |
| `AM-54` | `VCE` | D9 | `voi.rs`, `hearth_mesh_bridge.py`, `hearthprobe_deep.py` | `KVM_SYNTHETIC_VERIFIED` | S13 `9.79×` analytical energy cut via `CueKind::DeepProbe`. |
| `AM-55` | `EFI_K` | D10 | `hearthshell_actionable.py`, `hearthshell_nlg.py`, `hearthprobe_explain.py` | `KVM_SYNTHETIC_VERIFIED` | S2 top-12 step-flooding fidelity verified (`100%`). |
| `AM-56` | `CLJD` | D10 | `hearthshell_actionable.py`, `proc_inspect_rules.py`, `desktop_review.py` | `OPEN_EMPIRICAL_GAP` | FKGL readability measured; **zero** blinded human-participant comprehension studies completed yet! |
| `AM-57` | `UIN` | D10 | `hearthshell_lex.py`, `installer_tui_term.py`, `offline_report.py` | `KVM_SYNTHETIC_VERIFIED` | S8/S11/S12/S15 ECMA-48/Bidi/Pango/Zalgo sanitization verified (`100%`). |
| `AM-58` | `PSLR` | D10 | `events.py`, `audit_mcp.py`, `proc_inspect_rules.py` | `KVM_SYNTHETIC_VERIFIED` | `0` synthetic canary leaks verified across S6/S7/S11/S14. |
| `AM-59` | `PIAR` | D10 | `audit_mcp.py`, `audit_records.py`, `decisions.py` | `PARTIALLY_VERIFIED` | Unit-tested protocol invariants; live adversarial LLM-agent MCP red-team open. |
| `AM-60` | `SARS` | D10 | `hearthshell_actionable.py`, `hearthshell_nlg.py` | `KVM_SYNTHETIC_VERIFIED` | S2 non-hazardous safe alternatives re-checked against own gate. |
| `AM-61` | `ABAC` | D11 | `gen_docs.py`, `subsystems.json`, `ARCHITECTURE_INDEX.md` | `STATIC_VERIFIED` | **Measured live** in static baseline JSON (`0` cycles, `0` unclassified, `0` unallowlisted refs). |
| `AM-62` | `CDPC` | D11 | `setup_platform.py`, `setup_bootloader.py`, `build-setup.py` | `PARTIALLY_VERIFIED` | Ubuntu 24.04 KVM verified; Fedora SELinux, Arch BLS, SteamOS immutable, Debian 12/13 bare-metal matrix open. |
| `AM-63` | `GDFD` | D11 | `gen_docs.py`, `guard.py`, `recovery.py` | `STATIC_VERIFIED` | **Measured live** in static baseline JSON (`0` drift, `0` broken links across 3,629 links). |
| `AM-64` | `RFEM` | D11 | `subsystems.json`, `ARCHITECTURE_INDEX.md` | `STATIC_VERIFIED` | **Measured live** in static baseline JSON (`0` over-budget files, `100%` Py module docstrings, `6` legacy caps). |
| `AM-65` | `MTTR_FP` | D11 | `vault.py`, `decisions.py`, `desktop_review.py` | `OPEN_EMPIRICAL_GAP` | Restore unit-tested; human alert-fatigue override rate requires longitudinal field/lab trial (`P7`). |
| `AM-66` | `ZCSO` | D11 | `hearthav-monitor@.service`, `hearthd.service`, `hearthshell_chain_expand.py` | `KVM_SYNTHETIC_VERIFIED` | Air-gapped `-nic none` tests + systemd `RestrictAddressFamilies` verified; full host-pcap soak open. |
| `AM-67` | `IRTD` | D12 | `vm_runner.py`, `research/*/redteam/` | `PARTIALLY_VERIFIED` | Exact SHA-256 disjointness (`0` overlap) enforced across S1–S15; MinHash near-duplicate check not yet automated! |
| `AM-68` | `P_unseen_GT` | D12 | `vm_runner.py`, `audit_stats.py` | `OPEN_EMPIRICAL_GAP` | Toolkit provides `good_turing_unseen_prob` & `chao1_unseen_lower_bound`; not yet tracked longitudinally across waves. |
| `AM-69` | `AGDI` | D12 | `SCIENTIFIC_METHODOLOGY_AND_TOOLKIT_GUIDE.md` | `PARTIALLY_VERIFIED` | Toolkit provides `anti_goodhart_divergence`; systematic reporting across all 15 sessions open. |
| `AM-70` | `OICA` | D12 | `toolkit/audit_schema.py` | `STATIC_VERIFIED` | **Measured live** in static baseline JSON (enforces non-self-reported oracle tagging fail-closed). |
| `AM-71` | `Repro_Kappa` | D12 | `toolkit/audit_stats.py` | `OPEN_EMPIRICAL_GAP` | Deterministic replay checked per session; blind dual-auditor Cohen's $\kappa$ study not yet run. |
| `AM-72` | `SVTG` | D12 | `HearthAV/docs/guides/SECURITY.md` | `OPEN_EMPIRICAL_GAP` | All S1–S15 corpora are 100% synthetic RFC 2606/5737 fixtures; isolated real-world wild transfer gap remains unmeasured! |

---

## 3. Honest Scientific Gap Register (Top 6 Priority Open Gaps)

To withstand extreme scientific scrutiny, HearthAV's next research audits MUST prioritize closing these six concrete empirical gaps:

1. **Physical Hardware Energy & Wakeup Validation (`AM-49`, `AM-50`, `AM-53`):** Replace analytical energy models (`J/hr` formulas) with paired AB/BA `turbostat` + Intel RAPL / AMD `amd_energy` + battery coulomb-counter traces on real laptops (Barrel AC, USB-C PD, and Battery).
2. **Large-Scale Base-Rate PPV & Wild Transfer (`AM-07`, `AM-11`, `AM-14`, `AM-72`):** Measure `FPR` across $N \ge 29{,}957$ real benign developer/OS artifacts (GitHub OSS, distro packages, browser caches) and evaluate chronological `AUT_T` and synthetic-to-wild transfer (`SVTG`) in an air-gapped replay lab.
3. **Blinded Human-Participant Comprehension & Alert-Fatigue Trials (`AM-56`, `AM-65`):** Execute Protocol `P7` ($N \ge 30$ counterbalanced users) to validate plain-English alert efficacy rather than relying on `FKGL` readability proxies (consistent with the open participant study noted in [`research/personalization/STUDY_PROTOCOL.md`](../personalization/STUDY_PROTOCOL.md)).
4. **Automated MinHash Near-Duplicate & Good–Turing Tracking (`AM-67`, `AM-68`, `AM-69`, `AM-71`):** Upgrade Red-Team CI from exact SHA-256 disjointness to SHA-256 + MinHash Jaccard `< 0.80`, report `P_unseen` / Chao1 after every wave, and execute blind dual-auditor Cohen's $\kappa$ grading.
5. **Cross-Distro Bare-Metal & Physical Hardware TPM/FIDO2 Matrix (`AM-40`, `AM-43`, `AM-62`):** Expand verification beyond Ubuntu 24.04 KVM to physical Debian, Fedora (SELinux enforcing), Arch (BLS), SteamOS (immutable), and multiple TPM 2.0 / FIDO2 hardware vendors.
6. **Live Adversarial LLM-Agent & Continuous LangSec Fuzzing (`AM-19`, `AM-59`):** Execute automated coverage-guided differential fuzzing across all container/ELF/ML parsers and test `hearthav mcp` directly against real indirect-prompt-injection-capable MCP clients.

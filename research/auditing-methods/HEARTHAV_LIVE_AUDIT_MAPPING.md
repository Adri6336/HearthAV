# HearthAV Live 72-Metric Audit Mapping & Honest Empirical Gap Register

**Program:** `research/auditing-methods/`  
**Date:** December 28, 2026  
**Source of Truth:** Live HearthAV architecture ledgers ([`ARCHITECTURE_INDEX.md`](../../HearthAV/docs/generated/ARCHITECTURE_INDEX.md), [`TRUST_BOUNDARIES.md`](../../HearthAV/docs/generated/TRUST_BOUNDARIES.md), [`ABI_IPC_BPF_LEDGER.md`](../../HearthAV/docs/generated/ABI_IPC_BPF_LEDGER.md), [`SUBSYSTEM_MAP.md`](../../HearthAV/docs/generated/SUBSYSTEM_MAP.md), [`CLI_AND_POLICY_SURFACE.md`](../../HearthAV/docs/generated/CLI_AND_POLICY_SURFACE.md)), ADR-0004 ([`0004-hearthaudit-v1-epistemic-auditing.md`](../../HearthAV/docs/adr/0004-hearthaudit-v1-epistemic-auditing.md)), the static baseline ([`reports/hearthav_static_audit_baseline.json`](reports/hearthav_static_audit_baseline.json)), and KVM post-fix `C2b` ([`reports/c2b_kvm/c2b_post_fix.json`](reports/c2b_kvm/c2b_post_fix.json)).

> **Epistemic Discipline (Axiom A8):** This mapping distinguishes between:
> 1. **`STATIC_VERIFIED`** — proven deterministically by live `S0` census (`HearthAV/tools/audit_lab/static_census.py` & `AM-70` OICA).
> 2. **`LIVE_S1_VERIFIED`** — executed live by `HearthAV/tools/hearthaudit.py run --tier S1` against current `HearthAV/src/` modules (`31/72` total live-measured metrics, `mean_u = 0.6060`, `automated_mean_u = 0.0848`, `23/24` probe passes, `0` veto failures).
> 3. **`KVM_SYNTHETIC_VERIFIED`** — measured in prior air-gapped Linux 6.8 KVM sessions using synthetic RFC 2606/5737 fixtures.
> 4. **`PARTIALLY_VERIFIED`** — subsystem-tested or partial-external locked (`AM-07`, `AM-65` require `u >= 0.50` without external attestation).
> 5. **`OPEN_EMPIRICAL_GAP`** — locked at `u = 1.0` (`AM-11`, `AM-50`, `AM-53`, `AM-56`, `AM-72`) until wild, bare-metal hardware, longitudinal, or blinded human-participant studies complete.

---

## 1. Live Codebase Telemetry Anchor & Session 18 Summary

From [`ARCHITECTURE_INDEX.md`](../../HearthAV/docs/generated/ARCHITECTURE_INDEX.md) (zero drift via `gen_docs.py --check`):
- **12** classified subsystems (`0` unclassified files, `max_SCC = 1`, `0` upward stratum edges, `PC_sub = 37.50%`)
- **175** non-test Python modules (`150,637` LOC, **100%** module docstrings) + **170** Python test suites
- **18** Rust crates + **6** Rust binaries (`156,280` LOC across `222` `.rs` files)
- **27** systemd units (**12** capability-holding units)
- **116** eBPF `SEC(...)` kernel hooks & **464** compile-time C `_Static_assert` ABI contracts
- **15** Python `ctypes` FFI bridges; **0** runtime/module/static import cycles
- Privileged-kernel TCB LOC frozen at **`147,463`** (`+0` LOC from HearthAudit v1 — entire engine lives in `HearthAV/tools/audit_lab/` + `HearthAV/tools/hearthaudit.py`)

**Session 18 (`C0` → `C2b` KVM Linux 6.8, `H1 = PASS` on `10/10` KPIs):**
- Live executable metrics: `8.33%` (`6/72`) → **`43.06%`** (`31/72`); `mean_u`: `0.9201` → **`0.6060`** (`automated_mean_u = 0.0848`).
- Both `global_72_verdict` and `automated_scope_verdict` honestly remain **`EPISTEMICALLY_INCONCLUSIVE`**.
- Anti-cheat schema rejection (`Suite A`): `41.38%` → **`100.0%`** (`19/19` caught, `0/8` valid FP).
- `AM-67` structural MinHash (`Suite B`): `h4_raw` falsified at `7.14%` (`1/14`) → `h4b_structural` **`100.0%`** (`14/14` caught, **`0/10`** minimal-pair twin FP).
- Merkle ledger & Ville e-detectors (`Suite C`): **`10/10`** tamper vectors caught (`0/4` clean FP); `SAV` null alarm `1/100` (`CP95_U = 0.04656 <= 0.05`); `H1` power **`99/100`**.
- CIRS selective execution (`Suite F`): **`12/12`** (`100.0%`) recall, **`22.63×`** mean speedup (`5.27×` median), warm `S0` `p99 = 15.13 ms`.
- **Real production bugs caught & remediated during `C2a` → `C2b` (`+0` TCB LOC):**
  - **`AM-23`:** `O(n²)` brace/bracket DoS in `HearthAV/src/hearthshell/hearthshell_words.py` (fixed; `max_wall_ms = 219.78–221.22 ms <= 250 ms` veto floor; `target_pass = False` honestly reported).
  - **`AM-57`:** Zero-width format character (`ZWSP`/`ZWJ`) bypass in `HearthAV/src/offline_rescue/offline_report.py` (fixed; `veto_pass = True`, `target_pass = True`).

---

## 2. Complete 72-Metric Coverage Matrix

| ID | Symbol | Domain | Primary HearthAV Surfaces | Current Evidence Tier | Epistemic $u$ / Live Measurement Note |
| :---: | :--- | :---: | :--- | :---: | :--- |
| `AM-01` | `KELR` | D1 | `sensor.bpf.c`, `hearth_maps.h`, `hearthd/service.rs` | `PARTIALLY_VERIFIED` | `u=1.0` in S1; ringbuf drop/batching verified in S14 KVM synthetic bursts; bare-metal 10k/s storm open. |
| `AM-02` | `CVDR` | D1 | `hearth-crossview`, `crossview_snap.py`, `sock_kill.bpf.c` | `KVM_SYNTHETIC_VERIFIED` | `u=1.0` in S1; S10/S12 KVM cross-view tests; real wild LKM rootkits open. |
| `AM-03` | `AKBR` | D1 | `sensor.bpf.c`, `wall_identity.bpf.c`, `proc_inspect.py` | `PARTIALLY_VERIFIED` | `u=1.0` in S1; `io_uring`/memfd covered in S11/S14; full `SCM_RIGHTS`/multi-ns matrix open. |
| `AM-04` | `IBTI` | D1 | `hearth-fusion/src/mesh/mod.rs`, `hearth_mesh*.py` | `KVM_SYNTHETIC_VERIFIED` | `u=1.0` in S1; 8/8 planes & 6/6 bridges verified in S14; long-uptime soak open. |
| `AM-05` | `ECUM` | D1 | `hearthd/service.rs`, `hearth_mesh_bridge.py`, `hearth_immune_ipc.py` | `KVM_SYNTHETIC_VERIFIED` | `u=1.0` in S1; `CLOCK_BOOTTIME` + HMAC checkpoints verified in S14; multi-day physical S3/s2idle open. |
| `AM-06` | `CDCS` | D1 | `core_alerts.py`, `guard.py`, `proc_inspect.py` | `KVM_SYNTHETIC_VERIFIED` | `u=1.0` in S1; explicit "Not checked" & gap reporting verified in S3/S11/S13. |
| `AM-07` | `PPV_pi` | D2 | `hearthprobe_deep.py`, `hearth_mesh.py`, `hearth-probe` | `PARTIALLY_VERIFIED` | **Partial-external lock (`u>=0.50`):** synthetic `BTFR=0%`, wild $N_{\text{benign}} \ge 29{,}957$ open. |
| `AM-08` | `BTFR` | D2 | `hearthshell_gate.py`, `mem_inspector.py`, `hearth_immune_ml.py` | `LIVE_S1_VERIFIED` | **Live S1 (`u=0.08`, `n=33`):** `0/33` Elder + dev twin alerts (`CP95_U = 0.0868`, `veto=PASS`, `target=PASS`). |
| `AM-09` | `MIR` | D2 | `hearthshell_gate.py`, `hearthprobe_deep_rules.py`, `hearth-probe` | `LIVE_S1_VERIFIED` | **Live S1 (`u=0.10`, `n=6`):** `1.00` metamorphic invariance (`veto=PASS`, `target=PASS`). |
| `AM-10` | `ASCR` | D2 | `hearthprobe_deep_rules.py`, `hearth_immune_ml.py`, `hearthprobe_ml.py` | `LIVE_S1_VERIFIED` | **Live S1 (`u=0.06`, `n=67`):** `0` monotonicity violations (`veto=PASS`, `target=PASS`). |
| `AM-11` | `AUT_T` | D2 | `hearthprobe_ml.py`, `hearth_immune_ml.py`, `hearth_mesh.py` | `OPEN_EMPIRICAL_GAP` | **External lock (`u=1.0`):** requires 6–12 month chronological wild malware holdout study. |
| `AM-12` | `AMVR` | D2 | `hearth_mesh.py`, `hearth-fusion/src/mesh`, `hearthshell_gate.py` | `KVM_SYNTHETIC_VERIFIED` | `u=1.0` in S1; multi-round SHA-256 disjoint Red-Team waves across S1–S17 (`ACCEPT`). |
| `AM-13` | `alpha_Ville` | D3 | `hearth-fusion/src/mesh/efuse.rs`, `hearth_mesh.py`, `hearthprobe_deep_stream.py` | `LIVE_S1_VERIFIED` | **Live S1 (`u=0.05`, `n=200`):** Ville null bound satisfied; Suite C 10k-trial MC `CI95_U = 0.000474` / `0.004865`. |
| `AM-14` | `ECE_Brier` | D3 | `hearthprobe_ml.py`, `hearthprobe_deep_rules.py`, `hearth_immune_ml.py` | `OPEN_EMPIRICAL_GAP` | `u=1.0` in S1; requires $N \ge 500$ disjoint wild calibration holdout for ECE/Brier CI. |
| `AM-15` | `DVSA` | D3 | `hearthprobe_deep_rules.py`, `hearth_mesh_bridge.py`, `voi.rs` | `LIVE_S1_VERIFIED` | **Live S1 (`u=0.05`, `n=12`):** `1.00` dissonance/vacuity separation (`veto=PASS`, `target=PASS`). |
| `AM-16` | `CPIA` | D3 | `efuse.rs`, `hearth_mesh.py` | `LIVE_S1_VERIFIED` | **Live S1 (`u=0.05`, `n=10`):** `1.00` same-cause independence (`veto=PASS`, `target=PASS`). |
| `AM-17` | `CKPS` | D3 | `efuse.rs`, `hearthshell_killchain.py` | `LIVE_S1_VERIFIED` | **Live S1 (`u=0.05`, `n=6`):** `1.00` kill-chain precedence (`veto=PASS`, `target=PASS`). |
| `AM-18` | `CRCD` | D3 | `hearthprobe_ml.py`, `hearth_immune_ml.py` | `LIVE_S1_VERIFIED` | **Live S1 (`u=0.05`, `n=300`):** split conformal risk control `0.00` violation (`veto=PASS`, `target=PASS`); wild split open. |
| `AM-19` | `LPDR` | D4 | `hearthprobe_polyglot.py`, `hearthprobe_archive_formats.py`, `hearth-probe/src/codecs.rs` | `LIVE_S1_VERIFIED` | **Live S1 (`u=0.08`, `n=300`):** `0.00` parser-differential escapes (`veto=PASS`, `target=PASS`); continuous fuzzing open. |
| `AM-20` | `SISLE` | D4 | `hearthprobe_deep_stream.py`, `hearth-probe` | `LIVE_S1_VERIFIED` | **Live S1 (`u=0.08`, `n=4`):** `0.00` sparse stream location error (`veto=PASS`, `target=PASS`). |
| `AM-21` | `LEPR` | D4 | `hearthprobe_deep_rules.py`, `hearthprobe_deobfuscate.py`, `hearthprobe_binary_cpu.py` | `LIVE_S1_VERIFIED` | **Live S1 (`u=0.10`, `n=10`):** `1.00` low-entropy/XOR probe recovery (`veto=PASS`, `target=PASS`). |
| `AM-22` | `MLAR` | D4 | `hearthprobe_deep_rules.py`, `hearthprobe_deep.py` | `LIVE_S1_VERIFIED` | **Live S1 (`u=0.06`, `n=44`):** `1.00` zero-exec ML artifact audit (`veto=PASS`, `target=PASS`). |
| `AM-23` | `PBTC` | D4 | `hearthshell_words.py`, `hearthprobe_deep_rules.py`, `hearthshell_parser.py` | `LIVE_S1_VERIFIED` | **Live S1 (`u=0.06`, `n=5`):** **Caught & fixed `O(n²)` brace/bracket DoS in `C2a`!** Post-fix `max_wall_ms = 219.78–221.22 ms <= 250 ms` (`veto=PASS`, `target=False`). |
| `AM-24` | `PIPR` | D4 | `hearthprobe.py`, `hearth-probe`, `hearth_mesh.py` | `PARTIALLY_VERIFIED` | `u=1.0` in S1; S14 `100%` Py↔Rs mesh parity; full Rust build parity requires `cargo` in CI. |
| `AM-25` | `TTD_TTC_flash` | D5 | `hearthd/service.rs`, `monitor.py`, `behavior.py` | `KVM_SYNTHETIC_VERIFIED` | `u=1.0` in S1; S14 `FlashTTD = 1.04 ms` in KVM; bare-metal load-pressure run open. |
| `AM-26` | `IMTR` | D5 | `mem_inspector.py`, `mem_inspector_rules.py` | `KVM_SYNTHETIC_VERIFIED` | `u=1.0` in S1; S5 `100%` live ELF/Python KVM probes. |
| `AM-27` | `NDPS` | D5 | `mem_inspector.py`, `resume.py`, `response.py` | `KVM_SYNTHETIC_VERIFIED` | `u=1.0` in S1; S5 `0` `SIGSTOP`, `0` swap-ins on 100-proc KVM load. |
| `AM-28` | `PMVA` | D5 | `proc_inspect.py`, `proc_inspect_rules.py`, `proc_inspect_vocab.py` | `KVM_SYNTHETIC_VERIFIED` | `u=1.0` in S1; S11 `VCR = 100%`, `MDR = 100%`. |
| `AM-29` | `DBCR` | D5 | `gate.bpf.c`, `hearth-contain`, `gate_eligibility.py` | `KVM_SYNTHETIC_VERIFIED` | `u=1.0` in S1; S9 FUSE userns/`move_mount` closure verified. |
| `AM-30` | `ESUR` | D5 | `hearth-fusion/src/mesh/mod.rs`, `hearth-contain`, `hearth_immune_reflex.py` | `KVM_SYNTHETIC_VERIFIED` | `u=1.0` in S1; S10/S14 `0` `E_sys` lockouts on synthetic agents. |
| `AM-31` | `EACD` | D6 | `hearth-wall`, `wall_packets.bpf.c`, `wall_identity.bpf.c` | `KVM_SYNTHETIC_VERIFIED` | `u=1.0` in S1; S10 TLS 1.3 + QUIC turn-taking FSM verified on loopback. |
| `AM-32` | `ASRI` | D6 | `hearth-wall`, `wall_xdp.bpf.c` | `KVM_SYNTHETIC_VERIFIED` | `u=1.0` in S1; S6 `APDR = 100%` on synthetic scans. |
| `AM-33` | `DIAS` | D6 | `deception_decoys.py`, `deception.py`, `wall_xdp.bpf.c` | `KVM_SYNTHETIC_VERIFIED` | `u=1.0` in S1; S6/S9 `7.965 b/B` decoy PDFs & host-salted Mirage. |
| `AM-34` | `ARCA` | D6 | `wall_xdp.bpf.c`, `hearth-wall` | `KVM_SYNTHETIC_VERIFIED` | `u=1.0` in S1; S6 stateless SipHash SYN-cookie anti-spoofing. |
| `AM-35` | `PAEC` | D6 | `wall_xdp.bpf.c`, `wall_packets.bpf.c` | `KVM_SYNTHETIC_VERIFIED` | `u=1.0` in S1; S6 RFC 6980/7112/4302/1858/triple-VLAN closure in Clang 18 eBPF lab. |
| `AM-36` | `TFIS` | D6 | `hearth-fusion/src/mesh/mod.rs`, `sensor.bpf.c`, `hearth_maps.h` | `KVM_SYNTHETIC_VERIFIED` | `u=1.0` in S1; S9 `<= 2 KiB` Space-Saving `FloodAttributor`. |
| `AM-37` | `SPTR` | D7 | `self.bpf.c`, `setup_selfprotect.py`, `guard.py` | `KVM_SYNTHETIC_VERIFIED` | `u=1.0` in S1; S8/S9 `18+` BPF self-protection hooks & P0–P5 ratchet. |
| `AM-38` | `PSER` | D7 | `TRUST_BOUNDARIES.md`, `hearthd.service`, `hearthav-guard.service` | `STATIC_VERIFIED` | **Live S0 (`u=0.0`, `n=27`):** `12/12` cap-holding units hardened (`veto=PASS`, `target=False` due to 1 unit flag note). |
| `AM-39` | `CCRI` | D7 | `hearthshell_sandbox_worker.py`, `native/scanner/engine.c`, AppArmor | `LIVE_S1_VERIFIED` | **Live S1 (`u=0.05`, `n=5`):** `0.00` confinement violations (`veto=PASS`, `target=PASS`). |
| `AM-40` | `PTAU` | D7 | `authority_gate.py`, `hearth_immune_ipc.py`, `setup_selfprotect.py` | `KVM_SYNTHETIC_VERIFIED` | `u=1.0` in S1; S9/S10 mock/loopback FIDO2 `sk-ssh-ed25519`; real HW YubiKey matrix open. |
| `AM-41` | `MSAC` | D7 | `ABI_IPC_BPF_LEDGER.md`, `hearth_abi.h`, `gen_docs.py` | `STATIC_VERIFIED` | **Live S0 (`u=0.15`, `n=71`):** `464` `_Static_assert`, `116` BPF hooks, `1` open divergence tracked (`veto=PASS`, `target=PASS`). |
| `AM-42` | `SCBR` | D7 | `ledger.py`, `guard.py`, `vault.py` | `LIVE_S1_VERIFIED` | **Live S1 (`u=0.05`, `n=6`):** `1.00` tamper/rollback detection (`veto=PASS`, `target=PASS`); plus `10/10` Merkle Suite C. |
| `AM-43` | `MBTF` | D8 | `hearth-tpm-attest`, `hearthboot-guardian`, `tpm2_lsk.py` | `PARTIALLY_VERIFIED` | `u=1.0` in S1; Profiles A/B/C in simulator/KVM; physical vendor TPM 2.0 matrix open. |
| `AM-44` | `RFFC` | D8 | `hearth-rawfs`, `hearth-kernel-forensics`, `rescue_pipeline.py` | `KVM_SYNTHETIC_VERIFIED` | `u=1.0` in S1; S10/S12 ext4/btrfs/xfs/LUKS read-only verification. |
| `AM-45` | `TTFCF` | D8 | `rescue_pipeline.py`, `rescue_provenance.py` | `KVM_SYNTHETIC_VERIFIED` | `u=1.0` in S1; S12 `TTFCF = 2.50 s` on synthetic KVM rescue image. |
| `AM-46` | `AHFF_FCR` | D8 | `setup_selfprotect.py`, `vault.py`, `hearth_immune_verify.py` | `LIVE_S1_VERIFIED` | **Live S1 (`u=0.08`, `n=3`):** `0.00` isolated crash-consistency errors (`veto=PASS`, `target=PASS`). |
| `AM-47` | `CSAT` | D8 | `hearth_immune_persist.py`, `hearth_immune_shadow.py`, `hearth_immune.py` | `KVM_SYNTHETIC_VERIFIED` | `u=1.0` in S1; 16-vector persistence & undo round-trips in S4/S9. |
| `AM-48` | `MPOC` | D8 | `hearth-provenance`, `rescue_provenance.py`, `proc_inspect_vocab.py` | `KVM_SYNTHETIC_VERIFIED` | `u=1.0` in S1; S12 multi-distro provenance oracle verified on corpus fixtures. |
| `AM-49` | `IWR` | D9 | `hearthd/service.rs`, `monitor.py`, `installer_tui_term.py` | `KVM_SYNTHETIC_VERIFIED` | `u=1.0` in S1; S14 `5,400 → 240/hr`; physical laptop `powertop`/`turbostat` trace open. |
| `AM-50` | `DeltaE_hr` | D9 | `rescue_power_therm.py`, `mem_inspector.py`, `voi.rs` | `OPEN_EMPIRICAL_GAP` | **External lock (`u=1.0`):** requires physical RAPL/coulomb-counter AB/BA laptop run. |
| `AM-51` | `TailLat_EVT` | D9 | `mesh/mod.rs`, `hearthshell_sandbox.py`, `scanner.py` | `LIVE_S1_VERIFIED` | **Live S1 (`u=0.08`, `n=300`):** POT-GPD tail quantile `0.0973` (`veto=PASS`, `target=PASS`); bare-metal `N>=2,995` open. |
| `AM-52` | `WSMF` | D9 | `mesh/mod.rs`, `hearthprobe_deep_stream.py`, `hearth_immune_ml.py` | `LIVE_S1_VERIFIED` | **Live S1 (`u=0.12`, `n=401`):** `0.595` bounded working-set fraction (`veto=PASS`, `target=PASS`). |
| `AM-53` | `TTGF` | D9 | `rescue_power_therm.py` | `OPEN_EMPIRICAL_GAP` | **External lock (`u=1.0`):** requires physical NVMe/CPU thermal laptop sweep. |
| `AM-54` | `VCE` | D9 | `voi.rs`, `hearth_mesh_bridge.py`, `hearthprobe_deep.py` | `KVM_SYNTHETIC_VERIFIED` | `u=1.0` in S1; S13 `9.79×` analytical energy cut via `CueKind::DeepProbe`. |
| `AM-55` | `EFI_K` | D10 | `hearthshell_actionable.py`, `hearthshell_nlg.py`, `hearthprobe_explain.py` | `LIVE_S1_VERIFIED` | **Live S1 (`u=0.05`, `n=6`):** `1.00` explanation fidelity (`veto=PASS`, `target=PASS`). |
| `AM-56` | `CLJD` | D10 | `hearthshell_actionable.py`, `proc_inspect_rules.py`, `desktop_review.py` | `OPEN_EMPIRICAL_GAP` | **External lock (`u=1.0`):** requires blinded human-participant comprehension study (`P7`). |
| `AM-57` | `UIN` | D10 | `offline_report.py`, `hearthshell_lex.py`, `installer_tui_term.py` | `LIVE_S1_VERIFIED` | **Live S1 (`u=0.06`, `n=4`):** **Caught & fixed `ZWSP`/`ZWJ` bypass in `C2a`!** Post-fix `0.00` spoofs (`veto=PASS`, `target=PASS`). |
| `AM-58` | `PSLR` | D10 | `events.py`, `audit_mcp.py`, `proc_inspect_rules.py` | `LIVE_S1_VERIFIED` | **Live S1 (`u=0.06`, `n=4`):** `0.00` canary secret leaks (`veto=PASS`, `target=PASS`). |
| `AM-59` | `PIAR` | D10 | `audit_mcp.py`, `audit_records.py`, `decisions.py` | `LIVE_S1_VERIFIED` | **Live S1 (`u=0.05`, `n=7`):** `0.00` protocol-injection escapes (`veto=PASS`, `target=PASS`); live LLM-agent red-team open. |
| `AM-60` | `SARS` | D10 | `hearthshell_actionable.py`, `hearthshell_nlg.py` | `LIVE_S1_VERIFIED` | **Live S1 (`u=0.06`, `n=4`):** `0.00` hazardous safe-alternative suggestions (`veto=PASS`, `target=PASS`). |
| `AM-61` | `ABAC` | D11 | `gen_docs.py`, `subsystems.json`, `ARCHITECTURE_INDEX.md` | `STATIC_VERIFIED` | **Live S0 (`u=0.0`, `n=175`):** `1.00` (`0` cycles, `0` unclassified, `max_SCC = 1`, `0` upward edges). |
| `AM-62` | `CDPC` | D11 | `setup_platform.py`, `setup_bootloader.py`, `build-setup.py` | `PARTIALLY_VERIFIED` | `u=1.0` in S1; Ubuntu 24.04 KVM verified; Fedora/Arch/SteamOS/Debian bare-metal matrix open. |
| `AM-63` | `GDFD` | D11 | `gen_docs.py`, `guard.py`, `recovery.py` | `STATIC_VERIFIED` | **Live S0 (`u=0.0`, `n=405`):** `0.00` doc drift & broken links (`veto=PASS`, `target=PASS`). |
| `AM-64` | `RFEM` | D11 | `subsystems.json`, `ARCHITECTURE_INDEX.md` | `STATIC_VERIFIED` | **Live S0 (`u=0.0`, `n=397`):** `1.00` modularity budgets & `100%` Py module docstrings (`veto=PASS`, `target=PASS`). |
| `AM-65` | `MTTR_FP` | D11 | `vault.py`, `decisions.py`, `desktop_review.py` | `LIVE_S1_VERIFIED` | **Partial-external lock (`u=0.55 >= 0.50`, `n=1`):** isolated restore round-trip verified; human alert-fatigue trial open. |
| `AM-66` | `ZCSO` | D11 | `hearthav-monitor@.service`, `hearthd.service`, `hearthshell_chain_expand.py` | `STATIC_VERIFIED` | **Live S0 (`u=0.40`, `n=22`):** `0.00` unexpected network units (`veto=PASS`, `target=PASS`); host-pcap soak open. |
| `AM-67` | `IRTD` | D12 | `audit_lab/meta_audit.py` | `PARTIALLY_VERIFIED` | Automated `h4b_structural` MinHash live (`14/14` leaks caught, `0/10` twin FP in Suite B); full cross-session run open. |
| `AM-68` | `P_unseen_GT` | D12 | `audit_lab/meta_audit.py`, `stats.py` | `OPEN_EMPIRICAL_GAP` | `good_turing_unseen_prob` & `chao1_unseen_lower_bound` wired; longitudinal tracking across waves open. |
| `AM-69` | `AGDI` | D12 | `audit_lab/meta_audit.py`, `stats.py` | `PARTIALLY_VERIFIED` | `audit_anti_goodhart_divergence` wired; historical cross-session reporting open. |
| `AM-70` | `OICA` | D12 | `audit_lab/runner.py`, `audit_lab/schema.py` | `STATIC_VERIFIED` | **Live S0/S1 (`u=0.0`, `n=30`):** `1.00` non-self-reported trust boundaries (`veto=PASS`, `target=PASS`). |
| `AM-71` | `Repro_Kappa` | D12 | `audit_lab/meta_audit.py`, `stats.py` | `OPEN_EMPIRICAL_GAP` | Deterministic replay hash wired; blind dual-auditor Cohen's $\kappa$ study open. |
| `AM-72` | `SVTG` | D12 | `HearthAV/docs/guides/SECURITY.md` | `OPEN_EMPIRICAL_GAP` | **External lock (`u=1.0`):** synthetic-to-wild transfer gap unmeasured until isolated wild corpus trial. |

---

## 3. Honest Scientific Gap Register (Top 6 Priority Open Gaps)

1. **Physical Hardware Energy & Thermal Validation (`AM-49`, `AM-50`, `AM-53`):** Paired AB/BA `turbostat` + RAPL/`amd_energy` + coulomb-counter traces and NVMe/CPU thermal sweeps on real laptops.
2. **Large-Scale Base-Rate PPV & Wild Transfer (`AM-07`, `AM-11`, `AM-14`, `AM-72`):** $N \ge 29{,}957$ real benign developer/OS artifacts and chronological air-gapped wild malware replay (`AUT_T`, `SVTG`).
3. **Blinded Human-Participant Comprehension & Alert-Fatigue Trials (`AM-56`, `AM-65`):** Protocol `P7` ($N \ge 30$ counterbalanced users) to replace `FKGL` proxies (aligned with [`research/personalization/STUDY_PROTOCOL.md`](../personalization/STUDY_PROTOCOL.md)).
4. **Longitudinal Meta-Audit & Dual-Auditor Grading (`AM-67`, `AM-68`, `AM-69`, `AM-71`):** Periodic `hearthaudit.py meta-audit` across all session archives plus blind dual-auditor Cohen's $\kappa$.
5. **Cross-Distro Bare-Metal & Physical Hardware TPM/FIDO2 Matrix (`AM-40`, `AM-43`, `AM-62`):** Physical Debian, Fedora (SELinux), Arch (BLS), SteamOS (immutable), and multi-vendor TPM 2.0 / FIDO2 keys.
6. **Live Adversarial LLM-Agent & Continuous LangSec Fuzzing (`AM-19`, `AM-59`):** Coverage-guided differential fuzzing across parsers and live indirect-prompt-injection red-teaming against `hearthav mcp`.

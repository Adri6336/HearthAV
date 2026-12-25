# HearthAV Security Research Hub

Welcome to HearthAV's unified research repository. Every scientific investigation, adversarial benchmark corpus, independent Red-Team wargame, live GTK 3 experiment dashboard, and dated research paper lives here—strictly decoupled from production code in [`HearthAV/`](../HearthAV/).

---

## Start Here — Quick Navigation

| What are you looking for? | Go Here |
| :--- | :--- |
| **How to do the science, use every tool, & run future research** | [`SCIENTIFIC_METHODOLOGY_AND_TOOLKIT_GUIDE.md`](SCIENTIFIC_METHODOLOGY_AND_TOOLKIT_GUIDE.md) |
| **Formal dated research papers (human-first monographs)** | [`papers/`](papers/) |
| **Latest HearthShell v4 (Session 2) — Moved-Goalpost Defense** | [`hearthshell_v4/`](hearthshell_v4/) ([`FINAL_REPORT_V4.md`](hearthshell_v4/FINAL_REPORT_V4.md), [`DEFENSE_METRICS_SPEC.md`](hearthshell_v4/DEFENSE_METRICS_SPEC.md)) |
| **HearthShell v3 (Session 1) — Gate, Atlas, Polyglot & TLS/PKI** | [`hearthshell_v3/`](hearthshell_v3/) ([`FINAL_REPORT.md`](hearthshell_v3/FINAL_REPORT.md), [`LAB_NOTEBOOK.md`](hearthshell_v3/LAB_NOTEBOOK.md)) |
| **Reusable air-gapped KVM VM testing lab & 18-scenario PKI harness** | [`../HearthAV/tests/vm/hearthshell_vm_lab/README.md`](../HearthAV/tests/vm/hearthshell_vm_lab/README.md) |
| **Prior graduated R&D archive (HearthProbe, HearthWall, HearthImmune, HearthBoot, HearthShell v1/v2)** | [`old/README.md`](old/README.md) |

---

## Directory Map

```text
research/
├── README.md                                        # You are here — master research index
├── SCIENTIFIC_METHODOLOGY_AND_TOOLKIT_GUIDE.md      # Complete methodology & tool handbook for future sessions
│
├── papers/                                          # Formal dated technical monographs
│   ├── 2026-12-25_HEARTHSHELL_V3_BASH_INSPECTOR_RESEARCH_PAPER.md
│   └── 2026-12-25_HEARTHSHELL_V4_MOVED_GOALPOST_DEFENSE_PAPER.md
│
├── hearthshell_v4/                                  # Session 2: 7 Moved-Goalpost Defense Indicators (H13–H21b)
│   ├── DEFENSE_METRICS_SPEC.md                      #   Formal definitions & thresholds for EFI, MIR, PLRD, KCC, ADSS, SCLH, TLDC
│   ├── FINAL_REPORT_V4.md                           #   Executive summary, hypothesis ledger & revertibility map
│   ├── LAB_NOTEBOOK.md                              #   Auto-rendered chronological lab notebook
│   ├── corpus/                                      #   290-case corpus, 24 live VM checks, 261 TLDC/fuzz checks, runner & baseline
│   ├── gui/                                         #   research_viewer_v4.py (live GTK 3 dashboard)
│   ├── redteam/                                     #   110-check Wargame (H20) + 12-probe Generalization (H21b) + ACCEPT sign-off
│   ├── scripts/                                     #   research_tracker_v4.py (atomic JSON/JSONL ledger CLI)
│   └── state/                                       #   Live state files (STATE.json, hypotheses.json, benchmarks.json, events.jsonl)
│
├── hearthshell_v3/                                  # Session 1: Bash Inspector v3 Upgrade (H1–H12)
│   ├── FINAL_REPORT.md                              #   Executive summary, H1–H12 ledger & revertibility map
│   ├── LAB_NOTEBOOK.md                              #   Auto-rendered chronological lab notebook
│   ├── corpus/                                      #   679-case 10-category corpus + benchmark_runner.py
│   ├── gui/                                         #   research_viewer.py (live GTK 3 dashboard)
│   ├── reports/                                     #   Red-Team Waves 1–3, Cycle 5 Wargame, H12 final audit scripts & reports
│   ├── scripts/                                     #   research_tracker.py
│   └── state/                                       #   Live state files
│
└── old/                                             # Prior Graduated R&D Programs (Dec 18–20, 2026)
    ├── README.md                                    #   Archive index mapping each program to its production HearthAV/ subsystem
    ├── core_hearthprobe/                            #   Core HearthProbe v4 & Linux Immune Healing R&D
    ├── bash_inspector_v1_v2/                        #   Original HearthShell v1/v2 R&D
    ├── firewall/                                    #   HearthWall stateful firewall & DPI R&D
    ├── immune/                                      #   HearthImmune active containment & healing R&D
    └── offline_boot/                                #   HearthBoot offline cross-view & forensics R&D
```

---

## Published Research Papers

| Date | Program | Release Target | Headline Verified Outcome (Air-Gapped KVM VM) | Paper |
| :---: | :--- | :---: | :--- | :--- |
| **2026-12-25** | **HearthShell v4 (Session 2)** | `4.1.0~rc2~dev6.4.4` | 7 moved-goalpost indicators: `51.26% → 100.00%`, warm Phase-2 broker `p99 = 15.06 ms` (**10.3×**), 200 fuzz `max = 35.64 ms` (**60.6×**), `122/122` unseen Red-Team `ACCEPT`, `100.00%` v3 zero regression | [Read Paper](papers/2026-12-25_HEARTHSHELL_V4_MOVED_GOALPOST_DEFENSE_PAPER.md) |
| **2026-12-25** | **HearthShell v3 (Session 1)** | `4.1.0~rc2~dev6.4.3` | 679 corpus + 10 live PKI: `73.17% → 100.00%`, Non-CLI FPR `30.49% → 0.00%`, 2,171-cmd C11 `mmap` Atlas (`445 KiB`), `210/210` unseen Red-Team `ACCEPT` | [Read Paper](papers/2026-12-25_HEARTHSHELL_V3_BASH_INSPECTOR_RESEARCH_PAPER.md) |
| **2026-12-20** | **Linux Immune Healing (Archived)** | `4.1.0~rc2~dev6.4` | Blue-team non-destructive breach remediation doctrine & `HearthImmune` architecture | [Read Monograph](old/core_hearthprobe/LINUX_IMMUNE_HEALING_RESEARCH.md) |
| **2026-12-18** | **HearthProbe R0–R5 (Archived)** | `4.1.0~rc2~dev6.x` | Deep static polyglot/ELF/entropy inspection engine (`HearthProbe-Py` & Rust `hearth-probe`) | [Read Report](old/core_hearthprobe/RESEARCH_REPORT.md) |

---

## Common Commands (Copy & Run)

```sh
# 1. Verify the reusable air-gapped KVM VM lab (~5 s)
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py smoke

# 2. Launch the Session 2 (v4) Live GTK 3 Scientific Research Viewer
python3 research/hearthshell_v4/gui/research_viewer_v4.py

# 3. Launch the Session 1 (v3) Live GTK 3 Scientific Research Viewer
python3 research/hearthshell_v3/gui/research_viewer.py

# 4. Re-run Session 2 v4 (7 moved-goalpost indicators) + Session 1 v3 (679+10) inside KVM VM
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py exec --timeout 240 --out-dir /tmp/hs_verify \
  --cmd "cd /workspace && sh HearthAV/packaging/build-hearthshell.sh && python3 research/hearthshell_v4/corpus/v4_benchmark_runner.py --output /out/v4.json && python3 research/hearthshell_v3/corpus/benchmark_runner.py --corpus research/hearthshell_v3/corpus/master_corpus.json --mode direct --run-tls-vm --output /out/v3.json"
```

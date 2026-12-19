# HearthAV Next-Generation Security Research Program

## Mission
Develop scientifically validated, adversarial-tested detection and intrusion-defense architectures that push HearthAV far beyond ClamAV and conventional antivirus solutions—enabling **fire-and-forget protection for Linux distributions against adversaries up to nation-state APTs without cloud or enterprise SOC support**.

## Safe On-Demand Stop Protocol
This R&D program runs in checkpointed, iterative Red-Team vs Blue-Team scientific rounds.
- **To stop safely at any time**: create the sentinel file:
  ```bash
  touch "/home/self/Repo/Security/HearthAV Research 1/research/STOP"
  ```
- The orchestrator checks for `research/STOP` before every phase and round.
- Every completed round checkpoints all artifacts, benchmarks, corpora, and verified code safely to disk before proceeding.
- All Red-Team test artifacts are **100% benign synthetic structural/behavioral specimens** (no weaponized malware, no external network traffic, zero untrusted code execution).

## Organization Structure
1. **Architecture & Threat Intelligence Division**: Codebase audits, threat modeling, falsifiable hypotheses (`H1..Hn`).
2. **Red Team (Adversarial Evasion & APT Emulation)**: Multi-tier benign synthetic evasion specimens (obfuscation, polyglots, exotic languages, stripped/raw-syscall binaries, zero-day morphologies, intrusion/fusion/ML evasion, parser-DoS fuzzing).
3. **Blue Team (Detection & Defense Engineering)**: Novel deep file investigation engine (`HearthProbe` in Python + compiled Rust), static syscall slicing, multi-layer deobfuscation, abstract capability graphs, unknown-threat statistical/morphological detection, and `hearth-fusion` / fire-and-forget defense hardening.
4. **Scientific Verification & Benchmarking Lab**: Independent evaluation on both adversarial Red-Team suites and real-world Linux benign corpora (TPR, FPR, p50/p95/p99 latency, throughput, memory, fuzz resilience).

## Key Artifacts
- `research/RESEARCH_REPORT.md` — Master technical monograph & Rounds 0–5 scientific results
- `research/FUTURE_TESTS.md` — Recommended next-stage QEMU, 50k-file multi-distro, malware-zoo, fuzzing, and field-pilot validation roadmap
- `research/state.json` — Live checkpointed state across rounds
- `research/benchmarks/metrics.jsonl` — Append-only scientific metrics log per round
- `research/reports/` — Detailed per-round Red-vs-Blue lab reports & division audits
- `research/prototypes/` — Standalone prototypes (`hearth-probe-rs`, `hearthprobe`, `hearthgate_sim.py`)
- `research/corpus/` — Reproducible benign & synthetic Red-Team evaluation generators (`generate_corpus.py`, `generate_wave2.py`, `generate_wave3.py`, `generate_wave4.py`)

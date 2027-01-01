# HearthAV Systemwide Efficacy Test Kit

> **STATUS: READY TO RUN — NOT EXECUTED DURING SETUP.**  
> Running `run_systemwide_efficacy.py` without `--execute` (or with `--plan` / `--dry-run`) performs **zero** efficacy test execution and leaves `results/` and `ledger/` untouched. Execute stages explicitly only when you are ready.

This directory is the turnkey, self-contained operational kit for running a full **72-metric (`AM-01`–`AM-72`, `D1`–`D12`)** systemwide efficacy, safety, non-intrusiveness, and epistemic-validity test of HearthAV. It wires together:

1. **HearthAudit v1** (zero-drift launcher [`hearthaudit_entry.py`](hearthaudit_entry.py) → [`../../HearthAV/tools/hearthaudit.py`](../../HearthAV/tools/hearthaudit.py) + `HearthAV/tools/audit_lab/`),
2. **Governance, ABI & Packaging Checks** (`gen_docs.py --check`, `hearth_contracts.py --check --verify-c`, `hearthscale.py audit` / `rc-compile`, optional `check-source.py`),
3. **Existing Benchmarks & Rust Workspace** ([`core_replay.py`](../core_replay.py), [`rapid_process.py`](../rapid_process.py), [`response_timing.py`](../response_timing.py), [`test_rollout.py`](../test_rollout.py), optional `cargo test`/`doc`),
4. **Air-Gapped Hardware-Isolated KVM Lab** ([`vm_runner.py`](../../HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py), Linux 6.8, `-nic none`, Landlock ABI v4+),
5. **External / Bare-Metal / Physical / Longitudinal / Human Protocols (`P1`–`P8`)** and strict Axiom `A1`–`A10` merge tooling ([`merge_external_evidence.py`](merge_external_evidence.py)).

---

## Architecture & Honest Epistemic Coverage

| Layer | Stages / Protocols | Metrics Covered | Default Epistemic Status |
| :--- | :--- | :--- | :--- |
| **Static Census & Governance** | `preflight`, `governance`, `audit_s0` | `AM-38`, `AM-41`, `AM-61`, `AM-63`, `AM-64`, `AM-66` *(static pre-check)*, `AM-70` | Automated (`u = 0.0`–`0.15`; `AM-66` `u = 0.40` pending pcap soak) |
| **Live Offline Probes** | `audit_s1`, `unit_tests`, `benchmarks` | **31/72** live metrics (`D2`, `D3`, `D4`, `D7`, `D8`, `D9`, `D10`, `D11`, `D12`) | Automated (`global_72_verdict` honestly stays `EPISTEMICALLY_INCONCLUSIVE`) |
| **Air-Gapped KVM & Red-Team** | `kvm_lab`, `redteam_meta` | Guest `S1` + `AM-01..06`, `AM-12`, `AM-67..69`, `AM-71` (synthetic/replay) | Opt-in via `--allow-kvm` / wargame replay |
| **External Studies (`P1`–`P8`)** | `external_merge` + `protocols/P1..P8*.md` | Remaining **41** `u=1.0` metrics + upgrades for `AM-07`, `AM-65`, `AM-66` | **Axiom A8 locked** until attested via `external_study_attestation` |

**Hard Axiom A8 locks (never bypassed by offline tests):**
- **External-only (`u = 1.0` required without attestation):** `AM-11`, `AM-50`, `AM-53`, `AM-56`, `AM-72`
- **Partial-external (`u >= 0.50` required without attestation):** `AM-07`, `AM-65`
- **Runtime network soak pending:** `AM-66` (static systemd check reports `u = 0.40` until `P8` host-pcap soak completes)

---

## Quick-Start Commands (Run From Repository Root)

> Review [`PREFLIGHT_CHECKLIST.md`](PREFLIGHT_CHECKLIST.md) before executing any test stage. Never invoke `--execute` as `root`.

### 1. Preview Plan or Dry-Run (Safe — Executes Nothing)

```sh
python3 -IB benchmarks/systemwide-efficacy/run_systemwide_efficacy.py --plan
python3 -IB benchmarks/systemwide-efficacy/run_systemwide_efficacy.py --dry-run --stage all
```

### 2. Run the automated offline suite in a disposable guest

The `benchmarks` stage starts ten short-lived children, builds a temporary
scanner and measures quarantine of an inert EICAR test file with a simulated
guard. Provide a C toolchain, ClamAV development headers and current local
definitions. For the Python audit alone omit `benchmarks`. The two timing
commands must return measurements. A help screen or malformed output fails
the stage. Check the counts and times in `run_summary.json`. A successful
run confirms execution and can include missed probes.

```sh
python3 -IB benchmarks/systemwide-efficacy/run_systemwide_efficacy.py \
  --execute \
  --stage preflight,governance,audit_s0,audit_s1,benchmarks,report
```

### 3. Run Full Automated + Air-Gapped KVM + Rust + Unit Suite

```sh
python3 -IB benchmarks/systemwide-efficacy/run_systemwide_efficacy.py \
  --execute \
  --stage all \
  --allow-kvm \
  --allow-rust \
  --full-unit-tests
```

*(Add `--allow-check-source` when `libclamav-dev` / `clamav.h` is installed on the host.)*

### 4. Merge Completed `P1`–`P8` External Study Results & Update Ledger

1. Copy [`templates/external_evidence_patch.template.json`](templates/external_evidence_patch.template.json) to a private working file (outside git if it contains pre-release notes).
2. Set `"status": "COMPLETED"` only on metrics actually measured, fill all numeric fields (`value`, `ci_low`, `ci_high`, `sample_size`, `epistemic_u`, `target_pass`, `veto_pass`, `reproducibility_hash`), and attach a valid `external_study_attestation` (see [`templates/external_study_attestation.template.json`](templates/external_study_attestation.template.json)) on locked metrics.
3. Merge, validate fail-closed against Axioms `A1`–`A10`, append to the RFC 6962 Merkle SAV-Audit ledger, and render a sanitized plain-English summary:

```sh
python3 -IB benchmarks/systemwide-efficacy/merge_external_evidence.py \
  --base benchmarks/systemwide-efficacy/results/<run-id>/s1_bundle.json \
  --external /path/to/filled_external_patch.json \
  --out benchmarks/systemwide-efficacy/results/<run-id>/merged_72_bundle.json \
  --ledger benchmarks/systemwide-efficacy/ledger/audit_ledger.jsonl \
  --elder-report benchmarks/systemwide-efficacy/results/<run-id>/elder_report_merged.md \
  --json
```

### 5. Direct HearthAudit CLI & Rollout Gate

```sh
python3 -IB benchmarks/systemwide-efficacy/hearthaudit_entry.py --help
python3 -IB benchmarks/systemwide-efficacy/hearthaudit_entry.py ledger verify \
  --path benchmarks/systemwide-efficacy/ledger/audit_ledger.jsonl --json
python3 -IBS benchmarks/rollout.py < /path/to/filled_rollout_evidence.json
```

---

## Directory Map

| Path | Purpose |
| :--- | :--- |
| [`PREFLIGHT_CHECKLIST.md`](PREFLIGHT_CHECKLIST.md) | Environment freeze, software/hardware prerequisites, safety rules, runtime/disk estimates |
| [`EFFICACY_TEST_MATRIX.md`](EFFICACY_TEST_MATRIX.md) | Complete 72-metric (`AM-01`–`AM-72`) × 12-domain (`D1`–`D12`) matrix & power table |
| [`hearthaudit_entry.py`](hearthaudit_entry.py) | Thin zero-drift launcher delegating to `HearthAV/tools/hearthaudit.py` |
| [`run_systemwide_efficacy.py`](run_systemwide_efficacy.py) | Safe-by-default staged orchestrator (`--plan` / `--dry-run` / `--execute`) |
| [`merge_external_evidence.py`](merge_external_evidence.py) | Strict Axiom `A1`–`A10` merger for completed `P1`–`P8` external evidence |
| [`test_kit_sanity.py`](test_kit_sanity.py) | Fast offline sanity test (verifies kit wiring, schemas, and links without running efficacy tests) |
| [`config/run_config.example.json`](config/run_config.example.json) | Tunable runner defaults (copy to `run_config.json` to customize) |
| [`config/stages_manifest.json`](config/stages_manifest.json) | Machine-readable catalog of all 11 orchestrator stages |
| [`protocols/P1_HYPERVISOR_KERNEL_ORACLE.md`](protocols/P1_HYPERVISOR_KERNEL_ORACLE.md) | `D1`, `D5`, `D6` (`AM-01`–`06`, `AM-25`–`36`) |
| [`protocols/P2_WILD_BASE_RATE_AND_TESSERACT.md`](protocols/P2_WILD_BASE_RATE_AND_TESSERACT.md) | `D2`, `D3`, `D12` (`AM-07`, `AM-11`, `AM-14`, `AM-72`) |
| [`protocols/P3_LANGSEC_ML_FUZZING.md`](protocols/P3_LANGSEC_ML_FUZZING.md) | `D4` (`AM-19`–`24`) |
| [`protocols/P4_PHYSICAL_SILICON_ENERGY_THERMAL.md`](protocols/P4_PHYSICAL_SILICON_ENERGY_THERMAL.md) | `D9` (`AM-49`–`54`) |
| [`protocols/P5_CRASH_RAWFS_TPM_HARDWARE.md`](protocols/P5_CRASH_RAWFS_TPM_HARDWARE.md) | `D7`, `D8` (`AM-37`, `AM-40`, `AM-43`–`48`) |
| [`protocols/P6_REDTEAM_AND_INTERAUDITOR.md`](protocols/P6_REDTEAM_AND_INTERAUDITOR.md) | `D2`, `D12` (`AM-12`, `AM-67`–`69`, `AM-71`) |
| [`protocols/P7_HUMAN_ELDER_COMPREHENSION_STUDY.md`](protocols/P7_HUMAN_ELDER_COMPREHENSION_STUDY.md) | `D10`, `D11` (`AM-55`, `AM-56`, `AM-65`) |
| [`protocols/P8_CROSS_DISTRO_PCAP_AND_ROLLOUT.md`](protocols/P8_CROSS_DISTRO_PCAP_AND_ROLLOUT.md) | `D11` & Release Gate (`AM-62`, `AM-66`, `rollout.py`) |
| [`templates/`](templates/) | JSON attestation, 44-metric external patch, CSV telemetry/grading, and rollout templates |
| `results/` & `ledger/` | Gitignored output landing zones for timestamped runs and append-only Merkle ledger |

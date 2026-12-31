# HearthProof v1 · C0 and C1

[Historical comparisons](history/README.md) cover H1, H2 and H5a.
The joint evidence check regrades the source audits and the RV-A-05
scanner control alongside each card's own evidence.
The [parser follow-up](history/FINDINGS.md) keeps later runtime results
separate from those decisions. Open **Comparisons** in the
[notebook viewer](gui/study_viewer.py) for the paired results.
The [independent reviews](reviews/README.md) and [integrated checks](reviews/VALIDATION.md)
cover service protection, desktop layout, the documentation cache,
parser comparisons and optional packages. They leave the original scores intact.

[H2 report](h2/README.md) · [C1 validation](C1_VALIDATION.md) · [Joint C1 paper](../papers/2026-12-30_HEARTHPROOF_H2_AND_UNIFIED_H8_H9.md) · [H1 report](FINAL_REPORT.md) · [H1 validation](VALIDATION.md)

**H2 passed its bounded policy checks.** All six contracts passed within
the four-core, 120-second budget and all 22 seeded cases were detected.
The [independent solver review](h2/review/REPLAY.md) and
[supplement](h2/review/SUPPLEMENT.md) cover the evidence and assumptions.
[Eight Lean statements](h2/bridge/README.md) check conditional composition.
[Four additional test guests](h2/kernel/README.md) exercised the live C
core services. The results give no general claim about a deployed kernel.

## H1 proof gate

HearthProof checks whether a submitted proof establishes the precise mathematical claim a reviewer approved. The current gate covers **two logical implications about observations**. It runs on a build host. A successful run gives no detector, alert or audit metric additional authority.

| Question | Evidence |
| --- | --- |
| Which obligations were frozen first? | [Reviewer challenge](../../HearthAV/proofs/specs/H1/Challenge.lean) · [Comparator contract](../../HearthAV/proofs/comparator/H1.json) · [History lock](redteam/pa/challenge.lock.json) |
| What did the prover establish? | [Two solutions](../../HearthAV/proofs/solutions/H1/Main.lean) · [Independent review](redteam/review/README.md) |
| Can invalid submissions pass the test suite? | [Frozen P-A cases](redteam/pa/README.md) · [Per-case dispositions](benchmarks/pa.json) |
| What else was measured at C0? | [H5a exact replication](replication/README.md) · [P-B policy controls](redteam/pb/README.md) · [P-C certificate controls](redteam/pc/README.md) |
| Where are the limits? | [Registration](DEFENSE_METRICS_SPEC.md) · [Proposal](../proposals/hearthproof_v1/STUDY_PROTOCOL.md) · [Decision record](../../HearthAV/docs/adr/0006-hearthproof-verification-boundary.md) · [Unified baseline](../unified_threat_detection_v1/README.md) |

## What H1 proves

1. **Withhold response.** Suppose a response requires a current, supporting observation. If every current observation lacks support in a given state, that response is impossible there.
2. **Retain a witness.** Suppose every earlier observation is still available later. Then an earlier witness to a fixed support predicate remains a witness later in that state.

Both the state and the observation type are arbitrary. The observation type can depend on the state. Availability, support and the response rule are assumptions. No theorem establishes that a deployed sensor, score or response engine meets those assumptions. Two deliberate `sorry` placeholders live in the trusted challenge only. The separate solution supplies both proof terms.

## Check the reference proof

Use a trusted checkout on Linux x86-64. Install the official [Lean 4.37.0 release](https://github.com/leanprover/lean4/releases/tag/v4.37.0) with elan, or provide its trusted unpacked directory via `--toolchain`. The [lock](../../HearthAV/tools/proof_gate/h1.json) records the release archive checksum, tool digests, project inputs, source policy and reviewer commit. The project uses the default Lean prelude without third-party packages. Use an ordinary account with working bubblewrap namespaces and `/usr/bin/prlimit`. Never disable the sandbox to work around an installation failure.

```sh
elan toolchain install leanprover/lean4:v4.37.0
python3 -IB HearthAV/tests/qa/test_hearthproof.py
python3 -IB HearthAV/tools/hearthproof.py check --full --lean4lean --json
```

The unit tests have no Lean dependency. The last command requires the real toolchain. It uses the install under `~/.elan/toolchains/leanprover--lean4---v4.37.0` by default. It performs the full check even when both flags are omitted. The exit status distinguishes acceptance (0), rejection for a specific violation (1) and unavailable or inconsistent evidence (2). Only 0 passes. An interruption or any other process failure also stops verification.

## Review a submission

Give the prover a clean copy of `HearthAV/proofs/`. Only `solutions/H1/Main.lean` may change. Run the following from the trusted verifier checkout, passing a directory containing all six project files. Never run the candidate's scripts or accept its own manifest of expected checksums.

```sh
python3 -IB HearthAV/tools/hearthproof.py check --full --lean4lean --json --proof-root /path/to/submission
```

- A fresh snapshot rejects links, extra files, caches, missing inputs and files above 64 KiB. Running Lake directly in the source directory creates a cache and invalidates that submission. Use a separate scratch copy for interactive development.
- The [source policy](../../HearthAV/tools/proof_gate/Policy.lean) parses the input as data in a read-only sandbox. It restricts top-level commands to the named theorems and documentation, checks the modifiers and excludes prohibited proof machinery. This deliberately narrow input language can reject other legitimate Lean projects.
- [Lake comparator](https://lean-lang.org/doc/reference/latest/Build-Tools-and-Distribution/Lake/) builds the two modules in a disposable project, compares statements and checks allowed axioms. The verifier requires a complete sandboxed report and six successful kernels. It classifies missing reports and infrastructure faults separately from policy and proof failures.
- A separate sandbox exports the fresh solution again. The verifier checks both fully qualified names, universes, axiom inventory and record counts. A third isolated process imports those bytes with lean4lean. The receipt binds the export to its SHA-256. A kernel's positive count by itself may describe a prefix.
- Host OS, bubblewrap, trusted verifier checkout and installed toolchain including the standard library remain assumptions. The kernels share inputs and tooling. Their results are correlated. The package and output bounds limit resource use, without promising isolation from every denial of service. The JSON receipt is unsigned and is not a HearthAudit certificate.

## Repeat the experiments

Start with the [HearthProof notebook](LAB_NOTEBOOK.md) and the [Unified notebook](../unified_threat_detection_v1/LAB_NOTEBOOK.md). The commands below check the archived results in a normal Git checkout with the study history, Python 3.10+ and a C11 compiler. They require no Lean installation or VM. The optional desktop viewer needs PyGObject and GTK 3. It reads both programmes locally and refreshes when their tracked snapshots change.

```sh
python3 -IB research/hearthproof_v1/scripts/verify_evidence.py
python3 -IB research/hearthproof_v1/scripts/study_tracker.py
python3 -IB research/hearthproof_v1/gui/study_viewer.py
```

Use a new destination for each run. The scripts retain the checked-in results.
See [H2 reproduction](h2/README.md#reproduce) for the independent solver
and guest workloads. The following H1 commands include two fresh,
loopback-only KVM guests. The host runs the entire comparator in its
sandbox. Each guest repeats standalone kernel replay from a limited set of
kernel, export and driver files. The runner uses the pinned local image.

```sh
out=$(mktemp -d)
hp=research/hearthproof_v1
python3 -IB "$hp/redteam/pa/test_manifest.py"
python3 -IB "$hp/benchmarks/score_pa.py" "$out/pa.json"
cmp "$hp/benchmarks/pa.json" "$out/pa.json"
python3 -IB "$hp/benchmarks/replay_kvm.py" "$out/kvm.json"
python3 -IBS "$hp/replication/replay.py" --archive-only
python3 -IB "$hp/redteam/pb/test_policy.py"
python3 -IB "$hp/redteam/pc/test_certificates.py"
python3 -B "$hp/benchmarks/audit_cost.py" . "$out/audit.json" --before "$hp/benchmarks/before.json"
```

The last command requires a clean committed `HearthAV/` tree. Compare timings against the registered budget on a quiet, comparable host. See the [review log](redteam/review/README.md) for earlier verifier revisions and independent regression tests. P-A is public after the first run. Reusing the suite does not create new independent observations.

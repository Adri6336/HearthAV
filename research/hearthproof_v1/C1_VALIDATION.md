# C1 integration validation

30 December 2026 UTC · `codex/hearthproof-h2-unified-h8-h9`

The [research decisions](../papers/2026-12-30_HEARTHPROOF_H2_AND_UNIFIED_H8_H9.md)
cover the registered finite questions. Broader repository checks have their
own results. The scanner change is also available by itself on
`codex/scanner-rva05` at `42e6d996`. Neither branch changes the installed
workstation or promotes a research adapter to production.

## Release status

**Both repository suites still fail.** The [machine-readable record](validation/c1-repository.json)
preserves the individual cases, control runs, package digest and runtime
source identifiers. The final broad runs used `e5d9984e` and daily 28226.

| Discovery | Total | Passed | Failed | Errors | Skipped | Seconds |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Full checkout | 2,747 | 2,743 | 3 | 0 | 1 | 670.207 |
| Reduced package tree | 2,752 | 2,732 | 4 | 0 | 16 | 617.838 |

All three failures in the full checkout also occurred in staging and
in the original control. The Safe list label extended 55 pixels past
the 800-pixel viewport and 34 pixels past the 980-pixel viewport at
larger text scale. HearthShell's clipboard check took 236.36 ms in the
checkout and 250.10 ms in staging, above the 150 ms limit. The desktop
and shell sources and those tests match `68b4324a`.

Staging also failed the AM-23 parser timing veto. The corresponding
test passed in full discovery. The two suites ran on different sets of
physical cores. Background load, clock speed and scheduler activity can
still affect either measurement. The package self-test passed before
discovery. The failure stops the end-to-end source check even though
the four later checks passed when run separately.

All 171 documentation and audit tests passed on a quiet repeat in
114.516 seconds. Three isolated runs of the AM-23 and AM-57 test also
passed with staged sources, tools and freshly built native helpers.
An earlier attempt copied only sources. It reached AM-57 but lacked the
native lexer in all three trials. The follow-up used the package's
normal native build. Neither repeat replaces the failed staged run.

Six additional pairs alternated the unchanged AM-23 probe between the
control and `e5d9984e` in fresh interpreters. The median of the five-case
maxima was 232.37 ms on the baseline and 237.28 ms on the branch. All
12 met the 250 ms veto limit. None met the 100 ms target. These results
show limited timing margin on this machine. They cannot attribute a
performance change to this patch.

## Revisions

| Revision | Purpose |
| --- | --- |
| `68b4324a` | Unmodified scanner baseline and control for outstanding failures |
| `46fcaa8e` | Previous C0 and H1 study, source baseline for H2 and the original public H8/H9 run |
| `2d244aa6` | RV-A-05 implementation on the scanner-only branch |
| `ab51cb48` | Guest test staging, fixture cardinality, boot identity and explicit KVM option |
| `955ad162` | Combined runtime, test harness and generated ledgers |
| `12a4d50f` | Reviewed C1 evidence including both independent supplements |
| `86322a15` | Published decision snapshots and offline regrade |
| `5f2ccb61` | Native scanner regression matrix on the standalone branch |
| `b4bfd79c` | Native test and two generated ledgers integrated after full Python discovery |
| `b01e61ee` | Bind the published scope, decisions and trial records to the Git snapshot |
| `3ba2b14f` | Combined history including the temporary signature control |
| `af79e32b` | Scanner branch after fixing the live shield test fixture |
| `cc473d84` | Restore the missing scanner and rescue inputs to the staged tests |
| `e7b44743` | Isolate synthetic process and rescue tests for follow-up discovery |
| `920c7a68` | Match the governance test to the smaller exception lists |
| `0d161deb` | Additional public graph and visibility checks outside scored C1 |
| `e5d9984e` | Check the full checkout and the reduced staging inventory separately |
| `c0f56872` | Require the Rust CLI to echo the requested basename or full path |
| `05eb52d6` | Freeze an additional balanced comparison of scanner times |
| `42e6d996` | Record both hint modes and the balanced timings on the scanner branch |
| `651f82a0` | Keep a borrowed map alive while building a test ring buffer |
| `14997597` | Integrate the latest scanner evidence after the example repair |

The combined checkout uses the identical scanner sources from `009ae99c`.
No runtime source changed after `955ad162`. The only subsequent change
under `HearthAV/` after broad discovery at `e5d9984e` was the Rust example
in `651f82a0`. The C policy and H1 gate match `46fcaa8e`. The
[evidence check](scripts/verify_c1.py) ties both research campaigns
to their measured revisions.

## First discovery and controls

Full Python discovery used a disposable home and a virtual display. The
combined run took 763.472 seconds at `955ad162` and exercised **2,744 tests**.
There were 2,737 passes, five failures, one error and one skip. The same
six failing or erroring tests reproduced on the unchanged `68b4324a`
checkout. The control reran the eight cases identified by scanner
qualification. It did not rerun every test on the baseline.

| Test | Observation on the combined tree | Control |
| --- | --- | --- |
| `test_real_manual_safe_round_trip` | The local ClamAV signatures were stale. | Same signature-age diagnostic on the baseline |
| `test_compact`, `test_large_text` | The Safe list label extended past the test viewport. | Same label bounds on both layouts |
| `test_h2b_out_of_corpus_non_cli_precision_and_redos_bounds` | 245.41 ms against 150 ms | 233.32 ms on the baseline |
| `test_live_shield_counter_to_commit_and_relay` | Worker readiness timed out. | Same readiness assertion |
| `test_build_option_splits_only_the_finished_iso` | Rescue mock supplied `capture_output` twice. | Same Python exception |

The [scanner-only run](../refinement_audit_v1/rv_a_05/README.md) additionally
missed a timing threshold and the routing history threshold. The timing
probe passed on isolated retry. The history percentage was 23.79% at
`68b4324a` and 24.07% at `2d244aa6` against a 25% gate. Both checks passed
in the combined discovery. The routing backtest depends on commit history.
The scanner repair does not imply any causal improvement in routing.

The full Rust workspace tests and strict documentation succeeded on the
scanner tree. Both runs passed 491 tests and ignored seven. A fresh build
of the identical Rust workspace in the integrated checkout reproduced that
result using Rust 1.95 and locked offline dependencies. Two DNS fixtures
needed access to local sockets. All 24 crates built strict documentation
with `-D warnings`. All 270 Python scanning tests and all
52 paired scanner outputs passed again on the combined tree. The original
RV-A-05 assertion remains unchanged.

The original Rust review used a response field in the manifest. The CLI
therefore applied its full-path default. The [corrected replay](../refinement_audit_v1/rv_a_05/README.md#name-selection-at-the-scanner-interface)
checks the echoed hint under both conventions. Both gave the same
52/52 results twice. A separate [timing comparison](../refinement_audit_v1/rv_a_05/timings.json)
kept input and result digests fixed across 16 runs. The median total for
99 manuals rose by about 0.11% in each engine. Variation within each
revision was much larger. Both conventions also preserved all measured
outputs for the full 7,801-manual sample. This comparison is outside
all three studies.

## Additional BPF build checks

Full discovery skipped the [portability test](../../HearthAV/tests/confinement/test_bpf_portability.py)
because its environment lacked Clang. The supplementary build used
temporary Ubuntu Clang and LLVM 14 packages. The distribution's libbpf
0.5.0 headers were too old for the required helpers. The project uses
`libbpf-sys 1.7.1+v1.7.0` in [Cargo.lock](../../HearthAV/core/Cargo.lock).
After verifying the crate digest, all four portability tests passed
with those headers. They passed again with the headers installed into
the fresh build directory by Cargo. Both measurements agreed.

| Object | Entry programs checked | Maximum combined stack estimate |
| --- | ---: | ---: |
| Unified plane | 87 | 464 bytes |
| Standalone sensor | 16 | 356 bytes |
| Standalone gate | 13 | 388 bytes |

The 512-byte budget is checked per entry. The objects share code.
These are static call-chain estimates for the tested compiler and target.

The optional `live` library built, but compiling its examples exposed
Rust E0716 in [wall-probe.rs](../../HearthAV/core/crates/hearth-bpf/examples/wall-probe.rs).
The temporary event map handle expired before the builder could use its
reference. Naming the handle keeps it alive through construction. A
fresh build passed the library, three examples, test executable and
strict documentation. The default workspace rerun passed 491 tests
with seven ignored. No BPF example ran, no BPF program was loaded on the
host and no firewall or confinement rule changed.

With a separate target directory, locked dependencies, Clang, LLVM,
readelf, libelf and zlib development files available, use the following
commands from the repository root. The Python test checks the build
cache selected by `HEARTH_CARGO_CACHE` for the generated headers.

```sh
export CARGO_TARGET_DIR="$(mktemp -d)"
export HEARTH_CARGO_CACHE="$CARGO_TARGET_DIR"
(
    cd HearthAV/core
    cargo build -p hearth-bpf --features live --locked --offline
    cargo test -p hearth-bpf --features live --locked --offline --no-run
    cargo build -p hearth-bpf --features live --examples --locked --offline
    RUSTDOCFLAGS="-D warnings" cargo doc -p hearth-bpf --features live --no-deps --locked --offline
)
python3 -IB HearthAV/tests/confinement/test_bpf_portability.py -v
```

If older system headers are installed, set `DEP_BPF_INCLUDE` to the
`out/include` directory of this build's `libbpf-sys` crate. Check that
the compiler test ran and that both `llvm-objdump` and `readelf` were
available before interpreting the stack results.

## Native package and signature controls

The original build stopped in [test_engine.c](../../HearthAV/tests/native/test_engine.c).
Since `1261bcdf` the engine has treated `CL_VIRUS` and `CL_SUCCESS` alike
for an explicit potentially unwanted indicator on a complete single
pattern layer. The earlier test expected an error for one of these
statuses. The expanded test requires `REVIEW` for both. A missing, extra
or partial layer and `CL_ESTAT` still require `ERR` in pattern mode. No
case can produce an actionable match. The native engine and receiving
Python code stayed unchanged.

The 96 replies across both worker modes passed at `-O0` and `-O2` with
warnings treated as errors. The prior engine at `3feecd63` failed the
control. All 16 daily pattern and hash tests passed. The source harness
then built a temporary Debian package and passed the clean, EICAR, ZIP
and nested archive checks before reporting stale signatures and exiting 2.

FreshClam verified an update from daily 28219 to 28226 on a temporary
database copy. With only loopback available and the updated copy mounted
read-only, both the standalone and combined branches passed the manual
mark-safe, undo and rescan sequence. The standalone self-test and the
combined staged self-test passed. The physical installation retained
28219. No freshness limit or production database changed.

## Staged and full source checks

The first isolated `check-source.py --core --gtk` run with current
definitions built the package and passed the self-test. Its staged
discovery ran 2,749 tests in 612.251 seconds, with five failures, seven
errors and 22 skips. The packaging check stops on a failing suite. The
four later core checks were run separately.

- The [scanner registration test](../../HearthAV/tests/scanning/test_hearthprobe_deep_integration.py)
  needed `docs/subsystems.json`. Five offline tests needed the same
  public rescue corpus. [ADR-0008](../../HearthAV/docs/adr/0008-source-check-fixtures.md)
  records the limited test inputs copied after the initial package
  and its self-test. The new test compares all three files byte for byte
  and verifies their absence from the installer. An independent staging
  check confirmed that a missing input stops the run. The five-edition
  shipping manifest is byte-identical to `68b4324a`.
- The original shield test supplied a name-only account. The scanner's
  directory walk also reads the home field by index. A complete fixture
  restored readiness in five isolated repeats and all 17 module tests.
  In a PID namespace, a synthetic PID could accidentally pick up a real
  executable hash. The correlation tests now control that input and
  verify both the presence and absence of executable context.
- The rescue test now simulates Docker image inspection and a cold build.
  It runs only the local split command against the disposable fixture.
  All 38 tests in the three affected fixture modules passed together.
  The original time limits and notification checks remain in force.
- The first clean run after adding the staging test exposed a static
  count in the [governance test](../../HearthAV/tests/docs/test_hearthscale_tools.py).
  Direct coverage of `check-source.py` reduced untested modules from
  31 to 30 and orphans from two to one. The corrected test checks the
  exact lists against the manifest, keeps both lower ceilings and
  requires the source checker to stay out of both lists.
- The compiled registry also made the staged document test mistake
  the reduced tree for a full checkout. The checker still runs the full
  document and link gate on the original sources before building.
  Inside the reduced suite the [shipping tests](../../HearthAV/tests/docs/test_shipping_closure.py)
  compare the copied registry to every unit fragment. Only the full-tree
  regeneration test requires Git, the Rust workspace or the generated
  ledgers. Any one of those markers keeps that test active and requires
  both the registry and generator.

At `e7b44743` the 2,751 staged cases had zero errors, five failures and
15 skips. The five were the two layouts, HearthShell timing, a separate
AM-23 timing check and the full-tree inventory check. The 2,746 cases
in the clean checkout had zero errors, four failures and one skip. These
were the two layouts, HearthShell timing and the stale governance count.
Only the two documentation test files changed under `HearthAV/` between
`e7b44743` and `e5d9984e`.

A separate documentation run at `920c7a68` passed 169 of 170 tests
during concurrent builds. The warm-cache median was 505.11 ms against
the existing 500 ms limit. The original combined source had passed all
170 in a quiet run. No timing limit changed.

### Repeating the repository checks

Use a disposable Linux x86-64 checkout with an isolated home, temporary
storage, Xvfb, GTK, a locally trusted ClamAV install, current verified
definitions, the matching unpacked development headers and the project
build dependencies. Run the following in the isolated environment.
The recorded runs used Python 3.10.12 and ClamAV 1.5.5. Each suite had a
separate mount and PID namespace, only loopback visible, and its own
virtual display. The commands below assume the caller provides that
isolation. Adjust the disjoint CPU lists to suit the host.

```sh
env HEARTHAV_GTK_TESTS=1 GDK_BACKEND=x11 NO_AT_BRIDGE=1 GTK_THEME=Adwaita \
  taskset -c 0-2,6-8 xvfb-run -a -e /dev/stderr \
  -s "-screen 0 1600x1000x24 -nolisten tcp -extension GLX" \
  python3 -B -m unittest discover -s HearthAV/tests -p 'test_*.py' -v

taskset -c 3-5,9-11 python3 -IB HearthAV/packaging/check-source.py \
  /path/to/unpacked-dev-headers --core --gtk
```

Python discovery includes overlapping tests across revisions and
environments. Results should be compared by test name and checkout.
Adding up the runs would count many of the same checks repeatedly.

## Integration checks

- Generation and drift checks verified 4,293 local links after ADR-0008. C verification
  covered all 32 active core contracts. The broader ledger covers 32 of 38.
- HearthScale classified the scanner as Tier 3. [ADR-0007](../../HearthAV/docs/adr/0007-manual-http-call-evidence.md)
  records the proposed decision. The privileged code count stayed at
  147,461. At `becc549c` and `14997597` the advisory hit rate was 50.68% against a
  25% threshold. The historical blocking experiment still missed its
  60% threshold at 36.76%. S0 measured seven of 72 metrics and retained
  its inconclusive verdict.
- The offline LSM gate and managed-image checks passed. A user namespace
  concealed system file ownership from the desktop launcher build. With
  ordinary host ownership visible, the 12 desktop-policy and six sandbox
  tests passed under an unprivileged account with a disposable home.
- H1 passed all six checkers and standalone replay. The GTK smoke test
  rendered both notebooks, all 17 cards and six pages. The decision
  verifier rejected 21 additional alterations to claims, evidence, trial
  records, timing budgets or CPU allocations.
- A separate [H2 integration receipt](validation/c1-recheck.json) records
  a 30.601912-second four-core pass. Both graders agreed on 54 jobs and
  the independent audit matched the semantic digest for 31,838 property
  results against both raw archives. This check adds no new cases to the
  registered study. As with the other repeated host runs, only the
  supplemental digest and timing receipt is retained.
- Two executions of the [public graph and mask checks](../unified_threat_detection_v1/validation/README.md)
  agreed. These additional tests are excluded from the measured C1 campaigns.

The independent QA review accepted the source staging, account fixture
and native reply matrix within that scope. A separate 144-row simulation
through the C reply logic and Python receiver returned 80 reviews and 64
errors at each optimization level. The simulation used synthetic statuses
and a fake transport. The actual package self-test used ClamAV 1.5.5.
Maintainer review of the proposed ADRs remains separate.

## Research regrade

```sh
p=research/hearthproof_v1
python3 -IB "$p/scripts/verify_evidence.py"
python3 -IB "$p/scripts/test_c1.py"
python3 -IB "$p/scripts/test_evidence.py"
python3 -IB "$p/scripts/test_study_tracker.py"
python3 -IB "$p/scripts/study_tracker.py"
```

Use a trusted full Git checkout, Python 3.10 or newer and a C11 compiler.
The [solver guide](h2/README.md), [kernel replay](h2/kernel/README.md),
[H2 composition](h2/bridge/README.md), [public experiment](../unified_threat_detection_v1/c1/README.md)
and [scanner repeat](../unified_threat_detection_v1/c1/postfix/README.md)
distinguish archived grades from new runs. A fresh proof or KVM result
requires the corresponding toolchain. The archive check never opens
private reserve data or runs an endpoint recommendation.

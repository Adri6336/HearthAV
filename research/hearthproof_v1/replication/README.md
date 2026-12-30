# H5a · exact independent replication

**ACCEPT the replication of the known counterexample.** The [registered
experiment](PLAN.md) disproves the unrestricted mean-one guarantee for the
helper. Each input has expectation one and the live combination has expected
value 18.560234375. This experiment measures no endpoint alerts, population
false-positive rate, operational risk or H5b host-day guarantee.

| Synthetic law | Exact mean | Probability at or above 20 |
| --- | ---: | ---: |
| Eight independent inputs, live floor | 237571/12800 | 93/256 |
| Eight independent inputs, floor removed | 1 | 1/256 |
| A single input shared by all eight, floor removed | 9014/100 | 1/2 |
| Maximum of two independent inputs | 3/2 | 0/4 |

The floor changes 255 scores. If there are five twos, the product term alone
is 22.4. With four or fewer the full score is at most 12.26. The crossing
count is therefore the sum of the last four binomial coefficients of order
eight. With raw inputs the product vanishes unless all eight are two.
Dependence alone invalidates the raw-product argument, and selecting a maximum
raises the mean even under independence. Each row above is a separate finite
experiment. There is no sampling uncertainty or held-out generalization set.

## What ran

The [design freeze](freeze.json) at `43177e544116ce6c1cae8a955fb3e2035e0dede6`
predates measurement. The 256 rows in [observed.csv](observed.csv) preserve
all eight inputs, two exact rational scores and the observed binary64 scores,
printed as round-trip decimals. [results.json](results.json) records the
checks, per-column hashes, environment and confinement evidence. The driver
collapses repeat, revision and Python confinement columns only after identical
outputs. The hash of each score column covers its compact JSON array plus LF.
The fixture hash covers compact sorted-key ASCII JSON plus LF from
`freeze.fixture()`, including controls.

* Both the proposal (`41751896`) and post-refinement (`68b4324a`) pinned sources
  ran twice on the host and in two separate KVM boots. There were no per-pin,
  repeat or direct-versus-confined discrepancies. A second full run reproduced
  the same CSV when the driver added the binary64 reference comparison.
* The [Python helper](../../../HearthAV/src/monitoring/hearth_mesh_rules.py)
  and [Rust helper](../../../HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs)
  have identical body digests across pins. The full files differ only in the
  benign-role tables, which add dpkg-query, cc1, cc1plus, collect2, as, ar
  and ranlib. These calls take plane values without role classification.
  The analyzer's first launch stopped before loading a helper because its
  version check included the literal compiler name. Removing that mismatch
  left the registered toolchain and inputs unchanged.
* Maximum absolute error was **9.43600753089413e-14** against the exact
  rational, and **8.526512829121202e-14** against its nearest binary64 value.
  Both occurred on mask 255. Every decision matched the exact reference.
  Python 3.10.12 on the host and 3.12.3 in the guest differed by one unit in
  the last place on 11 masks. Both Rust paths matched host Python in both
  environments. This provides no general numerical parity guarantee.
* Guest kernel 6.8.0-163-generic ran as UID 1000 with loopback alone.
  The confined Python replay used the live native Phase-2 implementation.
  It reported Landlock ABI 4, blocked a new file open with EPERM, and the
  guest parent observed one added seccomp filter and no new privileges.
  The complete broker and Phase-1 launcher were outside this experiment.
* The original [Monte Carlo test](../../../HearthAV/tests/monitoring/test_hearth_mesh_v2.py#L352)
  still passes on the host. It collects live crossing counts, then asserts
  limits only on a separate unfloored expression over fresh draws.

## Reproduce from the repository root

Use a checkout containing both Git objects. The first two commands require
only Git and the Python standard library. The third uses the frozen host
Python and rustc versions with `RUSTC` or rustup's local stable compiler.
The last also needs the pinned local Docker VM image and hardware KVM.
It auto-builds nothing. No program or proof dependency enters a shipped path.

```sh
dir=research/hearthproof_v1/replication
python3 -IBS "$dir/replay.py" --archive-only
python3 -IBS "$dir/test_replication.py"
python3 -IBS "$dir/replay.py"
python3 -IBS "$dir/replay.py" --kvm
```

For a separate output copy, pass `--record <new-directory>` in place of
`--kvm`. The driver requires a new directory and retains the checked-in data.

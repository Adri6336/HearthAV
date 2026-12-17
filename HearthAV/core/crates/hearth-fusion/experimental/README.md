# Offline JEPA pilot

This experiment evaluates a possible replacement for the surprise scorer. It has no service entry point. Nothing collects activity, downloads data, changes a policy, loads a candidate into HearthAV or promotes it.

## Reproduce the synthetic check

Run from `HearthAV/core` on an unprivileged account in a trusted, private workspace. The tested environment used Python 3.10, PyTorch 2.9.1, NumPy 2.2.6, ONNX 1.20.1 and ONNX Runtime 1.23.2. Training and evaluation use the CPU. No CUDA extension is required.

```sh
pilot=crates/hearth-fusion/experimental
cargo build --release --locked -p hearth-fusion --lib
rustc --edition=2021 -O -C panic=abort -C overflow-checks=yes \
  --extern hearth_fusion=target/release/libhearth_fusion.rlib \
  -L dependency=target/release/deps "$pilot/compare.rs" -o target/release/compare
HEARTH_COMPARE="$PWD/target/release/compare" python3 -B "$pilot/test_experiment.py" -v
```

The tests use invented categories only. They check restricted inputs, causal masking, CPU training, export, variable batch inference and paired evaluation using the actual statistical scorer. The legacy TorchScript ONNX exporter emits deprecation and constant-folding warnings with the tested PyTorch release. The exporter checks the generated graph and compares predictions against the unquantized CPU model before releasing the private output.

## Evaluate an authorized trace

Use only consented, independently reviewed data. Run in a private directory and set `umask 077`. Use the [features example](../README.md) format for the benign training CSV. All inputs must be ordinary owner-only files, at most 250,000 rows each. No labels, unique process IDs, file names or addresses enter the model. Categorical sequences and trained weights can still disclose behavioral patterns.

```sh
python3 -B "$pilot/train.py" --consent benign.csv candidate.onnx
```

The program reserves the last fifth of observations, at least 32, for validation. It requires at least 64 observations. Use much larger, representative samples for an actual experiment. The model has 2,312,944 trainable parameters. It aggregates one parent-role embedding, then uses two observed lineage verbs and a masked query with five small Mamba-2-style selective state-space blocks. It predicts the embedding of the withheld action, target and network class. A moving-average teacher and VICReg variance and covariance terms support training. The model returns one raw prediction error per observation. Only dense matrix multiplications use dynamic INT8 quantization.

For a paired test, keep evaluation cases separate from training and calibration. Append three integer fields, `case,node,positive`, to each evaluation row and to the header. Cases run consecutively from zero. A case has up to 128 distinct local node numbers from 0 to 127. Use one preselected observation per node. Label an implicated node 1 and other nodes 0. Every case needs at least one positive. The comparison requires at least 500 benign rows and 100 held-out observations per evaluated regime.

```sh
python3 -B "$pilot/train.py" --consent --cases labeled.csv benign.csv paired.onnx
target/release/compare --consent < paired.onnx.comparison > cases.txt
cat audited-days.txt cases.txt | cargo run --locked -p hearth-fusion --example quality
```

Keep the comparison file private. It includes the categorical observations as well as candidate scores. The comparator fits v1 on the same approved benign split, calibrates each scorer independently by regime and flags nodes at `p < 0.01`. The [review gate](../README.md) also needs 30 real, consecutive daily counts of false Major Alarms and false interventions. It cannot verify labels, independent sampling or provenance. A valid trial requires manual review of those conditions. A synthetic test demonstrates the pipeline only.

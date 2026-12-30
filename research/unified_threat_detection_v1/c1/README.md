# C1 · Typed observations and capability correspondence

The two research adapters operate on inert synthetic records. The independent
reviewer matched all 10,371 public replies at the [frozen interface](PROTOCOL.md).
Two host runs and two offline KVM boots produced identical replies, static
comparisons and benchmark results. Each boot used fresh Direct and confined
Phase-2 workers. See the [measurement notes](NOTES.md) for denominators,
timing, the reviewer correction and limits.

The [14 Lean propositions](proofs/README.md) and the
[post-repair replay](postfix/README.md) are separate results. The latter
uses the corrected scanner. The original run files still refer to the
pre-repair sources.

| Question | Starting point |
| --- | --- |
| What was fixed before scoring? | [Protocol](PROTOCOL.md), [freeze](FREEZE.md), [commitment](evidence/commitment.json) |
| What did the adapters compute? | [H8](h8.py), [H9](h9.py), [canonical requests](wire.py) |
| How did production syntax analysis compare? | [Fixed lowering](static_views.py), [public static views](evidence/static.jsonl) |
| What did the reviewer score? | [Canonical replies](evidence/replies.jsonl), [independent review](review/README.md) |
| Which inputs and timings were measured? | [Manifest](evidence/manifest.json), [batch digests](evidence/corpus.json), [tail latency](evidence/latency.csv), [public calls](evidence/public.csv) |

The [original C0 study](../FINAL_REPORT.md) remains separate. H8/H9 model
checks say nothing about production transfer, runtime completeness, unseen
coverage or policy eligibility. No fixture is executed.

## Verify the recorded evidence

From the repository root, use a full Git checkout containing both C1
histories and the integrated scanner. Python 3.10 or later and Git suffice for these checks. No VM,
review inputs or network connection are required.

```sh
c1=research/unified_threat_detection_v1/c1
python3 -I -B "$c1/report.py"
python3 -IB "$c1/postfix.py" --verify "$c1/postfix"
(
    cd "$c1" && python3 -B -m unittest -v \
        test_h8 test_h9 test_wire test_campaign test_stress test_report test_history
)
```

[seal.py](seal.py) checks the recorded run files and the single copy of each
canonical result against the commitment. The [report](report.py) reconstructs
the nearest-rank tables and the [summary](evidence/summary.json) from raw
nanosecond samples. These checks bind the existing record. Reproduction and
independent scoring are separate operations.

## Reproduce the public campaign

Use the last integrated review tree before the scanner merge. The
[original harness](sources.py) rejects drift in the measured production
inputs. In a separate shell, start at the repository root and enter that
historical checkout first.

```sh
baseline=$(mktemp -d)
git worktree add --detach "$baseline/original" 7b87c1f3558911ecbe3e24e243d810f6b72da3a2
cd "$baseline/original"
```

The reviewer supplies the label-free export
with the [locked digest](FREEZE.md). No hidden cases enter this procedure.
Choose an empty temporary location and keep the same committed tree for the
host and guest steps.

```sh
c1=research/unified_threat_detection_v1/c1
review=$c1/review
work=$(mktemp -d)
python3 -IBS "$review/challenge.py" export --output "$work/input"
python3 -I -B "$c1/campaign.py" \
    --public "$work/input/challenge.jsonl" --out "$work/runs"
```

The second command launches two host processes. The guest step requires
access to hardware KVM, Docker and the existing HearthAV lab image
`hearthav-kvm-testvm:v1`. It resolves the local image ID, stages only 20
declared source and library paths plus the public request bytes, and uses the
[lab runner](../../../HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py) with
network disabled and image builds disabled.

```sh
python3 -I -B "$c1/campaign.py" \
    --public "$work/input/challenge.jsonl" --out "$work/runs" --guests
python3 -I -B "$c1/report.py" --compare "$work/runs"
```

The comparison requires deterministic output digests to match the original
commitment. Timing samples may vary. Both measurements must meet the declared
latency threshold. If a replay diverges, retain the new directory and its
first divergent result. Keep the original commitment unchanged.

## Independently grade the public replies

The [reviewer](review/README.md) owns the expected outcomes and the grade.
For the original frozen replies, the independent public checks on the
integrated tree use the following commands after the export above.

```sh
ev=$c1/evidence
reply_digest=6e3c96f283cf5ec71c890f36ac08c74d2a49f58a1620a8f892c8b32f98953719
static_digest=a747463ec6ba52026505d5f9189aa62c601482acb65d7872df3c44a1c1b1c674
python3 -IBS "$review/score.py" --input "$work/input/challenge.jsonl" \
    --replies "$ev/replies.jsonl" --sha256 "$reply_digest" --output "$work/public-score.json"
python3 -IBS "$review/static_score.py" --static "$ev/static.jsonl" \
    --sha256 "$static_digest" --output "$work/static-score.json"
```

Only the public suite is reproducible with these commands. A proof of a
mathematical model and a successful executable replay have separate scopes.
After the historical run, return to your original checkout and remove
the temporary worktree with `git worktree remove "$baseline/original"`.
The separate `$work` directory retains the measurements.

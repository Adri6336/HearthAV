# Repeat after RV-A-05

The [original campaign](../evidence/commitment.json) measured the scanner
from `46fcaa8e` and committed the responses in `6805247c`. The scanner
branch `009ae99c` joined the study in `955ad162`. This separate repeat
uses the [driver](../postfix.py) at `8f3dcf66`. The adapters, public request
bytes, timing inputs, worker, lab, static lowering and confinement library
stay fixed. Of the measured dependencies only `hearthprobe_acg.py` and
`hearthprobe_acg_rules.py` changed. The [manifest check](../history.py)
requires exactly those two changes between the source sets.

All six streams matched the originals byte for byte on 10,371 public
responses, 885 static comparisons and the benchmark inputs and outputs.
The [new timings](latency.csv) exclude 720 warm-ups. All 7,200 measured
batches were under 250 ms. This comparison does not measure scanner
throughput or prove a speed improvement. The two experiments had different
background workloads.

| Mode | Repeats | Maximum measured batch | Peak logged RSS |
| --- | ---: | ---: | ---: |
| Host | 2 | 37.683 ms | 41,720 KiB |
| Guest Direct | 2 | 31.956 ms | 42,368 KiB |
| Guest Phase-2 | 2 | 27.048 ms | 42,308 KiB |

Two fresh guest boots each ran both modes. A separate reviewer also
recreated the restricted static lowering from the public requests on the
original and fixed scanner revisions in two fresh processes per revision.
All four 270,098-byte streams matched the [original](../evidence/static.jsonl)
with SHA-256 `a747463ec6ba52026505d5f9189aa62c601482acb65d7872df3c44a1c1b1c674`.
The public ACG interface still has no general effect-set query.

The files here contain new input hashes, metadata, timing samples and
summaries. The unchanged replies, static rows and benchmark records have
one copy in [the original evidence directory](../evidence/). The replay
checks the original commitment and binds each repeat to those exact bytes.

```sh
c1=research/unified_threat_detection_v1/c1
python3 -IB "$c1/postfix.py" --verify "$c1/postfix"
```

To run a fresh comparison with the existing pinned Docker image and KVM
available, work in a trusted checkout of the combined branch. No private
inputs or additional source trees are needed.

```sh
work=$(mktemp -d)
python3 -IBS "$c1/review/challenge.py" export --output "$work/public"
python3 -IB "$c1/postfix.py" --public "$work/public/challenge.jsonl" --run "$work/after"
python3 -IB "$c1/postfix.py" --verify "$work/after/archive"
```

The new directory retains raw replies locally. A divergence stops the run
and leaves the original evidence in place. This is an integration check
on the same public challenge. It adds no independent cases or evidence of
unseen transfer.

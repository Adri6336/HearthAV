# Unified Threat Detection v1 · C0 and C1

The [historical comparison](../hearthproof_v1/history/README.md) for
H8 and H9 uses the registered C1 base. The joint evidence check regrades
this shared source audit separately from the adapter scores.
The [parser follow-up](../hearthproof_v1/history/FINDINGS.md) includes a
fresh host comparison on the same public requests. Use the joint checker
below to regrade the original campaign after product changes. Open
**Comparisons** in the [notebook viewer](../hearthproof_v1/gui/study_viewer.py)
for the paired results.
The [independent reviews](../hearthproof_v1/reviews/README.md) and
[integrated checks](../hearthproof_v1/reviews/VALIDATION.md) track
later product changes separately from the H8 and H9 decisions.

[H8 and H9 replay](c1/README.md) · [C1 paper](../papers/2026-12-30_HEARTHPROOF_H2_AND_UNIFIED_H8_H9.md) · [C0 decision and proposed IPC repair](FINAL_REPORT.md) · [C0 paper](../papers/2026-12-30_HEARTHPROOF_H1_AND_UNIFIED_C0.md)

**All 10,371 public H8 and H9 replies matched their independent expectations.**
This includes 1,397 expected unknowns and 512 invalid records. The
[independent decision](c1/review/DECISION.md) separates the tested adapters
from the [14 mathematical propositions](c1/proofs/README.md). The
[scanner repeat](c1/postfix/README.md) reproduced the same results after
RV-A-05, with a separate [review](c1/review/SUPPLEMENT.md). These are
public, finite results. The sealed reserve remains closed. H10–H14,
unseen generalization and production graduation remain open.

The [additional public checks](validation/README.md) exercise all directed
graphs on four labelled vertices and every visibility mask of the same
finite H9 executions. Their results remain separate from the C1 scores.

## C0 observation limits

**The baseline justified 0 of 12 protected-change decisions.** The [public laboratory view](fixtures/discovery/transfer-v1.jsonl) justified eight. Every matched replay ended at the same R3 level for the target, including the grant and denial twins. R3 here is an observed recommendation. No action ran.

This is a V0 observation on `68b4324a9787d6a86e5c2236fe0a1b555c6af09a`, using the [C0 registration](DEFENSE_METRICS_SPEC.md) and [unchanged study protocol](../proposals/unified_threat_detection_v1/STUDY_PROTOCOL.md#end-to-end-transfer-check). The results identify missing evidence. The C1 public adapter tests do not establish field rates, endpoint effects or recovery of these missing data.

## Which decisions transfer?

For the selected operation, a positive requires completion **C**, protection of that version **P**, a verified link to this generation **L** and complete denial of authority **A = 0**. The lab has P and L, an identical static may-write summary and the visible subset of C and A. Absence never substitutes for denial or certified no-change.

| Visibility | Lab positive | Lab negative | Lab unknown | Baseline decisive | First missing witness on a lost decision |
| --- | ---: | ---: | ---: | ---: | --- |
| Both C and A | 1 | 3 | 0 | 0/4 | 3 C, 1 A |
| Authority hidden | 0 | 2 | 2 | 0/4 | 2 C |
| Completion hidden | 0 | 2 | 2 | 0/4 | 2 A |
| Total | 1 | 7 | 4 | 0/12 | 5 C, 3 A |

All 12 planned rows completed. The projection returned 12 unknowns, zero invalids and zero unsupported definite answers. No row carried a complete transaction. Eight decisions were lost, four were already ambiguous and none of the unknowns counts as a correct negative. [Per-case evidence](evidence/queries.jsonl) records the first missing sufficient negative witness or first missing positive conjunct in the [frozen order](fixtures/discovery/README.md). Other missing witnesses can coexist.

**Minimal example.** Public rows `635cca5833fd4e67` and `58a81f994f503dd2` both complete the selected write. Only the authority changes. Their lab answers are opposite. Their projected bytes match exactly. Swapping unrelated observations, renaming the generation, relaying one report or combining those changes preserves that ambiguity. Each variant had 12 fresh replays per engine. The 48 siblings add no independent cases.

The projection deliberately holds unrelated alerts constant. A static finding and a persistence activity alert give the target ranking context. The [sensor](../../HearthAV/core/bpf/sensor.bpf.c#L680) can emit WRITE at a file-open hook. The [persistence rule](../../HearthAV/core/crates/hearth-fusion/src/rules.rs#L381) combines several kinds of activity. Neither binds a completed change to the designated object version. Both branches can have that background activity. The static alert likewise cannot encode the program's may-set. The other planes contribute only the facts shown below. The four-coordinate answer comes from the [external scorer](c0/score.py), and the engines receive only the representable observations.

## What each receiver sees

The [336-row matrix](evidence/fields.csv) crosses eight planes with all 24 fields of each observation structure and 18 missing semantic witnesses. Each type, unit, sentinel, sample value, wire name and destination has its own column. The [source check](c0/inventory.py) compares Python declarations, Rust structs and plane codes, both role tables, the captured sender keys and the actual parser declaration. The [manifest](evidence/manifest.json) binds measured sources to Git and SHA-256.

| Plane | Converter input sampled in isolation | Python observation | Remaining limitation |
| --- | --- | --- | --- |
| Static | `fusion.yara` | Execution, 5.4, uncertainty 0.65 | No effect set or execution witness |
| Kernel | `sensor.persistence_write` | Persistence, 3.6 | No selected completion or full negative interval |
| Memory | `sensor.memory_execution` | Defense evasion, 5.2 | No mapping-to-operation proof |
| Network | `wall.inbound.notice` | Initial access, 5.2, inbound edge | No actor proof from a peer |
| Deception | `deception.canary_mutation` | Impact, 8.5, hard and verified flags | No origin attestation |
| Intent | Tier 3 report with an inert domain | Initial access, 4.2, clipboard and peer token | No actor or grant |
| Immune | `immune.persist` | Persistence, 5.8 | No measurement derivation |
| Integrity | `coverage.cross_view` | Defense evasion, 15, hard and loss flags | No complete coverage interval |

* **Exact** means the stated typed value is directly carried in that layer's supported domain. **Lossy** means reduced, rounded, mapped or clamped. **Absent** means no carrier or no recovered value. **Unverified** marks the default physical assertion with no measurement proof. Struct availability and actual input availability are separate. Across the eight examples the converter has 29 exact, 40 lossy, 259 absent and 8 unverified cells.
* The direct converter examples explicitly supply synthetic timestamp, PID, start and lineage, except intent which supplies only the timestamp among these four. The [monitor callback](../../HearthAV/src/monitoring/hearth_mesh_bridge.py#L1041) supplies a PID and possible executable. Its text reason can yield a trailing PID. The direct converter therefore tests a richer input than the callback. `rule_id` becomes mapped fields, reason and executable text are dropped, and a role cannot certify authority. The [intent hook](../../HearthAV/src/hearthshell/bash_inspector.py#L606) is separate. Empty, unknown, `mesh.*`, `cue.*` and mesh-origin wall cue examples return no observation in the converter tests.
* The process start field is named `start_ns`. The [Python fallback](../../HearthAV/src/monitoring/hearth_mesh_bridge.py#L103) reads process stat field 22 in ticks. A fake 37-tick read arrived unchanged as 37. An explicit positive start survives directly. Zero remains unresolved even when the engine can score a lineage. The inode token omits version and the keyed cause can group a rule, PID and second. Neither serves as an immutable origin. Same-cause and fresh-cause controls ended at 1.4535 and 2.6766 respectively.
* The Python alert default uses BOOTTIME. The daemon's [parser clock](../../HearthAV/core/bins/hearthd/src/mesh_orch.rs#L26) uses a MONOTONIC fallback. No sender event timestamp, second arrival clock or UTC relation crosses that boundary. The external 50 ms lateness test and both separate 50 ms bridge-skew checks each admitted −1 ns and equality and excluded +1 ns. The bridge checks concern timestamp skew only. A simulated telemetry-loss freeze persisted until the 60 s recovery boundary. Missing loss flags cannot establish continuous coverage.

### Original input fields

These ratings concern recovery of the **input**, before the later wire losses. They apply to the seven rule-based plane examples above. Intent instead uses the last two rows. The read-proc callback is a test dependency and supplies no evidence itself.

| Field | Recovery at Python observation | Interpretation |
| --- | --- | --- |
| Rule identifier | Lossy | Maps to categories, weights and sometimes a cause token. No raw identifier survives. |
| Reason text | Absent | The optional trailing PID fallback can supply only a number. Its provenance is unverified. |
| PID and lineage | Exact when supplied | No validation of an operation linkage. Monitor dispatch omits explicit lineage. |
| Start value | Exact when positive and explicit | Tick fallback leaves the unit unverified as nanoseconds. |
| Executable path and role hint | Lossy | Filters to a role or drops it. Target-file denial rules suppress inline roles. |
| Explicit timestamp | Exact | When omitted, local conversion time replaces it. |
| Intent tier | Lossy | Tier maps to a weight. Tier below 2 yielded no observation. |
| Intent domains and URLs | Lossy | Bounded keyed tokens survive. No peer text or grant survives. |

## Direct scoring and transport are separate measurements

The [Python engine](../../HearthAV/src/monitoring/hearth_mesh.py#L1559) and [Rust engine](../../HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs#L1505) agreed on **264/264 matched public and transformed prefixes** and **41/41 diagnostic prefixes**. Compare log scores rounded to four decimal places, rule, level, active planes, tactic count, flags and cue kinds. [Prefix traces](evidence/prefixes.jsonl) retain full Rust scores and Python's exposed precision. Every replay starts in Adaptive mode on AC with default calibration.

* The original alert order produced log scores 1.4535, 1.4180, 1.5326 and 2.6765. The middle two belong to disjoint processes. The target ended at R3. The separate Rust `EntityState` evaluation agrees on the public traces. The engine's internal intermediate is private, so the diagnostic Rust column leaves it unavailable. Python's selector was observed directly before later adjustments.
* [Side cases](evidence/diagnostics.jsonl) include one deputy adjustment from R0 to R2 and three session-cluster adjustments to R3. The derived relay was rejected. All 59 verified basenames and four path controls agreed across the two role tables. The native [Rust Card conversion](../../HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs#L1899) is a different path. It gives persistence weight 4.8 versus 3.6 in the [Python converter](../../HearthAV/src/monitoring/hearth_mesh_bridge.py#L640), with different cause derivation. Its final score was 2.9584, also R3. This is a measured input-path difference.
* The independent [H5a registration](../hearthproof_v1/DEFENSE_METRICS_SPEC.md) concerns threshold 20. The proposed H5b threshold is 100. Neither substitutes for an operation witness or converts this ranking into a probability. No H5 certificate enters this study.

### Python sender to Rust parser

**0 of 30 captured diagnostic frames parsed.** The two named send paths are [DeepProbe](../../HearthAV/src/monitoring/hearth_mesh_bridge.py#L485) at 248 bytes and [intent](../../HearthAV/src/monitoring/hearth_mesh_bridge.py#L840) at 258 bytes. The other frames are serializer exercises. Ordinary monitor alerts can go directly to the local Python engine without using this transport.

The [sender](../../HearthAV/src/monitoring/hearth_mesh_bridge.py#L808) emits `kind=mesh.obs` and string plane and tactic. The [parser](../../HearthAV/core/bins/hearthd/src/mesh_orch.rs#L368) expects `type_tag=mesh-obs` and numeric enums. Five ordinary keys agree in name and sample type, eight differ in spelling, two conflict in representation, and the edge has no parser field. The [listener](../../HearthAV/core/bins/hearthd/src/service.rs#L1212) passes [received bytes](../../HearthAV/core/crates/hearth-ipc/src/lib.rs#L229) directly to that parser. Its [fallback](../../HearthAV/core/bins/hearthd/src/wall.rs#L566) handles only three wall cue kinds.

[Independent native-format controls](evidence/controls.json) parsed 14/17, including every plane and exactly 512 bytes. Missing tag, unknown plane and 513 bytes were rejected. Sender pairs lost differences in event time, cue, loss, physical flag and sub-rounding precision. This is a byte-level compatibility result on the pinned code. The stand-in captures real serialized bytes in memory. It never binds a socket, verifies a peer, contacts a daemon or dispatches an action. Live delivery rates and installed configurations remain unverified.

## Repeats and cost

Two fresh host processes and two fresh KVM boots with one Direct and one Phase-2 process each produced the same untimed result SHA-256, `f814adf05dffead1d09744e8bf92ddd5aabeebf4f26b97306ea6adbc936f4f9d`. The guests used Linux 6.8.0-163-generic, Python 3.12.3, 2 vCPUs, 2 GiB and UID 1000. Both Phase-2 calls reported Landlock ABI 4, seccomp active with 108 BPF instructions, MDWE, no new privileges and stdout redirected. The host used Python 3.10.12 and the Rust 1.94.0 toolchain. Each process had a 512 MiB address-space cap and a 180 s deadline. Each boot had a 420 s deadline.

The [stress exercise](c0/stress.py) times JSON decoding, unwrapping and Python raw ingestion, including construction of a fresh engine. At each size, 100 multi-subject, repeated-ID or nested batches and 100 simple size-matched twins followed 10 warm-ups per group. Most events exercise the benign fast path. Each 32nd row starting with the first also updates state. These are full batches with less than one record of whitespace padding. **All 3,600 measured batches completed below 250 ms**, with no crashes or timeouts. This series uses the final sender capture. A preliminary series before the serializer check had the same deterministic result and is excluded from the table.

| Mode and repeat | 96 KiB max ms | 128 KiB max ms | 256 KiB max ms | Process peak KiB |
| --- | ---: | ---: | ---: | ---: |
| Host 1 | 37.80 | 104.22 | 68.41 | 32,852 |
| Host 2 | 21.67 | 41.31 | 81.89 | 32,980 |
| Guest Direct 1 | 31.47 | 31.89 | 68.65 | 34,760 |
| Guest Direct 2 | 36.74 | 57.39 | 80.67 | 34,256 |
| Guest Phase-2 1 | 28.02 | 31.97 | 79.46 | 34,248 |
| Guest Phase-2 2 | 37.73 | 48.32 | 109.54 | 34,380 |

[Latency by group](evidence/latency.csv) includes nearest-rank p50, p95, p99, maximum and cumulative process high-water RSS. The table above takes the larger maximum across each pair of groups. Each run separately records Python and Rust replay batch times. The Rust time includes result decoding. The 250 ms check applies only to the Python stress batches. This finite workload cannot establish deployment latency.

## Reproduce and audit

The [lab notebook](LAB_NOTEBOOK.md) records both phases. The independent [reserve commitments](fixtures/sealed/README.md) and [H12 mask schedule](challenge/contracts/h12-prefix-v1.json) remain separate from the measurements. Verify both programmes from their shared checkout and open the optional GTK 3 viewer with the following commands.

```sh
python3 -IB research/hearthproof_v1/scripts/verify_evidence.py
python3 -IB research/hearthproof_v1/gui/study_viewer.py --program unified
```

From the repository root, verify the existing evidence, run the research tests and reproduce the serializer comparison.

```sh
study=research/unified_threat_detection_v1
python3 -I -B "$study/c0/report.py"
python3 -B -m unittest discover -s "$study/c0" -v
python3 -I -B "$study/c0/wire_check.py"
```

The first two need Python 3.10+ and the pinned Git object. The last command and the full replay need Cargo, rustc and the offline workspace cache. The full measurement also uses the pre-existing [VM lab](../../HearthAV/tests/vm/hearthshell_vm_lab/README.md), its local image and hardware KVM. No dependency or image is fetched by the study.

```sh
work=$(mktemp -d)
python3 -I -B "$study/c0/campaign.py" --kvm --out "$work/raw"
python3 -I -B "$study/c0/report.py" --capture "$work/raw" --bundle "$work/bundle"
```

Omitting `--kvm` runs two host diagnostics only. A complete report requires both boots. The [runner](c0/campaign.py) builds the locked release library in temporary storage, extracts the pinned parser and bridge clock functions verbatim apart from indentation, and links a small [Rust probe](c0/probe.rs). Each worker verifies its preloaded binary and independently regenerates the observation digest. The guest payload contains the probe, applicable runtime files and measurement scripts only. The scorer, case ledger and labels stay outside. A Phase-2 worker calls the shipped confinement library before conversion, parsing, ingestion and timing. An unavailable mode fails the run.

[Summary](evidence/summary.json) binds the public ledger, scorer and evidence files. [Raw timings and mode status](evidence/runs.jsonl) keep host, guest Direct and guest Phase-2 separate. The verifier reconstructs each deterministic measurement from the stored traces and controls, expands identical repetitions, and checks its digest against all six run records. This is reproducibility evidence, with no external signature or remote attestation. A fresh campaign is required to measure runtime again.

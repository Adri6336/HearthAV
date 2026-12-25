# Behavioral detector audit

**Upgrade and downgrade impact.** A proposed authenticated checkpoint v3 will preserve numeric calibration across restarts in the existing private file. Earlier readers reject v3 and suspend learning. A downgrade requires a matching verified older checkpoint and its original key, or a deliberate cold start after setting aside the newer checkpoint. Keep existing activity and quarantine data. Rollback of same-account state and interrupted writes before a checkpoint remain limitations.

## Scope and acceptance criteria

Baseline `e943fb0`, Python 3.10.12, isolated temporary HOME. These experiments call production `Changes.record`, `Processes.inspect_mappings`, `file_features`, `Baseline.score`, `checkpoint` and `from_disk`. Inputs are deterministic benign documents, numeric activity vectors and synthetic procfs records. No private files, real processes, service changes, active samples or independent package holdout. The only action is to request human review. A novelty candidate is counted before the one-review-per-kind-per-minute limit. An accepted training update, a scored identity, a candidate, a returned review and a delivered notification are different quantities. Delivery and human adjudication are outside this replay.

### B1 · Distinct documents and busy folders

The production 10-second counter stores up to 300 events, then counts distinct paths on each eligible write. Paired controls close one different text document per event through the configured threshold. Repeat one document 301 extra times at second 2 and close the last document at second 9. This keeps the logical paths and time span unchanged. Thresholds 15, 30, 60 and 120 each produced one corresponding short-window review without repeats and zero with repeats. Settings 60 and 120 independently produced the longer 45-document review in both cases. Duplicates must refresh their own expiry without removing distinct, still-current observations. Retain bounded state, exact time boundaries, cooldowns and the separate slower counter. Check repeated-save, bulk close and ordinary cleanup costs.

### B2 · Missing process telemetry

Six synthetic same-identity observations used a file-backed map, one thread and no open descriptors. Valid counters produced one ordinary update. Empty I/O data, a single counter and a negative value each produced the same update with no gap counted. A malformed number or denied I/O read counted one unavailable observation but also stopped independent descriptor checks. Require both valid, nondecreasing unsigned counters and valid thread counts before adaptive scoring. Count gaps, prevent later deltas from spanning lost observations and preserve independent evidence and identity checks. Keep sampling budgets and disabled-learning behavior bounded.

### B3 · Calibration after restart

Advance a simulated clock by one minute after 16 clean text documents and 16 ordinary process vectors. Checkpoint every three minutes, also at minute 40. At each milestone compare a running model and a fresh reader of its saved bytes with identical 64 benign file vectors and 64 process vectors. The file set has eight sizes each of plain notes, Markdown, linked help, a desktop entry, non-executable and executable Python examples, JavaScript and a text log. These source-like strings are never run. Process vectors vary only I/O, thread, mapping and socket counts. Score with training disabled for the comparison.

| Minute | Accepted file / process updates | File thresholds live → reload, sensitive / balanced / cautious | File candidates live → reload, out of 64 | Anchor distance live → reload, file / process |
| --- | --- | --- | --- | --- |
| 30 | 480 / 480 | .055 / .085 / .13 → .10177 / .13168 / .16160 | 40 / 16 / 16 → 16 / 16 / 0 | 0 / 0 → 0 / 0 |
| 40 | 640 / 639 | .055 / .085 / .13 → .07405 / .09639 / .13 | 40 / 16 / 16 → 40 / 16 / 16 | .08036 / .06863 → 0 / 0 |
| 60 | 960 / 959 | .055 / .085 / .13 → .055 / .085 / .13 | 40 / 16 / 16 → 40 / 16 / 16 | .21267 / .18516 → 0 / 0 |

All three v2 reloads lost both rolling windows of 128 bounded reconstruction losses. No process candidate fired. A separate minute-40 balanced replay through the full scoring gate returned one file review for 16 candidates and zero process reviews. The user-visible workload includes legitimate files that differ from a narrow training set. These selected examples measure consistency and review burden. They cannot estimate population precision, malicious recall or APT effectiveness.

Require stable thresholds, candidate decisions, drift bounds and subsequent update trajectories after a checkpoint. Retain private seven-field numeric models and authenticated v1/v2 migration. Verify signed v3 state before applying it, reject malformed and unsupported versions, keep the existing 65,536-byte private loader limit and preserve the last good state on save failure. Never persist identities, raw features or file contents. Recent identities, per-minute quotas, review cooldowns and last review details intentionally remain transient. Revisit costs and rollback before adopting the format. No sensitivity or quota tuning.

### B4 · CPU baseline

Exploratory medians of five runs, process CPU in microseconds per operation. The 4,000-event controls used 12 repeatedly saved paths, 4,000 distinct closes and 4,000 alternating text/Markdown cleanup events. They cost 73.7, 18.6 and 255.4 respectively. The fast counter rescans up to 128 entries per cleanup event. For 2,400 precomputed vectors, scoring with training limited to the first 192 cost 143.7 and continuous learning cost 326.8. The robust median, absolute deviations and 95th percentile are sorted again on each call even when no update occurs. A two-model checkpoint after 200 direct updates per model used 6,265 bytes. Saving and loading cost 2,200 and 1,258 µs over 80 operations each. Repeat paired before/after trials on the same interpreter. Require unchanged decisions and bounded storage when optimizing. This is local CPU time and excludes scanner work, notification delivery and physical storage latency.

### B2 follow-up · Missing maps

Keeping the valid I/O counters and synthetic identity fixed, replacing the complete mapping row with an empty read or short unterminated row yielded a full, accepted process update in both cases, with no gap recorded. Treat these as incomplete maps in the production mapping pass and omit a cut final row. A partial mapping read supplies positive observations only. Previously observed mapping warnings must survive a partial read so a complete follow-up does not repeat the same alert. Disable adaptive I/O reads when learning is off. On missing counters, continue descriptor correlation, mark the gap, and use the first complete follow-up as a reference for future byte deltas. Use existing unavailable and partial status counters. Include the unmodified public descriptor correlation checks and provide the complete counter fixtures they require when scoring is enabled.

### B2 recovery control

The first correction suppressed scoring for missing byte counters. A separate valid → unavailable maps → valid sequence still passed a cumulative delta across the unavailable observation. A partial first map followed by an ordinary one-row map set the new-code feature to one. Mark the counter reference unknown across missing process passes. A cut map cannot establish an initial executable mapping count. Require a new complete reference before inferring change and preserve independent positive reviews.

### B3 verification and documentation gap

On v3, all score tuples matched at minutes 3, 30, 40 and 60 across 64 files and 64 process observations for every sensitivity. Calibration and accepted learning matched through another 80 observations per model, including a 64-update drift-window rollover. A separate 4,096-step benign process run retained bounded drift and reloaded at each of six checkpoints. At the last point 4,062 updates were accepted, 34 updates withheld by the calibration gate and 3,654 clipped to drift bounds. These quantities describe training, not user alerts.

At 30, 40 and 60 minutes the private v3 file measured 24,309, 24,395 and 24,377 bytes. Two complete models with 100 years of enabled time and long floating-point representations across all six matrices used 28,106 bytes, comfortably inside the 65,536-byte production loader. Existing authenticated v1 and v2 reads still work and initialize the unavailable guard history once. Saving a migrated v2 while disabled leaves its bytes unchanged. A simulated interrupted migration retained the last readable v2 checkpoint. A v3 save signs both numeric models and guard history together. The private file retains up to 128 scalar reconstruction losses per model, two weight snapshots when ready and aggregate counters. Identities, sample vectors, path names and cooldowns are never serialized there.

The guides currently describe only the running mean and variance. The live model also uses robust quantiles and ceilings. Replaying the existing paired functional control produced loss 0.14294 and ordinary threshold 0.24593, differing from the guide's 0.14317 and 0.25296. Document these pre-existing rules accurately, the unchanged settings, the process gap policy, numeric history and the one-way effect of saving v3 on older releases.

## Retests and residual review burden

The revised short-window counter returned exactly one relevant review in all eight paired settings. It tracks up to 300 distinct recent paths. The two-second counter still keeps 128 paths and the slower one keeps 512. The existing independent alerts, expiry and cooldown semantics remain. All incomplete I/O controls now record one unavailable observation and zero adaptive updates, while still reaching the descriptor probe. Valid zero counters remain eligible. Learning off avoids the optional I/O read. Empty, oversized and cut-final-row maps count as partial. A later complete pass neither repeats a still-present mapping alert nor infers new executable code solely from a partial first observation. The model resumes byte deltas only from a complete reference.

A separate production `monitor.Scans.observe` replay compares three starting workloads. Each receives 16 ordinary files per simulated minute for 30 minutes and then the same eight-template mixture for eight minutes (128 files). Each post-training trajectory runs uninterrupted and from its checkpoint. All use the existing balanced setting and synthetic clean scan results. No scanner or notification service runs. Values below show **accepted training updates / above-threshold candidates / review requests** during the eight-minute comparison.

| Initial workload | Warm-up updates | Original uninterrupted | Original restarted | Revised uninterrupted and restarted |
| --- | ---: | ---: | ---: | ---: |
| Notes and tables | 480 | 48 / 32 / 8 | 57 / 32 / 8 | 48 / 32 / 8 |
| Mixed documents and source | 360 | 80 / 0 / 0 | 88 / 0 / 0 | 80 / 0 / 0 |
| Only source files | 480 | 32 / 16 / 8 | 128 / 0 / 0 | 32 / 16 / 8 |

**Remaining limitation.** A narrow prior can request review every minute during a benign workload change. Preserving calibration restores consistent scoring and can restore that review burden after restart. The eight templates, file permissions and sequence are in `test_adaptive_restart.py`. These deterministic results do not justify suppressing alerts or changing sensitivity on the same sample. Representative longitudinal workloads with independent human labels are needed to measure deployment precision. Same-account state rollback, observation gaps and unchanged transient cooldowns remain outside the checkpoint guarantee.

### Paired efficiency

Each pair ran the previous and revised Python modules in separate processes. Six pairs alternated which revision ran first. Medians below are process microseconds per operation, except the byte count. Ratios are medians of within-pair revised/original values. The last column counts pairs with lower revised cost. Local CPU scheduling varied substantially between the exploratory and paired experiments. Interpret the paired results together.

| Operation | Original | Revised | Paired ratio | Lower in pairs |
| --- | ---: | ---: | ---: | ---: |
| Repeated saves, 12 paths | 34.710 | 4.046 | 0.117 | 6/6 |
| Distinct closes | 9.666 | 9.823 | 1.012 | 3/6 |
| Mixed document cleanup | 141.401 | 13.311 | 0.095 | 6/6 |
| Inference-heavy scoring | 79.154 | 56.709 | 0.722 | 6/6 |
| Continuous learning | 182.225 | 182.787 | 0.975 | 3/6 |
| Process observation, learning off | 15.052 | 11.285 | 0.740 | 6/6 |
| Process observation, learning on | 25.405 | 28.736 | 1.123 | 1/6 |
| Checkpoint save | 1,106.175 | 3,590.089 | 3.350 | 0/6 |
| Reload from JSON bytes | 619.352 | 1,853.641 | 3.039 | 0/6 |
| Checkpoint bytes | 6,265 | 24,218 | 3.866 | 0/6 |

The process fixture measures 2,000 observations of one identity with in-memory procfs reads and no open descriptors. Added validation costs about 3 µs per observation here. Continuous training and distinct close times showed no consistent improvement. The monitor still writes enabled model age every 60 seconds or every 180 seconds in economy mode. The two-model fixture would produce about 34.9 or 11.6 MB of JSON per 24 continuously active hours, excluding filesystem metadata and write amplification. The public age statistic retains its meaning. The new state uses more bytes to preserve both drift reference matrices and both rolling loss windows.

A separate `tracemalloc` check started after constructing the path inputs. Peak traced bytes over 1,000 operations changed from 35,058 to 9,088 for 12 repeated paths, 141,262 to 167,043 for distinct closes, and 165,037 to 199,026 for mixed cleanup. Median peak of three fresh JSON reloads after garbage collection changed from 48,798 to 173,062 bytes. These are incremental Python allocations, independent of RSS and native engine memory.

### Reproduction

From a disposable export of `HearthAV`, use a private temporary home and temporary directory. For paired timing, copy the two new test files unchanged into an export of `e943fb0` and alternate that export with `ca7e144`. Run each timing command in a fresh process. The measurement command prints a single JSON object. Development benchmarks and private telemetry are unnecessary.

```sh
python3 -IB test_behavior_contract.py
python3 -IB test_adaptive_restart.py
python3 -IB test_behavior_contract.py --measure
```

The combined integration export `43aec10` plus the red-branch changes through `ca7e144` retained the additional watch descriptor return. The following 128 checks passed on Python 3.10.12.

```sh
python3 -B -m unittest test_adaptive test_adaptive_immunity test_adaptive_restart \
  test_behavior_contract test_behavior_immunity test_fast_processes test_inspection.Live \
  tests.Case.test_burst test_monitor_audit \
  test_intake.HeldFiles.test_telemetry_gaps_pause_both_models_and_age test_scanner_contract
```

The tests exercise deterministic controls, synthetic procfs and temporary files. They leave live desktop activity, unusual procfs configurations, storage latency and cross-distribution performance unmeasured.

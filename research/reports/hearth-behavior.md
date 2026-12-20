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

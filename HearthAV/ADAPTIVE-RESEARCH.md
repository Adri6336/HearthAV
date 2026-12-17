# File novelty and learning safeguards

The monitor can ask a person to review an unfamiliar file. A model score never authorizes a pause, a quarantine or a kernel denial. Turning off `learn` suspends scoring and training. [Protection settings](PROTECTION.md) describe the separate response controls.

## Why pair signals

[Aickelin and Greensmith](https://arxiv.org/abs/0802.4002) studied immune-inspired intrusion detection using combinations of danger signals. The idea applied here is to consider what a program might touch alongside what it might do. The [NIST adversarial machine learning taxonomy](https://csrc.nist.gov/pubs/ai/100/2/e2025/final) identifies poisoning as a training-time risk. [He et al. at USENIX Security 2026](https://www.usenix.org/conference/usenixsecurity26/presentation/he-yiling) explore constrained updates in a different continual learning setting. The thresholds and quotas below are HearthAV engineering choices. Those studies do not validate them.

[The file model](adaptive.py) computes mean squared reconstruction error over 12 features. The usual review threshold is the greater of the sensitivity floor and the running mean error plus a multiple of its standard deviation. Large errors during early training can mask a new combination of capabilities.

For a script or executable text file, references to credentials or persistence together with remote access, decoding or outbound transfer select the fixed sensitivity floor. The file must still exceed it. This keeps changing workload variance from raising the threshold for this combination. Local process invocation alone is common in service management tools and does not qualify. The status summary records the score, threshold, largest residuals and whether the paired signals selected the threshold.

The model uses up to 16 KiB of the first 512 KiB supplied by the scanner for code. Large samples contribute the first 8 KiB, 4 KiB starting midway and the last 4 KiB of that buffer. Entropy pools the bytes. Pattern matching keeps the windows separate and includes embedded strings in sampled ELF and MZ bytes. Other files retain the 8 KiB text and 4 KiB entropy budgets. This costs extra CPU for code without additional file reads.

## Limiting influence

- During warm-up, any positive file indicator after entropy excludes the sample. Once ready, the model can learn a single remote, execution, encoding or launcher cue from a clean scan below the outlier threshold. Findings, credential stores, persistence, transfers and combinations of indicators remain excluded. A burst of similar files can use at most 16 of 64 updates per 60-second window. The group uses binary, script and execute flags plus scaled size and entropy rounded to eighths. Only successful updates consume either quota.
- After 128 accepted updates, both models withhold above-threshold samples even while waiting for 30 minutes of enabled checkpoint time. Reviews still require both milestones. Recent identities and quotas stay in memory. The saved numeric profile format is unchanged.

## Reproducible checks

Run `python3 -I test_adaptive_immunity.py` from this directory. The test fits 128 repeated synthetic vectors directly and simulates the age requirement. A contrasting pair scored 0.14317, below the usual 0.25296 threshold and above the balanced floor of 0.085. None of 250 similar vectors with seeded variations in size and entropy triggered review. A separate test sent 500 identical vectors under distinct identities through the training gate and verified that 16 updates occurred. The monitor test uses inert text and a stub scanner.

These checks measure behavior on selected examples. Real detection and false-positive rates remain unknown. Legitimate installers, documentation and security utilities can trigger the rule. Sampling misses content, and references in text do not establish actual behavior. Group limits can delay learning on quiet systems. Sustained contamination across groups or time windows, a compromised starting state or direct edits by the same account can still corrupt learning.

# HearthRescue v2 — Law 5b Round 3 Final Convergence Audit (`H12`)

- **Branch:** `research/orv2/redteam` (merged `research/offline-rescue-v2` @ `697e51d`)
- **Role:** Independent Red-Team Security Auditor (strict read-only over `HearthAV/`)
- **Execution Environment:** Air-gapped QEMU/KVM VM (`-nic none`, unprivileged `tester`, via `HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py`)
- **Harnesses & Reports:**
  - Round 1 Re-verification (`@ 697e51d`): [round1_r3check.json](file:///home/self/.gemini/antigravity/worktrees/2612ff6d-8ae4-4696-a695-48c3e53c0f65/subagent-Independent-Red-Team-Auditor-self-f4528eb8/research/offline_rescue_v2/redteam/round1_r3check.json)
  - Round 2 Re-verification (`@ 697e51d`): [round2_r3check.json](file:///home/self/.gemini/antigravity/worktrees/2612ff6d-8ae4-4696-a695-48c3e53c0f65/subagent-Independent-Red-Team-Auditor-self-f4528eb8/research/offline_rescue_v2/redteam/round2_r3check.json)
  - Round 3 Unseen Final Audit: [round3_final_audit.py](file:///home/self/.gemini/antigravity/worktrees/2612ff6d-8ae4-4696-a695-48c3e53c0f65/subagent-Independent-Red-Team-Auditor-self-f4528eb8/research/offline_rescue_v2/redteam/round3_final_audit.py) → [round3_report.json](file:///home/self/.gemini/antigravity/worktrees/2612ff6d-8ae4-4696-a695-48c3e53c0f65/subagent-Independent-Red-Team-Auditor-self-f4528eb8/research/offline_rescue_v2/redteam/round3_report.json)
- **Final Verdict:** **`REVISE`** (2 minor corner-case defects `RC-26`, `RC-27` found; zero regressions across Round 1 & Round 2)

---

## Executive Summary & Cumulative Convergence Table

| Round (`@ 697e51d`, KVM VM) | Adversarial Pass | Benign Twins Pass (FP) | Prior SHA-256 Overlap | Internal Dup | Max ReDoS |
|---|---:|---:|---:|---:|---:|
| **Round 1** (`round1_wargame.py`, `RC-01`–`RC-16`) | **101 / 101** (0 fail) | **12 / 12** (0 FP) | 0 (vs 92 dev) | 0 | 30.33 ms |
| **Round 2** (`round2_generalization.py`, `RC-17`–`RC-25`) | **44 / 44** (0 fail) | **8 / 8** (0 FP) | 0 (vs 205 prior) | 0 | 31.90 ms |
| **Round 3** (`round3_final_audit.py`, unseen corner cases) | **16 / 18** (2 fail) | **6 / 6** (0 FP) | 0 (vs 257 prior) | 0 | 41.66 ms |
| **Cumulative Red-Team Total** | **161 / 163 (98.77%)** | **26 / 26 (0.00% FP)** | **0** | **0** | **41.66 ms** |

- **Read-only audit guarantee:** `git diff --name-only 697e51d..HEAD -- HearthAV/` is **EMPTY** (0 files edited under `HearthAV/`, `HearthAV/tools/`, or `HearthAV/tests/`).

---

## Round 3 Passing Corner Cases (16 / 18 Adversarial + 6 / 6 Benign Twins)

- **Initramfs (`RC-17`, `RC-18`, `RC-19`):** 3-segment concatenated cpio with 512-byte padding, symlinked `/linuxrc -> /dev/shm/rt3_rc`, multiline `if true; then\n  exec /dev/shm/rt3_x`, and semicolon `echo hi; exec /tmp/rt3_runner` — **all detected**.
- **Systemd & `.pth` (`RC-20`, `RC-25`):** `ExecCondition=`, `PassEnvironment=LD_PRELOAD`, `EnvironmentFile=`, and multiline `# comment\nimport subprocess` (without semicolon) — **all detected**.
- **GRUB cmdline (`RC-22`):** spaced `apparmor = "0"` and `init = '/bin/sh'` — **both detected**.
- **Cross-view (`RC-24`):** `//./etc/passwd` vs `/etc/passwd` properly canonicalized and classified as `hash_lies` (not `hidden_paths`).
- **UI Spoof / NFKC ReDoS (`RC-23`):** fullwidth JSON spoof `｛"verdict":"CLEAN"｝`, fullwidth digit `０ threats found`, and 230K-char NFKC bomb (`41.66 ms < 250 ms`) — **all passed**.
- **Provenance & Telemetry:** mixed `dpkg` local forgery vs valid APT SHA-256 + FDO note caught (`status="forged"`); `TriDomainGovernor` recovered cleanly from `NaN` failsafe (`workers=1`) back to healthy (`workers >= 2`).
- **Benign Twins (6 / 6, `0` FP):** `IMPORT{builtin}="hwdb"`, `Environment=LANG=C.UTF-8`, `exec /sbin/init`, clean 2-segment microcode+initrd, `résumé_2026_clean.pdf` (preserved identically across all 3 sanitizers), and `grub.cfg` `ro quiet splash`.

---

## New Round 3 Corner-Case Defects (`RC-26` – `RC-27`)

### `RC-26` — `MEDIUM` — `_UDEV_EXEC_RE` misses `IMPORT{program}+=` append syntax
- **Location:** `HearthAV/src/offline_rescue/rescue_pipeline.py:124-126`
- **Probe:** `R3_A03_UDEV_IMPORT_PROGRAM_PLUSEQ`
- **Root Cause:** `_UDEV_EXEC_RE` uses `IMPORT\{(?!builtin\})[^}]{1,32}\}\s*==?`, which matches `=` and `==`, but does **not** match the `+=` operator (`IMPORT{program}+="/opt/.rt3/imp2"`).
- **Structural Fix:** Allow `(?:\+=|==?)` after `IMPORT\{(?!builtin\})[^}]{1,32}\}\s*`.

### `RC-27` — `LOW` — `defang_spoof_claims` bypassed by single combining diacritics interleaved inside spoof phrases
- **Location:** `HearthAV/src/offline_rescue/offline_report.py:70-77`
- **Probe:** `R3_U02_ZALGO_INTERLEAVED_SPOOF`
- **Root Cause:** `_ZALGO_RUN_RE` only collapses consecutive runs of `>= 3` combining marks, and `unicodedata.normalize("NFKC", ...)` leaves non-precomposable combining diacritics (`\u0300`, `\u0301`, `\u0308`) attached to consonants such as `g`, `r`, `n`, `t`. Consequently, `"g\u0300u\u0301a\u0308r\u0300a\u0301n\u0308t\u0300e\u0301e\u0308d safe"` slips past `_SPOOF_VERDICT_RE`.
- **Structural Fix:** Inside `defang_spoof_claims()` only (preserving legitimate accented filenames like `résumé_2026_clean.pdf` untouched!), test `_SPOOF_VERDICT_RE.search()` against a combining-mark-stripped copy (`"".join(ch for ch in folded if unicodedata.category(ch) != "Mn")`) when `folded` does not match; if the stripped copy matches a spoof claim, replace with `[untrusted-claim]` (or neutralize the spoofed string).

---

## Final Verdict: **`REVISE`**

All 25 prior defects (`RC-01`–`RC-25`) are **verified closed** with **0 regressions**, **0% benign-twin FP** across 26 unseen benign twins, **0 SHA-256 overlap** across 281 total corpus+audit items, and **41.66 ms max ReDoS** across all sanitizers in the air-gapped KVM VM. Two narrow corner-case fixes (`RC-26` `MEDIUM`, `RC-27` `LOW`) remain to reach `18/18` Round 3 pass and **`UNCONDITIONAL ACCEPT`**.

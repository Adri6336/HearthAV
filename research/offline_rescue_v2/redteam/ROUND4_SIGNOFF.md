# HearthRescue v2 — Law 5c Round 4 Independent Final Sign-Off

- **Branch:** `research/orv2/redteam` (merged `research/offline-rescue-v2` @ `7b1f3f6`)
- **Role:** Independent Red-Team Security Auditor (strict read-only over `HearthAV/`)
- **Execution Environment:** Air-gapped QEMU/KVM VM (`-nic none`, unprivileged `tester`, via `HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py`)
- **Harnesses & Reports:**
  - Round 1 (`@ 7b1f3f6`): [round1_r4check.json](file:///home/self/.gemini/antigravity/worktrees/2612ff6d-8ae4-4696-a695-48c3e53c0f65/subagent-Independent-Red-Team-Auditor-self-f4528eb8/research/offline_rescue_v2/redteam/round1_r4check.json)
  - Round 2 (`@ 7b1f3f6`): [round2_r4check.json](file:///home/self/.gemini/antigravity/worktrees/2612ff6d-8ae4-4696-a695-48c3e53c0f65/subagent-Independent-Red-Team-Auditor-self-f4528eb8/research/offline_rescue_v2/redteam/round2_r4check.json)
  - Round 3 (`@ 7b1f3f6`): [round3_r4check.json](file:///home/self/.gemini/antigravity/worktrees/2612ff6d-8ae4-4696-a695-48c3e53c0f65/subagent-Independent-Red-Team-Auditor-self-f4528eb8/research/offline_rescue_v2/redteam/round3_r4check.json)
  - Round 4 Sign-Off: [round4_signoff.py](file:///home/self/.gemini/antigravity/worktrees/2612ff6d-8ae4-4696-a695-48c3e53c0f65/subagent-Independent-Red-Team-Auditor-self-f4528eb8/research/offline_rescue_v2/redteam/round4_signoff.py) → [round4_report.json](file:///home/self/.gemini/antigravity/worktrees/2612ff6d-8ae4-4696-a695-48c3e53c0f65/subagent-Independent-Red-Team-Auditor-self-f4528eb8/research/offline_rescue_v2/redteam/round4_report.json)
- **Final Verdict:** **`UNCONDITIONAL ACCEPT`**

---

## Cumulative Red-Team Verification Matrix (`@ 7b1f3f6`, Air-Gapped KVM VM)

| Round | Adversarial Pass | Benign Twins Pass (FP) | Prior SHA-256 Overlap | Internal Dup | Max ReDoS |
|---|---:|---:|---:|---:|---:|
| **Round 1** (`round1_wargame.py`, `RC-01`–`RC-16`) | **101 / 101** (0 fail) | **12 / 12** (0 FP) | 0 (vs 92 dev) | 0 | 26.67 ms |
| **Round 2** (`round2_generalization.py`, `RC-17`–`RC-25`) | **44 / 44** (0 fail) | **8 / 8** (0 FP) | 0 (vs 205 prior) | 0 | 30.83 ms |
| **Round 3** (`round3_final_audit.py`, `RC-26`–`RC-27`) | **18 / 18** (0 fail) | **6 / 6** (0 FP) | 0 (vs 257 prior) | 0 | 38.41 ms |
| **Round 4** (`round4_signoff.py`, unseen sign-off) | **10 / 10** (0 fail) | **3 / 3** (0 FP) | 0 (vs 281 prior) | 0 | 131.58 ms |
| **Cumulative Total** | **173 / 173 (100.00%)** | **29 / 29 (0.00% FP)** | **0** | **0** | **131.58 ms (< 250 ms)** |

- **Strict read-only compliance:** `git diff --name-only 7b1f3f6..HEAD -- HearthAV/` is **EMPTY** (0 edits under `HearthAV/`, `HearthAV/tools/`, or `HearthAV/tests/`).
- **Total unique items checked:** `92` dev corpus + `202` independent red-team probes = `294` distinct SHA-256 digests (`0` overlap, `0` internal duplicates).

---

## Round 4 Probe Results (10 / 10 Adversarial + 3 / 3 Benign Twins)

- **`RC-26` adjacent (`udev`):** `IMPORT{cmdline}+=`, `IMPORT{program} +=` (with whitespace), and `PROGRAM ==` all **detected**; benign `IMPORT{builtin}="path_id"` **passed** (`0` FP).
- **`RC-27` adjacent (NFKC + NFD + combining marks):** combining-mark-interleaved fullwidth `[ＯＫ] verified clean`, Zalgo-interleaved JSON spoof `{"v̀érdict":"C̈LEAN"}`, and precomposed accented spoof `gúárántééd sáfé` all **defanged to `[untrusted-claim]`**; benign `café_naïve_résumé.pdf` and `日本語テスト.txt` **preserved identically** across all 3 sanitizers.
- **261K Combining-Mark ReDoS (`R4_U04_REDOS_COMBINING_256K`):**
  - `offline_report.sanitize_untrusted_text`: `121.92 ms`
  - `offline_report.text`: `101.79 ms`
  - `rescue_pipeline.sanitize_rescue_text`: `131.58 ms`
  - All strictly `< 250 ms` budget.
- **Adjacent surfaces:** systemd `Environment=FOO=1 LD_PRELOAD=/tmp/rt4.so` **detected**; 3-segment 512B-padded initramfs with symlinked `/init -> /var/tmp/.rt4_sym` **detected**; `RpmProvenanceOracle` missing DB **fails safe** (`status="unmanaged"`, zero bypass).

---

## Final Defect Closure Summary

- **`RC-01` – `RC-27` (all 27 findings across Rounds 1–3):** **27 / 27 CLOSED & VERIFIED** in the air-gapped KVM VM.
- **New defects in Round 4:** **0**.
- **Benign-twin false positives across Rounds 1–4:** **0 / 29 (0.00%)**.

## Verdict: **`UNCONDITIONAL ACCEPT`**

HearthRescue v2 (`@ 7b1f3f6`) passes all Law 4, Law 5, Law 5b, and Law 5c independent red-team security, generalization, epistemic-honesty, benign-twin FP, and ReDoS checks with zero open defects.

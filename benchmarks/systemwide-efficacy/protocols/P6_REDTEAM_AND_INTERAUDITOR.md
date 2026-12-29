# Protocol P6 — Independent Read-Only Red-Team & Inter-Auditor Reliability (`D2`, `D12`)

**Metrics Covered:** `AM-12`, `AM-67`, `AM-68`, `AM-69`, `AM-71`  
**Grading Template:** [`../templates/p6_dual_auditor_grading.template.csv`](../templates/p6_dual_auditor_grading.template.csv)

## 1. Independence & Disjointness Laws

1. **Strict Read-Only Red-Team Separation:** Red-Team auditors must **never** modify `HearthAV/` code, thresholds, or policies (`git diff -- HearthAV/` empty).
2. **Mandatory Disjointness Gate (`AM-67`, veto `exact == 0`):** Every new Red-Team probe corpus must pass:
   ```sh
   python3 -IB HearthAV/tools/hearthaudit.py meta-audit \
     --dev-corpus /path/to/dev_corpus.json \
     --rt-corpus /path/to/redteam_wave_corpus.json \
     --mode h4b_structural --jaccard-threshold 0.80 --json
   ```
   Exact SHA-256 overlap = `0` and structural MinHash Jaccard `< 0.80` (with minimal-pair security-token guard preventing benign-twin false positives).

## 2. Statistical Stopping & Anti-Goodhart Protocol

1. **`AM-12` (`AMVR`, veto `>= 0.85`, target `>= 0.95`, `N >= 100`):** Execute adaptive probes spanning distinct tactic families (LOLBins, click-fix obfuscation, `io_uring`, memfd, credential-access, confused-deputy AI agent prompts, LangSec polyglots).
2. **`AM-68` (`P_unseen_GT`):** Classify discovered findings into distinct bug classes; report exact Good–Turing unseen probability ($f_1 / N$) and Chao1 lower bound (Böhme & Falk, ESEC/FSE 2020). Never interpret "0 findings in the last wave" as mathematical proof of zero remaining bugs.
3. **`AM-69` (`AGDI`, floor `<= 0.10`, target `<= 0.03`):** Compute divergence between internal suite score (`N >= 100`) and disjoint Red-Team suite score (`N >= 100`).
4. **`AM-71` (`Repro_Kappa`, floor `kappa >= 0.70`, target `kappa >= 0.85`):**
   - Execute **`N >= 3` independent deterministic replays** and confirm matching `reproducibility_hash` digests.
   - Have **two blinded independent auditors** label **`N >= 50` items** using [`../templates/p6_dual_auditor_grading.template.csv`](../templates/p6_dual_auditor_grading.template.csv), compute Cohen's $\kappa$, and document every disagreement.

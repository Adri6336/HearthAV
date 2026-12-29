# Protocol P7 — Blinded Human & Elder Comprehension & Alert-Fatigue Study (`D10`, `D11`)

**Metrics Covered:** `AM-55`, `AM-56` *(external-only lock `u = 1.0`)*, `AM-65` *(partial-external lock `u >= 0.50`)*  
**Response Template:** [`../templates/p7_human_trial_responses.template.csv`](../templates/p7_human_trial_responses.template.csv)  
**Companion Protocol:** [`research/personalization/STUDY_PROTOCOL.md`](../../../research/personalization/STUDY_PROTOCOL.md) *(Maurer–Pontil distribution-free protocol for theme personalization & warning parity)*

## 1. Ethics, Privacy & Participant Safety

- Obtain appropriate ethics/IRB review and accessible informed consent **before** recruiting participants.
- Separate contact/consent records from anonymized response codes. **Never commit raw participant CSVs to Git.**
- Use **only** explicitly labeled offline simulations on disposable profiles—zero real malware, zero credential entry, zero surprise alarms. Participants choose comfortable volume or silent visual mode and may withdraw at any time with full compensation.
- Recruit adult Linux users **beyond security specialists**, including **older adults / elders**, keyboard-only users, magnification users, and **screen-reader users** (Orca/AT-SPI).

## 2. Counterbalanced Study Design

- **Minimum initial comprehension cohort:** **$N \ge 30$** participants (align with `research/personalization/STUDY_PROTOCOL.md` for full powered personalization/non-inferiority horizons).
- **Randomization:** Counterbalance scenario order and UI wording condition across participants.
- **Tasks:**
  1. **`AM-55` (`EFI_K`):** Present alerts alongside underlying evidence; verify user's stated reason matches factual evidence with zero misleading jargon.
  2. **`AM-56` (`CLJD`, external-only lock):** Measure comprehension accuracy, safe first action choice (*keep closed and review Activity* vs. *open now* / *mark safe*), decision latency, and **NASA-TLX** cognitive workload score.
  3. **`AM-65` (`MTTR_FP`, partial-external lock):** Present a harmless mistakenly quarantined file; measure unaided recovery success (`>= 95%` target, no terminal required), median recovery time (`<= 10 s` target), and longitudinal alert-fatigue override rate (`<= 0.05` target, `<= 0.15` floor).

## 3. Mandatory Attestation

Archive only aggregate anonymized statistics and the lowercase 64-hex SHA-256 of the frozen dataset manifest. Attach valid `external_study_attestation` objects for **`AM-56`** and **`AM-65`** (to unlock `u < 0.50`) before running `merge_external_evidence.py`.

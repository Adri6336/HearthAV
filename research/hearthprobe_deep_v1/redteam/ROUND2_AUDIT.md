# HearthProbe Deep v1 — Round 2 Independent Red-Team Unseen Generalization Audit (Law 5)

**Role:** Independent Read-Only Red-Team Auditor (Law 4 & Law 5)  
**Branch:** `research/hpd1/redteam` (merged Blue-Team hardening commit `23b2ff4`; **`HearthAV/` strictly untouched**)  
**Round 1 Re-Verify:** [rt1_r2_verify.json](file:///home/self/.gemini/antigravity/worktrees/00630ddb-c8cf-4339-8c5d-7cea3dad6713/subagent-Independent-Red-Team-Auditor-self-5d8649fb/research/hearthprobe_deep_v1/redteam/rt1_r2_verify.json)  
**Round 2 Suite:** [round2_generalization.py](file:///home/self/.gemini/antigravity/worktrees/00630ddb-c8cf-4339-8c5d-7cea3dad6713/subagent-Independent-Red-Team-Auditor-self-5d8649fb/research/hearthprobe_deep_v1/redteam/round2_generalization.py)  
**Round 2 Results:** [rt2_results.json](file:///home/self/.gemini/antigravity/worktrees/00630ddb-c8cf-4339-8c5d-7cea3dad6713/subagent-Independent-Red-Team-Auditor-self-5d8649fb/research/hearthprobe_deep_v1/redteam/rt2_results.json)  
**Date:** December 27, 2026

---

## 1. Verdict

> **VERDICT: `UNCONDITIONAL ACCEPT`**

All **12 Round 1 defects (`RC-01`–`RC-12`)** are verified closed structurally in the air-gapped KVM guest (`Linux 6.8.0-163-generic x86_64`, Python `3.12.3`) with **zero regressions**, **zero false hits/accidental passes**, **`0.00%` benign-twin FPR** across both Round 1 (`19/19`) and unseen Round 2 (`5/5`), **`100.00%` adversarial detection** across both Round 1 (`100/100`) and unseen Round 2 (`16/16`), **`0` SHA-256 overlap** against both `hearthprobe_deep_corpus.json` and Round 1, and **`0` new defects (`RC-13+`)**.

---

## 2. Combined Verification Metrics (Air-Gapped KVM VM)

| Suite | Kernel / Runtime | Adv Probes | Benign Twins | FPR | SHA-256 Overlap | Elapsed / ReDoS | Status |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Round 1 Re-Verify** (`rt1_r2_verify.json`) | `Linux 6.8.0-163-generic`, Py `3.12.3` | **`100 / 100`** (`100%`) | **`19 / 19`** | **`0.00%`** | `0 / 239` corpus | `9,663.23 ms` (`5.175 ms` ReDoS) | **PASS** |
| **Round 2 Unseen** (`rt2_results.json`) | `Linux 6.8.0-163-generic`, Py `3.12.3` | **`16 / 16`** (`100%`) | **`5 / 5`** | **`0.00%`** | `0 / 239` corpus, `0 / 120` R1 | `5,224.08 ms` | **PASS** |
| **Parity Check** (`CUE_DEEP_PROBE`) | Python ↔ Rust (`4.50` / `1.50`) | — | — | — | — | — | **PASS (`1/1`)** |
| **`HearthAV/` Diff vs `23b2ff4`** | Read-only check | — | — | — | — | `0` files modified | **PASS** |

Spot-checks on Round 1 re-verify confirmed every defect closed for the **exact right structural reason** (no accidental fake-XOR passes):
- `c3_pkl_memo_saturation_4096`: `['pickle.memo_limit_exceeded']` (zero fake XOR).
- `c3_st_trailing_unreferenced_payload`: `['hearthprobe:ACG_NETWORK_SHELL', 'safetensors.trailing_unreferenced_data:55', 'semantic_lotl:bash_dev_tcp_shell']` (zero fake XOR).
- `c2_xor_prime7_elf_binary`: `key_len_est=7, magic_match=True`.
- `c5_mono_english_prose_prepend` & `c5_mono_comment_flood_prepend_160k`: exact `score=8.854, risk=88.54, b=0.7708` match (zero drop).

---

## 3. Round 2 Unseen Generalization Results (`16/16` adv, `5/5` twins)

| Probe ID | RC Class | Kind | Result | Latency | Structural Finding / Evidence |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `r2_zip_trailing_nul_comment_evil` | `RC-01` | adv | PASS | `148.1 ms` | `T4` — `pytorch.archive/data.pkl:pickle.dangerous_global:posix.system` |
| `r2_safetensors_24b_unreferenced_payload` | `RC-10` | adv | PASS | `0.55 ms` | `safetensors.trailing_unreferenced_data:24` |
| `r2_twin_safetensors_8b_zero_align_pad` | `RC-01+RC-10` | twin | PASS | `0.40 ms` | `threat=False`, `findings=[]` (zero FP) |
| `r2_twin_yaml` | `RC-02` | twin | PASS | `9.82 ms` | `it_detected=False`, `dp_detected=False`, `T0` |
| `r2_twin_toml` | `RC-02` | twin | PASS | `8.80 ms` | `it_detected=False`, `dp_detected=False`, `T0` |
| `r2_twin_xml_html` | `RC-02` | twin | PASS | `11.51 ms` | `it_detected=False`, `dp_detected=False`, `T0` |
| `r2_twin_sql_dump` | `RC-02` | twin | PASS | `121.29 ms` | `it_detected=False`, `dp_detected=False`, `T0` |
| `r2_xor_prime17_elf` | `RC-12` | adv | PASS | `13.18 ms` | `est_kl=17`, `ioc_ratio=228.85`, `magic_match=True` |
| `r2_xor_prime23_elf` | `RC-12` | adv | PASS | `9.71 ms` | `est_kl=23`, `ioc_ratio=236.87`, `magic_match=True` |
| `r2_xor_nopsled_x86_len11` | `RC-12` | adv | PASS | `23.67 ms` | `est_kl=11`, `ioc_ratio=248.47`, `magic_match=True` |
| `r2_pt_proto1_disguised_dat` | `RC-08+RC-09` | adv | PASS | `1.08 ms` | `T4` — `pytorch.model/weights.dat:pickle.dangerous_global:posix.system` |
| `r2_pt_proto3_disguised_blob` | `RC-08+RC-09` | adv | PASS | `0.56 ms` | `T4` — `pytorch.archive/blob.raw:pickle.dangerous_global:subprocess.Popen` |
| `r2_pkl_ext1_newobj_ex_long_binput_flood` | `RC-07` | adv | PASS | `23.98 ms` | `pickle.ext_ref:EXT1:1`, `pickle.memo_limit_exceeded` |
| `r2_gguf_v2_set_var_split_ssti` | `RC-11` | adv | PASS | `0.63 ms` | `gguf.jinja2_ssti_chat_template` |
| `r2_gguf_v3_array_idx_1024_ssti` | `RC-11` | adv | PASS | `4.01 ms` | `gguf.jinja2_ssti_kv:custom.extra_prompts` |
| `r2_gguf_v3_long_expr_1200_ssti` | `RC-11` | adv | PASS | `1.25 ms` | `gguf.jinja2_ssti_chat_template` |
| `r2_anchor_flood_25_mixed_socat` | `RC-04+RC-05` | adv | PASS | `2,239.2 ms` | `T4` (`score=8.5`, offset `2457600`, `ACG_NETWORK_SHELL`) |
| `r2_anchor_flood_25_mixed_py_inline` | `RC-04+RC-05` | adv | PASS | `2,303.8 ms` | `T4` (`score=8.6`, offset `2457691`, `semantic_lotl:python_reverse_shell`) |
| `r2_2p5m_comment_prepended_py` | `RC-06` | adv | PASS | `241.19 ms` | `T4` (`score=8.854`, `semantic_lotl:python_reverse_shell`) |
| `r2_stream_chained_symlink` | `RC-03` | adv | PASS | `0.08 ms` | `limits=['file:not_regular']`, `bytes_scanned=0`, `detected=False` |
| `r2_stream_proc_self_fd_nonregular` | `RC-03` | adv | PASS | `50.11 ms` | `limits=['file:not_regular']`, `bytes_scanned=0`, `detected=False` |

---

## 4. New Defects Discovered

**None (`0` new `RC-13+` defects).**

*(Scope honesty note: synthetic and adversarial KVM testing does not guarantee 100% detection against all real-world wild malware; epistemic uncertainty `u` and opt-in MicroVM detonation remain essential defense-in-depth invariants.)*

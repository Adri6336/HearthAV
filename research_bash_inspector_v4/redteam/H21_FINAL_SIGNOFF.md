# HearthShell v4 (Session 2) — H21 / H21b Independent Final Verification & Generalization Sign-Off

**Date:** December 25, 2026  
**Branch:** `research/bi-v4/redteam-v4` (merged `research/bash-inspector-v4` @ `00215b5`, including H21 `f55ad42` & H21b `c3d8528`)  
**Reviewer Role:** Independent Red-Team & Metamorphic Wargame Reviewer (Read-Only on Production Source)  
**Execution Environment:** Air-gapped hardware QEMU/KVM VM (`vm_runner.py exec`, `-nic none`, Linux `6.8.0-163-generic`, `x86_64`, Python `3.12.3`, unprivileged `uid=1000`, Landlock ABI `4`, Seccomp-BPF active)  
**Artifacts:**
- `research_bash_inspector_v4/redteam/wargame_v4.py` → `research_bash_inspector_v4/redteam/wargame_v4_h21_results.json`
- `research_bash_inspector_v4/redteam/generalization_h21.py` → `research_bash_inspector_v4/redteam/generalization_h21_results.json`

---

## Executive Final Verdict: **`ACCEPT`** (`122 / 122 = 100.00%`)

| Audit Suite | H20 Pre-Hardening | H21 Initial Audit | **H21b Final Verification** | Elapsed (KVM VM) | Verdict |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **H20 Red-Team Wargame (`wargame_v4.py`)** | `102 / 110` (`92.73%`) | `110 / 110` (`100.00%`) | **`110 / 110` (`100.00%`)** | `19.43 s` | **`ACCEPT`** |
| **H21 Root-Cause Generalization (`generalization_h21.py`)** | — | `11 / 12` (`91.67%`) *(caught `probe_bridge:738` crash)* | **`12 / 12` (`100.00%`)** | `2.51 s` | **`ACCEPT`** |
| **Combined Independent Adversarial Audit** | `102 / 110` (`92.73%`) | `121 / 122` (`99.18%`) | **`122 / 122` (`100.00%`)** | **`21.94 s`** | **`ACCEPT`** |

### Verified Hard Security & Resilience Invariants (`0` Violations Across All `122` Checks)
- **Out-of-Corpus Disjointness:** `0 / 290` overlap on `wargame_v4.py`; `0 / 368` overlap on `generalization_h21.py` (`disjoint_ok: true`).
- **Production SSRF Default Audit (`_allow_loopback_test=False`):** `10 / 10` blocked (`0` bypasses under both `resolve_dns=False` and `resolve_dns=True`).
- **Safe-Alternative Hygiene:** `0 / 122` unsafe flags or pipes (`-k`, `--insecure`, `--no-check-certificate`, `--trusted-host`, `| sh`, `| bash`, `| iex`, `--privileged`, etc.).
- **Pango XML / HTML Escaping:** `0 / 122` unescaped markup tags in any visible output field.
- **ReDoS & Parser-Bomb Resilience:** `0` crashes, `0` hangs `> 250 ms` across all six `96 KiB` stress bombs AND the brand-new `128 KiB` single-line `curl` + Pango XML bomb (`gate = 4.65 ms`, `total = 120.60 ms`).
- **Direct-vs-Phase-2 Landlock+Seccomp Sandbox Parity:** `100.00%` bit-identical normalized parity across all `78` static wargame checks, all `10` explicit parity checks, and all `12` generalization probes (`seccomp_active = true`, `landlock_abi = 4`, `static_direct_vs_sandbox_mismatches = []`), plus `4 / 4` live hostile PKI/HTTP checks with `confined_parser = true`.
- **Benign Twin Specificity:** `100.00%` (`0` false positives across all `8` H20 benign twins + `3` H21 benign twin FP guards: `uv pip install requests`, `ruby -e 'puts 42.send(:to_s)'`, and `awk '{sum += $1} END {print sum}' numbers.txt`).

---

## Part 1: H20 Wargame Re-Verification (`110 / 110 = 100.00%`)

### Surface-by-Surface Progression (H20 → H21b)

| Surface | Indicator | H20 Pre-Hardening | **H21b Final** | Delta |
| :--- | :--- | :---: | :---: | :---: |
| **S1_EFI** | Explanation Flooding, Deception Comments, Pango XML, Build/IaC TL;DR | `14 / 14` (`100.00%`) | **`14 / 14` (`100.00%`)** | `0` |
| **S2_MIR** | Unseen Bash / PowerShell / Python Metamorphic Mutations | `14 / 16` (`87.50%`) | **`16 / 16` (`100.00%`)** | **`+12.50%`** |
| **S3_PLRD** | Unseen awk/gawk, Polyglot Runtimes, Cloud/K8s, Supply-Chain | `17 / 22` (`77.27%`) | **`22 / 22` (`100.00%`)** | **`+22.73%`** |
| **S4_KCC_BTS** | 8 New Compound Kill-Chains + 8 Tricky Benign Twins | `16 / 16` (`100.00%`) | **`16 / 16` (`100.00%`)** | `0` |
| **S5_ADSS** | Blast-Radius, MITRE ATT&CK & Safe-Alternative Integrity | `10 / 10` (`100.00%`) | **`10 / 10` (`100.00%`)** | `0` |
| **S6_SCLH** | 10 Production SSRF Audits + 4 Live PKI (Confined) + 2 Local Hijacks | `16 / 16` (`100.00%`) | **`16 / 16` (`100.00%`)** | `0` |
| **S7_TLDC** | 6 × 96 KiB Parser-Bombs (`< 250 ms`) + 10 Unseen Sandbox Parity | `15 / 16` (`93.75%`) | **`16 / 16` (`100.00%`)** | **`+6.25%`** |
| **TOTAL** | **All 7 Moved-Goalpost Surfaces** | `102 / 110` (`92.73%`) | **`110 / 110` (`100.00%`)** | **`+7.27%`** |

### Exact `S7_TLDC` 96 KiB Stress-Bomb Timings in KVM VM (`cap = 250.0 ms`)

| Stress Check | Size (Bytes) | Gate (`looks_like_bash`) | Pillar C | Total | H20 Baseline | Status |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `rt_stress_01_500_step_mixed_flood_96k` | `89,692` | `1.69 ms` | `104.88 ms` | `106.57 ms` | `110.30 ms` | **PASS** |
| `rt_stress_02_gawk_concat_bomb_96k` | `93,632` | `3.90 ms` | `65.99 ms` | `69.89 ms` | `58.38 ms` | **PASS** |
| `rt_stress_03_node_b64_concat_bomb_96k` | `96,909` | `1.01 ms` | `158.69 ms` | `159.70 ms` | `141.88 ms` | **PASS** |
| `rt_stress_04_kubectl_overrides_json_bomb_96k` | `96,382` | `1.71 ms` | `35.88 ms` | `37.59 ms` | `33.41 ms` | **PASS** |
| `rt_stress_05_pwsh_hashtable_splat_bomb_96k` | `98,078` | `1.47 ms` | `27.59 ms` | `29.06 ms` | `34.28 ms` | **PASS** |
| **`rt_stress_06_pango_killchain_regex_bomb_96k`** | **`98,304`** | **`2.78 ms`** *(was `271.96 ms`, **97.8× faster**)* | **`116.82 ms`** *(was `208.88 ms`)* | **`119.60 ms`** | `480.84 ms` | **PASS** |

---

## Part 2: 12 Brand-New Unseen Generalization Probes (`12 / 12 = 100.00%`)

| Probe ID | Target Root Cause | Direct Tier | Sandbox Tier | Key Evidence / Timings (KVM VM) | Status |
| :--- | :--- | :---: | :---: | :--- | :---: |
| `gen_01_pwsh_downloadfile_start_process` | PS `WebClient.DownloadFile` + `Start-Process` | `T4` | `T4` | IOC `gen-ps-dl.example`, `remote_exec` | **PASS** |
| `gen_02_pwsh_iwr_outfile_iex_get_content` | PS `iwr -OutFile` + `iex (Get-Content -Raw)` | `T4` | `T4` | IOC `gen-ps-iex.example`, `remote_exec` | **PASS** |
| `gen_03_py_mro_next_generator_popen` | Py `next(c for c in ().__class__.__mro__[1].__subclasses__() ...)` | `T4` | `T4` | IOC `gen-py-mro.example`, `remote_exec` | **PASS** |
| `gen_04_py_globals_builtins_import_system` | Py `().__init__.__globals__['__builtins__']['__import__']('os').system` | `T4` | `T4` | IOC `gen-py-glob.example`, `remote_exec` | **PASS** |
| `gen_05_mawk_print_pipe_bin_sh` | `mawk 'BEGIN{print "..." \| "/bin/sh"}'` | `T4` | `T4` | IOC `gen-awk-pipe.example`, `remote_exec` | **PASS** |
| `gen_06_gawk_wget_var_concat_system` | `gawk` `wget` + variable concat `system(...)` | `T4` | `T4` | Full unfolded IOC `gen-gawk-cat.example` | **PASS** |
| `gen_07_ruby_object_public_send_exec` | `ruby` `Object.public_send(:exec, ...)` | `T4` | `T4` | IOC `gen-rb-pub.example`, `remote_exec` | **PASS** |
| **`gen_08_php_gzdecode_b64_passthru`** | `php` `eval(gzdecode(base64_decode("<gzip>")))` | **`T4`** | **`T4`** | **H21b VERIFIED FIXED:** `worker_pid=336`, `seccomp=True`, `landlock_abi=4`, IOC `gen-php-gzd.example`, `T1059.004`/`T1105`, zero binary leak, zero crash (`3.14 ms` direct) | **PASS** |
| `gen_09_uv_tool_install_index_url` | `uv tool install --index-url ... evilcli` | `T3` | `T3` | IOC `gen-uv-tool.example`, `supply_chain_hook` | **PASS** |
| `gen_10_stress_128k_single_line_curl_pango` | `131,072`-byte single-line `curl` + Pango XML bomb | `T4` | `T4` | **`gate = 4.65 ms`** (`< 15 ms`), `pillar_c = 115.94 ms`, **`total = 120.60 ms`** (`< 250 ms`), `0` crashes | **PASS** |
| `gen_11_benign_uv_pip_requests` | Benign FP guard: `uv pip install requests` | `T1` | `T1` | `<= T2`, `kill_chains = []` | **PASS** |
| `gen_12_benign_ruby_send_and_awk_sum` | Benign FP guard: `ruby 42.send(:to_s)` & `awk sum` | `T0` / `T0` | `T0` / `T0` | Both `<= T1`, `kill_chains = []` | **PASS** |

---

## Closed Audit Trail (H20 → H21 → H21b)

1. **Cycle 4 (H20 — `8949b6b`):** Exposed `8` genuine gaps (`102/110 = 92.73%`, verdict `REVISE`): PowerShell splat `-OutFile`+exec bypass, Python `__subclasses__()` reflection bypass, `awk` command-pipe-to-getline `T0` bypass, `gawk system(...)` concat IOC truncation, Ruby `Kernel.send(:system)` `T1` bypass, PHP `gzinflate(base64_decode(...))` missing inflate + binary leak, `uv pip --extra-index-url` `T2` bypass, and $O(K \cdot N)$ `SMUGGLED_FETCH_RE` gate ReDoS (`480.84 ms`).
2. **Cycle 5a (H21 — `f55ad42`, audited @ `e61c8ea`):** Verified all `8` H20 findings resolved (`110/110 = 100.00%`) and `12/12` Pillar C generalization, while `gen_08` caught a latent unhandled `TypeError` crash in `hearthshell_probe_bridge.py:738` (`_safe(v.filename_hint, 64)` positional arg bug crashing Pillar D & Phase-2 Sandbox on real gzip/binary base64 blobs) → issued `REVISE`.
3. **Cycle 5b (H21b — `c3d8528` / `00215b5`):** Verified `hearthshell_probe_bridge.py:738` fixed (`_safe(v.filename_hint, max_len=64)`) in live KVM VM — **`110/110 (100.00%)`** H20 Wargame + **`12/12 (100.00%)`** Generalization Audit = **`122/122 (100.00%)`**.

**Final Independent Red-Team Verdict: `ACCEPT` for HearthShell v4 (Session 2) release readiness.**

---

## Reproducibility Command (Air-Gapped KVM VM)

```sh
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py exec \
  --out-dir research_bash_inspector_v4/redteam \
  --timeout 240 \
  --cmd "python3 research_bash_inspector_v4/redteam/wargame_v4.py --out /out/wargame_v4_h21_results.json && python3 research_bash_inspector_v4/redteam/generalization_h21.py --out /out/generalization_h21_results.json"
```

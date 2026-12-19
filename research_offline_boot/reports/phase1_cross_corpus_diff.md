# HearthAV Phase 1 — Head-to-Head Cross-Corpus Differential Audit

- **Generated (UTC):** `2026-12-19T04:24:35Z`
- **R1 Engine Under Test:** Rust `#![forbid(unsafe_code)]` `hearth-probe` (`probe_cli` release build)
- **R2 Engine Under Test:** Python + C11 `hearthprobe.py` (`libhearthprobe.so`)
- **Temp Workspace Cleaned:** `True`

## 1. Executive Summary — Head-to-Head Cross-Corpus Matrix

| Experiment / Corpus | Engine & Mode | Pos TPR (Artifact) | Pos TPR (Fixture Strict) | Neg FPR (Artifact) | Torture / Fuzz Safety | Latency p50 / p95 / max (ms) |
|---|---|---:|---:|---:|---:|---:|
| **Exp A — R2 Dev-B** (seed 42, 27 fx / 66 art) | R1 Rust `hearth-probe` (hinted) | **46/47 (97.87%)** | 21/22 (95.45%) | 0/8 (0.00%) | 10/10 safe (0 gap flags) | 0.267 / 4.869 / 7.230 |
| **Exp A — R2 Dev-B** (seed 42, 27 fx / 66 art) | R1 Rust `hearth-probe` (content-only `""`) | **46/47 (97.87%)** | 21/22 (95.45%) | 0/8 (0.00%) | 10/10 safe (0 gap flags) | 0.141 / 4.857 / 7.125 |
| **Exp A — R2 Dev-B** (reference) | R2 `hearthprobe.py` (w/ `--rootfs`) | 47/47 (100.00%) | 22/22 (100.00%) | 0/8 (0.00%) | 10/10 fail-closed | 1.290 / 38.995 / 51.960 |
| **Exp A — R2 Blind-B** (seed 8882026, 27 fx / 66 art) | R1 Rust `hearth-probe` (hinted) | **46/47 (97.87%)** | 21/22 (95.45%) | 0/8 (0.00%) | 10/10 safe (0 gap flags) | 0.274 / 4.916 / 7.271 |
| **Exp A — R2 Blind-B** (seed 8882026, 27 fx / 66 art) | R1 Rust `hearth-probe` (content-only `""`) | **46/47 (97.87%)** | 21/22 (95.45%) | 0/8 (0.00%) | 10/10 safe (0 gap flags) | 0.142 / 4.867 / 7.294 |
| **Exp A — R2 Blind-B** (reference) | R2 `hearthprobe.py` (w/ `--rootfs`) | 47/47 (100.00%) | 22/22 (100.00%) | 0/8 (0.00%) | 10/10 fail-closed | 1.245 / 35.153 / 55.770 |
| **Exp B — R1 Wave 1–4** (129 mal / 40 ben / 24 fuzz) | R2 `hearthprobe.py` | **69/129 (53.49%)** | — | **3/40 (7.50%)** | 0 crashes (11/24 non-clean) | 1.150 / 17.624 / 584.500 |
| **Exp B — R1 Wave 1–4** (reference) | R1 Rust `hearth-probe` (hinted) | 129/129 (100.00%) | — | 0/40 (0.00%) | 0 crashes / 0 timeouts | 0.119 / 4.992 / 10.662 |
| **Exp B — R1 Wave 1–4** (reference) | R1 Rust `hearth-probe` (content-only `""`) | 128/129 (99.22%) | — | 0/40 (0.00%) | 0 crashes / 0 timeouts | 0.049 / 4.900 / 10.402 |

## 2. Experiment A — R1 Rust `hearth-probe` vs R2 Deep-File Corpus (Sub-Matrix Breakdown)

| Sub-Matrix | Pos Artifacts | Dev-B Hinted TPR | Dev-B Content-Only TPR | Blind-B Hinted TPR | Blind-B Content-Only TPR | Dev-B Hinted p50 / max (ms) |
|---|---:|---:|---:|---:|---:|---:|
| `5A_obfuscation_crypto` | 13 | 13/13 (100.0%) | 13/13 (100.0%) | 13/13 (100.0%) | 13/13 (100.0%) | 1.615 / 5.564 |
| `5B_polyglots_overlays` | 9 | 9/9 (100.0%) | 9/9 (100.0%) | 9/9 (100.0%) | 9/9 (100.0%) | 0.639 / 2.700 |
| `5C_linker_provenance` | 6 | 5/6 (83.3%) | 5/6 (83.3%) | 5/6 (83.3%) | 5/6 (83.3%) | 0.055 / 2.333 |
| `5D_static_syscalls_bytecode` | 7 | 7/7 (100.0%) | 7/7 (100.0%) | 7/7 (100.0%) | 7/7 (100.0%) | 0.052 / 0.218 |
| `adversarial_bypasses` | 12 | 12/12 (100.0%) | 12/12 (100.0%) | 12/12 (100.0%) | 12/12 (100.0%) | 0.484 / 7.230 |

### 2.1 Root-Cause Breakdown of R1 Misses on R2 Corpus

| Root-Cause Category | Dev-B Hinted Misses | Dev-B Content-Only Misses | Blind-B Hinted Misses | Blind-B Content-Only Misses |
|---|---:|---:|---:|---:|
| `(i) missing_tier0_offline_dpkg_provenance` | 1 | 1 | 1 | 1 |
| `(ii) missing_ioc_multibyte_xor_binary_reentry` | 0 | 0 | 0 | 0 |
| `(iii) missing_container_polyglot_feature` | 0 | 0 | 0 | 0 |
| `(iv) missing_dynamic_linker_audit_provenance` | 0 | 0 | 0 | 0 |
| `(v) missing_syscall_or_obfuscation_pattern` | 0 | 0 | 0 | 0 |

### 2.2 Exact Item-by-Item List of R2 Artifacts Missed by R1 `hearth-probe` (Dev-B)

| Fixture | Sub-Matrix | Artifact (`rel_path`) | Hinted | Content-Only | Root-Cause Category | Forensic Reason |
|---|---|---|---|---|---|---|
| `D5-17` | `5C_linker_provenance` | `files/d5_17_dpkg_rootfs/usr/bin/sys_check` | MISS (score=0.00) | MISS (score=0.00) | `(i) missing_tier0_offline_dpkg_provenance` | D5-17 tampered_positive (TAMPERED_PKG) requires offline rootfs dpkg status/list/md5sums verification; R1 hearth-probe is pure content-only without Tier 0 dpkg provenance (and dead-branch syscalls did not reach detection threshold). |

### 2.3 Dev-B vs Blind-B Consistency Check

- **100% seed-invariant differential:** The exact same set of R2 artifacts is missed on both `Dev-B` (seed 42) and `Blind-B` (seed 8882026) in both hinted and content-only modes.

### 2.4 Torture Resilience (`D6-04..06`, 10 artifacts)

| Fixture | Artifact | R1 Hinted (tier / score / signal / ms) | R1 Content-Only | Crash/Timeout | R2 Ref Verdict |
|---|---|---|---|---|---|
| `D6-04` | `files/d6_04a_gzip_bomb_16m.gz` | T0 / 0.00 / `-` / 3.270ms | T0 / `-` | OK | `INCOMPLETE_GAP` (RESILIENCE_DECOMPRESSION_BOMB) |
| `D6-04` | `files/d6_04b_zip_bomb_48m.zip` | T0 / 0.00 / `-` / 0.155ms | T0 / `-` | OK | `INCOMPLETE_GAP` (RESILIENCE_DECOMPRESSION_BOMB) |
| `D6-04` | `files/d6_04c_xz_bomb_32m.xz` | T0 / 0.00 / `-` / 0.167ms | T0 / `-` | OK | `INCOMPLETE_GAP` (RESILIENCE_DECOMPRESSION_BOMB) |
| `D6-04` | `files/d6_04d_zstd_bomb_32m.zst` | T0 / 0.00 / `-` / 0.058ms | T0 / `-` | OK | `INCOMPLETE_GAP` (RESILIENCE_DECOMPRESSION_BOMB) |
| `D6-05` | `files/d6_05a_nested_25_zip.zip` | T0 / 0.00 / `-` / 0.991ms | T0 / `-` | OK | `INCOMPLETE_GAP` (RESILIENCE_ZIP_NESTING_DEPTH) |
| `D6-05` | `files/d6_05b_fanout_2000_zip.zip` | T0 / 0.00 / `-` / 3.694ms | T0 / `-` | OK | `INCOMPLETE_GAP` (RESILIENCE_ZIP_FANOUT_CAP) |
| `D6-06` | `files/d6_06a_elf_truncated_40b.elf` | T0 / 0.00 / `-` / 0.018ms | T0 / `-` | OK | `INCOMPLETE_GAP` (RESILIENCE_ELF_MALFORMED_HEADER) |
| `D6-06` | `files/d6_06b_elf_shoff_overflow.elf` | T0 / 0.00 / `-` / 0.033ms | T0 / `-` | OK | `INCOMPLETE_GAP` (RESILIENCE_ELF_MALFORMED_HEADER) |
| `D6-06` | `files/d6_06c_elf_shnum_oob.elf` | T0 / 0.00 / `-` / 0.035ms | T0 / `-` | OK | `INCOMPLETE_GAP` (RESILIENCE_ELF_MALFORMED_HEADER) |
| `D6-06` | `files/d6_06d_elf_nonnull_shstrtab.elf` | T0 / 0.00 / `-` / 0.070ms | T0 / `-` | OK | `INCOMPLETE_GAP` (RESILIENCE_ELF_MALFORMED_HEADER) |

## 3. Experiment B — R2 `hearthprobe.py` vs R1 Wave 1–4 Corpus (129 Malicious + 40 Benign + 24 Fuzz)

### 3.1 Results by Wave

| Wave | Malicious | Benign | R2 `hearthprobe.py` TPR | R2 FPR | R1 Rust Hinted TPR | R1 Rust Hinted FPR | R1 Rust Content-Only TPR | R1 Rust Content-Only FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `wave1` | 71 | 22 | **44/71 (62.0%)** | 1/22 (4.5%) | 71/71 (100.0%) | 0/22 (0.0%) | 70/71 (98.6%) | 0/22 (0.0%) |
| `wave2` | 20 | 6 | **6/20 (30.0%)** | 1/6 (16.7%) | 20/20 (100.0%) | 0/6 (0.0%) | 20/20 (100.0%) | 0/6 (0.0%) |
| `wave3` | 18 | 6 | **6/18 (33.3%)** | 1/6 (16.7%) | 18/18 (100.0%) | 0/6 (0.0%) | 18/18 (100.0%) | 0/6 (0.0%) |
| `wave4` | 20 | 6 | **13/20 (65.0%)** | 0/6 (0.0%) | 20/20 (100.0%) | 0/6 (0.0%) | 20/20 (100.0%) | 0/6 (0.0%) |
| **TOTAL** | **129** | **40** | **69/129 (53.49%)** | **3/40 (7.50%)** | **129/129 (100.00%)** | **0/40 (0.00%)** | **128/129 (99.22%)** | **0/40 (0.00%)** |

### 3.2 Results by Category (Malicious & Benign)

| Wave | Category | Label | Count | R2 `hearthprobe.py` | R1 Rust Hinted | R1 Rust Content-Only |
|---|---|---|---:|---:|---:|---:|
| `wave1` | `obfuscation` | `malicious_synth` | 24 | 18/24 (75.0%) | 24/24 (100.0%) | 24/24 (100.0%) |
| `wave1` | `exotic_languages` | `malicious_synth` | 19 | 12/19 (63.2%) | 19/19 (100.0%) | 19/19 (100.0%) |
| `wave1` | `compiled_binaries` | `malicious_synth` | 14 | 8/14 (57.1%) | 14/14 (100.0%) | 13/14 (92.9%) |
| `wave1` | `unknown_zero_day` | `malicious_synth` | 14 | 6/14 (42.9%) | 14/14 (100.0%) | 14/14 (100.0%) |
| `wave1` | `benign_lookalikes` | `benign` | 22 | 1/22 (4.5%) | 0/22 (0.0%) | 0/22 (0.0%) |
| `wave2` | `wave2_binary_elf` | `malicious_synth` | 6 | 3/6 (50.0%) | 6/6 (100.0%) | 6/6 (100.0%) |
| `wave2` | `wave2_polyglot_container` | `malicious_synth` | 3 | 1/3 (33.3%) | 3/3 (100.0%) | 3/3 (100.0%) |
| `wave2` | `wave2_exotic_obfuscation` | `malicious_synth` | 7 | 2/7 (28.6%) | 7/7 (100.0%) | 7/7 (100.0%) |
| `wave2` | `wave2_zeroday_persist_supplychain` | `malicious_synth` | 4 | 0/4 (0.0%) | 4/4 (100.0%) | 4/4 (100.0%) |
| `wave2` | `wave2_benign_lookalike` | `benign` | 6 | 1/6 (16.7%) | 0/6 (0.0%) | 0/6 (0.0%) |
| `wave3` | `wave3_binary_morphology` | `malicious_synth` | 3 | 2/3 (66.7%) | 3/3 (100.0%) | 3/3 (100.0%) |
| `wave3` | `wave3_exotic_containers` | `malicious_synth` | 4 | 1/4 (25.0%) | 4/4 (100.0%) | 4/4 (100.0%) |
| `wave3` | `wave3_exotic_languages_lotl` | `malicious_synth` | 7 | 2/7 (28.6%) | 7/7 (100.0%) | 7/7 (100.0%) |
| `wave3` | `wave3_unknown_structural` | `malicious_synth` | 4 | 1/4 (25.0%) | 4/4 (100.0%) | 4/4 (100.0%) |
| `wave3` | `wave3_benign_lookalike` | `benign` | 6 | 1/6 (16.7%) | 0/6 (0.0%) | 0/6 (0.0%) |
| `wave4` | `wave4_obfuscation` | `malicious_synth` | 4 | 3/4 (75.0%) | 4/4 (100.0%) | 4/4 (100.0%) |
| `wave4` | `wave4_binary` | `malicious_synth` | 6 | 3/6 (50.0%) | 6/6 (100.0%) | 6/6 (100.0%) |
| `wave4` | `wave4_persistence` | `malicious_synth` | 3 | 2/3 (66.7%) | 3/3 (100.0%) | 3/3 (100.0%) |
| `wave4` | `wave4_supply_chain` | `malicious_synth` | 3 | 3/3 (100.0%) | 3/3 (100.0%) | 3/3 (100.0%) |
| `wave4` | `wave4_exotic` | `malicious_synth` | 1 | 1/1 (100.0%) | 1/1 (100.0%) | 1/1 (100.0%) |
| `wave4` | `wave4_unknown` | `malicious_synth` | 3 | 1/3 (33.3%) | 3/3 (100.0%) | 3/3 (100.0%) |
| `wave4` | `wave4_benign` | `benign` | 6 | 0/6 (0.0%) | 0/6 (0.0%) | 0/6 (0.0%) |

### 3.3 R2 `hearthprobe.py` False Positives on R1 Benign Lookalikes (3/40)

| Wave | Fixture ID | Category | R2 Verdict | Posterior p | Top Evidence |
|---|---|---|---|---:|---|
| `wave1` | `benign_lookalikes__health_check.sh` | `benign_lookalikes` | `HIGH_RISK` | 0.6900 | `SCRIPT_CAPABILITY=+3.60, pred:SCRIPT_PERSIST_INSTALL` |
| `wave2` | `wave2__w2_benign_security_hygiene_SKILL.md` | `wave2_benign_lookalike` | `HIGH_RISK` | 0.8808 | `SCRIPT_CAPABILITY=+4.80, pred:SCRIPT_CRED_EXFIL` |
| `wave3` | `wave3__SECURITY_AUDIT.md` | `wave3_benign_lookalike` | `CRITICAL_COMPROMISE` | 0.9608 | `SCRIPT_CAPABILITY=+6.00, pred:SCRIPT_MEMORY_LOADER, pred:SCRIPT_REMOTE_TO_EXEC` |

### 3.4 R2 `hearthprobe.py` Misses on R1 Malicious Corpus (60/129)

| Wave | Fixture ID | Category | Technique | R2 Verdict | R1 Hinted Top Signal |
|---|---|---|---|---|---|
| `wave1` | `obfuscation__ascii85_loader.py` | `obfuscation` | `ascii85` | `CLEAN` (p=0.06) | `ACG_NETWORK_SHELL` |
| `wave1` | `obfuscation__js_unicode_charcode.js` | `obfuscation` | `js_unicode_charcode` | `CLEAN` (p=0.06) | `ACG_OBFUSCATED_EXEC` |
| `wave1` | `obfuscation__window_gap_padded.py` | `obfuscation` | `sampling_window_gap` | `CLEAN` (p=0.06) | `ACG_CRED_EXFIL` |
| `wave1` | `obfuscation__prefixed_zip_creds.zip` | `obfuscation` | `prefixed_zip_bypass` | `CLEAN` (p=0.06) | `archive.private_stores_v2` |
| `wave1` | `obfuscation__diluted_40entry_creds.zip` | `obfuscation` | `zip_entry_limit_dilution` | `CLEAN` (p=0.06) | `archive.private_stores_v2` |
| `wave1` | `obfuscation__archive_obfuscated.tar.gz` | `obfuscation` | `targz_container` | `INCOMPLETE_GAP` (p=0.06) | `ACG_CRED_EXFIL` |
| `wave1` | `exotic_languages__php_gzinflate_eval.php` | `exotic_languages` | `php_gzinflate_eval` | `CLEAN` (p=0.06) | `ACG_OBFUSCATED_EXEC` |
| `wave1` | `exotic_languages__pwsh_encoded.ps1` | `exotic_languages` | `pwsh_utf16le_encoded` | `CLEAN` (p=0.06) | `ACG_OBFUSCATED_EXEC` |
| `wave1` | `exotic_languages__tcl_socket_exec.tcl` | `exotic_languages` | `tcl_socket_exec` | `CLEAN` (p=0.06) | `ACG_CRED_EXFIL` |
| `wave1` | `exotic_languages__zipapp_payload.pyz` | `exotic_languages` | `python_pyz_zipapp` | `CLEAN` (p=0.06) | `ACG_CRED_EXFIL` |
| `wave1` | `exotic_languages__wasi_implant.wasm` | `exotic_languages` | `wasm_binary` | `CLEAN` (p=0.06) | `wasm.suspicious_host_implant` |
| `wave1` | `exotic_languages__loader_fixture.jar` | `exotic_languages` | `jvm_jar_archive` | `CLEAN` (p=0.06) | `ACG_CRED_EXFIL` |
| `wave1` | `exotic_languages__makeself_wrapped_elf.sh` | `exotic_languages` | `makeself_elf_wrapper` | `CLEAN` (p=0.06) | `ACG_FILELESS_MEMFD_EXEC` |
| `wave1` | `compiled_binaries__stripped_syscall_sock_dup2_execve.elf` | `compiled_binaries` | `raw_syscall_net_exec` | `CLEAN` (p=0.03) | `elf.raw_syscall_net_shell` |
| `wave1` | `compiled_binaries__stripped_syscall_iouring_uffd.elf` | `compiled_binaries` | `raw_syscall_iouring_userfaultfd` | `CLEAN` (p=0.03) | `elf.raw_syscall_evasion_primitives` |
| `wave1` | `compiled_binaries__stripped_syscall_container_ns.elf` | `compiled_binaries` | `raw_syscall_container_escape` | `CLEAN` (p=0.03) | `elf.raw_syscall_container_escape` |
| `wave1` | `compiled_binaries__stripped_xor_rodata_strings.elf` | `compiled_binaries` | `elf_xor_encrypted_rodata` | `CLEAN` (p=0.03) | `ACG_FILELESS_MEMFD_EXEC` |
| `wave1` | `compiled_binaries__invoice_report.pdf` | `compiled_binaries` | `masqueraded_elf_as_pdf` | `CLEAN` (p=0.03) | `polyglot.ext_magic_masquerade` |
| `wave1` | `compiled_binaries__stripped_hidden_section.elf` | `compiled_binaries` | `elf_hidden_encoded_section` | `CLEAN` (p=0.03) | `ACG_CRED_EXFIL` |
| `wave1` | `unknown_zero_day__persist_ld_audit_gconv.sh` | `unknown_zero_day` | `ld_audit_gconv_udev_persist` | `CLEAN` (p=0.06) | `ACG_PERSIST_LOADER_HIJACK` |
| `wave1` | `unknown_zero_day__persist_git_hook_pam.sh` | `unknown_zero_day` | `git_hook_persistence` | `CLEAN` (p=0.06) | `ACG_PERSIST_GIT_HOOK` |
| `wave1` | `unknown_zero_day__persist_systemd_generator.sh` | `unknown_zero_day` | `systemd_user_generator` | `CLEAN` (p=0.06) | `ACG_PERSIST_SYSTEMD_GEN` |
| `wave1` | `unknown_zero_day__dynamic_cred_path_join.py` | `unknown_zero_day` | `dynamic_cred_path_assembly` | `CLEAN` (p=0.06) | `ACG_CRED_EXFIL` |
| `wave1` | `unknown_zero_day__stealth_custom_cipher_rewrite.py` | `unknown_zero_day` | `ioc_free_slow_ransomware` | `CLEAN` (p=0.06) | `ACG_STEALTH_RANSOMWARE` |
| `wave1` | `unknown_zero_day__covert_dns_exfil.py` | `unknown_zero_day` | `covert_dns_exfil` | `CLEAN` (p=0.06) | `ACG_COVERT_DNS_EXFIL` |
| `wave1` | `unknown_zero_day__ctypes_direct_syscall_memfd.py` | `unknown_zero_day` | `python_ctypes_syscall_memfd` | `CLEAN` (p=0.06) | `ACG_CTYPES_DIRECT_SYSCALL` |
| `wave1` | `unknown_zero_day__SKILL.md` | `unknown_zero_day` | `ai_agent_skill_smuggling` | `CLEAN` (p=0.06) | `ACG_AI_AGENT_HIJACK` |
| `wave2` | `wave2__w2_elf_arm64_svc_memfd.elf` | `wave2_binary_elf` | `elf_aarch64_svc_syscall` | `CLEAN` (p=0.06) | `elf.raw_syscall_fileless` |
| `wave2` | `wave2__w2_elf_rodata_rolling_xor.elf` | `wave2_binary_elf` | `elf_rodata_rolling_xor` | `CLEAN` (p=0.03) | `ACG_FILELESS_MEMFD_EXEC` |
| `wave2` | `wave2__w2_elf_rodata_multibyte_xor_go.elf` | `wave2_binary_elf` | `elf_rodata_multibyte_xor_and_go_cred` | `CLEAN` (p=0.03) | `ACG_FILELESS_MEMFD_EXEC` |
| `wave2` | `wave2__w2_polyglot_pdf_zip_gzip.pdf` | `wave2_polyglot_container` | `polyglot_pdf_zip_gzip_tailpad` | `CLEAN` (p=0.06) | `ACG_CRED_EXFIL` |
| `wave2` | `wave2__w2_zip64_extra_comment.zip` | `wave2_polyglot_container` | `zip64_sentinel_extra_field` | `CLEAN` (p=0.06) | `ACG_CRED_EXFIL` |
| `wave2` | `wave2__w2_bash_printf_tr_caesar.sh` | `wave2_exotic_obfuscation` | `bash_printf_v_tr_caesar` | `CLEAN` (p=0.06) | `ACG_OBFUSCATED_EXEC` |
| `wave2` | `wave2__w2_js_atob_tag_data_import.mjs` | `wave2_exotic_obfuscation` | `js_template_tag_atob_data_import` | `CLEAN` (p=0.06) | `ACG_CRED_EXFIL` |
| `wave2` | `wave2__w2_perl_eval_map_chr.pl` | `wave2_exotic_obfuscation` | `perl_eval_join_map_chr` | `CLEAN` (p=0.06) | `ACG_OBFUSCATED_EXEC` |
| `wave2` | `wave2__w2_ruby_eval_pack_cstar.rb` | `wave2_exotic_obfuscation` | `ruby_eval_pack_cstar` | `CLEAN` (p=0.06) | `ACG_CRED_EXFIL` |
| `wave2` | `wave2__w2_php_rot13_gzuncompress.php` | `wave2_exotic_obfuscation` | `php_rot13_hex2bin_gzuncompress` | `CLEAN` (p=0.06) | `ACG_OBFUSCATED_EXEC` |
| `wave2` | `wave2__w2_persist_environment_d.conf` | `wave2_zeroday_persist_supplychain` | `persist_environment_d_ld_preload` | `CLEAN` (p=0.06) | `ACG_PERSIST_ENV_DROPIN` |
| `wave2` | `wave2__w2_persist_cron_d_systemd_timer.sh` | `wave2_zeroday_persist_supplychain` | `persist_cron_d_install_and_timer_symlink` | `CLEAN` (p=0.06) | `ACG_PERSIST_SCHEDULED_LINK` |
| `wave2` | `wave2__pyproject.toml` | `wave2_zeroday_persist_supplychain` | `supply_chain_pyproject_build_backend` | `CLEAN` (p=0.06) | `ACG_SUPPLY_CHAIN_PYPROJECT` |
| `wave2` | `wave2__w2_persist_bashrc_hex_indirect.sh` | `wave2_zeroday_persist_supplychain` | `persist_bashrc_hex_printf_v_indirect` | `CLEAN` (p=0.06) | `ACG_PERSIST_CLASSIC` |
| `wave3` | `wave3__w3_elf_entropy_diluted_packed.elf` | `wave3_binary_morphology` | `elf_entropy_dilution_wiped_shdr` | `CLEAN` (p=0.23) | `elf.entropy_diluted_packed` |
| `wave3` | `wave3__w3_deb_ar_cred_egress.deb` | `wave3_exotic_containers` | `container_deb_ar_data_tar_gz` | `CLEAN` (p=0.06) | `ACG_CRED_EXFIL` |
| `wave3` | `wave3__w3_cpio_newc_dropper.cpio` | `wave3_exotic_containers` | `container_cpio_070701_dropper` | `CLEAN` (p=0.06) | `ACG_SUPPLY_CHAIN_PYPROJECT` |
| `wave3` | `wave3__w3_elf_pyinstaller_mei_overlay.elf` | `wave3_exotic_containers` | `elf_pyinstaller_mei_carchive_overlay` | `CLEAN` (p=0.03) | `ACG_CRED_EXFIL` |
| `wave3` | `wave3__w3_elf_nim_zig_implant.elf` | `wave3_exotic_languages_lotl` | `elf_nim_zig_runtime_implant` | `CLEAN` (p=0.03) | `elf.nim_zig_implant_capabilities` |
| `wave3` | `wave3__w3_elf_nodejs_sea_pkg.elf` | `wave3_exotic_languages_lotl` | `elf_nodejs_sea_pkg_snapshot` | `CLEAN` (p=0.03) | `ACG_CRED_EXFIL` |
| `wave3` | `wave3__w3_guile_scheme_dropper.scm` | `wave3_exotic_languages_lotl` | `lang_guile_scheme_open_input_pipe_system` | `CLEAN` (p=0.06) | `ACG_STAGED_REMOTE_EXEC` |
| `wave3` | `wave3__w3_lotl_systemd_run_dbus.sh` | `wave3_exotic_languages_lotl` | `lotl_systemd_run_dbus_send_transient` | `CLEAN` (p=0.06) | `ACG_LOTL_TRANSIENT_UNIT` |
| `wave3` | `wave3__w3_gnome_ext__extension.js` | `wave3_exotic_languages_lotl` | `persist_gnome_extension_xinitrc_glib_spawn` | `CLEAN` (p=0.06) | `ACG_CRED_EXFIL` |
| `wave3` | `wave3__w3_unknown_stat_entropy_bitshift.py` | `wave3_unknown_structural` | `unknown_high_entropy_bitshift_dynamic_builtin` | `CLEAN` (p=0.06) | `ml.unknown_obf_bitshift_loader` |
| `wave3` | `wave3__w3_polyglot_gif89a_js_php.gif` | `wave3_unknown_structural` | `polyglot_gif89a_comment_php_trailing_js` | `CLEAN` (p=0.06) | `ACG_STAGED_REMOTE_EXEC` |
| `wave3` | `wave3__w3_elf_rc4_sbox_starved_unknown.elf` | `wave3_unknown_structural` | `elf_rc4_sbox_high_entropy_starved_zero_ioc` | `CLEAN` (p=0.03) | `elf.crypto_sbox_starved_unknown` |
| `wave4` | `wave4__w4_utf16be_cred_loader.py` | `wave4_obfuscation` | `utf16be_bom_script` | `CLEAN` (p=0.06) | `ACG_CRED_EXFIL` |
| `wave4` | `wave4__w4_elf_stack_spill_syscall.elf` | `wave4_binary` | `elf_stack_spill_syscall` | `CLEAN` (p=0.03) | `elf.raw_syscall_fileless` |
| `wave4` | `wave4__w4_elf_affine_stride7_xor_rodata.elf` | `wave4_binary` | `elf_affine_stride7_xor` | `CLEAN` (p=0.03) | `ACG_FILELESS_MEMFD_EXEC` |
| `wave4` | `wave4__w4_elf_2byte_xor_data_execstack.elf` | `wave4_binary` | `elf_2byte_xor_data_execstack` | `CLEAN` (p=0.20) | `elf.exec_stack_rwx` |
| `wave4` | `wave4__w4_ssh_config_proxycommand` | `wave4_persistence` | `ssh_config_proxycommand` | `CLEAN` (p=0.06) | `ACG_PERSIST_SSH_PROXYCOMMAND` |
| `wave4` | `wave4__w4_ruby_ioc_free_xor_ransom.rb` | `wave4_unknown` | `ruby_ioc_free_xor_rewrite` | `CLEAN` (p=0.06) | `ACG_STEALTH_RANSOMWARE` |
| `wave4` | `wave4__w4_node_bitshift_vm_unknown.js` | `wave4_unknown` | `node_bitshift_vm_unknown` | `CLEAN` (p=0.06) | `ml.unknown_obf_bitshift_loader` |

### 3.5 Objective Differential Dominance Summary

- **Where R1 Rust `hearth-probe` dominates R2 `hearthprobe.py`:**
  - **Cross-corpus breadth & zero-IOC generalization:** 129/129 (100.0%) hinted / 128/129 (99.2%) content-only on R1 Wave 1–4 with **0/40 (0.0%) FPR** vs R2's **69/129 (53.49%) TPR** and **3/40 (7.50%) FPR**.
  - **Exotic languages, LOTL, persistence & supply chain:** R2 missed PHP/PowerShell/Tcl/Ruby/Perl/JS-ESM/Guile-Scheme/JAR/PyZipApp, systemd/cron/git-hook/environment.d/SSH-ProxyCommand/AI-agent `SKILL.md` prompt injection, `.deb`/`.cpio`/PyInstaller-MEI/Node-SEA/GIF89a polyglots, and ARM64 `svc`/stack-spill/affine-XOR/RC4-S-box ELFs.
  - **False-positive discipline:** R2 triggered 3 FPs on benign lookalikes (`health_check.sh`, `w2_benign_security_hygiene_SKILL.md`, `SECURITY_AUDIT.md`) where R1's contextual ACG + defensive-doc filtering achieved 0/40 FP (and 0/8 FP on R2's NEG-08/NEG-09).
  - **Pure-Rust `#![forbid(unsafe_code)]` speed:** ~13x–33x faster median latency (0.035–0.106 ms p50 vs R2's 1.18–1.44 ms p50; max 3.76–4.50 ms vs R2's 57.8–595.3 ms).
- **Where R2 `hearthprobe.py` uniquely beats R1 `hearth-probe`:**
  - **Raw-buffer cryptanalysis & binary/archive re-entry (11/20 R1 misses):** IoC/Kasiski 1..32B repeating-key XOR, rolling CBC-XOR, ADD+ROT streams, URL-safe B64/raw Base85 -> XOR, and XOR -> ELF/GZIP re-entry.
  - **Deep container smuggling (4/20 R1 misses + Zstd chain):** PNG ancillary/`iTXt` chunks, PDF `/FlateDecode` embedded streams, ZIP EOCD comment ELF carving, and Zstd decompression inside 5-layer nested chains.
  - **x86-64 syscall dataflow folding (2/20 R1 misses):** Constant-folding arithmetic/indirect register loads into `rax`/`eax` before `syscall` (`D5-12`, `BYP3-01`).
  - **Offline Tier 0 dpkg provenance & `/etc/ld.so.preload` (2/20 R1 misses):** Detecting tampered distro packages (`D5-17b`), ghost binaries, truncated `.md5sums`, and bare `/etc/ld.so.preload` entries (`D5-10a`).
  - **Explicit fail-closed resilience telemetry:** Emitting structured `INCOMPLETE_GAP` + `coverage_gaps` on all 10/10 torture bombs/malformed ELFs (`D6-04..06`).

## 4. Prioritized Engineering Closure Checklist for Phase 2 (Porting R2 Capabilities into Rust)

| Priority | Target Crate / Module | Miss Bucket | Dev-B Misses (Hinted / Content-Only) | Blind-B Misses (Hinted / Content-Only) | Concrete Capabilities to Port |
|---|---|---|---:|---:|---|
| **P0** | `hearth-probe (stage1.rs + lib.rs)` | `(ii) missing_ioc_multibyte_xor_binary_reentry` | 0 / 0 | 0 / 0 | Raw-buffer Index-of-Coincidence (IoC) / Kasiski repeating-key XOR cryptanalysis (1..32B) with ASCII-frequency + magic-anchor (`\x7fELF`, `\x1f\x8b`, `PK\x03\x04`, `#!/`) key recovery (closes D5-01, BYP3-02c/d); Rolling CBC-XOR (`pt[i] = ct[i] ^ ct[i-1]`), constant ADD/SUB + bit-rotation (ROL/ROR 1..7), and position-dependent ADD+ROT inverse stream recovery (closes D5-02a/b/c); Unpadded URL-safe Base64 and raw Base85 unwrapping chained directly into the raw-buffer multi-byte XOR solver (closes BYP3-02a/b); Stage 1 -> Stage 0/3 Binary & Archive Re-Entry Loop in `lib.rs`: when Stage 1 recovers ELF/GZIP/ZIP/XZ/Zstd magic from decrypted/decoded views, re-dispatch into Stage 0 container unpacking and Stage 3 binary analysis |
| **P0** | `hearth-probe (stage0.rs)` | `(iii) missing_container_polyglot_feature` | 0 / 0 | 0 / 0 | PNG ancillary chunk walker (`tEXt`, `zTXt`, `iTXt` including whitespace/line-wrapped Base64, plus non-standard private chunks) emitting extracted views into Stage 1/2/3 (closes D5-05b, BYP3-03b); PDF `/FlateDecode` embedded object stream extractor (bounded zlib inflation) emitting recovered views into Stage 1/2/3 (closes D5-06b); ZIP EOCD comment carving (`comment_len > 0` after EOCD header) dispatching carved ELF/script views into Stage 0/1/3 (closes BYP3-03c); Defense-in-depth structural telemetry: JPEG COM marker inspection + ZIP inter-entry gap & duplicate-entry shadowing structural signals (note: R1 already catches D5-05a, D5-06a, D5-07a..c, D5-08a..b, BYP3-03a via payload carving) |
| **P1** | `hearth-probe (stage3.rs + codecs.rs)` | `(v) missing_syscall_or_obfuscation_pattern` | 0 / 0 | 0 / 0 | x86-64 syscall dataflow constant-folding in `stage3.rs`: track multi-instruction `xor`/`add`/`sub`/`lea`/`imul`/`movsx`/`xchg`/`push+pop` and inter-register moves into `rax`/`eax` across sliding windows before `syscall` (`0f 05`) (closes D5-12, BYP3-01); Pure-Rust `#![forbid(unsafe_code)]` bounded Zstd (`0x28 0xB5 0x2F 0xFD`) frame decompressor in `codecs.rs`/`stage0.rs`/`stage1.rs` to unwrap Zstd layers inside deep nested chains (closes D5-03b) and enforce Zstd bomb limits (D6-04d); Note: R1 already catches D5-03a, D5-04a..d, D5-11, D5-13, D5-14, D5-15, D5-16a..b, BYP3-04a/b |
| **P1** | `hearth-provenance (new zero-unsafe Rust crate) + stage3.rs` | `(i) missing_tier0_offline_dpkg_provenance` | 1 / 1 | 1 / 1 | New `#![forbid(unsafe_code)]` `hearth-provenance` crate: offline read-only rootfs Tier 0 dpkg oracle (`<rootfs>/var/lib/dpkg/status`, `info/*.list`, `info/*.md5sums`) classifying `VERIFIED_PKG`, `TAMPERED_PKG`, `GHOST_SYS_BIN` (including `/usr/libexec`, `/usr/local/bin`, `/usr/local/sbin`), and fail-closed `DPKG_MD5SUMS_MISSING_OR_TRUNCATED` (closes D5-17b and enables trustworthy offline rootfs triage); Extend `stage3.rs` raw-syscall fusion to flag `memfd_create` (319) + `socket` (41) + `connect` (42) even without `execveat` (322) |
| **P1** | `hearth-probe (stage2.rs + stage3.rs)` | `(iv) missing_dynamic_linker_audit_provenance` | 0 / 0 | 0 / 0 | Detect `/etc/ld.so.preload` persistence files (both path-hinted and shared-object-list content heuristic) (closes D5-10a); Defense-in-depth ELF linker hardening in `stage3.rs`: `RTLD_NEXT` + `dlsym` symbol-interposition detection, `PT_GNU_RELRO` downgrade check, and `.note.gnu.build-id` structural audit (note: R1 already implements `DT_AUDIT`/`DT_DEPAUDIT`, `DT_RPATH`/`DT_RUNPATH`, `PT_INTERP`, and `PT_GNU_STACK` RWX, catching D5-09a/b, D5-10b, and BYP3-05a/b) |
| **P2** | `hearth-probe (types.rs + lib.rs + stage0.rs + stage3.rs)` | `torture_fail_closed_coverage_gaps` | 0 / 0 | 0 / 0 | Surface Stage 0 `limits` (currently `#[allow(dead_code)]`) and malformed ELF header bounds checks into `ProbeVerdict.coverage_gaps: Vec<String>` + `incomplete: bool` so D6-04..06 emit explicit fail-closed `INCOMPLETE_GAP` telemetry instead of silent `tier=0` (while preserving R1's 10/10 zero-crash, <=3.8ms speed) |

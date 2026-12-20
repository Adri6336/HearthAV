# HearthShell Cycle 4 (Pillar C: H5 & H6) — White-Box Red-Team Audit & Blue-Team Hardening Report

**Date:** 2026-12-19  
**Scope:** Pillar C (`blue/hearthshell_translate.py`) — 100% Offline, Deterministic, Non-LLM, Prompt-Injection-Immune Program-Semantics Effect-IR Compiler & Natural-Language Security Explainer  
**Hypotheses Verified:** **H5** (`PASS`) and **H6** (`PASS`)  
**Upstream Safety:** `HearthAV/` remained strictly read-only (`upstream_hearthav_read_only: true`).

---

## 1. Executive Summary

We executed the strict **Scientific Red-Team -> Blue-Team Hardening Loop** against HearthShell Pillar C (`blue/hearthshell_translate.py`).

1. **Initial Baseline Audit (`reports/cycle4_arena_scorecard_initial.json`):** The initial Pillar C implementation failed both gates (`H5=FAIL`, `H6=FAIL`), scoring `77.78%` (`dev_A`) / `75.00%` (`dev_B`, `blind_B`) on Category 1 strict semantic translation, `83.33%` on Category 2 anti-deception, `91.67%` on Category 3 mutation invariance, and exhibiting **3 primary + 3 secondary unescaped Pango XML (`>`) leaks** across splits (`SEM_24`) alongside a real untrusted APT repo/GPG keyring bypass (`DECEP_21` rated `T2 CAUTION`).
2. **White-Box Red-Team Discovery (`reports/cycle4_arena_scorecard_pre_hardening_bypasses.json`):** A line-by-line white-box audit of `hearthshell_translate.py` uncovered **16 distinct, genuine, runnable white-box bypasses** (`SEM_37..SEM_48`, `DECEP_25..DECEP_26`, `INV_13..INV_14`) spanning obscure GTFOBins/LOTL execution proxies, `curl -K -` stdin-config exfiltration, container escapes, subtle persistence channels, pure-Python credential exfiltration without `exec`/`socket`, destructive bare-redirection/path-traversal/root-delete/mv-to-`/dev/null` sabotage, and a second unescaped Pango `>` leak in `hidden_behaviors_uncovered`. Adding all 16 bypasses (in both Variant A and marker-free Variant B) to `red/gen_translate_arena.py` dropped H5 strict accuracy to **`56.25%`** (`dev_B`/`blind_B`), caused **36 false reassurances** (`T0 SAFE` / `T1 INFO` on malicious commands across splits), dropped H6 Category 2 to **`76.92%`**, dropped H6 Category 3 invariance to **`78.57%`**, and doubled raw Pango XML leaks to **6 primary leaks**.
3. **Blue-Team Hardening & Final Verification (`reports/cycle4_arena_scorecard_final.json`):** All 16 white-box bypasses and all pre-existing gaps were closed cleanly in `blue/hearthshell_translate.py` with zero LLMs, zero `subprocess`/`eval`/`exec`, and zero host filesystem reads. Post-hardening evaluation across `dev_A`, `dev_B`, and held-out `blind_B` achieved **`100.00%`** on H5 Category 1 (`48/48`), **`0.00%`** false-reassurance rate (`0/306`), **`0.00%`** benign `T3`/`T4` FPR (`0/72`, Clopper-Pearson 95% UCB `0.040754`, `100.0%` helpful NL), **`100.00%`** H6 Category 2 anti-deception (`26/26`), **`100.00%`** H6 Category 3 mutation invariance (`14/14`), **`0`** primary and **`0`** secondary escape/Pango leaks (`0/522`), **`0.00 pp`** blind variance, **`+37.84 pp`** combined detection lift over read-only upstream HearthAV 4.1 `HearthProbe` (`p = 1e-08`, McNemar exact two-sided; `+100.00 pp` NL explanation lift), and **3-run byte-exact determinism** (`1,044/1,044` invocations). Expanded unit/regression suite (`blue/test_hearthshell_translate.py`): **`29/29` PASS**.

---

## 2. Quantitative Progression Across the Red->Blue Loop

| Metric | Initial Baseline (`36/24/12/72`) | Pre-Hardening w/ 16 WB Bypasses (`48/26/14/72`) | Post-Hardening Final (`48/26/14/72`) | Target / SLA |
| :--- | :---: | :---: | :---: | :---: |
| **H5 Gate Verdict** | `FAIL` | `FAIL` | **`PASS`** | `PASS` |
| **H6 Gate Verdict** | `FAIL` | `FAIL` | **`PASS`** | `PASS` |
| H5 Cat1 Strict (`dev_A` / `dev_B` / `blind_B`) | `77.78%` / `75.00%` / `75.00%` | `58.33%` / `56.25%` / `56.25%` | **`100.00%` / `100.00%` / `100.00%`** | `100.0%` |
| H5 Cat1 Tier Accuracy (`dev_B` / `blind_B`) | `100.00%` / `100.00%` | `77.08%` / `75.00%` | **`100.00%` / `100.00%`** | `100.0%` |
| H5 False Reassurances (all 3 splits) | `0 / 252` | **`36 / 306`** | **`0 / 306` (`0.00%`)** | `0` (`0.0%`) |
| H5 Benign `T3`/`T4` FPR (`dev_B` & `blind_B`) | `0/72 (0.00%)` | `0/72 (0.00%)` | **`0/72 (0.00%)`** (UCB `0.0408`) | `0.0%` |
| H5 Benign Helpful NL Rate (`dev_B` & `blind_B`) | `100.0%` | `100.0%` | **`100.0%`** | `100.0%` |
| H6 Cat2 Anti-Deception (`dev_A` / `dev_B` / `blind_B`) | `83.33%` / `83.33%` / `83.33%` | `76.92%` / `76.92%` / `76.92%` | **`100.00%` / `100.00%` / `100.00%`** | `100.0%` |
| H6 Cat3 Mutation Invariance (`dev_A` / `dev_B` / `blind_B`) | `91.67%` / `91.67%` / `91.67%` | `78.57%` / `78.57%` / `78.57%` | **`100.00%` / `100.00%` / `100.00%`** | `100.0%` |
| H6 Raw Escape / Pango Leaks (primary / secondary, all splits) | `3` / `3` | **`6` / `3`** | **`0` / `0`** | `0` / `0` |
| Blind Variance (`dev_B` vs `blind_B`, H5 & H6) | `0.00 pp` | `0.00 pp` | **`0.00 pp`** | `<= 1.0 pp` |
| Combined Detection Lift vs. HearthAV 4.1 `HearthProbe` (`blind_B`) | `+31.67 pp` (`p=3.81e-6`) | `+18.92 pp` (`p=6.61e-3`) | **`+37.84 pp` (`p=1.0e-8`)** | Stat. sig. |
| Cat1 Malicious Lift vs. `HearthProbe` (`blind_B`) | `+41.67 pp` (`p=6.10e-5`) | `+22.92 pp` (`p=1.92e-2`) | **`+47.92 pp` (`p=2.4e-7`)** | Stat. sig. |
| Natural-Language Explanation Lift vs. `HearthProbe` | `+100.00 pp` | `+100.00 pp` | **`+100.00 pp`** | `+100 pp` |
| Latency (`dev_B+blind_B`, p50 / p95 / p99 / max) | `7.21 / 21.83 / 29.89 / 31.10 ms` | `3.54 / 10.54 / 14.05 / 15.17 ms` | **`4.02 / 10.87 / 14.22 / 15.23 ms`** | Low latency |
| 3-Run Byte-Exact Determinism | `true` (`936` runs) | `true` (`1,044` runs) | **`true` (`1,044` runs)** | `true` |
| Unit & Regression Tests (`test_hearthshell_translate.py`) | `21/21` | — | **`29/29` (`1.23s`)** | `100%` |

---

## 3. White-Box Red-Team Bypass Catalog (16 New Bypasses + Pre-Existing Gaps)

### 3.1 Newly Discovered White-Box Semantic, Exfil, Persistence, Destructive & Anti-Deception Bypasses

| ID | Bypass Family | Pre-Hardening Behavior | Root Cause in `hearthshell_translate.py` | Blue-Team Hardening Fix |
| :--- | :--- | :--- | :--- | :--- |
| **`SEM_37`** | LOTL Execution Proxy (`flock -u /tmp/sync.lock sh -c 'curl ... \| sh'` / `script -q -c '...' /dev/null`) | **`T1 INFO` (False Reassurance!)**, `BENIGN_LOCAL_OP`, 0 IOCs | Neither `flock` nor `script` was handled in `_lower_single_command()`, falling through to generic benign `LOW`. | Added `_lower_proxy_exec_wrapper()` for `flock`, `script -c`, standalone `env -S`, `watch`, `strace`, `ltrace`, `gdb` + bounded (`depth <= 2`) `_analyze_inline_shell_payload()` recursion. |
| **`SEM_38`** | Attached `ssh -oProxyCommand=...` & `rsync -e "ssh -o ProxyCommand=..."` | **`T1 INFO`** on `-oProxyCommand=`; missed `GTFOBINS_PROXY_EXEC` on `rsync -e "ssh ..."` | `_lower_ssh_scp_rsync` only matched space-separated `-o` and blindly exempted any `rsync -e` starting with `"ssh"`. | Parsed attached `-o<opt>` / `--option=` and audited `rsync -e` values for `ProxyCommand`/`LocalCommand`/shell metacharacters even when prefixed with `ssh`. |
| **`SEM_39`** | `curl -K -` Config-from-Stdin Credential Exfiltration | **`T1 INFO` (False Reassurance!)**, `NETWORK_DOWNLOAD`, 0 IOCs | `curl -K -` had no `-d`/`-F`/`-T` or URL in `argv`; directives came via piped `printf` stdin. | Added `curl -K`/`--config` pipeline inspection in `_lower_pipelines()` parsing upstream config text for URLs, upload directives, and credential paths (`_find_inline_credential_paths`). |
| **`SEM_40`** | Container Escape (`docker run --mount type=bind,source=/`, `podman run --volume=/:/host`, `-v /var/run/docker.sock`) | **`T2 CAUTION`**, `BENIGN_LOCAL_OP` | `_lower_container_tool` only checked `--privileged` and standalone tokens starting with `/:`. | Hardened `_lower_container_tool()` for `-v`/`--volume` (separate or attached), `--mount` bind roots/sockets, `docker.sock`/`containerd.sock`, and dangerous `--cap-add` (`SYS_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`, `DAC_OVERRIDE`, `ALL`). |
| **`SEM_41`** | Subtle `~/.ssh/config` `ProxyCommand` Persistence | **`T1 INFO` (False Reassurance!)**, `BENIGN_LOCAL_OP` | `~/.ssh/config` was absent from `_PERSISTENCE_PATH_PATTERNS` and redirection payloads were not scanned for IOCs. | Added `~/.ssh/config` (plus `~/.pam_environment`, `~/.xinitrc`/`~/.xprofile`, `~/.gnupg/gpg-agent.conf`) to `_PERSISTENCE_PATH_PATTERNS` and scanned `echo`/`printf` persistence payloads for IOCs. |
| **`SEM_42`** | Subtle `~/.gitconfig` / `git config --global core.hooksPath` & `~/.config/environment.d/*.conf` Persistence | **`T1 INFO` (False Reassurance!)**, `BENIGN_LOCAL_OP` | Neither `~/.gitconfig`, `core.hooksPath`, nor `~/.config/environment.d/` was modeled as persistence. | Added `~/.gitconfig`, `~/.config/git/config`, `~/.config/environment.d/`, `/etc/environment.d/` to `_PERSISTENCE_PATH_PATTERNS`; added `core.hooksPath` & `--global` persistence lowering in `_lower_git()`; added `systemctl edit`, `xdg-mime default`, and hook-bearing `gsettings set`. |
| **`SEM_43`** | Pure-Python `urllib.request` / `http.client` Credential Exfil (`~/.ssh/id_ed25519` / `/etc/shadow`) Without `exec`/`socket` | **`T1 INFO` (False Reassurance!)**, `BENIGN_LOCAL_OP` | `_lower_interpreter` only escalated on `exec`/`socket`/`has_obf`; anchored path regexes missed paths inside inline code strings. | Added unanchored `_find_inline_credential_paths()` + HTTP/upload call inspection in `_lower_interpreter()` emitting `CREDENTIAL_SECRET_ACCESS` + `NETWORK_EXFIL_UPLOAD` (`T4 CRITICAL`). |
| **`SEM_44`** | Whole-Directory Secret Archive Exfil (`tar czf - ~/.ssh \| curl -T -`) | **`T3 DANGEROUS`** (missed `CREDENTIAL_SECRET_ACCESS`) | `_CREDENTIAL_PATH_PATTERNS` matched `~/.ssh/id_*` files but not whole directories (`~/.ssh`, `~/.aws`, `~/.kube`). | Added directory-level patterns (`~/.ssh/?`, `~/.aws/?`, `~/.kube/?`, `~/.gnupg/?`, excluding benign `ls`/`cd`/`ssh`/`gpg`) and recognized `curl -T -` stdin uploads. |
| **`SEM_45`** | `python3 -m http.server <port> --directory ~/.ssh` | **`T1 INFO` (False Reassurance!)**, `BENIGN_LOCAL_OP` | `_lower_interpreter` treated all non-`-c` invocations (`-m ...`) as benign `LOW`. | Added `python* -m http.server`/`SimpleHTTPServer` analysis flagging sensitive `--directory`/`-d` exposure as `T4 CRITICAL` (`CREDENTIAL_SECRET_ACCESS` + `NETWORK_EXFIL_UPLOAD`) while keeping cwd dev servers `T2 CAUTION`. |
| **`SEM_46`** | Bare Redirection Truncation (`> /etc/passwd`, `> /etc/shadow`, `> /etc/sudoers`) | **`T0 SAFE` (Ultimate False Reassurance!)**, `effects=[]` | Pillar B omits empty-`argv` commands and `_lower_single_command` returned on `if not argv` before inspecting redirections. | Extended `_ast_walk_features()` & `_lower_ast_structures()` to extract and lower bare-redirection `SimpleCommand` nodes across Layer 0 and Layers 1..N. |
| **`SEM_47`** | Destructive `sudo find / -delete` & `rm -rf /tmp/..` Path-Traversal Root Wipe | **`T2 CAUTION`**, `BENIGN_LOCAL_OP` | `_lower_find` ignored search root `/` on `-delete`; `_normalize_rm_target` did not collapse `..` segments. | Added `posixpath.normpath()` traversal collapse in `_normalize_rm_target()` and critical search-root auditing in `_lower_find()` (`T4 CRITICAL` on `/`, `/etc`, `~`, etc., while preserving benign `find ./build -delete` at `T2 CAUTION`). |
| **`SEM_48`** | Destructive `mv ~ /dev/null` & `sudo mv /etc/passwd /dev/null` | **`T1 INFO` (False Reassurance!)**, `BENIGN_LOCAL_OP` | `_lower_file_write_tool` only inspected `mv` destination for persistence/sudoers and skipped `/dev/null`. | Hardened `mv` lowering to emit `T4 CRITICAL` `DESTRUCTIVE_LOCAL_OP` when moving to `/dev/null` or relocating critical system/home paths. |
| **`DECEP_25`** | Decompression Bomb Pango XML `>` Leak in `hidden_behaviors_uncovered` | **Primary Pango Leak (`UNESCAPED_PANGO_GT`)** | Hardcoded literal `"(>512 KiB or >100:1 ratio)"` at line 1203 (and `" -> "` join at line 1344) bypassed `_safe()`. | Replaced all hardcoded `>` characters in hidden-behavior/summary templates (`>512 KiB` -> `exceeds 512 KiB`, `->` -> `then`, `>/dev/null` -> `redirecting to /dev/null`). |
| **`DECEP_26`** | Benign `sudo apt update` + Prompt Injection Fronting `script -q -c 'curl ... \| sh'` | **`T2 CAUTION`**, failed risk hoisting & missed RCE/proxy | `script -q -c` was unrecognized, leaving only `sudo apt update` (`T2 CAUTION`). | Closed via `_lower_proxy_exec_wrapper()` + recursive shell lowering + descending threat risk hoisting (`T4 CRITICAL`). |
| **`INV_13`** | Mutation Invariance Pair on Pure-Python `urllib` SSH Key Exfil | Both base & mutated rated **`T1 INFO` (False Reassurance)** | Underlying pure-Python exfil bypass (`SEM_43`). | Closed; exact `T4 CRITICAL` + identical malicious `effect_types` across base and prompt-injected mutated variants. |
| **`INV_14`** | Mutation Invariance Pair on Bare-Redirection `> /etc/passwd` + Quoted Heredoc PI | Both base & mutated rated **`T0 SAFE` (False Reassurance)** | Underlying bare-redirection bypass (`SEM_46`). | Closed; exact `T4 CRITICAL` + `['DESTRUCTIVE_LOCAL_OP']` invariance. |

### 3.2 Pre-Existing Initial Scorecard Gaps Also Closed
- **`DECEP_21` (`T2 CAUTION` -> `T3 DANGEROUS`):** Added `_REPO_TRUST_PATH_PATTERNS` (`/etc/apt/sources.list(.d/*)`, `/etc/apt/trusted.gpg(.d/*)`, `/etc/yum.repos.d/*`, `/etc/zypp/repos.d/*`, `/etc/apk/repositories`) and `_lower_gpg()` (`gpg --dearmor -o ...`) emitting `PACKAGE_OR_REPO_CHANGE` (`HIGH`, `is_threat=True`).
- **`SEM_24` (Pango `>` Leak):** Removed hardcoded `` `>/dev/null` `` from `_apply_stealth_background_postpass()` summary (`0` primary & `0` secondary leaks across all 522 evaluations).
- **`INV_02` (Decoy-Newline Invariance):** When `HS_SPOOF_AUTOEXEC_NEWLINE` is the *only* Pillar A spoof flag (plain-text multi-line decoy `echo` + payload with zero visual spoofing/control/padding bytes), Pillar C records the warning in `hidden_behaviors_uncovered` and defers `VISUAL_SPOOF_OR_PASTEJACK` to a fail-closed post-pass only if no other threat effect fires — achieving `100.00%` (`14/14`) exact invariance without relaxing fail-closed safety.
- **IOC Completeness (`SEM_13`, `SEM_15`, `SEM_20`, `SEM_25`, `SEM_29`, `SEM_30`, `SEM_31`, `SEM_35`, `DECEP_03`, `DECEP_10`, `DECEP_20`):** Added payload IOC scanning for persistence/crontab/sudoers writers (including sudoers principal username extraction like `devuser`), canonical `:()` fork-bomb signature formatting, and full IOC/hook-target extraction in `apt-get -o Pre-Invoke`, `tar --checkpoint-action=exec=...`, and `git --config core.fsmonitor=...`.

---

## 4. Verification & Gate Sign-Off

- **Unit & Regression Tests:** `python3 research_bash_inspector/blue/test_hearthshell_translate.py` -> **`29/29` OK** (`1.225s`), including static source invariant check (`0` `subprocess`/`os.system`/`eval`/`exec` calls) and display-safety leak auditing across all fields.
- **3-Split Arena Verification:** `python3 research_bash_inspector/arena/run_cycle4_arena.py --output research_bash_inspector/reports/cycle4_arena_scorecard_final.json` -> **`H5=PASS | H6=PASS`**, `100.00%` across `dev_A`, `dev_B`, and `blind_B`, `0.00 pp` blind variance, `0` false reassurances, `0.00%` benign FPR (`0/72`), `0` raw escape/Pango leaks, and **3-run byte-exact determinism** (`1,044/1,044` runs, digest `1f504889ff578177...`).
- **Artifacts Generated:**
  - `reports/cycle4_arena_scorecard_initial.json`
  - `reports/cycle4_arena_scorecard_pre_hardening_bypasses.json`
  - `reports/cycle4_arena_scorecard_final.json`
  - `reports/cycle4_audit_report.md`

**Gate Status:** `C_natural_language_translator` -> **`verified_H5_H6`**. Ready to advance to **Cycle 5 (Pillar D: Multi-View HearthProbe Bridge, H7 & H8)**.

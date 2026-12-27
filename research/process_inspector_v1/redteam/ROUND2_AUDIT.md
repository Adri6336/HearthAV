# HearthProc v1 — Law 5 Round 2 Root-Cause Generalization Re-Audit

- **Auditor role:** Independent Read-Only Red-Team Security Auditor (HearthAV Scientific Law 4 & Law 5)
- **Branch:** `research/proc/redteam` (merged `research/process-inspector-v1` at `ee0fee0` via `9dbfcfc`)
- **Write scope:** `research/process_inspector_v1/redteam/` only (**0** edits by auditor under `HearthAV/`)
- **Execution environment:** Air-gapped Linux KVM guest via `HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py exec`
- **Artifacts:** [round2_generalization.py](round2_generalization.py), [round2_report.json](round2_report.json)
- **Round 1 re-verification:** **85 / 85 passed (100.0%)**, 0 failed, 0 SHA-256 overlap
- **Round 2 verdict:** **`REVISE`** (3 `HIGH`, 2 `MEDIUM` residual generalization defects)

## Executive Summary

| Metric | Round 1 (re-run on `ee0fee0`) | Round 2 (new unseen probes) |
| --- | --- | --- |
| Total probes | **85** | **39** |
| Passed | **85** (100.00%) | **31** (79.49%) |
| Failed | **0** | **8** (20.51%) |
| Benign twins (`HIGH`/`CRITICAL` FPs) | **6 / 6 passed** (0 FPs) | **4 / 4 passed** (0 FPs) |
| SHA-256 overlap vs dev corpus (343 hashes) | **0** | **0** |
| SHA-256 overlap vs Round 1 (85 hashes) | N/A | **0** |

### Major Remediations Independently Verified

- All 16 Round 1 root causes (`RC-01`–`RC-16`) passed **85/85** on re-run inside the KVM guest.
- **ReDoS (`RC-08`):** 64 KiB repeated `"a://" * 16384` redacted in **7.22 ms** (down from 3,549.9 ms in Round 1).
- **Strict `prctl` AST allowlist (`RC-03`):** `from ctypes import CDLL`, byte concat `b'kworker' + b'/0:0'`, extra statements, `b'systemd-oomd'`, and `LoadLibrary` + `string_at` were all rejected and emitted `py_ast_memory_loader`.
- **`io_uring` & `SENSITIVE_CLIENT_EXEMPT` (`RC-04`/`RC-05`):** Unowned `/opt/custom/postgres` (`io_uring`) and `/opt/custom/ssh` (sensitive read + egress) were properly flagged; packaged `haproxy`, `scp`, `git`, and `find` twins stayed `INFO`.
- **Gzip streaming & SQLite healing (`RC-10`/`RC-14`):** Truncated corrupt `.gz` raised cleanly (`EOFError`) with `gzip.GzipFile` + `O_NOFOLLOW` confirmed; 0-byte corrupt SQLite cache self-healed (`cold_built` → `warm`).
- **UI entity truncation & BiDi isolates (`RC-15`):** `a'b"c<d>e` at `max_len=14` rendered cleanly as `a&#39;b&quot;…`; `U+2068`/`U+2069` isolates were stripped completely.
- **Secret redaction generalization (`RC-09`):** `--proxy-pass=`, `-pMyLongPassR2_22`, `Authorization: ApiKey`, `STRIPE_SECRET_KEY=`, nested JSON `{"auth":{"client_secret":"..."}}`, and `NODE_OPTIONS` `?access_token=` were all redacted.

---

## New Residual Root Causes (`RC-17` – `RC-21`)

### `RC-17` — HIGH: Unowned `/opt/` daemon masquerade & case-variant daemon `comm` bypass
- **Location:** `HearthAV/src/monitoring/proc_inspect_rules.py:30-42, 496-505, 519-534, 623-625`
- **Probes:** `R2_MASQ_04_OPT_FAKE_POLKITD`, `R2_MASQ_05_DAEMON_CASE_POLKITD`
- **Observed:** Both returned `codes=[]`, `level="INFO"`, `score=0.0`.
- **Root cause:**
  1. `TRUSTED_SYSTEM_BIN_PREFIXES` includes `"/opt/"` and `"/usr/local/bin/"`, and rule #5 checks `name_mismatch or not _is_trusted_path(exe_path) or _is_untrusted_path(exe_path)` without requiring `package` ownership when a binary shares a system daemon basename (`exe_base == spoof_daemon`). An attacker dropping an unowned `/opt/custom/polkitd` (or `/usr/local/bin/sshd`) completely bypasses `masquerade.daemon_untrusted_exe_path`.
  2. `_matches_daemon_name` checks `stripped in SYSTEM_DAEMON_NAMES` case-sensitively, so `comm="POLKITD"` on `/usr/bin/python3` evades daemon masquerade detection (inconsistent with `_is_benign_prctl_set_name`, which lowercases).
- **Fix:** Lowercase daemon comparisons in `_matches_daemon_name` and require `bool(package)` (or exclude `/opt/` and `/usr/local/` from trusted daemon paths) when `spoof_daemon` matches.

### `RC-18` — HIGH: Embedded NUL-byte C-string truncation bypasses daemon & `prctl` checks
- **Location:** `HearthAV/src/monitoring/proc_inspect_rules.py:334-343, 519-534`; `HearthAV/src/hearthshell/hearthshell_python_ast.py:1185-1215`
- **Probes:** `R2_MASQ_06_DAEMON_NUL_DBUS`, `R2_PRCTL_05_NUL_TRUNC_DBUS`
- **Observed:**
  - `R2_MASQ_06_DAEMON_NUL_DBUS` (`comm="dbus-daemon\x00x"` on `/usr/bin/python3`): `codes=[]`, `level="INFO"`.
  - `R2_PRCTL_05_NUL_TRUNC_DBUS` (`import ctypes; ctypes.CDLL(None).prctl(15, b'dbus-daemon\x00x', 0, 0, 0)`): `whitelisted=True`, `ast_threat_evidence=[]`!
- **Root cause:** On Linux, `prctl(PR_SET_NAME, ...)` reads a **NUL-terminated** C string, so `b'dbus-daemon\x00x'` sets `comm` to `dbus-daemon`. Both `_is_benign_prctl_set_name` (`raw_name.strip().lower()`) and `_matches_daemon_name` (`(comm or "").strip()`) fail to truncate at `\x00` (or reject NUL-containing literals outright), allowing exact-match `daemon_names` / `SYSTEM_DAEMON_NAMES` bypasses.
- **Fix:** Reject any `prctl` name literal containing `\x00` in `_is_benign_prctl_set_name` (and normalize `split("\x00", 1)[0].strip().lower()` in `_is_spoof_name` / `_matches_daemon_name`).

### `RC-19` — HIGH: `LD_LIBRARY_PATH` empty CWD entry & literal `?` traversal bypass in `_has_untrusted_ld_entry`
- **Location:** `HearthAV/src/monitoring/proc_inspect_rules.py:453-464`
- **Probes:** `R2_ENV_04_LD_LIBPATH_EMPTY_CWD`, `R2_ENV_06_LD_PRELOAD_QMARK_TRAV`
- **Observed:** Both returned `codes=[]`, `level="INFO"`, `score=0.0`.
- **Root cause:**
  1. `re.split(r"[:\s]+", (val or "").strip())` followed by `if not tok: continue` silently discards empty `:`-delimited components (`:/usr/lib/...`, `/usr/lib:`, `/usr/lib::/usr/lib64`). In glibc `ld.so`, an empty component in `LD_LIBRARY_PATH` resolves to `.` (the current working directory).
  2. `clean = tok.split("?", 1)[0]` strips everything after a literal `?`, even though `?` is a valid filename character on Linux POSIX filesystems — so `/usr/lib/a?/../../tmp/r2_qm.so` is truncated to `/usr/lib/a` and falsely treated as trusted.
- **Fix:** In `LD_LIBRARY_PATH`, treat leading/trailing `:` or consecutive `::` as an untrusted `.` entry; remove `split("?", 1)[0]` from path validation (redact query tokens only for display in `summarize_environ_keys`, not inside the security predicate).

### `RC-20` — MEDIUM: `mapped_libs` rule #7 omits `/.local/tmp/`
- **Location:** `HearthAV/src/monitoring/proc_inspect_rules.py:590-597`
- **Probes:** `R2_PATH_04_MAPPED_SO_LOCAL_TMP`
- **Observed:** `mapped_libs=["/home/tester/.local/tmp/r2_lib.so"]` returned `codes=[]`, `level="INFO"`.
- **Root cause:** `_is_untrusted_path()` (line 515) treats `"/.local/tmp/"` as untrusted, but `mapped_libs` rule #7 only checks `UNTRUSTED_EXEC_PREFIXES`, `"/memfd:"`, `"/.hidden/"`, and `"/.cache/"`.
- **Fix:** Reuse `_is_untrusted_path(norm_lib)` (plus `"/memfd:"` and `"/.hidden/"`) inside rule #7 so executable and mapped-library untrusted-path definitions stay strictly consistent.

### `RC-21` — MEDIUM: `-p` short-password prefix exclusion leaks passwords starting with `y`/`h`/`l`/`m`/`r`/`s`
- **Location:** `HearthAV/src/monitoring/proc_inspect_rules.py:271, 362`
- **Probes:** `R2_SEC_03_SHORT_P_LOWER_S`
- **Observed:** `mysql -psecretR2_33` leaked verbatim (`"mysql -psecretR2_33"`).
- **Root cause:** Line 362 exempts `item.startswith(("-py", "-ph", "-pl", "-pm", "-pr", "-ps"))` to avoid masking tool flags, which causes any attached password beginning with those six prefixes (such as `-psecret...`, `-phunter...`, `-pmy...`, `-pprod...`) to leak unredacted.
- **Fix:** Exempt only exact known non-secret flags (e.g. `-print`, `-profile`, `-prefix`, `-pid`, `-port`, `-path`, `-py`, `-ps`, `-pl`) rather than arbitrary 3-char prefixes, or gate `-p<val>` redaction on DB/CLI binaries (`mysql`, `mariadb`, `mysqldump`, `7z`, `unzip`, `zip`, `sshpass`).

---

## Verdict: **`REVISE`**

Remediation between Round 1 and `ee0fee0` was genuine and thorough (85/85 Round 1 closure, 31/39 on brand-new unseen Round 2 probes, 0 FPs on all 4 new benign twins, 7.22 ms ReDoS timing, 0-byte SQLite self-heal, streaming gzip). Because **3 `HIGH`** (`RC-17`, `RC-18`, `RC-19`) and **2 `MEDIUM`** (`RC-20`, `RC-21`) generalization defects remain—each requiring only a small, surgical root-cause fix—the honest Law 5 verdict is **`REVISE`**.

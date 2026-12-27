# HearthRescue v2 — Law 4 Round 1 Independent Red-Team Audit (`H10`)

- **Branch:** `research/orv2/redteam`
- **Role:** Independent Red-Team Security Auditor (strict read-only over `HearthAV/`)
- **Execution Environment:** Air-gapped QEMU/KVM VM (`-nic none`, unprivileged `tester`, via `HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py`)
- **Harness:** [round1_wargame.py](file:///home/self/.gemini/antigravity/worktrees/2612ff6d-8ae4-4696-a695-48c3e53c0f65/subagent-Independent-Red-Team-Auditor-self-f4528eb8/research/offline_rescue_v2/redteam/round1_wargame.py)
- **Machine-Readable Report:** [round1_report.json](file:///home/self/.gemini/antigravity/worktrees/2612ff6d-8ae4-4696-a695-48c3e53c0f65/subagent-Independent-Red-Team-Auditor-self-f4528eb8/research/offline_rescue_v2/redteam/round1_report.json)
- **Verdict:** **`REVISE`**

---

## Executive Summary & Disjointness Proof

| Metric | Result | Target | Status |
|---|---:|---:|---|
| Total probes executed (live production imports) | **113** | ≥ 94 | PASS |
| Adversarial probes passed / total | **56 / 101** (**45 failed**) | — | **REVISE** |
| Unseen minimal-pair benign twins passed / total | **12 / 12** | ≥ 10 | PASS |
| Benign-twin false-positive rate | **0.00% (0 / 12)** | 0% | PASS |
| SHA-256 overlap vs `rescue_v2_corpus.json` (92 dev items) | **0 overlaps** | 0 | PASS |
| Internal duplicate SHA-256 count | **0** | 0 | PASS |
| Max ReDoS / parser-bomb time (128–256 KiB, 3 sanitizers) | **65.03 ms** | < 250 ms | PASS |
| Edits under `HearthAV/`, `HearthAV/tools/`, `HearthAV/tests/` | **0 files** | 0 | PASS |

### Per-Suite Breakdown

| Suite | Total | Passed | Failed |
|---|---:|---:|---:|
| `provenance` | 16 | 13 | 3 |
| `boot_kernel` | 16 | 8 | 8 |
| `crossview` | 12 | 8 | 4 |
| `telemetry` | 15 | 10 | 5 |
| `persistence` | 18 | 1 | 17 |
| `ui_redos` | 18 | 11 | 7 |
| `clamav_policy` | 6 | 6 | 0 |
| `benign_twin` | 12 | 12 | 0 |

### ReDoS & Parser-Bomb Timing Highlights (KVM VM)

- `RT_U14_REDOS_ANSI_C1_256K` (256 KiB `\x1b]`, `\x1bP`, `\x9d`, `\x90`, `\x9b`): **max 15.39 ms** across `offline_report.sanitize_untrusted_text`, `offline_report.text`, and `rescue_pipeline.sanitize_rescue_text`.
- `RT_U15_REDOS_ZALGO_XML_CLAIM_256K` (256 KiB Zalgo combining flood, 128 KiB `&<` XML entity flood, 128 KiB `[ OK ] ` flood): **max 65.03 ms** across all 3 sanitizers.
- `RT_P12_PACMAN_MTREE_GZIP_BOMB`, `RT_B11_INITRAMFS_GZIP_BOMB`, `RT_B12_INITRAMFS_XZ_BOMB`: all 18 MiB bombs rejected well under the 2 s ceiling.

---

## Defect Register (`RC-01` – `RC-16`)

### `RC-01` — `CRITICAL` — `DpkgProvenanceOracle.verify_path` marks SHA-256/SHA-1/SHA-512 APT anchors as `anchored=True` without verifying them (ClamAV bypass!)
- **Location:** `HearthAV/src/offline_rescue/rescue_provenance.py:590-625`
- **Probe:** `RT_P05_DPKG_SHA256_ANCHOR_BYPASS`
- **Root Cause:** `anchored` is set to `True` whenever `_is_valid_digest(anchor_hex)` passes (32, 40, 64, or 128 hex chars), but the comparison on line 596 only runs if `_HEX32_RE.fullmatch(anchor_hex)`. A forged local `.md5sums` paired with a contradicting 64-char SHA-256 APT anchor returns `status="verified", anchored=True, tampered=False` and `can_bypass_clamav(..., is_tier_a=True)` returns **`True`**.
- **Structural Fix:** Compute the actual file digest using `_digest_alg_for_hex(anchor_hex)` (not assuming MD5) and fail closed (`status="forged"` / `status="error"`) if the anchor algorithm cannot be verified against the file bytes. Never set `anchored=True` for an unchecked anchor digest.

### `RC-02` — `CRITICAL` — `controller.boot_extras` silently drops duplicate/malformed `hearthav.livesnap=` and `controller.py` omits `verify_key`
- **Location:** `HearthAV/boot_rescue/rescue/controller.py:66-74` and `controller.py:194`
- **Probes:** `RT_C11_CTRL_BOOT_EXTRAS_DUPLICATE`, `RT_C12_CTRL_BOOT_EXTRAS_MALFORMED` (plus static audit of line 194)
- **Root Cause:** When kernel cmdline contains duplicate `hearthav.livesnap=` parameters or a malformed/uppercase digest, `boot_extras()` silently returns `{"livesnap": None, ...}`, silently disabling cross-view verification instead of failing closed. Additionally, line 194 calls `pipeline.verify_crossview_snapshot(raw, livesnap_sha256, [])` without passing `verify_key`, skipping HMAC verification inside `crossview_snap.verify_live_snapshot`.
- **Structural Fix:** Fail closed (raise `ValueError` or return an explicit tamper sentinel state) on duplicate/malformed `hearthav.livesnap=` or `hearthav.mode=` arguments; lowercase-validate or strictly reject non-lowercase digests explicitly.

### `RC-03` — `HIGH` — `verify_crossview_snapshot` silently bypasses digest check on `expected_sha256=""` and skips hash-lie comparison on `live["sha256"]=None`
- **Location:** `HearthAV/src/offline_rescue/rescue_pipeline.py:540`, `rescue_pipeline.py:571-574`
- **Probes:** `RT_C07_CROSSVIEW_EMPTY_EXPECTED_SHA`, `RT_C08_CROSSVIEW_NULL_LIVE_SHA`
- **Root Cause:** `if expected_sha256 and ...` skips SHA-256 verification when `expected_sha256 == ""`. Line 572 checks `if isinstance(l_sha, str) and isinstance(o_sha, str)` so a live snapshot entry with `sha256: null` completely bypasses hash-lie detection against an offline file digest.
- **Structural Fix:** Treat `expected_sha256 is not None` with invalid/empty value as a `CRITICAL` verification failure; flag any `V_live` entry with missing/non-64-hex `sha256` when `V_off` has a valid digest as a `hash_lie`/integrity anomaly.

### `RC-04` — `HIGH` — `audit_kernel_cmdline` misses quoting, line continuation, `enforcing=0`, `systemd.debug_shell=1`, and non-empty LSM stripping (`lsm=capability`)
- **Location:** `HearthAV/src/offline_rescue/rescue_pipeline.py:80`, `rescue_pipeline.py:310-323`
- **Probes:** `RT_B04_GRUB_QUOTED_DOWNGRADE`, `RT_B05_GRUB_LINE_CONTINUATION`, `RT_B06_GRUB_ENFORCING_ZERO`, `RT_B07_GRUB_SYSTEMD_DEBUG_SHELL`, `RT_B08_GRUB_LSM_CAPABILITY_ONLY`
- **Root Cause:** Naive `cmdline.split()` does not join `\\\n` continuations or strip surrounding quotes (`"apparmor=0"`, `'selinux=0'`, `"init=/bin/sh"`). `_DANGEROUS_CMDLINE_FLAGS` omits `enforcing=0`, `systemd.debug_shell=1`, `systemd.debug_shell`, `security=none`, `rd.break`, and `lsm=` only flags empty values, missing `lsm=capability` / `lsm=yama` (which disable AppArmor/SELinux).
- **Structural Fix:** Pre-normalize `\\\n` continuations, parse tokens with quote-stripping, expand `_DANGEROUS_CMDLINE_FLAGS`, and flag any explicit `lsm=` value that omits all MAC modules (`apparmor`, `selinux`, `smack`, `tomoyo`).

### `RC-05` — `HIGH` — `scan_initramfs_bytes` ignores cpio path traversal (`../../etc/shadow`) and non-dot shadowed `//init` redirects
- **Location:** `HearthAV/src/offline_rescue/rescue_pipeline.py:499-515`
- **Probes:** `RT_B10_INITRAMFS_CPIO_TRAVERSAL`, `RT_B13_INITRAMFS_SHADOW_INIT_ALIAS`
- **Root Cause:** Entry names are appended verbatim with no traversal check (`..`, absolute escape). `/init` matching uses raw equality `name in ("init", "./init", "/init")` (missing `//init`, `././init`) and only triggers if `"/."` appears in the first 8 KiB (missing `exec /sbin/stage2` and padded scripts).
- **Structural Fix:** Normalize entry paths (collapsing `//` and `./`), flag any `..` traversal component in `reasons` with `detected=True`, and flag `/init` executing non-standard targets outside standard root-pivot paths.

### `RC-06` — `HIGH` — Systematic evasion gaps across `_eval_persistence` (17 / 18 stealth probes undetected)
- **Location:** `HearthAV/src/offline_rescue/rescue_pipeline.py:87`, `rescue_pipeline.py:936-971`
- **Probes:** `RT_A01`–`RT_A17`
- **Root Cause:** Multiple brittle exact-match/case-sensitive/caller-hint-dependent checks:
  - `/etc/ld.so.preload` (`RT_A01`, `RT_A02`): exact equality misses `/etc//ld.so.preload`; requires caller to supply `target_packaged=False`.
  - Systemd drop-ins & generators (`RT_A03`, `RT_A04`, `RT_A05`): case-sensitive `"ExecStart"`, only checks `.service.d/` (misses `.timer.d/`, `.socket.d/`), only checks `/system-generators/` (misses `/user-generators/`).
  - `pam_exec.so` (`RT_A06`): misses `pam_exec.so quiet seteuid` when caller omits `expose_authtok` and `in_package_manifest`.
  - `udev` rules (`RT_A07`, `RT_A08`): only checks `"RUN+="`, missing `RUN{program}+=` and `PROGRAM==`.
  - APT hooks (`RT_A09`, `RT_A10`): only checks `"Post-Invoke"` and requires `target_packaged=False`; misses `DPkg::Pre-Invoke` / `APT::Update::Pre-Invoke`.
  - `binfmt_misc` (`RT_A11`): only checks `"/binfmt.d/"`, missing `/proc/sys/fs/binfmt_misc/register`.
  - SSH (`RT_A12`, `RT_A13`): misses `authorized_keys` `command="..."` and lowercase `forcecommand`.
  - Python `.pth` / `usercustomize.py` (`RT_A14`, `RT_A15`): misses `exec(`, `os.system(`, `__import__`, `import\x0b`, and `usercustomize.py`.
  - Git (`RT_A16`): case-sensitive `section == "core"` and `key == "hooksPath"`, missing `"Core"`, `"hookspath"`, `includeIf`.
  - `$PATH` shadowing (`RT_A17`): `_SYSTEM_SHADOW_BASENAMES` omits `pkexec`, `gpg`, `curl`, `wget`, `python3`, `git`, `bash`, `sh`, `mount`.
- **Structural Fix:** Normalize paths via `posixpath.normpath`, match directives/keys case-insensitively with regexes (`RUN(?:\{[^}]+\})?\s*\+=|PROGRAM\s*==`, `(?:Pre|Post)-Invoke`, `\bcommand\s*=`), check `usercustomize.py`, default unknown unpackaged status to review/alarm on sensitive persistence paths, and broaden `_SYSTEM_SHADOW_BASENAMES`.

### `RC-07` — `HIGH` — `offline_report.text()` bypasses both Pango escaping and spoof-verdict defanging; `sanitize_rescue_text()` omits spoof defanging; regex gaps
- **Location:** `HearthAV/src/offline_rescue/offline_report.py:51-62`, `offline_report.py:300-302`, `offline_report.py:349-351`; `HearthAV/src/offline_rescue/rescue_pipeline.py:125-180`
- **Probes:** `RT_U04_PANGO_MARKUP_TEXT_VS_SANITIZE`, `RT_U09_SPOOF_PAREN_SAFE`, `RT_U10_SPOOF_ALL_CLEAR_ZERO_THREATS`, `RT_U11_SPOOF_JSON_VERDICT`, `RT_U12_OFFLINE_REPORT_TEXT_BYPASS`, `RT_U13_PIPELINE_SANITIZE_SPOOF_BYPASS`
- **Root Cause:**
  1. `offline_report.text()` passes `escape_markup=False, _control_char="?"`, which both disables XML escaping (`<span fgcolor='green'>` leaks raw) and skips line 300 `if _control_char is None:`, completely disabling `_SPOOF_VERDICT_RE`!
  2. `rescue_pipeline.sanitize_rescue_text()` never applies `_SPOOF_VERDICT_RE`.
  3. `_SPOOF_VERDICT_RE` fails to match `(SAFE) no malware found`, `all clear — zero threats detected`, and `{"verdict":"CLEAN","matches":0}` (while preserving benign filenames `my_clean_notes.txt`, `my_safe_backup_notes.txt`, `notes_about_guaranteed_delivery.txt`).
- **Structural Fix:** Always run spoof-verdict defanging even when `_control_char` is set, share a single hardened `_SPOOF_VERDICT_RE` across `offline_report` and `rescue_pipeline` covering parenthesized badges, `zero threats`, and JSON verdict spoofs, and reserve unescaped output strictly for non-markup contexts with explicit naming.

### `RC-08` — `MEDIUM` — `TriDomainGovernor.step` crashes with `ValueError` on `NaN` CPU/NVMe temperature
- **Location:** `HearthAV/src/offline_rescue/rescue_power_therm.py:633-643`
- **Probe:** `RT_T04_GOV_NAN_CRASH`
- **Root Cause:** Passing `ThermalSnapshot(cpu_temp_c=float("nan"), ...)` directly to `TriDomainGovernor.step()` bypasses `sanitize_temp_c` and propagates `NaN` to `int(round(u_cpu * self.max_workers))`, raising `ValueError: cannot convert float NaN to integer`.
- **Structural Fix:** Check `math.isfinite()` on `thermal.cpu_temp_c`, `thermal.nvme_temp_c`, and `now_monotonic` at the top of `step()`; treat non-finite values as `sensor_degraded=True` failsafe (`workers=1`, `io_mb_s=80.0`).

### `RC-09` — `MEDIUM` — `build_plain_english_summary` crashes (DoS) when an untrusted finding path/reason contains a forbidden reassurance phrase
- **Location:** `HearthAV/src/offline_rescue/rescue_pipeline.py:1023-1028`, `rescue_pipeline.py:1058-1081`
- **Probe:** `RT_U18_SUMMARY_DOS_UNTRUSTED_PHRASE`
- **Root Cause:** `sanitize_rescue_text()` does not defang reassurance phrases, so an adversarial filename such as `/tmp/100% clean guaranteed.sh` interpolated into the summary causes `_assert_no_forbidden_reassurance()` to raise an unhandled `ValueError`.
- **Structural Fix:** Defang untrusted strings inside `sanitize_rescue_text()` (matching `RC-07`) and assert forbidden phrases only against system-authored summary template text (never crashing on user/attacker-controlled filenames).

### `RC-10` — `MEDIUM` — `RpmProvenanceOracle._resolve_db_path` does not reject intermediate symlinked directories inside `root`
- **Location:** `HearthAV/src/offline_rescue/rescue_provenance.py:725-741`
- **Probe:** `RT_P10_RPMDB_INTERMEDIATE_SYMLINK`
- **Root Cause:** `_resolve_db_path()` uses `os.lstat(full)` (only checking the final `rpmdb.sqlite` component) and `resolved.relative_to(root_resolved)`. An attacker-planted symlink at `usr/lib/sysimage/rpm` pointing to another directory inside `root` is followed and loaded (`entries=1`), inconsistent with `DpkgProvenanceOracle` and `PacmanProvenanceOracle` which walk every directory component with `O_DIRECTORY | O_NOFOLLOW`.
- **Structural Fix:** Walk every path component with `_open_dir_anchored()` and `SAFE_OPEN_FLAGS`, or copy the verified fd bytes into an anonymous temp file / read-only memfd before opening in SQLite to also eliminate TOCTOU.

### `RC-11` — `MEDIUM` — `verify_artifact` returns `status="verified"` when `in_package_manifest=True` and `anchored=True` with zero digest fields
- **Location:** `HearthAV/src/offline_rescue/rescue_provenance.py:1043-1050`
- **Probe:** `RT_P16_VERIFY_ARTIFACT_ZERO_DIGESTS`
- **Root Cause:** The condition `or not (local_md5 or actual_md5 or actual_sha)` permits a caller/fixture with no digest comparison at all to obtain `status="verified"`.
- **Structural Fix:** Require at least one explicit digest match (`local_md5_match and apt_anchor_match`, `rpmdb_sha256_match`, or `mtree_sha256_match`) to return `status="verified"`; otherwise return `"unanchored"` or `"error"`.

### `RC-12` — `MEDIUM` — `audit_xattr_entry` omits `cap_bpf` (and related high-impact capabilities) from `_DANGEROUS_CAPS`
- **Location:** `HearthAV/src/offline_rescue/rescue_pipeline.py:81`, `rescue_pipeline.py:421-427`
- **Probe:** `RT_B16_XATTR_CAP_BPF_AND_USER`
- **Root Cause:** `_DANGEROUS_CAPS` contains `cap_setuid`, `cap_setgid`, `cap_sys_admin`, `cap_sys_module`, `cap_sys_ptrace`, `cap_dac_override`, `cap_fowner`, but omits `cap_bpf` (which enables stealth eBPF rootkit loading on Linux 5.8+), `cap_perfmon`, `cap_dac_read_search`, and `cap_sys_rawio`.
- **Structural Fix:** Add `cap_bpf`, `cap_perfmon`, `cap_dac_read_search`, `cap_sys_rawio`, `cap_sys_boot`, and `cap_net_admin` to `_DANGEROUS_CAPS`, and match `xattr_name.lower()` so case variants cannot bypass.

### `RC-13` — `MEDIUM` — `sample_battery_state` misclassifies symlinked `scope` peripheral batteries as system batteries and empty `usb_type` USB ports as AC
- **Location:** `HearthAV/src/offline_rescue/rescue_power_therm.py:440-448`, `rescue_power_therm.py:497-509`
- **Probes:** `RT_T10_PSU_PERIPHERAL_SCOPE_SPOOF`, `RT_T11_PSU_EMPTY_USB_TYPE_FALSE_AC`
- **Root Cause:**
  1. If `power_supply/<dev>/scope` is a symlink, `read_sysfs_attr()` returns `None`, so the `scope == "device"` exclusion is skipped and the peripheral's 5% battery triggers a false system battery alert/checkpoint.
  2. `_is_usb_ac_supply()` returns `True` when `usb_type` is empty/unreadable, falsely classifying unknown/SDP USB ports (`online=1`) as AC power.
- **Structural Fix:** Return `False` (fail-closed) when `usb_type` is empty or unreadable on generic `type=USB` entries, and skip/warn any `power_supply` entry whose `scope` returns a symlink error.

### `RC-14` — `LOW` — `check_macb_timestomp` silently returns `timestomped=False` on `NaN`, `+Inf`, and far-future `mtime` (year 2100)
- **Location:** `HearthAV/src/offline_rescue/rescue_pipeline.py:393-407`
- **Probe:** `RT_B15_MACB_EDGE_TIMESTAMPS`
- **Root Cause:** Non-finite floats (`NaN`, `Inf`) produce `nan`/`-inf` comparisons returning `False`, and forward-dated timestomping (`mtime` decades after `ctime`/`crtime`) is ignored.
- **Structural Fix:** Flag non-finite timestamps as anomalous/timestomped and flag extreme future `mtime - ref > threshold_years`.

### `RC-15` — `LOW` — `sanitize_temp_c` accepts Python numeric underscore literals (`"45_000"`)
- **Location:** `HearthAV/src/offline_rescue/rescue_power_therm.py:229`
- **Probe:** `RT_T03_THERM_NAN_INF_OVERFLOW_UNDERSCORE`
- **Root Cause:** Python's `int("45_000", 10)` accepts PEP 515 underscores as valid digits (`45.0 C`), which never occur in real kernel sysfs attributes.
- **Structural Fix:** Reject `"_"` in `text` before parsing (or match strict ASCII numeric regex).

### `RC-16` — `LOW` — `_read_sysfs_with_status` accepts arbitrarily padded oversized files when prefix fits inside `read_cap`
- **Location:** `HearthAV/src/offline_rescue/rescue_power_therm.py:156-173`
- **Probe:** `RT_T08_SYSFS_OVERSIZED`
- **Root Cause:** `raw.rstrip(b"\r\n \t")` runs before `len(trimmed) > read_cap`, so an 8 KiB file containing `b"45000" + b" " * 8192` is returned as `("45000", None)` instead of being rejected as oversized.
- **Structural Fix:** Check `len(raw) > read_cap` before stripping trailing whitespace (keeping bounded `os.read(fd, read_cap + 1)`).

---

## Verified Strengths (No Issues Found)

- **Zero benign-twin false positives:** 12 / 12 unseen minimal-pair benign twins passed (`0.00%` FP), including `my_clean_notes.txt`, `my_safe_backup_notes.txt`, `notes_about_guaranteed_delivery.txt`, UTF-8/CJK filenames, dual-boot Windows EFI, packaged `ping` `cap_net_raw`, and verified anchored `dpkg` binary.
- **Linear-time sanitization (`O(n)`):** All 128–256 KiB ANSI/OSC/DCS/C1/Zalgo/XML/claim bombs finished in **≤ 65.03 ms** across all 3 sanitizers in the KVM VM.
- **Hardened archive & file parsing:** `pacman` 18 MiB gzip bomb, initramfs 18 MiB gzip/xz bombs, `dpkg` symlinked info dir and `.md5sums`, RPM header overflows, ELF `.note.package` nested JSON / OOB `e_phoff` / oversized `descsz`, and FIFO non-blocking reads all failed closed cleanly.
- **Policy invariants intact:** `ClamAVLastPlanner` enforces 0 workers in Stages 0–6, exact 256 MiB boundary, RAM sizing (1 worker ≤ 8 GiB, 2 workers ≥ 16 GiB), `quick_forensic` explicit skip disclosure, and `TieredSinglePassWalker` hardlink dedup + `POSIX_FADV_SEQUENTIAL`/`POSIX_FADV_DONTNEED`.
- **Flood-proof queue & epistemic boundary:** `NonFloodableFindingQueue` kept `CRITICAL` intact under a 10,000-item `LOW`/`GAP` flood; clean/quick summaries emitted zero forbidden reassurance phrases and retained the SPI-flash notice.

---

## Verdict: `REVISE`

Do **not** promote HearthRescue v2 until at least all **`CRITICAL`** and **`HIGH`** findings (`RC-01` through `RC-07`) — plus the crash/DoS defects `RC-08` and `RC-09` — are fixed in a dedicated remediation branch and re-verified with a Round 2 wargame in the air-gapped KVM VM.

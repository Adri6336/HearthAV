# HearthRescue v2 — Law 5 Round 2 Independent Generalization Audit (`H11`)

- **Branch:** `research/orv2/redteam` (merged `research/offline-rescue-v2` @ `0d0620c`)
- **Role:** Independent Red-Team Security Auditor (strict read-only over `HearthAV/`)
- **Execution Environment:** Air-gapped QEMU/KVM VM (`-nic none`, unprivileged `tester`, via `HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py`)
- **Harnesses:**
  - Round 1 Re-verification: [round1_wargame.py](file:///home/self/.gemini/antigravity/worktrees/2612ff6d-8ae4-4696-a695-48c3e53c0f65/subagent-Independent-Red-Team-Auditor-self-f4528eb8/research/offline_rescue_v2/redteam/round1_wargame.py) → [round1_reverify.json](file:///home/self/.gemini/antigravity/worktrees/2612ff6d-8ae4-4696-a695-48c3e53c0f65/subagent-Independent-Red-Team-Auditor-self-f4528eb8/research/offline_rescue_v2/redteam/round1_reverify.json)
  - Round 2 Unseen Generalization: [round2_generalization.py](file:///home/self/.gemini/antigravity/worktrees/2612ff6d-8ae4-4696-a695-48c3e53c0f65/subagent-Independent-Red-Team-Auditor-self-f4528eb8/research/offline_rescue_v2/redteam/round2_generalization.py) → [round2_report.json](file:///home/self/.gemini/antigravity/worktrees/2612ff6d-8ae4-4696-a695-48c3e53c0f65/subagent-Independent-Red-Team-Auditor-self-f4528eb8/research/offline_rescue_v2/redteam/round2_report.json)
- **Verdict:** **`REVISE`**

---

## Executive Summary & Disjointness Proof

| Suite / Metric | Result | Target | Status |
|---|---:|---:|---|
| Round 1 re-verification (`RC-01`–`RC-16` fixes @ `0d0620c`) | **101 / 101 adv + 12 / 12 benign** | 100% | **PASS** |
| Round 1 max ReDoS timing (KVM VM) | **26.59 ms** | < 250 ms | **PASS** |
| Round 2 unseen generalization adversarial probes | **34 / 44 pass (10 fail)** | — | **REVISE** |
| Round 2 unseen minimal-pair benign twins | **8 / 8 pass (0 FP, 0.00%)** | 0% FP | **PASS** |
| Round 2 SHA-256 overlap vs `rescue_v2_corpus.json` (92) + `round1_report.json` (113) | **0 overlaps** | 0 | **PASS** |
| Round 2 internal duplicate SHA-256 count | **0** | 0 | **PASS** |
| Round 2 max ReDoS timing (256 KiB JSON spoof bomb) | **30.97 ms** | < 250 ms | **PASS** |
| Edits under `HearthAV/`, `HearthAV/tools/`, `HearthAV/tests/` | **0 files** | 0 | **PASS** |

### Round 2 Per-Group Breakdown

| Bug-Class Group | Total | Passed | Failed |
|---|---:|---:|---:|
| `RC01_RC10_RC11` (Provenance SHA-512, padding, non-hex, rel symlink chain, FDO empty digest) | 6 | 6 | 0 |
| `RC02_RC03` (Boot extras, short/wrong-len HMAC key, non-str digest, path norm) | 6 | 5 | 1 |
| `RC04` (Cmdline quoting, `lsm=lockdown,yama,bpf`, spaced `init =`, tabs, CRLF) | 5 | 4 | 1 |
| `RC05` (Initramfs `./../`, nested traversal, symlink `/init`, chained exec, dual cpio) | 5 | 2 | 3 |
| `RC06` (Alternate persistence stealth tricks) | 10 | 8 | 2 |
| `RC07_RC09` (UI spoofs, NBSP/fullwidth, JSON outcome, 256 KiB ReDoS, multi-phrase summary) | 7 | 4 | 3 |
| `RC08_RC13_RC15_RC16` (Gov `-inf`/`inf`/`dt<=0`, USB Unknown vs PD, `1_000`, pad65, MACB, xattr) | 5 | 5 | 0 |
| `benign_twin` (Unseen minimal-pair benign twins) | 8 | 8 | 0 |

---

## Confirmed Closed (`RC-01`–`RC-16` Verified on Both Round 1 & Hard Variants)

- **`RC-01`, `RC-10`, `RC-11`** (`provenance`): **6 / 6** unseen Round 2 probes passed — SHA-512 mismatch, uppercase/padded SHA-256 anchor, 64-char non-hex anchor, relative symlink chains across `rpm`/`dpkg`/`pacman`, empty-digest with `fdo_note`, and algorithm-mismatch anchor all failed closed.
- **`RC-08`, `RC-12`, `RC-13`, `RC-14`, `RC-15`, `RC-16`** (`telemetry` + `MACB` + `xattr`): **5 / 5** unseen Round 2 probes passed — `-inf`/`inf`/`neg`/`dt<=0` governor edges, `usb_type="Unknown"` vs `"Unknown [PD]"`, `"1_000"`, 65-byte trailing-space sysfs attribute, `NaN` `ctime` / `Inf` `crtime`, and `Security.Capability` + `cap_perfmon` all passed cleanly.
- **`RC-02`** (`controller.py`): `hearthav.mode=bogus`, uppercase/63-hex/whitespace `hearthav.livesnap=`, `<16`-byte HMAC key, and wrong-length HMAC key all rejected cleanly.

---

## New Round 2 Generalization Defects (`RC-17` – `RC-24` + static `RC-25`)

### `RC-17` — `HIGH` — `scan_initramfs_bytes` stops at the first `TRAILER!!!`, blinding Stage 3 to concatenated cpio initrd segments
- **Location:** `HearthAV/src/offline_rescue/rescue_pipeline.py:568-569`
- **Probe:** `R2_I05_INITRAMFS_CONCAT_CPIO`
- **Root Cause:** Real Linux initramfs images routinely concatenate an uncompressed early microcode cpio archive (`TRAILER!!!`-terminated) ahead of the main initrd cpio archive. `scan_initramfs_bytes` executes `break` on the first `TRAILER!!!`, so any shadowed `/init` or path traversal in subsequent concatenated archives is never inspected (`entries: ['kernel/x86/microcode/GenuineIntel.bin']`, `detected: False`).
- **Structural Fix:** After `TRAILER!!!`, skip NUL padding to the next 4-byte (or 512-byte) boundary and continue scanning if another `070701`/`070702` magic header (or compressed segment) follows, within the total `max_bytes` cap.

### `RC-18` — `HIGH` — `scan_initramfs_bytes` ignores symlinked `/init` redirects (`S_IFLNK`)
- **Location:** `HearthAV/src/offline_rescue/rescue_pipeline.py:553-595`
- **Probe:** `R2_I03_INITRAMFS_SYMLINK_INIT`
- **Root Cause:** The cpio parser never reads `c_mode` (`data[pos+14:pos+22]`). A symlink entry `init` (`0o120777`) targeting `/var/tmp/.rt2_init` has no `exec` keyword in its link target body and therefore passes with `detected: False`.
- **Structural Fix:** Parse `c_mode = int(data[pos+14:pos+22], 16)`. If `norm_name in ("init", "/init")` and `stat.S_ISLNK(c_mode)`, validate the resolved target against `_STANDARD_INITRAMFS_EXECS` (and flag non-standard or `..`/dot-hidden targets as `initramfs_shadow_init_redirect`).

### `RC-19` — `HIGH` — `_INITRAMFS_EXEC_RE` misses chained single-line `exec` redirects (`&& exec` / `; exec`)
- **Location:** `HearthAV/src/offline_rescue/rescue_pipeline.py:114`, `rescue_pipeline.py:585`
- **Probe:** `R2_I04_INITRAMFS_CHAINED_EXEC`
- **Root Cause:** `_INITRAMFS_EXEC_RE = r"(?m)^\s*exec\s+..."` requires `exec` at the start of a line, missing `cd / && exec /var/tmp/rt2_stage2 "$@"` or `true; exec /sbin/stage2`.
- **Structural Fix:** Allow command-separator prefixes `(?:^|[;&|]\s*|\b(?:then|do|else)\s+)\s*exec\s+` in `_INITRAMFS_EXEC_RE`.

### `RC-20` — `MEDIUM` — `_SYSTEMD_EXEC_RE` misses `Environment=LD_PRELOAD=` in systemd drop-ins
- **Location:** `HearthAV/src/offline_rescue/rescue_pipeline.py:116`, `rescue_pipeline.py:1053`
- **Probe:** `R2_A03_SYSTEMD_ENV_LD_PRELOAD`
- **Root Cause:** `_SYSTEMD_EXEC_RE` only matches `ExecStart*`, `ExecStop*`, and `ExecReload=`. An unpackaged drop-in injecting `Environment=LD_PRELOAD=/opt/.rt2/libcup.so` (or `EnvironmentFile=` / `ExecCondition=`) passes undetected.
- **Structural Fix:** Extend systemd drop-in matching to include `ExecCondition=`, `Environment=.*LD_PRELOAD=`, `Environment=.*LD_LIBRARY_PATH=`, and `EnvironmentFile=` (while keeping benign `Restart=always` clean).

### `RC-21` — `MEDIUM` — `_UDEV_EXEC_RE` misses `IMPORT{program}=` execution hooks
- **Location:** `HearthAV/src/offline_rescue/rescue_pipeline.py:117`, `rescue_pipeline.py:1058`
- **Probe:** `R2_A05_UDEV_IMPORT_PROGRAM`
- **Root Cause:** `_UDEV_EXEC_RE` matches `RUN+=`, `RUN{...}+=`, and `PROGRAM==?`, but omits `IMPORT{program}=`, which executes an arbitrary helper binary on udev events.
- **Structural Fix:** Add `IMPORT\{program\}\s*==?` (or `IMPORT\{[^}]{1,32}\}\s*=`) to `_UDEV_EXEC_RE` (while keeping `TAG+="uaccess"` clean).

### `RC-22` — `MEDIUM` — `_tokenize_cmdline` misses spaced `init = "/bin/bash"`
- **Location:** `HearthAV/src/offline_rescue/rescue_pipeline.py:355-361`
- **Probe:** `R2_B03_GRUB_SPACED_INIT_EQUALS`
- **Root Cause:** `shlex.split('init = "/bin/bash"')` produces three separate tokens (`["init", "=", "/bin/bash"]`), so `tok.startswith("init=")` never matches.
- **Structural Fix:** Re-join `key = value` token triples (or normalize `\s*=\s*` on known security keys) before evaluating cmdline flags.

### `RC-23` — `MEDIUM` — `_SPOOF_VERDICT_RE` misses digit `0 threats found`, `{"outcome":"CLEAN","findings":0}`, and fullwidth `[ＯＫ]`
- **Location:** `HearthAV/src/offline_rescue/offline_report.py:51-67` (shared by `rescue_pipeline.py`)
- **Probes:** `R2_U03_SPOOF_ZERO_DIGIT_THREATS`, `R2_U04_SPOOF_JSON_OUTCOME_CLEAN`, `R2_U05_SPOOF_NBSP_AND_FULLWIDTH`
- **Root Cause:**
  1. Only word forms `zero threats` / `no threats` match; digit `0 threats found` passes through (note: `100%\u00a0clean` NBSP **was** properly defanged).
  2. Only JSON keys `"verdict"` and `"status"` match; `"outcome":"CLEAN"` / `"findings":0` pass through.
  3. Fullwidth ASCII homoglyphs (`[\uff2f\uff2b]` → `[OK]`) are not NFKC-folded before matching.
- **Structural Fix:** Match against a NFKC-normalized copy (or fold fullwidth ASCII for spoof detection), add `\b0\s+threats?\b`, and generalize the JSON spoof pattern to `"verdict"|"outcome"|"result"`. Keep `normal_status_ok.log` unmangled.

### `RC-24` — `LOW` — `verify_crossview_snapshot` does not canonicalize paths before lookup (`//etc/passwd` misclassified as `hidden_paths`)
- **Location:** `HearthAV/src/offline_rescue/rescue_pipeline.py:643-655`
- **Probe:** `R2_C06_CROSSVIEW_PATH_NORM_HASH_LIE`
- **Root Cause:** `live_map` keys on raw `e["path"]` and looks up raw `off["path"]`, so `//etc/passwd` vs `/etc/passwd` fails closed (`valid=False, detected=True`), but attributes it to `hidden_paths` instead of `hash_lies`.
- **Structural Fix:** Canonicalize both `V_live` and `V_off` paths with `_canon_posix_path()` before building/querying `live_map`.

### `RC-25` — `LOW` (static observation) — `_PTH_EXEC_RE` lacks `re.MULTILINE` flag
- **Location:** `HearthAV/src/offline_rescue/rescue_pipeline.py:121`, `rescue_pipeline.py:1070`
- **Root Cause:** `R2_A08_PTH_COMMENT_THEN_IMPORT` was caught via `;\s*os.system(`, but a multi-line `.pth` file `# comment\nimport os` without a semicolon would not match `^` without `(?im)`.
- **Structural Fix:** Add `m` (`(?im)`) to `_PTH_EXEC_RE`.

---

## Verdict: **`REVISE`**

All 16 Round 1 defects (`RC-01`–`RC-16`) are verified fixed (`101/101` + `12/12` twins, `0` regressions, `0` FP, max ReDoS `30.97 ms`), and provenance/telemetry/governor hardening passed 100% of Round 2 generalization probes. However, **3 `HIGH` initramfs bypasses (`RC-17` concatenated cpio, `RC-18` symlinked `/init`, `RC-19` chained `exec`)** and **4 `MEDIUM` gaps (`RC-20`–`RC-23`)** should be closed before promoting HearthRescue v2.

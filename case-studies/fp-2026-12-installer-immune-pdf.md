# False-Positive Case Study: Upgrade Persistence, Repo-Tool Memory Freeze, and PDF XOR-Crib Escalation

- **Date:** 2026-12
- **Release baseline:** `4.1.0~rc2~dev6.4.5` (Unified eBPF/Rust core, HearthWall Autonomous, HearthGate Enforce, HearthImmune M2 stasis enabled, Enhanced monitoring)
- **Environment:** Linux `x86_64` desktop (systemd user session, cgroup v2)
- **Disposition:** All three cases confirmed benign false positives; captured here for future detection precision work.

---

## Case 1 — Installer Upgrade Triggering `sensor.persistence_write`

### Observed Signal
- **Rule:** `sensor.persistence_write` (`REVIEW`)
- **Accompanying signals within 2 seconds:**
  - `T+0s`: `startup.removed` on `/home/<user>/.config/systemd/user/default.target.wants/hearthav-desktop.service`
  - `T+97s`: `startup.added` on `/home/<user>/.config/systemd/user/default.target.wants/hearthav-desktop.service`
  - `T+99s`: `sensor.persistence_write` + `cue.mem_inspect` (HearthMesh targeted memory inspection cue) + `gate.review`
- **Summary shown to user:** *"A process attempted to change a sensitive or otherwise unusual startup or persistence target. Check whether this change was expected."*
- **Process:** Installer upgrade transaction (`<pid>`) refreshing user autostart / systemd user unit symlinks immediately after `hearthd.service` started.

### Root Cause
During an in-place HearthAV upgrade, `setup_desktop.py` writes and re-links `~/.config/systemd/user/default.target.wants/hearthav-desktop.service` and desktop autostart entries while `hearthd` is active. The kernel sensor (`sensor.bpf.c`) treats writes under `~/.config/systemd/user/` as `PERSISTENCE` / `SENSITIVE_PERSISTENCE` regardless of whether the writer is an authenticated HearthAV upgrade transaction, generating a noisy self-triggered review alert and downstream HearthMesh memory cue.

### Potential Improvements to Investigate
1. **Installer-lease correlation:** When a verified privileged upgrade/maintenance lease is active (or when the target path is HearthAV's own `hearthav-desktop.service` unit during a verified self-upgrade), tag the event as expected maintenance or lower it from `REVIEW` to an informational audit log entry instead of triggering a `cue.mem_inspect` escalation.
2. **Self-path attribution in reports:** Even when surfaced for audit transparency, surface the concrete persistence target category (e.g., *"HearthAV user service unit updated during setup"*) instead of the generic *"unusual startup or persistence target"* wording.

---

## Case 2 — Dev/Doc Tool Reading HearthAV Source Tree Frozen by HearthImmune (`immune.ml_frozen`)

### Observed Signal
- **Primary rule:** `mem.ai_apt_fileless_agent` (`REVIEW`, `/usr/bin/python3.10`, `<pid>`)
  - *"Fileless multi-stage credential/agentic exfiltration payload detected in interpreter memory"*
- **Response rule:** `immune.ml_frozen` (`REVIEW`, `/usr/bin/python3.10`, `<pid>`)
  - *"HearthImmune paused a high-risk process in reversible stasis (M2)."*
- **Containment telemetry (redacted):**
  - Backend: `pidfd_fallback`, `cgroup_path: null`
  - Freeze latency: `~31 ms`
- **Triggering workload:** Running HearthAV's own documentation generator (`python3 HearthAV/tools/gen_docs.py`) in a developer checkout of the HearthAV repository.

### Root Cause
`gen_docs.py` reads the entire HearthAV source tree into Python heap memory to build module graphs, ABI ledgers, and link checks. Because HearthAV's own source files (`mem_inspector_rules.py`, `hearthprobe`, `proc_inspect_rules.py`, etc.) contain literal malware signatures, credential path patterns, and agentic-exfiltration rule strings, HearthMem's live heap scanner matched HearthAV's own rule literals inside the Python interpreter's heap and classified the process as a fileless multi-stage payload, causing HearthImmune to `SIGSTOP` the process in M2 stasis (hanging the command until manually terminated).

### Potential Improvements to Investigate
1. **Rule-definition / static-analysis context filtering in HearthMem:** Distinguish raw data buffers containing security-tool rule tables (e.g., Python AST/source parsing reading files with zero network sockets, zero credential file handles, and no executable/anonymous RWX memory) from live fileless execution.
2. **Corroboration requirement before M2 stasis (`SIGSTOP`):** Require behavioral corroboration (e.g., actual network egress, credential-store access, `memfd`/anonymous-exec execution, or untrusted parent/origin) before allowing a heap-string match alone (`mem.ai_apt_fileless_agent`) to trigger `SIGSTOP` freeze on a local interpreter process.
3. **Self-signature / canary anti-reflection:** Avoid storing unmasked multi-token detection patterns in plain text in ways that self-match when scanned by HearthMem, or recognize documented developer/security-repo read-only workloads.

---

## Case 3 — Clean PDF Flagged as `probe.decode_exec` via 5-Byte XOR Crib Coincidence

### Observed Signal
- **Rule:** `probe.decode_exec` (`REVIEW`)
- **HearthProbe verdict:** `verdict=malicious`, `tier=T3`, `score=8.2`, `detected=True`
- **Subject:** Benign text/graphics PDF document (`<redacted-document>.pdf`, ~103 KiB, PDF 1.7)
- **Signals emitted:**
  1. `ACG_OBFUSCATED_EXEC` (`stage2`, severity `7.0`, `T1027+T1059`):
     - Carrier: `<redacted-document>.pdf!pdf_flate@28065`
     - `decode=['stage1_layer:xor_crib_len5:6520612428']`, `exec=['eval(']`
  2. `obf.xor_multibyte_recovered` (`stage1`, severity `5.5`, `T1027`):
     - `method=xor_crib_len5`, `key=0x6520612428`, recovered length `24 B`
  3. `obf.escaped_payload` (`stage1`, severity `2.5`, `T1027.010`):
     - Carrier: `<redacted-document>.pdf!pdf_flate@96119` — *"Decoded 24 hex/octal/unicode/percent escape sequences"*

### Forensic Verification of the PDF
- **Active PDF structures across raw bytes AND all 24 decompressed `/FlateDecode` streams:**
  - `/JavaScript`: `0`
  - `/JS`: `0`
  - `/OpenAction`: `0`
  - `/AA`: `0`
  - `/Launch`: `0`
  - `/EmbeddedFile`: `0`
  - `/XFA`: `0`
  - `/RichMedia`: `0`
  - Only `/FlateDecode` (24 streams) and `/ObjStm` (1 object stream) were present.
- **Content at `pdf_flate@28065` (object `58 0 obj`):**
  - A standard 31,564-byte PDF page drawing/content stream beginning with:
    ```text
    1 0 0 -1 0 792 cm
    q
    0.75 0 0 0.75 0 0 cm
    q
    q
    ```

### Root Cause
HearthProbe's Stage-1 `xor_crib_len5` ran a 5-byte repeating-key XOR crib attack using `"eval("` over the decompressed 31 KiB PDF page-drawing stream:
1. For any 5-byte window in a 31 KiB ASCII stream, XOR'ing with `"eval("` produces a 5-byte candidate key (here `0x6520612428`).
2. Across ~31,500 candidate positions, the probability that at least one 24-byte slice remains mostly printable ASCII after XOR'ing with a 5-byte key is non-trivial — and by construction, the 5-byte crib `"eval("` **always** appears verbatim in the XOR output because it was used to derive the key.
3. Stage 1 emitted `obf.xor_multibyte_recovered` for that 24-byte coincidence, and Stage 2 (`ACG_OBFUSCATED_EXEC`) treated the combination of Stage 1's own `xor_crib_len5` layer + the crib-induced `"eval("` token as a high-confidence (`T3`, score `8.2`) decode-and-execute payload.
4. Additionally, PDF content streams legitimately use octal/hex escapes (`\050`, `\051`, `<hex>` glyph strings), causing `obf.escaped_payload` to fire on a second stream (`pdf_flate@96119`).

### Potential Improvements to Investigate
1. **Circular crib-to-exec gating in Stage 1 / Stage 2:** Never count the crib token itself (`"eval("`) as an independent Stage-2 `exec` indicator unless the XOR-recovered buffer passes much stronger syntactic and structural checks beyond a 24-byte printable run:
   - Minimum recovered coherent length (e.g., `>= 48–64 B` of valid script syntax, not just 24 printable bytes).
   - Valid post-crib syntax (e.g., balanced call arguments / script grammar / second independent command or API token that was *not* part of the crib).
   - Entropy / printable-ratio / key-repetition validation across multiple key periods (5-byte key over 24 bytes is `< 5` periods — far too short to rule out random ASCII collisions over a 31 KiB buffer).
2. **PDF stream context awareness in container carving:**
   - Distinguish PDF page content streams (`cm`, `q`/`Q`, `BT`/`ET`, `Tf`, `Tj`/`TJ`, `re`, `f`, `m`/`l`) and font streams from `/JavaScript`/`/JS`/`/OpenAction`/`/AA`/`/EmbeddedFile` streams before running aggressive script-obfuscation heuristics (`xor_crib_len5`, `obf.escaped_payload`).
   - Treat PDF octal/hex text escapes inside page drawing streams as normal PDF syntax rather than `T1027.010` command obfuscation.

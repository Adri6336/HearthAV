# Protocol P3 — Continuous LangSec & AI/ML Supply-Chain Differential Fuzzing (`D4`)

**Metrics Covered:** `AM-19`, `AM-20`, `AM-21`, `AM-22`, `AM-23`, `AM-24`  
**Primary Surfaces:** `hearthprobe_polyglot.py`, `hearthprobe_archive_formats.py`, `hearthprobe_deep_stream.py`, `hearthprobe_deep_rules.py`, `hearthshell_words.py`, Rust `hearth-probe`

## 1. Objective

Validate that HearthAV parsers agree with real OS/runtime consumers (avoiding *parser-differential* blind spots), remain immune to algorithmic complexity DoS ($O(n^2)$ / ReDoS), never execute untrusted ML artifacts, and preserve Python↔Rust parity.

## 2. Sub-Protocols

1. **`AM-19` (`LPDR`, veto `<= 0.01`, target `0.00%` bypass, `N >= 299`):**
   - Run coverage-guided differential fuzzing (`libFuzzer`/`AFL++`/`atheris`) generating ELF/ZIP/TAR/PDF/shebang polyglots and malformed headers.
   - Compare HearthAV's verdict against the real consumer runtime (`ld.so`, `unzip`, `tar`, `pdftotext`, `/bin/sh`) inside an air-gapped container.
2. **`AM-20` (`SISLE`):** Test sparse files (`SEEK_DATA`/`SEEK_HOLE`) with planted payloads at multi-GiB offsets to confirm zero missed detections or offset drift.
3. **`AM-21` (`LEPR`):** Evaluate blind repeating-key XOR, base64/gzip multi-layer, and low-entropy padding obfuscations across `>= 10` independent encoding families.
4. **`AM-22` (`MLAR`, veto `>= 0.90`):** Fuzz zero-execution inspection of Pickle, PyTorch ZIP, Safetensors, and GGUF v2/v3 headers (hostile opcodes, oversized tensors, zip bombs) while asserting zero dynamic code execution under `strace`/`seccomp`.
5. **`AM-23` (`PBTC`, veto `<= 250 ms`):** Run nested brace/bracket/regex/comment bombs up to `128 KiB` against `hearthshell_words.py`, `hearthshell_parser.py`, and `hearthprobe_deep_rules.py` (guarding against regression of the Session-18 `O(n²)` fix).
6. **`AM-24` (`PIPR`):** With Rust `hearth-probe` compiled (`cargo test --workspace --locked --offline`), execute the full differential corpus through both Python and Rust pipelines and report exact verdict/score agreement.

## 3. Recording Results

Compute exact worst-case wall-clock quantiles, crash/timeout counts, and differential escape counts; record SHA-256 of the fuzz corpus seed archive and update `external_evidence_patch.json`.

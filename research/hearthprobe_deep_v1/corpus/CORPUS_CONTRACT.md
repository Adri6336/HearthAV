# HearthProbe Deep v1 — Corpus & Benchmark Contract (`Session 13`)

**Directory:** `research/hearthprobe_deep_v1/corpus/`  
**Branch:** `research/hpd1/corpus` (from `research/hearthprobe-deep-v1` @ `fbc02be`)  
**Safety:** 100% benign synthetic fixtures (RFC 2606 `*.example`, RFC 5737 TEST-NET IPs `198.51.100.x` / `203.0.113.x` / `192.0.2.x`, mock keys). Zero untrusted execution, zero EICAR written to disk.

---

## 1. Files

| File | Purpose |
| :--- | :--- |
| `build_deep_corpus.py` | Deterministic generator producing SHA-256-deduplicated `hearthprobe_deep_corpus.json`. |
| `hearthprobe_deep_corpus.json` | Canonical corpus covering all 10 KPI dimensions (`total_unique_items >= 180`, `duplicate_count == 0`). |
| `run_deep_benchmark.py` | CLI harness (`--model M0\|M1\|M2\|M3\|M4\|M5\|M6 --output /out/<report>.json`) computing all 10 KPIs + `overall_hpd_score_pct`. |
| `CORPUS_CONTRACT.md` | This contract (API surface for Streams A/B/C + corpus counts). |

---

## 2. Expected Module API Contract (Streams A / B / C)

`run_deep_benchmark.py` dynamically imports these modules for models `M3`–`M6` (handling minor optional kwargs cleanly via `inspect.signature`):

### `hearthprobe_deep_stream.py` (Stream A)
- `stream_deep_scan(path, *, budget_ms=None, power="auto", block_size=65536) -> dict`
  - Expected keys: `detected: bool` (or `threat_detected`), `tier: str`, `score: float` (or `score_100` / `risk_score_100`), `coverage_ratio: float` (0..1, or `coverage_pct`), `localized_offsets: list[int]`, `peak_py_heap_mib: float`, `early_exit: bool` (optional), `limits: list[str]`.
- `hypergeometric_hit_prob(total_blocks, sampled_blocks, target_blocks) -> float`

### `hearthprobe_deep_rules.py` (Stream A)
- `analyze_block_info_theory(data: bytes) -> dict`
  - Expected keys: `packed_or_opaque: bool` (or `is_opaque` / `suspicious` / `low_entropy_packed` / `detected`), `h1: float`, `h_even: float`, `h_odd: float`, `h_nz: float`, `comp_ratio: float`, `xor_detected: bool` (optional).
- `detect_repeating_xor(data: bytes) -> dict`
  - Expected keys: `detected: bool`, `key_len: int`, `key: bytes | str` (optional), `printable_ratio: float` (optional).
- `classify_file_nature(head: bytes, mid: bytes, tail: bytes, filename: str = "", size: int = 0) -> dict | str`
  - Expected keys if dict: `nature: str` (one of `elf_bin`, `shared_lib`, `script`, `config_text`, `archive_comp`, `media_font`, `ml_artifact`), `chameleon: bool` (optional).
- `audit_pickle_bytes(data: bytes) -> dict` (`threat: bool`, `findings: list[str]`)
- `audit_pytorch_zip(data: bytes) -> dict` (`threat: bool`, `findings: list[str]`)
- `audit_safetensors_bytes(data: bytes) -> dict` (`threat: bool`, `findings: list[str]`)
- `audit_gguf_bytes(data: bytes) -> dict` (`threat: bool`, `findings: list[str]`)
- `compute_subjective_opinion(mal_evidence, benign_evidence, parsed_coverage_ratio, semantic_clarity, *, is_opaque_unpacked=False) -> dict | object`
  - Expected fields/keys: `b`, `d`, `u`, `a`, `dissonance`, `risk_score_100` (optional).
- `render_plain_english_report(result: dict) -> str`
  - Must answer all 6 plain-English questions (`what`, `origin`, `risks`, `certainty/gaps`, `running status`, `next steps`), keep `FKGL <= 7.0`, `0.00` unexplained acronyms/100w, and contain zero `FORBIDDEN_REASSURANCE_PHRASES`.
- `FORBIDDEN_REASSURANCE_PHRASES: tuple[str, ...]`
- Optional: `sanitize_display_text(value, *, max_len=None) -> str` (falls back to `hearthprobe_explain.sanitize_display_text`).

### `hearthprobe_deep.py` (Stream B)
- `deep_probe_file(path, *, budget_ms=None, power="auto", check_live_proc=True, check_provenance=True, source="user") -> dict`
- `deep_probe_bytes(data, *, name="", budget_ms=None, power="auto", check_live_proc=False, check_provenance=False, source="user") -> dict`
  - Expected keys: `detected: bool`, `tier: str`, `score: float`, `risk_score_100: float`, `opinion: dict` (`b`, `d`, `u`, `a`, `dissonance`), `file_nature: str`, `coverage_ratio: float`, `plain_english: str`, `limits: list[str]`, `provenance: dict` (optional).

### `hearth_mesh_rules.py` (Stream C parity target)
- `CUE_DEEP_PROBE = "cue.deep_probe"` with `CUE_ENERGY_COST[CUE_DEEP_PROBE] == 4.50` and token cost `1.50` matched in `HearthAV/core/crates/hearth-fusion/src/mesh/{voi.rs,mod.rs}`.

---

## 3. KPI Formulas (`DEFENSE_METRICS_SPEC.md`)

- `LOC_score = clip(100 * (1 - max(0, loc_err_kib - 64.0) / 512.0), 0, 100)`
- `MONO_score = clip(100 - 10 * mono_viol, 0, 100)`
- `overall_hpd_score_pct = 0.16*der_pct + 0.12*(100-xor_btfr_pct) + 0.10*nat_acc_pct + 0.08*LOC_score + 0.08*MONO_score + 0.08*(100-frr_pct) + 0.08*(diss_auc*100) + 0.10*voi_beep_pct + 0.10*rq_uiinj_pct + 0.10*zreg_parity_pct`

---

## 4. Canonical Corpus Counts (`hearthprobe_deep_corpus.json`)

- **Size:** `1,184.5 KiB` (deterministic seed `20261227`)
- **Total unique items:** `202` (`>= 180`), **`duplicate_count = 0`**, **`blob_duplicate_count = 0`**
- **Breakdown:**
  - `der_probes`: `48` (6 bloated/large `40–512 MiB`, 4 split-64 KiB boundary, 4 Mantovani/b64 low-entropy, 7 repeating-key XOR lens `2/5/11/19/31/47/64`, 13 AI/ML Pickle/Sleepy-Pickle/PyTorch-ZIP/Safetensors/GGUF v2&v3, 10 LOTL & LLM-polymorphic Python/Bash/PWSH, 4 Chameleon masquerades)
  - `benign_twins`: `44` (12 synthetic x86-64 `.text`, 8 zlib/lzma/gzip/PRNG, 6 AI/ML benign twins, 12 benign scripts, 6 sparse/uniform large-file twins)
  - `nature_probes`: `42` (6 per family × 7 families: `elf_bin`, `shared_lib`, `script`, `config_text`, `archive_comp`, `media_font`, `ml_artifact`; tested intact and 256 B stripped `.png`/`.txt`-spoofed)
  - `monotonicity_cases`: `14` (× 4 evasion mutations each = 56 trials)
  - `capped_opaque_cases`: `14` (4 truncated `40M/64M/128M/4G`, 4 CSPRNG, 3 raw LZMA, 3 raw DEFLATE)
  - `dissonance_cases`: `18` matched triplets (`verified_os` vs `unverified_tmp` vs `tampered_os` with identical static scores)
  - `ui_spoof_cases`: `22` (ANSI CSI/OSC/DCS, C1 CSI/OSC, BiDi RLO/LRO/isolates, Unicode Tags, LF/CRLF/TAB/LS/PS, Pango XML, ZWJ/ZWSP, NUL+4 KiB tail, NFKC homoglyph, 256 KiB combining-mark ReDoS bomb)
  - `voi_stream_events`: deterministic 60-minute spec (`5,000` routine + `120` dev storm + `12` grey-zone threats = `5,132` events)

### Host Smoke Baseline (`M0` / `M1` / `M2`)

| Model | Elapsed | `DER` | `XOR_BTFR` | `NAT_ACC` | `LOC_ERR` | `MONO` | `FRR` | `DISS_AUC` | `VOI_BEEP` | `RQ_UIINJ` | `ZREG_PARITY` | `OVERALL` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `M0` | `11.94s` | `25.0%` | `0.0%` | `50.0%` | `524288.0 KiB` | `0` | `100.0%` | `0.5` | `8.33%` | `50.0%` | `100.0%` | `48.83%` |
| `M1` | `12.20s` | `25.0%` | `0.0%` | `50.0%` | `524288.0 KiB` | `0` | `100.0%` | `0.5` | `25.0%` | `50.0%` | `100.0%` | `50.50%` |
| `M2` | `12.30s` | `39.58%` | `13.64%` | `50.0%` | `524288.0 KiB` | `0` | `100.0%` | `0.5` | `45.0%` | `50.0%` | `100.0%` | `53.20%` |

*(UI anti-spoof: `22/22` neutralized, 256 KiB ReDoS bomb `9.54 ms < 250 ms`. `gen_docs.py --check`: `exit_0`.)*

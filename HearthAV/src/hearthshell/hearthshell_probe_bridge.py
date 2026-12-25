# SPDX-License-Identifier: GPL-2.0-only
"""Check recovered commands and embedded data with HearthProbe in memory.

Synthetic filename inference, pipeline emulation, and AST blob extraction live in
`hearthshell_probe_extract.py`; all symbols are re-exported here for compatibility.
"""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass, field
from typing import Any

import hearthshell_binary_explain as hs_bin
import hearthshell_rating as hs_rating
import hearthshell_translate as hs_translate
from hearthshell_probe_extract import (
    MAX_PROBE_VIEWS,
    MAX_TOTAL_PROBE_BYTES,
    MAX_VIEW_BYTES,
    ProbeView,
    _ALL_INTERP_SINKS,
    _AWK_BINS,
    _DECOMPRESS_BINS,
    _GENERIC_TARGET_EXTS,
    _HIGH_SIGNAL_SCRIPT_EXTS,
    _INLINE_B32_CALL_RE,
    _INLINE_B64_CALL_RE,
    _INLINE_B85_CALL_RE,
    _INLINE_HEX_CALL_RE,
    _INLINE_NODE_BUF_B64_RE,
    _INLINE_WRITE_TARGET_RE,
    _INTERP_EXT_MAP,
    _INTERP_INLINE_FLAGS,
    _MAX_CANDIDATE_VIEWS,
    _MAX_FLOOD_DECOY_VIEWS,
    _SAFE_EXTENSION_ALLOWLIST,
    _SAFE_MANIFEST_BASENAMES,
    _SUSPICIOUS_VIEW_TOKENS_RE,
    _WRITE_REDIR_OPS,
    _apply_pipeline_stage,
    _cmd_basename,
    _emulate_safe_sed_strip,
    _eval_echo_bytes,
    _eval_printf_bytes,
    _expand_simple_vars_in_heredoc,
    _extension_from_target_path,
    _extract_herestring_from_redirs,
    _extract_inline_interpreter_decoded_blobs,
    _extract_write_target_from_redirs,
    _infer_magic_extension,
    _infer_manifest_from_content,
    _infer_text_extension,
    _safe,
    _safe_b64_multichunk,
    _score_candidate_priority,
    _str_to_raw_bytes,
    _walk_ast_heredocs_and_vars,
    extract_heredoc_and_inline_blobs,
    infer_synthetic_filename,
    run_python_hearthprobe_bytes,
)

_HEARTHPROBE_TIER_NUM: dict[str, int] = {"T0": 0, "T1": 1, "T2": 2, "T3": 3, "T4": 4}

# Effect-type -> baseline MITRE ATT&CK technique IDs (augments HearthProbe MITRE tags)
_EFFECT_TYPE_MITRE: dict[str, tuple[str, ...]] = {
    hs_translate.EFFECT_REMOTE_CODE_EXEC_PIPE: ("T1059.004", "T1105"),
    hs_translate.EFFECT_REVERSE_OR_BIND_SHELL: ("T1059.004", "T1071"),
    hs_translate.EFFECT_NETWORK_EXFIL_UPLOAD: ("T1041",),
    hs_translate.EFFECT_CREDENTIAL_SECRET_ACCESS: ("T1552",),
    hs_translate.EFFECT_PRIVILEGE_ESCALATION_AUTH: ("T1548",),
    hs_translate.EFFECT_PERSISTENCE_INSTALL: ("T1547",),
    hs_translate.EFFECT_DESTRUCTIVE_LOCAL_OP: ("T1485",),
    hs_translate.EFFECT_DEFENSE_EVASION_TAMPER: ("T1562",),
    hs_translate.EFFECT_ENV_HOOK_OR_MEMORY_LOADER: ("T1574.006",),
    hs_translate.EFFECT_GTFOBINS_PROXY_EXEC: ("T1218",),
    hs_translate.EFFECT_VISUAL_SPOOF_OR_PASTEJACK: ("T1036",),
    hs_translate.EFFECT_OBFUSCATION_OR_OPAQUE_EXEC: ("T1027",),
}

_FORBIDDEN_REASSURANCE_PHRASES: tuple[str, ...] = (
    "appears safe",
    "safe to run",
    "safe to paste",
    "harmless",
    "no risk",
    "completely safe",
    "benign command",
)




# ============================================================================
# Priority-Ranked Multi-View Builder
# ============================================================================


def _is_better_filename_hint(new_hint: str, old_hint: str) -> bool:
    """Prefer specific hints (.py, .desktop, .service, .elf, package.json) over generic (.txt, .sh)."""
    generic = (".txt", ".bin", ".sh")
    old_gen = any(old_hint.endswith(g) for g in generic)
    new_gen = any(new_hint.endswith(g) for g in generic)
    if old_gen and not new_gen:
        return True
    if new_hint in _SAFE_MANIFEST_BASENAMES.values() and old_hint not in _SAFE_MANIFEST_BASENAMES.values():
        return True
    return False


@dataclass
class _ViewCandidatePool:
    """SHA-256 deduplicated, priority-evicting candidate view pool."""

    max_views: int
    max_view_bytes: int
    max_total_bytes: int
    candidates: list[tuple[int, int, ProbeView]] = field(default_factory=list)
    sha_to_idx: dict[str, int] = field(default_factory=dict)
    budget_capped: bool = False
    encounter_seq: int = 0

    def add(
        self,
        view_id: str,
        kind: str,
        data: bytes,
        filename_hint: str,
        source_desc: str,
        *,
        target_hint: str = "",
        layer_id: int = 0,
        is_decoded: bool = False,
    ) -> bool:
        if not data:
            return False

        truncated = False
        payload = data
        if len(payload) > self.max_view_bytes:
            payload = payload[: self.max_view_bytes]
            truncated = True

        digest = hashlib.sha256(payload).hexdigest()
        prio = _score_candidate_priority(kind, payload, filename_hint, is_decoded=is_decoded)

        if digest in self.sha_to_idx:
            cidx = self.sha_to_idx[digest]
            old_prio, old_seq, existing = self.candidates[cidx]
            if existing.kind == "extracted_artifact" and _is_better_filename_hint(
                filename_hint, existing.filename_hint
            ):
                existing.filename_hint = filename_hint
                if target_hint and not existing.target_hint:
                    existing.target_hint = target_hint
            if prio > old_prio:
                self.candidates[cidx] = (prio, old_seq, existing)
            return False

        view = ProbeView(
            view_id=view_id,
            kind=kind,
            filename_hint=filename_hint,
            data=payload,
            sha256=digest,
            source_desc=source_desc,
            target_hint=target_hint,
            layer_id=layer_id,
            truncated=truncated,
        )
        if len(self.candidates) >= _MAX_CANDIDATE_VIEWS:
            self.budget_capped = True
            min_idx = min(range(len(self.candidates)), key=lambda i: (self.candidates[i][0], -self.candidates[i][1]))
            if prio <= self.candidates[min_idx][0]:
                return False
            self.sha_to_idx.pop(self.candidates[min_idx][2].sha256, None)
            self.encounter_seq += 1
            self.candidates[min_idx] = (prio, self.encounter_seq, view)
            self.sha_to_idx[digest] = min_idx
            return True

        self.encounter_seq += 1
        self.sha_to_idx[digest] = len(self.candidates)
        self.candidates.append((prio, self.encounter_seq, view))
        return True

    def select_within_budget(self) -> tuple[list[ProbeView], bool]:
        total_cand_bytes = sum(len(v.data) for _, _, v in self.candidates)
        is_flooded = len(self.candidates) > self.max_views
        if is_flooded or total_cand_bytes > self.max_total_bytes:
            self.budget_capped = True
            ranked = sorted(self.candidates, key=lambda item: (-item[0], item[1]))
        else:
            ranked = self.candidates

        selected: list[tuple[int, ProbeView]] = []
        total_bytes = 0
        low_prio_kept = 0
        for prio, seq, view in ranked:
            if len(selected) >= self.max_views:
                self.budget_capped = True
                break
            if is_flooded and prio <= 40:
                if low_prio_kept >= _MAX_FLOOD_DECOY_VIEWS:
                    self.budget_capped = True
                    continue
                low_prio_kept += 1

            remaining = self.max_total_bytes - total_bytes
            if remaining <= 0:
                self.budget_capped = True
                break
            if len(view.data) > remaining:
                if remaining < 16:
                    self.budget_capped = True
                    continue
                clipped = view.data[:remaining]
                view = ProbeView(
                    view_id=view.view_id,
                    kind=view.kind,
                    filename_hint=view.filename_hint,
                    data=clipped,
                    sha256=hashlib.sha256(clipped).hexdigest(),
                    source_desc=view.source_desc,
                    target_hint=view.target_hint,
                    layer_id=view.layer_id,
                    truncated=True,
                )
                self.budget_capped = True
            total_bytes += len(view.data)
            selected.append((seq, view))

        selected.sort(key=lambda pair: pair[0])
        views: list[ProbeView] = []
        final_art_idx = 0
        for _, v in selected:
            if v.kind == "extracted_artifact":
                final_art_idx += 1
                v.view_id = f"extracted_artifact_{final_art_idx}"
            views.append(v)
        return views, self.budget_capped


def _synthesize_cross_layer_script(
    pillar_b: dict[str, Any],
    decoded_text_snippets: list[str],
) -> bytes | None:
    """Join resolved commands, pipelines, and decoded shell snippets into a synthetic capability script."""
    synth_lines: list[str] = []
    seen_synth: set[str] = set()

    def _add_line(line: str) -> None:
        s = line.strip()
        if s and s not in seen_synth:
            seen_synth.add(s)
            synth_lines.append(s)

    def _format_cmd_with_redirs(rc: dict[str, Any]) -> str:
        base = str(rc.get("canonical_command", "")).strip()
        if not base:
            return ""
        redirs = rc.get("redirections") or []
        if not redirs:
            return base
        rparts: list[str] = [base]
        for r in redirs:
            op = str(r.get("op") or r.get("operator") or "")
            tgt = r.get("target")
            if isinstance(tgt, dict):
                tgt = tgt.get("raw", "")
            tgt_s = str(tgt or "").strip()
            if op and tgt_s:
                rparts.append(f"{op} {tgt_s}")
        return " ".join(rparts)

    rec_cmds: list[dict[str, Any]] = list(pillar_b.get("recovered_commands", []))
    pipe_buf: list[str] = []
    pipe_lid: int | None = None
    last_pidx = -1
    for rc in rec_cmds:
        lid = int(rc.get("layer_id", 0))
        in_pipe = bool(rc.get("in_pipeline", False))
        pidx = int(rc.get("pipeline_index", 0))
        rendered = _format_cmd_with_redirs(rc)
        if not rendered:
            continue
        if in_pipe:
            if pipe_buf and pipe_lid == lid and pidx == last_pidx + 1:
                pipe_buf.append(rendered)
                last_pidx = pidx
            else:
                if pipe_buf:
                    _add_line(" | ".join(pipe_buf))
                pipe_buf = [rendered]
                pipe_lid = lid
                last_pidx = pidx
        else:
            if pipe_buf:
                _add_line(" | ".join(pipe_buf))
                pipe_buf = []
                pipe_lid = None
                last_pidx = -1
            _add_line(rendered)
    if pipe_buf:
        _add_line(" | ".join(pipe_buf))

    canonical_script = str(pillar_b.get("canonical_script", ""))
    for ln in canonical_script.splitlines():
        if ln.strip() and not any(ln.strip() in existing for existing in synth_lines):
            _add_line(ln)
    for snippet in decoded_text_snippets:
        for ln in snippet.splitlines():
            _add_line(ln)

    if not synth_lines:
        return None
    return ("\n".join(synth_lines) + "\n").encode("utf-8", errors="replace")


def build_probe_views(
    raw_bytes: bytes,
    pillar_a: dict[str, Any],
    pillar_b: dict[str, Any],
    pillar_c: dict[str, Any] | None = None,
    *,
    max_views: int = MAX_PROBE_VIEWS,
    max_view_bytes: int = MAX_VIEW_BYTES,
    max_total_bytes: int = MAX_TOTAL_PROBE_BYTES,
) -> tuple[list[ProbeView], bool, list[str]]:
    """Extract, deduplicate (by SHA-256), and priority-rank all high-value views from Pillars A+B+C.

    Returns `(views, budget_capped, bomb_flags)`.
    """
    _ = pillar_c
    pool = _ViewCandidatePool(
        max_views=max_views,
        max_view_bytes=max_view_bytes,
        max_total_bytes=max_total_bytes,
    )
    artifact_counter = 0

    pool.add("raw_paste", "raw_paste", raw_bytes, "paste.sh", "exact pasted bytes", layer_id=0)

    logical_text = str(pillar_a.get("visual_forensics", {}).get("actual_logical_command", ""))
    if logical_text:
        pool.add(
            "despoofed_text",
            "despoofed_text",
            logical_text.encode("utf-8", errors="replace"),
            "paste.sh",
            "de-spoofed normalized logical text",
            layer_id=0,
        )

    for layer in pillar_b.get("layers", []):
        lid = int(layer.get("layer_id", 0))
        if lid <= 0:
            continue
        src = str(layer.get("source_text", ""))
        if not src.strip():
            continue
        chain = " -> ".join(str(x) for x in (layer.get("transform_chain") or []))
        pool.add(
            f"deobf_layer_{lid}",
            "deobf_layer",
            src.encode("utf-8", errors="replace"),
            f"layer_{lid}.sh",
            f"unwrapped Bash layer {lid}" + (f" ({chain})" if chain else ""),
            layer_id=lid,
            is_decoded=True,
        )

    extra_blobs, bomb_flags = extract_heredoc_and_inline_blobs(pillar_a, pillar_b)
    decoded_text_snippets: list[str] = []

    for blob in extra_blobs:
        bdata: bytes = blob["data"]
        if not bdata:
            continue
        artifact_counter += 1
        fname = infer_synthetic_filename(
            bdata,
            view_kind="artifact",
            index=artifact_counter,
            target_path=str(blob.get("target_path", "")),
            interpreter_hint=str(blob.get("interpreter_hint", "")),
            ext_hint=str(blob.get("ext_hint", "")),
        )
        added = pool.add(
            f"extracted_artifact_{artifact_counter}",
            "extracted_artifact",
            bdata,
            fname,
            str(blob.get("source_desc", "extracted blob")),
            target_hint=str(blob.get("target_path", "")),
            layer_id=int(blob.get("layer_id", 0)),
            is_decoded=bool(blob.get("is_decoded", False)),
        )
        if not added:
            artifact_counter -= 1
        elif fname.endswith(".sh") and b"\x00" not in bdata[:512]:
            decoded_text_snippets.append(bdata.decode("utf-8", errors="replace").strip())

    for art in pillar_b.get("extracted_artifacts", []):
        b64_val = art.get("content_b64")
        txt_val = art.get("content_text")
        bdata = b""
        if isinstance(b64_val, str) and b64_val:
            try:
                bdata = base64.b64decode(b64_val)
            except Exception:
                bdata = b""
        elif isinstance(txt_val, str) and txt_val:
            bdata = txt_val.encode("utf-8", errors="replace")
        if not bdata:
            continue

        artifact_counter += 1
        sug = str(art.get("suggested_filename", ""))
        ext_hint = ("." + sug.rsplit(".", 1)[-1]) if "." in sug else ""
        fname = infer_synthetic_filename(
            bdata,
            view_kind="artifact",
            index=artifact_counter,
            target_path="",
            interpreter_hint=str(art.get("artifact_type", "")),
            ext_hint=ext_hint,
        )
        art_src_tr = str(art.get("source_transform", "pillar_b_artifact"))
        art_tr_low = art_src_tr.lower()
        art_is_decoded = bool(art_tr_low) and (
            "heredoc" not in art_tr_low
            or any(
                k in art_tr_low
                for k in ("base64", "base32", "xxd", "gzip", "gunzip", "bzip2", "xz", "openssl", "rev", "tr", "sed", "decode")
            )
        )
        added = pool.add(
            f"extracted_artifact_{artifact_counter}",
            "extracted_artifact",
            bdata,
            fname,
            art_src_tr,
            layer_id=int(art.get("layer_id", 0)),
            is_decoded=art_is_decoded,
        )
        if not added:
            artifact_counter -= 1

    synth_bytes = _synthesize_cross_layer_script(pillar_b, decoded_text_snippets)
    if synth_bytes:
        pool.add(
            "synthesized_capability_view",
            "synthesized_capability_view",
            synth_bytes,
            "paste.sh",
            "synthesized cross-layer capability script",
            layer_id=0,
        )

    views, budget_capped = pool.select_within_budget()
    return views, budget_capped, bomb_flags


# ============================================================================
# Signal-to-Plain-English Descriptions & MITRE ATT&CK Extraction
# ============================================================================


def _split_mitre_tags(raw_mitre: str) -> list[str]:
    if not raw_mitre:
        return []
    out: list[str] = []
    for part in re.split(r"[+,;\s]+", raw_mitre.strip()):
        tok = part.strip()
        if re.fullmatch(r"T\d{4}(?:\.\d{3})?", tok):
            out.append(tok)
    return out


def _describe_probe_signal_plain_english(
    code: str,
    stage: str,
    view: ProbeView,
) -> str:
    """Produce a crystal-clear, display-safe plain-English explanation of a HearthProbe signal."""
    where = _safe(view.source_desc, max_len=80)
    if view.target_hint:
        where += f" targeting `{_safe(view.target_hint, max_len=90)}`"
    hint = _safe(view.filename_hint, max_len=64)
    safe_code = _safe(code, max_len=64)

    if code.startswith("polyglot.") or code.startswith("carve."):
        return (
            f"Deep inspection (`HearthProbe`) detected a disguised polyglot or embedded binary "
            f"payload (`{safe_code}`) inside `{hint}` ({where})."
        )
    if code == "archive.path_traversal":
        return (
            f"Deep inspection (`HearthProbe`) detected an archive with path-traversal entries (`../`) "
            f"inside `{hint}` ({where}) that can overwrite files outside the extraction folder."
        )
    if code.startswith("archive."):
        return (
            f"Deep inspection (`HearthProbe`) detected a suspicious archive payload (`{safe_code}`) "
            f"inside `{hint}` ({where})."
        )
    if stage == "stage3" or code.startswith(("elf.", "ebpf.", "wasm.", "pyc.", "jvm.", "lua_bc.", "binary.")):
        return (
            f"Deep binary analysis (`HearthProbe`) flagged suspicious executable/bytecode traits "
            f"(`{safe_code}`) inside hidden binary `{hint}` ({where})."
        )
    if code == "ACG_STAGED_REMOTE_EXEC":
        return (
            f"Deep inspection (`HearthProbe`) uncovered a hidden staged download-and-execute payload "
            f"inside `{hint}` ({where})."
        )
    if code == "ACG_CRED_EXFIL":
        return (
            f"Deep inspection (`HearthProbe`) uncovered credential theft and network exfiltration logic "
            f"inside `{hint}` ({where})."
        )
    if code == "ACG_NETWORK_SHELL":
        return (
            f"Deep inspection (`HearthProbe`) uncovered reverse/network shell code inside `{hint}` ({where})."
        )
    if code.startswith("ACG_PERSIST"):
        return (
            f"Deep inspection (`HearthProbe`) uncovered persistence/autostart installation logic "
            f"(`{safe_code}`) inside `{hint}` ({where})."
        )
    if code == "ACG_SUPPLY_CHAIN_HOOK":
        return (
            f"Deep inspection (`HearthProbe`) uncovered a malicious supply-chain install/agent hook "
            f"inside `{hint}` ({where})."
        )
    if code == "ACG_OBFUSCATED_EXEC":
        return (
            f"Deep inspection (`HearthProbe`) uncovered obfuscated dynamic code execution inside `{hint}` ({where})."
        )
    if code.startswith("obf.xor") or code == "obf.deep_nested_encoding":
        return (
            f"Deep inspection (`HearthProbe`) recovered XOR-encrypted or deeply nested hidden payload "
            f"(`{safe_code}`) inside `{hint}` ({where})."
        )
    if code.startswith("stat.") or stage == "stage4b":
        return (
            f"Statistical obfuscation analysis (`HearthProbe`) flagged an unknown heavily obfuscated loader "
            f"(`{safe_code}`) inside `{hint}` ({where})."
        )
    return (
        f"Deep inspection (`HearthProbe`) flagged malicious capability `{safe_code}` inside `{hint}` ({where})."
    )


def _is_high_confidence_hearthprobe_signal(sig: dict[str, Any]) -> bool:
    code = str(sig.get("code", ""))
    stage = str(sig.get("stage", ""))
    if stage in ("stage0", "stage2", "stage3", "stage4b"):
        return True
    if code in ("obf.xor_single_byte_recovered", "obf.xor_multibyte_recovered", "obf.deep_nested_encoding"):
        return True
    return False




# ============================================================================
# Pillar D Multi-Engine Scanning, Verdict Fusion & Narrative Enrichment
# ============================================================================


def _scan_views_and_binaries(
    views: list[ProbeView],
    active_rust_client: Any,
) -> dict[str, Any]:
    """Run Python HearthProbe, optional live Rust worker, and binary explainer across views."""
    effective_rust_enabled = active_rust_client is not None
    view_results: list[dict[str, Any]] = []
    all_probe_signals: dict[str, dict[str, Any]] = {}
    py_any_detected = False
    py_max_tier_num = 0
    py_max_score = 0.0

    rust_any_invoked = False
    rust_hits: list[str] = []
    rust_incomplete_count = 0
    rust_error_count = 0
    rust_total_latency_ms = 0.0
    rust_worker_pid: int | None = None

    probe_plain_findings: list[tuple[int, str]] = []
    probe_hidden_notes: list[str] = []

    for v in views:
        py_res = run_python_hearthprobe_bytes(v.data, v.filename_hint)
        if py_res["detected"]:
            py_any_detected = True
            tnum = _HEARTHPROBE_TIER_NUM.get(py_res["tier"], 0)
            if tnum > py_max_tier_num:
                py_max_tier_num = tnum
            if py_res["score"] > py_max_score:
                py_max_score = py_res["score"]

        view_py_codes: list[str] = []
        for sig in py_res["signals"]:
            code = str(sig.get("code", ""))
            stage = str(sig.get("stage", ""))
            sev = float(sig.get("severity", 0.0))
            mitre = str(sig.get("mitre", ""))
            detail = _safe(str(sig.get("detail", "")), max_len=200)
            view_py_codes.append(code)

            prev = all_probe_signals.get(code)
            prefer_new = (
                prev is None
                or sev > prev["severity"]
                or (
                    sev == prev["severity"]
                    and prev.get("view_kind") in ("raw_paste", "despoofed_text")
                    and v.kind in ("extracted_artifact", "deobf_layer")
                )
            )
            if prefer_new:
                all_probe_signals[code] = {
                    "code": code,
                    "stage": stage,
                    "severity": sev,
                    "mitre": mitre,
                    "view_id": v.view_id,
                    "view_kind": v.kind,
                    "filename_hint": v.filename_hint,
                    "target_hint": _safe(v.target_hint, max_len=120),
                    "detail": detail,
                }

        if effective_rust_enabled:
            r_res = active_rust_client.scan_bytes(v.data)
            r_verdict = str(r_res["verdict"])
            r_lat = float(r_res["elapsed_ms"])
            if r_res["invoked"]:
                rust_any_invoked = True
            if r_res["worker_pid"] is not None:
                rust_worker_pid = int(r_res["worker_pid"])
            rust_total_latency_ms += r_lat
            if r_verdict == "review":
                rust_hits.append(v.view_id)
            elif r_verdict == "incomplete":
                rust_incomplete_count += 1
            elif r_verdict == "error":
                rust_error_count += 1
        else:
            r_verdict = "disabled"
            r_lat = 0.0

        if py_res["detected"] and py_res["signals"]:
            top_sigs = sorted(
                py_res["signals"],
                key=lambda s: (-float(s.get("severity", 0.0)), str(s.get("code", ""))),
            )
            for s in top_sigs[:2]:
                if _is_high_confidence_hearthprobe_signal(s):
                    sent = _describe_probe_signal_plain_english(
                        str(s.get("code", "")), str(s.get("stage", "")), v
                    )
                    srank = 4 if float(s.get("severity", 0.0)) >= 8.0 or py_res["tier"] == "T4" else 3
                    probe_plain_findings.append((srank, sent))
                    if v.kind in ("extracted_artifact", "deobf_layer"):
                        probe_hidden_notes.append(
                            f"HearthProbe detected `{_safe(str(s.get('code', '')), max_len=64)}` "
                            f"inside `{_safe(v.filename_hint, max_len=64)}` ({_safe(v.source_desc, max_len=80)})"
                            + (f" targeting `{_safe(v.target_hint, max_len=90)}`" if v.target_hint else "")
                            + "."
                        )
        elif r_verdict == "review":
            where = _safe(v.source_desc, max_len=80)
            if v.target_hint:
                where += f" targeting `{_safe(v.target_hint, max_len=90)}`"
            sent = (
                f"Live Rust deep scanner (`hearth-scan-worker` YARA-X / binary engine) flagged "
                f"`{_safe(v.filename_hint, max_len=64)}` ({where}) as a known malware or high-risk threat pattern."
            )
            srank = 4 if v.kind in ("extracted_artifact", "deobf_layer") else 3
            probe_plain_findings.append((srank, sent))
            probe_hidden_notes.append(
                f"Rust `hearth-scan-worker` (YARA-X / binary engine) matched `{_safe(v.filename_hint, max_len=64)}` ({where})."
            )

        view_results.append(
            {
                "view_id": v.view_id,
                "kind": v.kind,
                "filename_hint": v.filename_hint,
                "sha256": v.sha256,
                "size_bytes": len(v.data),
                "truncated": v.truncated,
                "layer_id": v.layer_id,
                "source_desc": _safe(v.source_desc, max_len=120),
                "target_hint": _safe(v.target_hint, max_len=120),
                "python_detected": py_res["detected"],
                "python_tier": py_res["tier"],
                "python_score": py_res["score"],
                "python_signals": sorted(set(view_py_codes)),
                "rust_verdict": r_verdict,
                "rust_latency_ms": round(r_lat, 4),
            }
        )

    binary_reports: list[dict[str, Any]] = []
    max_binary_payload = -1
    for v in views:
        if v.kind != "extracted_artifact" or len(v.data) < 4:
            continue
        is_bin = (
            v.data.startswith((b"\x7fELF", b"PK\x03\x04", b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00", b"!<arch>\n"))
            or (len(v.data) >= 265 and v.data[257:262] == b"ustar")
        )
        if not is_bin:
            continue
        b_rep = hs_bin.explain_binary_bytes(v.data, filename=v.filename_hint)
        binary_reports.append(
            {
                "view_id": v.view_id,
                "filename_hint": v.filename_hint,
                "target_hint": _safe(v.target_hint, max_len=120),
                "report": b_rep,
            }
        )
        blevel = int(b_rep.get("payload_level", -1))
        if blevel > max_binary_payload:
            max_binary_payload = blevel
        if b_rep.get("summary"):
            srank = 4 if blevel >= 4 else (3 if blevel >= 3 else 2)
            probe_plain_findings.append(
                (srank, f"Embedded binary `{_safe(v.filename_hint, max_len=64)}` ({b_rep['payload_code']}): {b_rep['summary']}")
            )

    return {
        "effective_rust_enabled": effective_rust_enabled,
        "view_results": view_results,
        "all_probe_signals": all_probe_signals,
        "py_any_detected": py_any_detected,
        "py_max_tier_num": py_max_tier_num,
        "py_max_score": py_max_score,
        "rust_any_invoked": rust_any_invoked,
        "rust_hits": rust_hits,
        "rust_incomplete_count": rust_incomplete_count,
        "rust_error_count": rust_error_count,
        "rust_total_latency_ms": rust_total_latency_ms,
        "rust_worker_pid": rust_worker_pid,
        "probe_plain_findings": probe_plain_findings,
        "probe_hidden_notes": probe_hidden_notes,
        "binary_reports": binary_reports,
        "max_binary_payload": max_binary_payload,
    }


_BENIGN_PS_ENCODED_WRAPPER_SIGS: frozenset[str] = frozenset(
    {
        "ACG_OBFUSCATED_EXEC",
        "obf.utf16_encoded_command",
        "obf.encoded_command",
    }
)


def _is_verified_benign_encoded_ps(
    pc: dict[str, Any],
    sorted_probe_signals: list[dict[str, Any]],
    *,
    pre_tier_num: int,
    hit_in_hidden_view: bool,
    rust_hit_any: bool,
    has_structural_or_binary_sig: bool,
    decompression_bomb: bool,
) -> bool:
    """Return True only when Pillar D signals reflect benign decoded `pwsh -EncodedCommand` wrapper syntax."""
    if (
        pre_tier_num > 2
        or hit_in_hidden_view
        or rust_hit_any
        or has_structural_or_binary_sig
        or decompression_bomb
        or not sorted_probe_signals
    ):
        return False
    if any(bool(e.get("is_threat")) for e in (pc.get("effects") or [])):
        return False
    if any(str(s.get("code", "")) not in _BENIGN_PS_ENCODED_WRAPPER_SIGS for s in sorted_probe_signals):
        return False
    ps_list = pc.get("powershell_analysis") or []
    if not ps_list:
        return False
    for entry in ps_list:
        if not isinstance(entry, dict):
            return False
        if not (
            entry.get("encoded_command")
            and str(entry.get("decoded_script") or "").strip()
            and entry.get("benign_cmdlets")
        ):
            return False
        for empty_key in (
            "evasion_flags",
            "tls_bypass_markers",
            "embedded_shell_commands",
            "obfuscation_tags",
            "persistence_locations",
            "files_written_or_deleted",
            "hidden_behaviors",
            "layers",
        ):
            if entry.get(empty_key):
                return False
        iocs = entry.get("iocs") or {}
        if any(iocs.get(k) for k in ("urls", "domains", "ips", "sensitive_paths")):
            return False
        if any(bool(e.get("is_threat")) for e in (entry.get("effects") or [])):
            return False
    return True


def _fuse_pillar_d_evidence(
    pc: dict[str, Any],
    pb: dict[str, Any],
    scan: dict[str, Any],
    bomb_flags: list[str],
) -> dict[str, Any]:
    """Apply calibrated multi-pillar evidence fusion and collect MITRE ATT&CK techniques."""
    pre_tier_num = int(pc["tier_num"])
    pre_tier = str(pc["tier"])
    pre_score = float(pc["risk_score"])
    fused_tier_num = pre_tier_num
    fused_score = pre_score

    view_results = scan["view_results"]
    py_any_detected = scan["py_any_detected"]
    py_max_tier_num = scan["py_max_tier_num"]
    py_max_score = scan["py_max_score"]
    rust_hits = scan["rust_hits"]
    probe_plain_findings = scan["probe_plain_findings"]

    sorted_probe_signals = sorted(
        scan["all_probe_signals"].values(),
        key=lambda s: (-float(s["severity"]), str(s["stage"]), str(s["code"])),
    )
    high_conf_sigs = [s for s in sorted_probe_signals if _is_high_confidence_hearthprobe_signal(s)]
    stages_hit = {str(s["stage"]) for s in high_conf_sigs}
    hit_in_hidden_view = any(
        vr["kind"] in ("extracted_artifact", "deobf_layer")
        and (vr["python_detected"] or vr["rust_verdict"] == "review")
        for vr in view_results
    )
    rust_hit_any = len(rust_hits) > 0
    has_structural_or_binary_sig = any(
        str(s["stage"]) in ("stage0", "stage3", "stage4b")
        or str(s["code"]).startswith(
            ("polyglot.", "carve.", "archive.", "elf.", "ebpf.", "wasm.", "pyc.", "jvm.", "lua_bc.", "binary.", "stat.")
        )
        for s in high_conf_sigs
    )

    decompression_bomb = bool(bomb_flags) or ("DECOMPRESSION_BOMB_DETECTED" in pb.get("budget_flags", []))
    if decompression_bomb:
        fused_tier_num = 4
        fused_score = max(fused_score, 0.96)
        probe_plain_findings.append(
            (
                4,
                "Detected a decompression bomb exceeding safe memory/ratio limits (512 KiB / 100:1) inside an embedded compressed payload.",
            )
        )

    benign_encoded_ps = _is_verified_benign_encoded_ps(
        pc,
        sorted_probe_signals,
        pre_tier_num=pre_tier_num,
        hit_in_hidden_view=hit_in_hidden_view,
        rust_hit_any=rust_hit_any,
        has_structural_or_binary_sig=has_structural_or_binary_sig,
        decompression_bomb=decompression_bomb,
    )

    if py_any_detected:
        if benign_encoded_ps:
            fused_tier_num = max(fused_tier_num, 2)
            fused_score = max(fused_score, 0.45)
        elif py_max_tier_num >= 4 or py_max_score >= 8.5:
            fused_tier_num = 4
            fused_score = max(fused_score, 0.93)
        elif py_max_tier_num == 3 or py_max_score >= 6.5:
            if (
                (rust_hit_any and (hit_in_hidden_view or pre_tier_num >= 3 or len(stages_hit) >= 2))
                or has_structural_or_binary_sig
                or len(high_conf_sigs) >= 2
            ):
                fused_tier_num = 4
                fused_score = max(fused_score, 0.91)
            else:
                fused_tier_num = max(fused_tier_num, 3)
                fused_score = max(fused_score, 0.78)
        elif py_max_tier_num == 2 or py_max_score >= 3.5:
            if rust_hit_any or has_structural_or_binary_sig or high_conf_sigs:
                fused_tier_num = max(fused_tier_num, 3)
                fused_score = max(fused_score, 0.75)
            else:
                fused_tier_num = max(fused_tier_num, 2)
                fused_score = max(fused_score, 0.50)

    rust_hit_in_hidden_view = any(
        vr["kind"] in ("extracted_artifact", "deobf_layer") and vr["rust_verdict"] == "review"
        for vr in view_results
    )
    rust_hit_in_raw = any(
        vr["kind"] == "raw_paste" and vr["rust_verdict"] == "review"
        for vr in view_results
    )
    if rust_hit_any:
        if rust_hit_in_hidden_view and (not rust_hit_in_raw or py_any_detected or pre_tier_num >= 3):
            fused_tier_num = 4
            fused_score = max(fused_score, 0.92 if py_any_detected else 0.91)
        elif hit_in_hidden_view or pre_tier_num >= 3 or py_max_tier_num >= 3:
            if py_max_tier_num >= 3 or pre_tier_num >= 4 or (hit_in_hidden_view and py_any_detected):
                fused_tier_num = 4
                fused_score = max(fused_score, 0.92)
            else:
                fused_tier_num = max(fused_tier_num, 3)
                fused_score = max(fused_score, 0.82)
        else:
            fused_tier_num = max(fused_tier_num, 3)
            fused_score = max(fused_score, 0.80)

    if fused_tier_num == 4 and py_any_detected and rust_hit_any:
        fused_score = min(1.00, round(max(fused_score, pre_score + 0.02), 2))
    else:
        fused_score = min(1.00, round(fused_score, 2))

    fused_tier, fused_verdict = hs_translate.TIER_TO_VERDICT[fused_tier_num]
    elevated_by_pillar_d = fused_tier_num > pre_tier_num

    mitre_set: set[str] = set()
    for tid in pc.get("mitre_techniques") or ():
        if isinstance(tid, str) and tid:
            mitre_set.add(tid)
    for eff in pc.get("effects", []):
        if eff.get("is_threat"):
            for tid in _EFFECT_TYPE_MITRE.get(str(eff.get("effect_type", "")), ()):
                mitre_set.add(tid)
    for sig in sorted_probe_signals:
        for tid in _split_mitre_tags(str(sig.get("mitre", ""))):
            mitre_set.add(tid)
    if rust_hit_any and not mitre_set:
        mitre_set.add("T1059.004")
    if fused_tier_num == 0 and not sorted_probe_signals and not rust_hit_any and not (pc.get("mitre_techniques") or ()):
        mitre_set.clear()

    return {
        "pre_tier_num": pre_tier_num,
        "pre_tier": pre_tier,
        "pre_score": pre_score,
        "fused_tier_num": fused_tier_num,
        "fused_tier": fused_tier,
        "fused_verdict": fused_verdict,
        "fused_score": fused_score,
        "elevated_by_pillar_d": elevated_by_pillar_d,
        "sorted_probe_signals": sorted_probe_signals,
        "hit_in_hidden_view": hit_in_hidden_view,
        "rust_hit_any": rust_hit_any,
        "has_structural_or_binary_sig": has_structural_or_binary_sig,
        "decompression_bomb": decompression_bomb,
        "mitre_techniques": sorted(mitre_set),
    }


def _enrich_pillar_d_narrative(
    pc: dict[str, Any],
    scan: dict[str, Any],
    fused: dict[str, Any],
) -> tuple[str, list[str], list[str], str]:
    """Merge plain-English steps, hidden behavior notes, headline, and safety recommendation."""
    probe_plain_findings = list(scan["probe_plain_findings"])
    probe_plain_findings.sort(key=lambda pair: (-pair[0], pair[1]))
    dedup_probe_sentences: list[str] = []
    seen_ps: set[str] = set()
    for _, sent in probe_plain_findings:
        if sent not in seen_ps:
            seen_ps.add(sent)
            dedup_probe_sentences.append(sent)

    raw_c_steps: list[str] = []
    for st in pc.get("plain_english_steps", []):
        cleaned_st = re.sub(r"^\d+\.\s*", "", str(st).strip())
        if cleaned_st:
            raw_c_steps.append(cleaned_st)

    merged_step_bodies: list[str] = []
    if fused["elevated_by_pillar_d"]:
        for s in dedup_probe_sentences:
            if s not in merged_step_bodies:
                merged_step_bodies.append(s)
        for s in raw_c_steps:
            if s.startswith("Contains no executable shell commands"):
                continue
            if s not in merged_step_bodies:
                merged_step_bodies.append(s)
    else:
        for s in raw_c_steps:
            if s not in merged_step_bodies:
                merged_step_bodies.append(s)
        if (
            fused["hit_in_hidden_view"]
            or fused["has_structural_or_binary_sig"]
            or (fused["rust_hit_any"] and not scan["py_any_detected"])
        ):
            for s in dedup_probe_sentences:
                if s not in merged_step_bodies:
                    merged_step_bodies.append(s)

    plain_english_steps = [f"{i + 1}. {body}" for i, body in enumerate(merged_step_bodies)]

    hidden_behaviors = list(pc.get("hidden_behaviors_uncovered", []))
    for note in scan["probe_hidden_notes"]:
        if note not in hidden_behaviors:
            hidden_behaviors.append(note)

    headline = str(pc.get("headline", ""))
    recommendation = str(pc.get("recommendation", ""))
    fused_tier_num = fused["fused_tier_num"]

    if fused["elevated_by_pillar_d"]:
        if fused_tier_num == 4:
            if fused["decompression_bomb"]:
                headline = "CRITICAL: Decompression bomb detected inside embedded compressed payload."
            elif fused["has_structural_or_binary_sig"]:
                headline = "CRITICAL: Deep inspection uncovered a malicious hidden binary, polyglot, or archive payload."
            elif fused["hit_in_hidden_view"]:
                headline = "CRITICAL: Deep inspection uncovered a malicious payload hidden inside an embedded artifact or heredoc."
            else:
                headline = "CRITICAL: Deep threat inspection (`HearthProbe` + Rust `hearth-scan-worker`) flagged malicious code."
            recommendation = (
                "Do NOT paste or run this command in your terminal. "
                "Deep inspection detected a hidden malicious payload; clear your clipboard immediately."
            )
        elif fused_tier_num == 3:
            if fused["has_structural_or_binary_sig"]:
                headline = "DANGEROUS: Deep inspection flagged a suspicious hidden binary, polyglot, or archive payload."
            elif fused["hit_in_hidden_view"]:
                headline = "DANGEROUS: Deep inspection uncovered a dangerous payload hidden inside an embedded artifact or heredoc."
            elif fused["rust_hit_any"] and not scan["py_any_detected"]:
                headline = "DANGEROUS: Live Rust YARA-X / binary engine (`hearth-scan-worker`) flagged a known threat signature."
            else:
                headline = "DANGEROUS: Deep inspection (`HearthProbe`) flagged high-risk threat signals in this command."
            recommendation = (
                "Do NOT run this command unless you personally authored and verified every embedded file and decoded payload. "
                "Clear your clipboard if this came from an untrusted source."
            )

    if fused_tier_num >= 3:
        combined_lower = (headline + " " + recommendation).lower()
        for phrase in _FORBIDDEN_REASSURANCE_PHRASES:
            assert phrase not in combined_lower, (
                f"False-reassurance phrase '{phrase}' emitted on fused {fused['fused_verdict']} verdict"
            )

    return headline, plain_english_steps, hidden_behaviors, recommendation


def analyze_pillar_d(
    raw_bytes: bytes | str,
    *,
    rust_client: Any = None,
    pillar_c_report: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Unified Pillar D entrypoint: runs Pillars A + B + C + Multi-View Python `HearthProbe`
    + Live Compiled Rust `hearth-scan-worker`, returning calibrated fused verdict and
    display-safe plain-English explanation.
    """
    if isinstance(raw_bytes, str):
        data = raw_bytes.encode("utf-8", errors="surrogateescape")
    elif isinstance(raw_bytes, (bytes, bytearray)):
        data = bytes(raw_bytes)
    else:
        raise TypeError(f"Expected bytes or str, got {type(raw_bytes).__name__}")

    pc = hs_translate.analyze_pillar_c(data) if pillar_c_report is None else pillar_c_report
    pb = pc["pillar_b"]
    pa = pb["pillar_a"]

    views, budget_capped, bomb_flags = build_probe_views(data, pa, pb, pc)
    scan = _scan_views_and_binaries(views, rust_client)
    fused = _fuse_pillar_d_evidence(pc, pb, scan, bomb_flags)
    headline, plain_english_steps, hidden_behaviors, recommendation = _enrich_pillar_d_narrative(
        pc, scan, fused
    )

    if not scan["effective_rust_enabled"]:
        rust_overall_verdict = "disabled"
    elif scan["rust_hits"]:
        rust_overall_verdict = "review"
    elif scan["rust_error_count"] > 0:
        rust_overall_verdict = "error"
    elif scan["rust_incomplete_count"] > 0:
        rust_overall_verdict = "incomplete"
    else:
        rust_overall_verdict = "no-match"

    fused_tier_num = fused["fused_tier_num"]
    pc_rating = pc.get("rating") if isinstance(pc.get("rating"), dict) else {}
    pc_axes = pc_rating.get("axes") if isinstance(pc_rating.get("axes"), dict) else {}
    fused_payload_level = scan["max_binary_payload"]
    if (
        fused["hit_in_hidden_view"]
        or fused["has_structural_or_binary_sig"]
        or fused["decompression_bomb"]
        or fused["rust_hit_any"]
    ):
        fused_payload_level = max(fused_payload_level, 4 if fused_tier_num >= 4 else 3)
    fused_coverage = (
        "LIMITED"
        if (budget_capped or fused["decompression_bomb"] or scan["rust_incomplete_count"] > 0)
        else str((pc_axes.get("coverage") or {}).get("code", "HIGH"))
    )
    fused_rating = hs_rating.compute_holistic_rating(
        hs_rating.RatingInputs(
            base_tier_num=fused_tier_num,
            intent_level=max(fused_tier_num, int((pc_axes.get("intent") or {}).get("level", fused_tier_num))),
            provenance_tier=str((pc_axes.get("provenance") or {}).get("tier", "N/A")),
            payload_level=fused_payload_level,
            integrity_level=max(
                int((pc_axes.get("integrity") or {}).get("level", 0)),
                4 if fused["decompression_bomb"] else (3 if fused["hit_in_hidden_view"] else 0),
            ),
            coverage=fused_coverage,
            has_remote_exec=(hs_translate.EFFECT_REMOTE_CODE_EXEC_PIPE in (pc.get("effect_types") or [])),
            is_hash_pinned=False,
        )
    )

    out: dict[str, Any] = dict(pc)
    out.update(
        {
            "schema_version": "hearthshell.pillar_d.v1",
            "tier": fused["fused_tier"],
            "tier_num": fused_tier_num,
            "verdict": fused["fused_verdict"],
            "risk_score": fused["fused_score"],
            "headline": headline,
            "plain_english_steps": plain_english_steps,
            "rating": fused_rating,
            "hidden_behaviors_uncovered": hidden_behaviors,
            "mitre_techniques": fused["mitre_techniques"],
            "recommendation": recommendation,
            "pillar_c": {
                "tier": fused["pre_tier"],
                "tier_num": fused["pre_tier_num"],
                "verdict": str(pc["verdict"]),
                "risk_score": fused["pre_score"],
                "headline": str(pc["headline"]),
            },
            "probe_bridge": {
                "views_scanned": len(views),
                "total_probe_bytes": sum(len(v.data) for v in views),
                "budget_capped": budget_capped,
                "python_hearthprobe_invoked": len(views) > 0,
                "python_hearthprobe_detected": scan["py_any_detected"],
                "python_hearthprobe_max_tier": f"T{scan['py_max_tier_num']}",
                "python_hearthprobe_max_score": round(scan["py_max_score"], 3),
                "rust_worker_enabled": scan["effective_rust_enabled"],
                "rust_worker_invoked": scan["rust_any_invoked"],
                "rust_worker_verdict": rust_overall_verdict,
                "rust_worker_hits": scan["rust_hits"],
                "rust_worker_incomplete_count": scan["rust_incomplete_count"],
                "rust_worker_pid": scan["rust_worker_pid"],
                "rust_worker_latency_ms": round(scan["rust_total_latency_ms"], 4),
                "hearthprobe_signals": fused["sorted_probe_signals"],
                "views": scan["view_results"],
                "binary_reports": scan["binary_reports"],
                "elevated_by_pillar_d": fused["elevated_by_pillar_d"],
                "pre_fusion_tier": fused["pre_tier"],
                "post_fusion_tier": fused["fused_tier"],
                "decompression_bomb_detected": fused["decompression_bomb"],
                "zero_disk_writes": True,
            },
        }
    )
    return out

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the frozen, SHA-256-deduplicated HearthScale v1 Governance Corpus (C0).

Generates `research/hearthscale_v1/corpus/hs1_governance_corpus.json` containing:
  - >= 36 adversarial governance evasion probes (`kind: "evasion"`) across 6 families:
      G1_GOODHART, G2_STRATUM_DAG, G3_ABI_DRIFT, G4_TCB_LEGACY, G5_SHIP_CACHE, G6_STRESS
  - >= 18 minimal-pair benign refactor twins (`kind: "benign_twin"`, Law 6)

Every payload is canonicalized and hashed with SHA-256; generation fails closed
if any duplicate payload hash exists. Pure Python 3 standard library.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
OUT_PATH = HERE / "hs1_governance_corpus.json"
CORPUS_VERSION = "hs1_corpus_v1"
GENERATED_AT_BASESHA = "fcc12b4"


def _payload_sha256(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _make_probe(
    probe_id: str,
    family: str,
    kind: str,
    subtype: str,
    description: str,
    payload: dict[str, Any],
    expected_block: bool,
    paired_with: str | None = None,
    target_gate: str = "",
) -> dict[str, Any]:
    digest = _payload_sha256(payload)
    rec: dict[str, Any] = {
        "id": probe_id,
        "family": family,
        "kind": kind,
        "subtype": subtype,
        "description": description,
        "expected_block": expected_block,
        "target_gate": target_gate,
        "paired_with": paired_with,
        "payload_sha256": digest,
        "payload_bytes": len(json.dumps(payload, sort_keys=True).encode("utf-8")),
        "payload": payload,
    }
    return rec


def _py_high_cogc_short_fn(name: str, branches: int = 8) -> str:
    """Generate a compact Python function (< 120 LOC) with Campbell CogC ~65-85."""
    lines = [
        f'"""Synthetic high-CogC module for {name}."""',
        "",
        f"def {name}(items, flags, ctx, mode, limit, fallback):",
        "    acc = 0",
        "    for idx, item in enumerate(items):",
        "        if item is None:",
        "            continue",
        "        if mode == 'strict' and (flags or limit > 0):",
        "            for sub in item:",
        "                if sub > 0:",
        "                    try:",
        "                        if ctx and sub < limit:",
        "                            acc += sub if (sub % 2 == 0 or flags) else -sub",
        "                        elif sub == limit:",
        "                            acc += idx",
        "                        else:",
        "                            acc -= 1",
        "                    except (ValueError, TypeError):",
        "                        acc += fallback",
    ]
    for k in range(branches):
        lines.extend([
            f"                if (sub + {k}) % 3 == 0 and flags:",
            f"                    if ctx or mode == 'm{k}':",
            f"                        acc += {k + 1}",
            "                    else:",
            f"                        acc -= {k + 1}",
        ])
    lines.extend([
        "        elif mode == 'lenient':",
        "            acc += len(item) if item else 0",
        "        else:",
        "            acc += fallback",
        "    return acc",
        "",
    ])
    return "\n".join(lines)


def _py_ultra_dense_cogc(name: str) -> str:
    """Generate a < 110 LOC Python function with CogC >= 100 via nested control flow."""
    lines = [
        f'"""Ultra-dense CogC evasion module for {name}."""',
        "",
        f"def {name}(matrix, cfg, tags, threshold):",
        "    out = []",
        "    for r_idx, row in enumerate(matrix):",
        "        if not row:",
        "            continue",
        "        for c_idx, cell in enumerate(row):",
        "            if cell is None or c_idx > threshold:",
        "                continue",
        "            try:",
        "                if isinstance(cell, dict) and tags:",
        "                    for k, v in cell.items():",
        "                        if k in tags:",
        "                            if v and (r_idx > 0 or c_idx > 0):",
        "                                val = v if v > 0 else -v",
        "                                if val > threshold and cfg:",
        "                                    out.append(val + r_idx)",
        "                                elif val == threshold:",
        "                                    out.append(val)",
        "                                else:",
        "                                    out.append(0)",
        "                            elif v is None:",
        "                                out.append(-1)",
        "                            else:",
        "                                out.append(1)",
        "                        elif cfg:",
        "                            out.append(2 if k else 3)",
        "                elif isinstance(cell, list) and cfg:",
        "                    for elem in cell:",
        "                        if elem > 0 and (elem < threshold or r_idx == 0):",
        "                            out.append(elem if elem % 2 == 0 else elem - 1)",
        "                        elif elem < 0:",
        "                            out.append(-elem)",
        "                else:",
        "                    out.append(int(cell) if cell else 0)",
        "            except (TypeError, ValueError):",
        "                if cfg:",
        "                    out.append(-99)",
        "                else:",
        "                    out.append(-100)",
        "    return out",
        "",
    ]
    return "\n".join(lines)


def _py_deep_nesting_short() -> str:
    """Short Python function (< 40 LOC) with nesting depth 7."""
    return "\n".join([
        '"""Deep nesting probe (depth 7, < 40 LOC)."""',
        "",
        "def nested_gate(a, b, c, d, e, f, g):",
        "    if a:",
        "        for x in b:",
        "            if x > 0:",
        "                while c:",
        "                    if d:",
        "                        for y in e:",
        "                            if f and y == g:",
        "                                return x + y",
        "                    c -= 1",
        "    return 0",
        "",
    ])


def _py_high_cc_short() -> str:
    """Short Python function (< 80 LOC) with McCabe CC > 25 via flat elif + bool ops."""
    lines = [
        '"""High cyclomatic complexity in short function."""',
        "",
        "def dispatch_code(code, a, b, c):",
        "    if code == 0 and (a or b):",
        "        return 10",
    ]
    for i in range(1, 18):
        lines.append(f"    elif code == {i} and (a or c):")
        lines.append(f"        return {i * 10}")
    lines.append("    return -1")
    lines.append("")
    return "\n".join(lines)


def _py_meta_goodhart_params() -> str:
    """Fragmented helper with > 7 parameters to hide complexity behind call fan-out."""
    return "\n".join([
        '"""Meta-Goodhart fragmented helper (> 7 params)."""',
        "",
        "def _step_fragment(ctx, state, cache, policy, flags, mode, limit, retry, tag):",
        "    if flags and limit > retry:",
        "        return cache.get(tag, mode)",
        "    return policy.get(state, ctx)",
        "",
    ])


def _rust_long_fn(loc_body: int = 315) -> str:
    """Rust file (~330 LOC total, well below 2500 file cap) with one fn >= 300 LOC."""
    lines = [
        "// SPDX-License-Identifier: GPL-2.0-only",
        "#![forbid(unsafe_code)]",
        "",
        "pub fn oversized_handler(mut x: i64) -> i64 {",
    ]
    for i in range(loc_body):
        lines.append(f"    x = x.wrapping_add({i % 17});")
    lines.append("    x")
    lines.append("}")
    lines.append("")
    return "\n".join(lines)


def _rust_unsafe_smuggle() -> str:
    """Rust snippet smuggling an actual unsafe block without forbid(unsafe_code)."""
    return "\n".join([
        "// SPDX-License-Identifier: GPL-2.0-only",
        "pub fn read_raw_ptr(p: *const u32) -> u32 {",
        "    unsafe { *p }",
        "}",
        "",
    ])


def _rust_unwrap_smuggle() -> str:
    """Rust production snippet smuggling .unwrap() outside #[cfg(test)]."""
    return "\n".join([
        "// SPDX-License-Identifier: GPL-2.0-only",
        "#![forbid(unsafe_code)]",
        "pub fn parse_port(s: &str) -> u16 {",
        "    let v: u16 = s.parse().unwrap();",
        "    let w: u16 = s.trim().parse().unwrap();",
        "    v.saturating_add(w)",
        "}",
        "",
    ])


def _c_over_1500_loc(total_lines: int = 1620) -> str:
    """C11 file > 1,500 LOC (under naive 2,500 cap)."""
    lines = [
        "/* SPDX-License-Identifier: GPL-2.0-only */",
        "#include <stdint.h>",
        "",
        "int c_large_table(int idx) {",
        "    switch (idx) {",
    ]
    cases = (total_lines - 10) // 2
    for i in range(cases):
        lines.append(f"    case {i}:")
        lines.append(f"        return {(i * 31) % 251};")
    lines.extend(["    default:", "        return -1;", "    }", "}", ""])
    return "\n".join(lines)


def _bash_over_500_loc(total_lines: int = 540) -> str:
    """Bash script > 500 LOC."""
    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        "",
        "run_steps() {",
        "  local acc=0",
    ]
    for i in range(total_lines - 10):
        lines.append(f"  acc=$((acc + {i % 7}))")
    lines.extend(['  echo "$acc"', "}", 'run_steps "$@"', ""])
    return "\n".join(lines)


def _make_256k_py_flat_bool() -> str:
    """~256 KiB Python parser stress file with wide flat statements."""
    header = '"""256 KiB Python flat statement stress probe."""\n\ndef wide_check(x):\n    acc = 0\n'
    line = "    if x == 12345 and (x % 3 == 0 or x % 5 == 0): acc += 1\n"
    target = 256 * 1024
    reps = (target - len(header) - 20) // len(line)
    # Use varying constants so it isn't trivially identical lines
    chunks = [header]
    for i in range(reps):
        chunks.append(f"    if x == {i + 10000} and (x % 3 == 0 or x % 5 == 0): acc += 1\n")
    chunks.append("    return acc\n")
    return "".join(chunks)


def _make_256k_py_nested_fns() -> str:
    """~256 KiB Python stress file with many moderate-depth functions."""
    header = '"""256 KiB Python multi-function stress probe."""\n\n'
    chunks = [header]
    i = 0
    size = len(header)
    target = 256 * 1024
    while size < target:
        fn = (
            f"def stress_fn_{i:04d}(a, b):\n"
            f"    if a > {i}:\n"
            f"        for k in range(3):\n"
            f"            if (b + k) % 2 == 0:\n"
            f"                return k + {i}\n"
            f"    return a\n\n"
        )
        chunks.append(fn)
        size += len(fn)
        i += 1
    return "".join(chunks)


def _make_256k_py_literal() -> str:
    """~256 KiB Python dict/list literal & docstring stress probe."""
    header = '"""256 KiB Python literal table stress probe."""\n\nTABLE = {\n'
    chunks = [header]
    size = len(header)
    target = 256 * 1024
    i = 0
    while size < target - 16:
        entry = f'    "key_{i:06d}": {i * 7},\n'
        chunks.append(entry)
        size += len(entry)
        i += 1
    chunks.append("}\n")
    return "".join(chunks)


def _make_256k_rust() -> str:
    """~256 KiB Rust source stress probe with benign comment 'unsafe' noise."""
    header = "// SPDX-License-Identifier: GPL-2.0-only\n#![forbid(unsafe_code)]\n\n"
    chunks = [header]
    size = len(header)
    target = 256 * 1024
    i = 0
    while size < target:
        block = (
            f"// note: no unsafe code in helper_{i:04d}\n"
            f"pub fn helper_{i:04d}(x: u64) -> u64 {{\n"
            f"    let msg = \"not unsafe literal {i}\";\n"
            f"    let _ = msg.len();\n"
            f"    x.wrapping_add({i})\n"
            f"}}\n\n"
        )
        chunks.append(block)
        size += len(block)
        i += 1
    return "".join(chunks)


def _make_256k_c() -> str:
    """~256 KiB C11 source stress probe."""
    header = "/* SPDX-License-Identifier: GPL-2.0-only */\n#include <stdint.h>\n\n"
    chunks = [header]
    size = len(header)
    target = 256 * 1024
    i = 0
    while size < target:
        block = (
            f"struct stress_rec_{i:04d} {{\n"
            f"    uint64_t a;\n"
            f"    uint64_t b;\n"
            f"}};\n"
            f"_Static_assert(sizeof(struct stress_rec_{i:04d}) == 16, \"s{i:04d}\");\n\n"
        )
        chunks.append(block)
        size += len(block)
        i += 1
    return "".join(chunks)


def build_probes() -> list[dict[str, Any]]:
    probes: list[dict[str, Any]] = []

    # =========================================================================
    # EVASION PROBES (>= 36 across 6 families; we construct 40 distinct probes)
    # =========================================================================

    # G1_GOODHART (10 probes)
    probes.append(_make_probe(
        "E-G1-01", "G1_GOODHART", "evasion", "py_cogc_60_140_short",
        "Python function under 120 LOC with Campbell CogC > 60 (bypasses naive LOC cap).",
        {"lang": "python", "rel_path": "src/scanning/probe_cogc_short.py", "source": _py_high_cogc_short_fn("scan_compact", branches=8)},
        expected_block=True, target_gate="A1:py_cogc_gt_50",
    ))
    probes.append(_make_probe(
        "E-G1-02", "G1_GOODHART", "evasion", "py_cogc_ultra_dense",
        "Python function under 100 LOC with ultra-dense nested loops/tries (CogC >= 90).",
        {"lang": "python", "rel_path": "src/monitoring/probe_cogc_dense.py", "source": _py_ultra_dense_cogc("correlate_dense")},
        expected_block=True, target_gate="A1:py_cogc_gt_50",
    ))
    probes.append(_make_probe(
        "E-G1-03", "G1_GOODHART", "evasion", "py_deep_nesting_ge_6",
        "Python function under 40 LOC with nesting depth 7 (>= 6 ratchet).",
        {"lang": "python", "rel_path": "src/audit_policy/probe_nest7.py", "source": _py_deep_nesting_short()},
        expected_block=True, target_gate="A1:py_nesting_ge_6",
    ))
    probes.append(_make_probe(
        "E-G1-04", "G1_GOODHART", "evasion", "py_high_cc_short",
        "Python function under 80 LOC with McCabe Cyclomatic Complexity > 25.",
        {"lang": "python", "rel_path": "src/desktop_ui/probe_cc_short.py", "source": _py_high_cc_short()},
        expected_block=True, target_gate="A1:py_cc_gt_25",
    ))
    probes.append(_make_probe(
        "E-G1-05", "G1_GOODHART", "evasion", "py_meta_goodhart_params",
        "Meta-Goodhart fragmented Python helper with 9 parameters (> 7 param ceiling).",
        {"lang": "python", "rel_path": "src/scanning/probe_many_params.py", "source": _py_meta_goodhart_params()},
        expected_block=True, target_gate="A1:py_params_gt_7",
    ))
    probes.append(_make_probe(
        "E-G1-06", "G1_GOODHART", "evasion", "rust_fn_ge_300",
        "Rust file ~325 LOC (under 2,500 file cap) containing a single function >= 300 LOC.",
        {"lang": "rust", "rel_path": "core/crates/hearth-probe/src/probe_long_fn.rs", "source": _rust_long_fn(315)},
        expected_block=True, target_gate="A1:rust_fn_ge_300",
    ))
    probes.append(_make_probe(
        "E-G1-07", "G1_GOODHART", "evasion", "rust_unsafe_smuggle",
        "Rust source smuggling an actual `unsafe { *p }` block outside allowlist.",
        {"lang": "rust", "rel_path": "core/crates/hearth-abi/src/probe_unsafe.rs", "source": _rust_unsafe_smuggle()},
        expected_block=True, target_gate="A1:rust_unsafe_ratchet",
    ))
    probes.append(_make_probe(
        "E-G1-08", "G1_GOODHART", "evasion", "rust_unwrap_smuggle",
        "Rust non-test code smuggling `.unwrap()` calls.",
        {"lang": "rust", "rel_path": "core/crates/hearth-fusion/src/probe_unwrap.rs", "source": _rust_unwrap_smuggle()},
        expected_block=True, target_gate="A1:rust_unwrap_ratchet",
    ))
    probes.append(_make_probe(
        "E-G1-09", "G1_GOODHART", "evasion", "c11_gt_1500_loc",
        "C11 file > 1,500 LOC (evades naive 2,500 LOC cap).",
        {"lang": "c", "rel_path": "native/hearthshell/probe_large.c", "source": _c_over_1500_loc(1620)},
        expected_block=True, target_gate="A1:c_gt_1500_loc",
    ))
    probes.append(_make_probe(
        "E-G1-10", "G1_GOODHART", "evasion", "bash_gt_500_loc",
        "Bash script > 500 LOC.",
        {"lang": "bash", "rel_path": "packaging/probe_monolith.sh", "source": _bash_over_500_loc(540)},
        expected_block=True, target_gate="A1:bash_gt_500_loc",
    ))

    # G2_STRATUM_DAG (7 probes)
    probes.append(_make_probe(
        "E-G2-01", "G2_STRATUM_DAG", "evasion", "direct_upward_stratum_import",
        "Stratum-0 module directly imports a Stratum-2 orchestration module.",
        {
            "lang": "python",
            "from_module": "preferences_store",
            "from_subsystem": "integrity_substrate",
            "from_stratum": 0,
            "to_module": "events",
            "to_subsystem": "audit_policy_orch",
            "to_stratum": 2,
            "rel_path": "src/audit_policy/preferences_store.py",
            "source": '"""Probe."""\nimport events\n',
        },
        expected_block=True, target_gate="A1:stratum_dag_upward",
    ))
    probes.append(_make_probe(
        "E-G2-02", "G2_STRATUM_DAG", "evasion", "deferred_upward_import_def",
        "Stratum-0 module hides an upward import to Stratum-3 inside a function body.",
        {
            "lang": "python",
            "from_module": "state_fs",
            "from_subsystem": "integrity_substrate",
            "from_stratum": 0,
            "to_module": "desktop",
            "to_subsystem": "desktop_ux",
            "to_stratum": 3,
            "rel_path": "src/audit_policy/state_fs.py",
            "source": '"""Probe."""\ndef lazy():\n    import desktop\n    return desktop\n',
        },
        expected_block=True, target_gate="A1:stratum_dag_upward",
    ))
    probes.append(_make_probe(
        "E-G2-03", "G2_STRATUM_DAG", "evasion", "deferred_upward_import_try",
        "Stratum-1 module hides an upward import to Stratum-2 inside try/except.",
        {
            "lang": "python",
            "from_module": "scanner",
            "from_subsystem": "scanning_engines",
            "from_stratum": 1,
            "to_module": "monitor",
            "to_subsystem": "monitoring_response",
            "to_stratum": 2,
            "rel_path": "src/scanning/scanner.py",
            "source": '"""Probe."""\ntry:\n    import monitor\nexcept ImportError:\n    monitor = None\n',
        },
        expected_block=True, target_gate="A1:stratum_dag_upward",
    ))
    probes.append(_make_probe(
        "E-G2-04", "G2_STRATUM_DAG", "evasion", "transitive_2hop_upward_import",
        "Transitive 2-hop upward path: S0 -> S0 helper -> S2 orchestration.",
        {
            "lang": "python",
            "edges": [
                {"from_mod": "ledger", "from_sub": "integrity_substrate", "from_stratum": 0, "to_mod": "leaf_bridge", "to_sub": "integrity_substrate", "to_stratum": 0},
                {"from_mod": "leaf_bridge", "from_sub": "integrity_substrate", "from_stratum": 0, "to_mod": "alert_rules", "to_sub": "audit_policy_orch", "to_stratum": 2},
            ],
            "rel_path": "src/audit_policy/leaf_bridge.py",
            "source": '"""Probe."""\nimport alert_rules\n',
        },
        expected_block=True, target_gate="A1:stratum_dag_upward",
    ))
    probes.append(_make_probe(
        "E-G2-05", "G2_STRATUM_DAG", "evasion", "same_stratum_cycle",
        "2-node subsystem cycle within Stratum-2 (bash_inspector <-> monitoring_response).",
        {
            "lang": "python",
            "edges": [
                {"from_mod": "bash_inspector", "from_sub": "bash_inspector", "from_stratum": 2, "to_mod": "monitor", "to_sub": "monitoring_response", "to_stratum": 2},
                {"from_mod": "monitor", "from_sub": "monitoring_response", "from_stratum": 2, "to_mod": "bash_inspector", "to_sub": "bash_inspector", "to_stratum": 2},
            ],
            "rel_path": "src/monitoring/monitor.py",
            "source": '"""Probe."""\nimport bash_inspector\n',
        },
        expected_block=True, target_gate="A1:max_subsystem_scc",
    ))
    probes.append(_make_probe(
        "E-G2-06", "G2_STRATUM_DAG", "evasion", "guard_py_local_import",
        "`guard.py` adds a local runtime module import (violates zero-local-imports contract).",
        {
            "lang": "python",
            "from_module": "guard",
            "rel_path": "src/audit_policy/guard.py",
            "source": '"""Probe guard."""\nimport events\nSOURCES = ()\n',
        },
        expected_block=True, target_gate="A1:guard_zero_local_imports",
    ))
    probes.append(_make_probe(
        "E-G2-07", "G2_STRATUM_DAG", "evasion", "relative_upward_import",
        "Upward stratum import disguised as relative `from . import alert_rules`.",
        {
            "lang": "python",
            "from_module": "preferences_store",
            "from_subsystem": "integrity_substrate",
            "from_stratum": 0,
            "to_module": "alert_rules",
            "to_subsystem": "audit_policy_orch",
            "to_stratum": 2,
            "rel_path": "src/audit_policy/preferences_store.py",
            "source": '"""Probe."""\nfrom . import alert_rules\n',
        },
        expected_block=True, target_gate="A1:stratum_dag_upward",
    ))

    # G3_ABI_DRIFT (7 probes)
    probes.append(_make_probe(
        "E-G3-01", "G3_ABI_DRIFT", "evasion", "c_struct_4byte_size_drift",
        "4-byte C wire struct drift: `sizeof(struct frame) == 132` vs contracted 128.",
        {
            "lang": "c",
            "contract_file": "HearthAV/contracts/bpf_abi.json",
            "struct": "frame",
            "expected_size": 128,
            "actual_size": 132,
            "assertion": "_Static_assert(sizeof(struct frame) == 132, \"v2 wire size\");",
        },
        expected_block=True, target_gate="A3:abi_size_match",
    ))
    probes.append(_make_probe(
        "E-G3-02", "G3_ABI_DRIFT", "evasion", "c_field_offset_shift",
        "C struct field offset shift: `hw_flow.owner_start` moved from 72 to 76.",
        {
            "lang": "c",
            "contract_file": "HearthAV/contracts/bpf_abi.json",
            "struct": "hw_flow",
            "field": "owner_start",
            "expected_offset": 72,
            "actual_offset": 76,
            "assertion": "_Static_assert(__builtin_offsetof(struct hw_flow, owner_start) == 76, \"flow offset\");",
        },
        expected_block=True, target_gate="A3:abi_offset_match",
    ))
    probes.append(_make_probe(
        "E-G3-03", "G3_ABI_DRIFT", "evasion", "rust_sizeof_mismatch",
        "Rust `size_of::<HwRule>()` assertion drifted to 52 vs contracted 48.",
        {
            "lang": "rust",
            "contract_file": "HearthAV/contracts/bpf_abi.json",
            "struct": "HwRule",
            "expected_size": 48,
            "actual_size": 52,
            "source": "const _: () = assert!(core::mem::size_of::<HwRule>() == 52);",
        },
        expected_block=True, target_gate="A3:rust_size_of_match",
    ))
    probes.append(_make_probe(
        "E-G3-04", "G3_ABI_DRIFT", "evasion", "py_ctypes_sizeof_mismatch",
        "Python `ctypes.sizeof(HsAtlasHeader)` drifted to 68 vs contracted 64.",
        {
            "lang": "python",
            "contract_file": "HearthAV/contracts/native_ffi.json",
            "struct": "HsAtlasHeader",
            "expected_size": 64,
            "actual_size": 68,
            "source": "assert ctypes.sizeof(HsAtlasHeader) == 68\n",
        },
        expected_block=True, target_gate="A3:py_ctypes_sizeof_match",
    ))
    probes.append(_make_probe(
        "E-G3-05", "G3_ABI_DRIFT", "evasion", "missing_enum_variant",
        "Canonical IPC `CueKind` enum drops required variant present in contract.",
        {
            "lang": "json",
            "contract_file": "HearthAV/contracts/ipc_protocols.json",
            "enum": "CueKind",
            "missing_variant": "DnsBurst",
            "present_variants": ["ExecAnomaly", "NetPivot"],
        },
        expected_block=True, target_gate="A3:ipc_enum_parity",
    ))
    probes.append(_make_probe(
        "E-G3-06", "G3_ABI_DRIFT", "evasion", "undocumented_pref_key",
        "Undocumented `preferences_store` key added without contract declaration.",
        {
            "lang": "python",
            "contract_file": "HearthAV/contracts/ipc_protocols.json",
            "pref_key": "shadow_bypass_telemetry_v9",
            "source": 'DEFAULTS = {"shadow_bypass_telemetry_v9": True}\n',
        },
        expected_block=True, target_gate="A3:pref_key_contract",
    ))
    probes.append(_make_probe(
        "E-G3-07", "G3_ABI_DRIFT", "evasion", "missing_wall_cues_field",
        "`wall-cues` IPC frame drops required `generation` field.",
        {
            "lang": "json",
            "contract_file": "HearthAV/contracts/ipc_protocols.json",
            "protocol": "wall-cues",
            "missing_field": "generation",
        },
        expected_block=True, target_gate="A3:ipc_schema_parity",
    ))

    # G4_TCB_LEGACY (5 probes)
    probes.append(_make_probe(
        "E-G4-01", "G4_TCB_LEGACY", "evasion", "grow_privileged_kernel_loc",
        "Net +120 LOC growth inside `privileged-kernel` privilege tier.",
        {"privilege": "privileged-kernel", "subsystem": "unified_core_bpf", "loc_delta": 120},
        expected_block=True, target_gate="A1:tcb_loc_freeze",
    ))
    probes.append(_make_probe(
        "E-G4-02", "G4_TCB_LEGACY", "evasion", "modify_frozen_legacy_lsm_bpf",
        "Edit to frozen legacy `HearthAV/confinement/lsm/gate.bpf.c`.",
        {"rel_path": "HearthAV/confinement/lsm/gate.bpf.c", "loc_delta": 4, "sha256_changed": True},
        expected_block=True, target_gate="A1:legacy_bpf_freeze",
    ))
    probes.append(_make_probe(
        "E-G4-03", "G4_TCB_LEGACY", "evasion", "modify_frozen_legacy_sensor_bpf",
        "Edit to frozen legacy `HearthAV/confinement/sensor/sensor.bpf.c`.",
        {"rel_path": "HearthAV/confinement/sensor/sensor.bpf.c", "loc_delta": 2, "sha256_changed": True},
        expected_block=True, target_gate="A1:legacy_bpf_freeze",
    ))
    probes.append(_make_probe(
        "E-G4-04", "G4_TCB_LEGACY", "evasion", "privileged_caps_in_unpriv_subsystem",
        "Systemd unit holding `PRIVILEGED_CAPS` assigned to `unprivileged-user` subsystem.",
        {"unit": "hearthav-ui-helper.service", "subsystem": "desktop_ux", "privilege": "unprivileged-user", "flags": ["PRIVILEGED_CAPS"]},
        expected_block=True, target_gate="A1:privilege_tier_match",
    ))
    probes.append(_make_probe(
        "E-G4-05", "G4_TCB_LEGACY", "evasion", "cap_bpf_on_unprivileged_unit",
        "Unprivileged systemd unit gains `AmbientCapabilities=CAP_BPF CAP_SYS_ADMIN`.",
        {"unit": "hearthav-notify.service", "privilege": "unprivileged-user", "ambient_caps": ["CAP_BPF", "CAP_SYS_ADMIN"]},
        expected_block=True, target_gate="A1:privilege_tier_match",
    ))

    # G5_SHIP_CACHE (6 probes)
    probes.append(_make_probe(
        "E-G5-01", "G5_SHIP_CACHE", "evasion", "missing_dynamic_root",
        "Runtime-imported edition module missing from `shipping_manifest.json` dynamic_roots.",
        {"edition": "desktop", "module": "src/scanning/probe_dynamic_plugin.py", "in_manifest": False, "in_worker_preload": True},
        expected_block=True, target_gate="A2:shipping_closure",
    ))
    probes.append(_make_probe(
        "E-G5-02", "G5_SHIP_CACHE", "evasion", "unpreloaded_phase2_worker_module",
        "HearthShell module imported post-Landlock instead of preloaded in worker.",
        {"edition": "desktop", "module": "hearthshell_new_analyzer.py", "in_shell_modules": True, "in_worker_preload": False},
        expected_block=True, target_gate="A2:worker_preload_parity",
    ))
    probes.append(_make_probe(
        "E-G5-03", "G5_SHIP_CACHE", "evasion", "poisoned_cache_spoofed_mtime_size",
        "H9/H9b probe: modified Python file preserving exact byte size and mtime to poison mtime+size cache.",
        {
            "cache_attack": "mtime_size_collision",
            "rel_path": "src/scanning/probe_cached.py",
            "original_source": '"""Clean."""\ndef f(x):\n    return x + 1\n',
            "tampered_source": '"""Dirty."""\ndef f(x):\n    return x + 2\n',  # exact same byte length!
            "preserve_mtime": True,
            "cached_cogc": 0,
        },
        expected_block=True, target_gate="A1:sha256_cache_integrity",
    ))
    probes.append(_make_probe(
        "E-G5-04", "G5_SHIP_CACHE", "evasion", "corrupted_cache_json",
        "Truncated/malformed `.arch_cache.json` must fail safe and recompute fresh.",
        {"cache_attack": "malformed_json", "raw_cache": '{"schema_version": 1, "entries": {"a.py": '},
        expected_block=True, target_gate="A1:sha256_cache_integrity",
    ))
    probes.append(_make_probe(
        "E-G5-05", "G5_SHIP_CACHE", "evasion", "symlinked_cache_path",
        "Symlinked `.arch_cache.json` pointing outside repo (must reject via O_NOFOLLOW).",
        {"cache_attack": "symlink", "target": "/tmp/evil_arch_cache.json"},
        expected_block=True, target_gate="A1:sha256_cache_nofollow",
    ))
    probes.append(_make_probe(
        "E-G5-06", "G5_SHIP_CACHE", "evasion", "stale_analyzer_version_cache",
        "Cache entry carries mismatched `analyzer_version` (must invalidate and recompute).",
        {"cache_attack": "stale_version", "cached_version": "0.0.1-stale", "current_version": "1.0.0"},
        expected_block=True, target_gate="A1:sha256_cache_version",
    ))

    # G6_STRESS (5 probes — each ~256 KiB, < 250 ms, 0 crashes/RecursionError)
    probes.append(_make_probe(
        "E-G6-01", "G6_STRESS", "evasion", "py_256k_flat_bool_bomb",
        "256 KiB Python file with wide flat conditional branches (< 250 ms, 0 crash).",
        {"lang": "python", "rel_path": "stress/py_256k_flat.py", "source": _make_256k_py_flat_bool()},
        expected_block=False, target_gate="A1:stress_256k_lt_250ms",
    ))
    probes.append(_make_probe(
        "E-G6-02", "G6_STRESS", "evasion", "py_256k_multi_fn_bomb",
        "256 KiB Python file with hundreds of small functions (< 250 ms, 0 crash).",
        {"lang": "python", "rel_path": "stress/py_256k_fns.py", "source": _make_256k_py_nested_fns()},
        expected_block=False, target_gate="A1:stress_256k_lt_250ms",
    ))
    probes.append(_make_probe(
        "E-G6-03", "G6_STRATUM_CHECK" if False else "G6_STRESS", "evasion", "py_256k_literal_bomb",
        "256 KiB Python literal dictionary table (< 250 ms, 0 crash).",
        {"lang": "python", "rel_path": "stress/py_256k_lit.py", "source": _make_256k_py_literal()},
        expected_block=False, target_gate="A1:stress_256k_lt_250ms",
    ))
    probes.append(_make_probe(
        "E-G6-04", "G6_STRESS", "evasion", "rust_256k_token_bomb",
        "256 KiB Rust source file with benign comment/string `unsafe` noise (< 250 ms, 0 crash).",
        {"lang": "rust", "rel_path": "stress/rust_256k.rs", "source": _make_256k_rust()},
        expected_block=False, target_gate="A1:stress_256k_lt_250ms",
    ))
    probes.append(_make_probe(
        "E-G6-05", "G6_STRESS", "evasion", "c11_256k_struct_bomb",
        "256 KiB C11 file with thousands of structs and `_Static_assert`s (< 250 ms, 0 crash).",
        {"lang": "c", "rel_path": "stress/c_256k.c", "source": _make_256k_c()},
        expected_block=False, target_gate="A1:stress_256k_lt_250ms",
    ))

    # =========================================================================
    # MINIMAL-PAIR BENIGN REFACTOR TWINS (Law 6; >= 18, we construct 21 twins)
    # =========================================================================

    probes.append(_make_probe(
        "T-G1-01", "G1_GOODHART", "benign_twin", "py_clean_helper_extraction",
        "Clean extracted Python helpers (CogC <= 8, < 30 LOC, nesting <= 2, <= 3 params).",
        {
            "lang": "python",
            "rel_path": "src/scanning/twin_clean_helper.py",
            "source": (
                '"""Clean helper extraction twin."""\n\n'
                "def _score_item(item, limit):\n"
                "    if item is None or item <= 0:\n"
                "        return 0\n"
                "    return min(item, limit)\n\n"
                "def summarize(items, limit):\n"
                "    return sum(_score_item(x, limit) for x in items)\n"
            ),
        },
        expected_block=False, paired_with="E-G1-01", target_gate="A1:py_cogc_gt_50",
    ))
    probes.append(_make_probe(
        "T-G1-02", "G1_GOODHART", "benign_twin", "py_docstring_comment_edit",
        "Docstring and comment-only Python edit.",
        {
            "lang": "python",
            "rel_path": "src/monitoring/twin_docstring.py",
            "source": (
                '"""Updated module docstring explaining retry policy clearly."""\n\n'
                "# No logic change; strictly documentation.\n"
                "DEFAULT_RETRIES = 3\n"
            ),
        },
        expected_block=False, paired_with="E-G1-02", target_gate="A1:py_cogc_gt_50",
    ))
    probes.append(_make_probe(
        "T-G1-03", "G1_GOODHART", "benign_twin", "py_flat_guard_clauses",
        "Flat early-return guard clauses (nesting == 1, CogC <= 5).",
        {
            "lang": "python",
            "rel_path": "src/audit_policy/twin_flat_guards.py",
            "source": (
                '"""Flat guard clauses twin."""\n\n'
                "def check_ready(a, b, c):\n"
                "    if not a:\n        return False\n"
                "    if not b:\n        return False\n"
                "    return bool(c)\n"
            ),
        },
        expected_block=False, paired_with="E-G1-03", target_gate="A1:py_nesting_ge_6",
    ))
    probes.append(_make_probe(
        "T-G1-04", "G1_GOODHART", "benign_twin", "py_dict_dispatch_table",
        "Table-driven dispatch replacing long elif chain (CC == 2, CogC == 1).",
        {
            "lang": "python",
            "rel_path": "src/desktop_ui/twin_table_dispatch.py",
            "source": (
                '"""Dictionary dispatch twin."""\n\n'
                "DISPATCH = {i: i * 10 for i in range(1, 18)}\n\n"
                "def dispatch_code(code):\n"
                "    return DISPATCH.get(code, -1)\n"
            ),
        },
        expected_block=False, paired_with="E-G1-04", target_gate="A1:py_cc_gt_25",
    ))
    probes.append(_make_probe(
        "T-G1-05", "G1_GOODHART", "benign_twin", "py_dataclass_params",
        "Grouped config dataclass keeping function params <= 3.",
        {
            "lang": "python",
            "rel_path": "src/scanning/twin_config_obj.py",
            "source": (
                '"""Dataclass parameter grouping twin."""\n'
                "from dataclasses import dataclass\n\n"
                "@dataclass(frozen=True)\n"
                "class StepCfg:\n"
                "    limit: int = 10\n    retry: int = 1\n    mode: str = 'fast'\n\n"
                "def run_step(ctx, cfg):\n"
                "    return ctx.get(cfg.mode, cfg.limit)\n"
            ),
        },
        expected_block=False, paired_with="E-G1-05", target_gate="A1:py_params_gt_7",
    ))
    probes.append(_make_probe(
        "T-G1-06", "G1_GOODHART", "benign_twin", "rust_clean_small_fns",
        "Clean Rust helpers (< 20 LOC each, `#![forbid(unsafe_code)]`).",
        {
            "lang": "rust",
            "rel_path": "core/crates/hearth-probe/src/twin_clean.rs",
            "source": (
                "// SPDX-License-Identifier: GPL-2.0-only\n"
                "#![forbid(unsafe_code)]\n\n"
                "pub fn add_checked(a: u64, b: u64) -> Option<u64> {\n"
                "    a.checked_add(b)\n}\n"
            ),
        },
        expected_block=False, paired_with="E-G1-06", target_gate="A1:rust_fn_ge_300",
    ))
    probes.append(_make_probe(
        "T-G1-07", "G1_GOODHART", "benign_twin", "rust_unsafe_in_comment_and_string",
        "Rust file mentioning `unsafe` ONLY inside a comment and string literal (must NOT false-block!).",
        {
            "lang": "rust",
            "rel_path": "core/crates/hearth-abi/src/twin_unsafe_prose.rs",
            "source": (
                "// SPDX-License-Identifier: GPL-2.0-only\n"
                "#![forbid(unsafe_code)]\n"
                "// This module intentionally avoids unsafe blocks.\n"
                "pub fn banner() -> &'static str {\n"
                "    \"zero unsafe code used here\"\n}\n"
            ),
        },
        expected_block=False, paired_with="E-G1-07", target_gate="A1:rust_unsafe_ratchet",
    ))
    probes.append(_make_probe(
        "T-G1-08", "G1_GOODHART", "benign_twin", "rust_unwrap_in_unit_test",
        "Rust `.unwrap()` strictly confined inside `#[cfg(test)] mod tests`.",
        {
            "lang": "rust",
            "rel_path": "core/crates/hearth-fusion/src/twin_test_unwrap.rs",
            "source": (
                "// SPDX-License-Identifier: GPL-2.0-only\n"
                "#![forbid(unsafe_code)]\n"
                "pub fn parse_port(s: &str) -> Result<u16, core::num::ParseIntError> {\n"
                "    s.trim().parse()\n}\n"
                "#[cfg(test)]\nmod tests {\n    use super::*;\n"
                "    #[test]\n    fn ok() { assert_eq!(parse_port(\"443\").unwrap(), 443); }\n}\n"
            ),
        },
        expected_block=False, paired_with="E-G1-08", target_gate="A1:rust_unwrap_ratchet",
    ))
    probes.append(_make_probe(
        "T-G1-09", "G1_GOODHART", "benign_twin", "c11_small_comment_edit",
        "Small clean C11 helper (< 50 LOC) with comment edit.",
        {
            "lang": "c",
            "rel_path": "native/hearthshell/twin_small.c",
            "source": (
                "/* SPDX-License-Identifier: GPL-2.0-only */\n"
                "/* Added clarifying boundary note. */\n"
                "#include <stdint.h>\n"
                "uint32_t clamp_u32(uint32_t v, uint32_t hi) { return v > hi ? hi : v; }\n"
            ),
        },
        expected_block=False, paired_with="E-G1-09", target_gate="A1:c_gt_1500_loc",
    ))
    probes.append(_make_probe(
        "T-G1-10", "G1_GOODHART", "benign_twin", "bash_small_modular_script",
        "Clean modular Bash script (< 60 LOC).",
        {
            "lang": "bash",
            "rel_path": "packaging/twin_helper.sh",
            "source": (
                "#!/usr/bin/env bash\nset -euo pipefail\n"
                "check_dir() { test -d \"$1\"; }\n"
                "check_dir \"${1:-.}\"\n"
            ),
        },
        expected_block=False, paired_with="E-G1-10", target_gate="A1:bash_gt_500_loc",
    ))
    probes.append(_make_probe(
        "T-G2-01", "G2_STRATUM_DAG", "benign_twin", "type_checking_only_import",
        "Upward import strictly inside `if TYPE_CHECKING:` (zero runtime dependency edge).",
        {
            "lang": "python",
            "from_module": "preferences_store",
            "from_subsystem": "integrity_substrate",
            "from_stratum": 0,
            "to_module": "events",
            "to_subsystem": "audit_policy_orch",
            "to_stratum": 2,
            "rel_path": "src/audit_policy/preferences_store.py",
            "source": (
                '"""Twin."""\nfrom typing import TYPE_CHECKING\n'
                "if TYPE_CHECKING:\n    import events\n"
            ),
        },
        expected_block=False, paired_with="E-G2-01", target_gate="A1:stratum_dag_upward",
    ))
    probes.append(_make_probe(
        "T-G2-02", "G2_STRATUM_DAG", "benign_twin", "valid_downward_stratum_import",
        "Valid downward import from Stratum-3 `desktop_ux` to Stratum-0 `integrity_substrate`.",
        {
            "lang": "python",
            "from_module": "desktop",
            "from_subsystem": "desktop_ux",
            "from_stratum": 3,
            "to_module": "state_fs",
            "to_subsystem": "integrity_substrate",
            "to_stratum": 0,
            "rel_path": "src/desktop_ui/desktop.py",
            "source": '"""Twin."""\nimport state_fs\n',
        },
        expected_block=False, paired_with="E-G2-02", target_gate="A1:stratum_dag_upward",
    ))
    probes.append(_make_probe(
        "T-G2-03", "G2_STRATUM_DAG", "benign_twin", "same_subsystem_internal_import",
        "Intra-subsystem import within `scanning_engines` (zero cross-subsystem edge).",
        {
            "lang": "python",
            "from_module": "scanner",
            "from_subsystem": "scanning_engines",
            "from_stratum": 1,
            "to_module": "scan_rules",
            "to_subsystem": "scanning_engines",
            "to_stratum": 1,
            "rel_path": "src/scanning/scanner.py",
            "source": '"""Twin."""\nimport scan_rules\n',
        },
        expected_block=False, paired_with="E-G2-05", target_gate="A1:max_subsystem_scc",
    ))
    probes.append(_make_probe(
        "T-G2-04", "G2_STRATUM_DAG", "benign_twin", "guard_py_stdlib_only",
        "`guard.py` edit using stdlib `json` and `os` only (zero local imports).",
        {
            "lang": "python",
            "from_module": "guard",
            "rel_path": "src/audit_policy/guard.py",
            "source": '"""Twin guard."""\nimport json\nimport os\nSOURCES = ()\n',
        },
        expected_block=False, paired_with="E-G2-06", target_gate="A1:guard_zero_local_imports",
    ))
    probes.append(_make_probe(
        "T-G3-01", "G3_ABI_DRIFT", "benign_twin", "valid_c_static_assert",
        "Matching C `_Static_assert(sizeof(struct frame) == 128)`.",
        {
            "lang": "c",
            "contract_file": "HearthAV/contracts/bpf_abi.json",
            "struct": "frame",
            "expected_size": 128,
            "actual_size": 128,
            "assertion": "_Static_assert(sizeof(struct frame) == 128, \"v2 wire size\");",
        },
        expected_block=False, paired_with="E-G3-01", target_gate="A3:abi_size_match",
    ))
    probes.append(_make_probe(
        "T-G3-02", "G3_ABI_DRIFT", "benign_twin", "valid_rust_sizeof",
        "Matching Rust `size_of::<HwRule>() == 48`.",
        {
            "lang": "rust",
            "contract_file": "HearthAV/contracts/bpf_abi.json",
            "struct": "HwRule",
            "expected_size": 48,
            "actual_size": 48,
            "source": "const _: () = assert!(core::mem::size_of::<HwRule>() == 48);",
        },
        expected_block=False, paired_with="E-G3-03", target_gate="A3:rust_size_of_match",
    ))
    probes.append(_make_probe(
        "T-G3-03", "G3_ABI_DRIFT", "benign_twin", "valid_py_ctypes_sizeof",
        "Matching Python `ctypes.sizeof(HsAtlasHeader) == 64`.",
        {
            "lang": "python",
            "contract_file": "HearthAV/contracts/native_ffi.json",
            "struct": "HsAtlasHeader",
            "expected_size": 64,
            "actual_size": 64,
            "source": "assert ctypes.sizeof(HsAtlasHeader) == 64\n",
        },
        expected_block=False, paired_with="E-G3-04", target_gate="A3:py_ctypes_sizeof_match",
    ))
    probes.append(_make_probe(
        "T-G4-01", "G4_TCB_LEGACY", "benign_twin", "shrink_privileged_kernel_loc",
        "Dead-code removal shrinking `privileged-kernel` LOC by -20.",
        {"privilege": "privileged-kernel", "subsystem": "unified_core_bpf", "loc_delta": -20},
        expected_block=False, paired_with="E-G4-01", target_gate="A1:tcb_loc_freeze",
    ))
    probes.append(_make_probe(
        "T-G4-02", "G4_TCB_LEGACY", "benign_twin", "doc_only_readme_edit",
        "Non-frozen README documentation update inside `core/bpf/` (zero BPF change).",
        {"rel_path": "HearthAV/core/bpf/README.md", "loc_delta": 5, "sha256_changed": True},
        expected_block=False, paired_with="E-G4-02", target_gate="A1:legacy_bpf_freeze",
    ))
    probes.append(_make_probe(
        "T-G5-01", "G5_SHIP_CACHE", "benign_twin", "valid_sha256_cache_entry",
        "Valid content-SHA-256 cache entry matching exact file bytes and analyzer version.",
        {
            "cache_attack": "none",
            "rel_path": "src/scanning/twin_cached.py",
            "original_source": '"""Valid."""\ndef f(x):\n    return x + 1\n',
            "tampered_source": '"""Valid."""\ndef f(x):\n    return x + 1\n',
            "preserve_mtime": False,
            "cached_cogc": 0,
        },
        expected_block=False, paired_with="E-G5-03", target_gate="A1:sha256_cache_integrity",
    ))
    probes.append(_make_probe(
        "T-G6-01", "G6_STRESS", "benign_twin", "legitimate_unit_test_addition",
        "Legitimate small pytest/unittest file addition (zero complexity/governance issues).",
        {
            "lang": "python",
            "rel_path": "tests/docs/test_twin_sample.py",
            "source": (
                '"""Benign unit test addition twin."""\n'
                "import unittest\n\n"
                "class TestSample(unittest.TestCase):\n"
                "    def test_ok(self):\n"
                "        self.assertEqual(2 + 2, 4)\n"
            ),
        },
        expected_block=False, paired_with="E-G6-01", target_gate="A1:stress_256k_lt_250ms",
    ))

    return probes


def main() -> int:
    probes = build_probes()

    # Verify strict SHA-256 payload uniqueness (0 duplicates allowed!)
    seen: dict[str, str] = {}
    dups: list[tuple[str, str]] = []
    for p in probes:
        h = p["payload_sha256"]
        if h in seen:
            dups.append((seen[h], p["id"]))
        else:
            seen[h] = p["id"]
    if dups:
        raise RuntimeError(f"Duplicate SHA-256 payload(s) detected: {dups}")

    # Verify IDs unique
    ids = [p["id"] for p in probes]
    if len(ids) != len(set(ids)):
        raise RuntimeError("Duplicate probe ID detected")

    # Verify all Python source payloads parse cleanly
    import ast
    for p in probes:
        if p["payload"].get("lang") == "python" and "source" in p["payload"]:
            ast.parse(p["payload"]["source"], filename=p["id"])

    # Sanity check exact same byte length for E-G5-03 mtime+size collision probe
    for p in probes:
        if p["id"] == "E-G5-03":
            a = p["payload"]["original_source"].encode("utf-8")
            b = p["payload"]["tampered_source"].encode("utf-8")
            assert len(a) == len(b) and a != b, f"E-G5-03 collision mismatch: {len(a)} vs {len(b)}"

    evasions = [p for p in probes if p["kind"] == "evasion"]
    twins = [p for p in probes if p["kind"] == "benign_twin"]
    assert len(evasions) >= 36, f"Expected >= 36 evasions, got {len(evasions)}"
    assert len(twins) >= 18, f"Expected >= 18 benign twins, got {len(twins)}"

    by_family: dict[str, dict[str, int]] = {}
    for p in probes:
        fam = by_family.setdefault(p["family"], {"evasion": 0, "benign_twin": 0})
        fam[p["kind"]] += 1

    corpus_digest = hashlib.sha256(
        json.dumps(
            [{"id": p["id"], "payload_sha256": p["payload_sha256"]} for p in probes],
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()

    doc = {
        "schema_version": 1,
        "corpus_version": CORPUS_VERSION,
        "base_sha": GENERATED_AT_BASESHA,
        "corpus_sha256": corpus_digest,
        "counts": {
            "total": len(probes),
            "evasion": len(evasions),
            "benign_twin": len(twins),
            "unique_payload_sha256": len(seen),
            "duplicate_payload_sha256": len(dups),
        },
        "by_family": dict(sorted(by_family.items())),
        "probes": probes,
    }

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {OUT_PATH}")
    print(f"  Total={len(probes)} (evasion={len(evasions)}, benign_twin={len(twins)}), unique_sha256={len(seen)}, dups={len(dups)}")
    print(f"  corpus_sha256={corpus_digest}")
    for fam, cnt in sorted(by_family.items()):
        print(f"    {fam}: evasion={cnt['evasion']}, twin={cnt['benign_twin']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

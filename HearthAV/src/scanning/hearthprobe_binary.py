# SPDX-License-Identifier: GPL-2.0-only
"""Stage 3: Deep Zero-Symbol Binary, Disassembly, Entropy & Bytecode Analyzer.

Pure Python 3.10+ stdlib implementation for HearthProbe-Py v4.
Zero code execution, zero marshal.loads, strictly O(n) bounded, fuzz-hardened.

Implementation is split cleanly into sibling modules:
- `hearthprobe_binary_defs.py`: bounds, ELF/syscall/eBPF constants, XOR crib tables
- `hearthprobe_binary_cpu.py`: entropy, x86-64/IA32/ARM64 slicers, RC4/PyInstaller/XOR recovery
- `hearthprobe_binary_elf.py`: ELF & eBPF structural, dynamic-linker, packer, and runtime analysis
- `hearthprobe_binary_bytecode.py`: zero-execution .pyc, .wasm, JVM .class, and Lua bytecode analysis

Public API:
    analyze_binary_and_bytecode(path: Path, data: bytes) -> dict
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from hearthprobe_binary_bytecode import (
    _analyze_jvm_class,
    _analyze_lua_bc,
    _analyze_pyc,
    _analyze_wasm,
    _is_jvm_class,
    _is_pyc,
    _read_uleb128,
    _walk_pyc_marshal_strings,
)
from hearthprobe_binary_cpu import (
    _arm64_apply_shift,
    _cstr,
    _decode_stack_slot,
    _detect_rc4_ksa_sbox,
    _entropy_and_chi2,
    _eval_arm64_slice,
    _eval_x64_slice,
    _extract_ascii_runs,
    _extract_pyinstaller_mei,
    _extract_rodata_syscall_table_clusters,
    _find_localized_packed_4k_blocks,
    _is_printable_context,
    _modrm_extra_len,
    _recover_xor_rodata,
    _sign_ext8,
    _sign_ext16,
    _sign_ext32,
    chi2_uniformity,
    max_window_entropy,
    shannon_entropy,
    slice_arm64_syscalls,
    slice_ia32_syscalls,
    slice_x64_syscalls,
    slice_x64_trampoline_and_tables,
)
from hearthprobe_binary_defs import (
    ARM64_BACK_INSNS,
    DT_AUDIT,
    DT_AUXILIARY,
    DT_DEPAUDIT,
    DT_FILTER,
    DT_FINI_ARRAY,
    DT_FINI_ARRAYSZ,
    DT_INIT_ARRAY,
    DT_INIT_ARRAYSZ,
    DT_NEEDED,
    DT_NULL,
    DT_PREINIT_ARRAY,
    DT_PREINIT_ARRAYSZ,
    DT_RPATH,
    DT_RUNPATH,
    DT_SONAME,
    DT_STRSZ,
    DT_STRTAB,
    DT_SYMTAB,
    EM_386,
    EM_AARCH64,
    EM_BPF,
    EM_RISCV,
    EM_X86_64,
    MAX_BYTECODE_SCAN_BYTES,
    MAX_BYTECODE_TAIL_BYTES,
    MAX_CUSTOM_SEC_BYTES,
    MAX_DYN_ENTRIES,
    MAX_DYNSYM_SCAN,
    MAX_ENTROPY_SCAN_BYTES,
    MAX_EXEC_SCAN_BYTES,
    MAX_INIT_ARRAY_PTRS,
    MAX_JVM_CP_ENTRIES,
    MAX_MARSHAL_DEPTH,
    MAX_MARSHAL_NODES,
    MAX_OVERLAY_SAMPLE_BYTES,
    MAX_PHNUM,
    MAX_RODATA_XOR_BYTES,
    MAX_SHNUM,
    MAX_SLICE_EVALS,
    MAX_SYSCALL_SITES,
    MAX_WASM_ENTRIES,
    MAX_WASM_SECTIONS,
    MIN_OVERLAY_BYTES,
    PF_R,
    PF_W,
    PF_X,
    PT_DYNAMIC,
    PT_GNU_STACK,
    PT_INTERP,
    PT_LOAD,
    PT_NOTE,
    SHF_ALLOC,
    SHF_EXECINSTR,
    SHF_WRITE,
    SHT_NOBITS,
    SYSCALL_BACK_WINDOW,
)
from hearthprobe_binary_elf import (
    _analyze_ebpf,
    _analyze_elf,
    _is_nonstandard_section,
    _is_suspicious_rpath_entry,
    slice_riscv_syscalls,
)

__all__ = [
    "DT_AUDIT",
    "DT_AUXILIARY",
    "DT_DEPAUDIT",
    "DT_FILTER",
    "DT_FINI_ARRAY",
    "DT_FINI_ARRAYSZ",
    "DT_INIT_ARRAY",
    "DT_INIT_ARRAYSZ",
    "DT_NEEDED",
    "DT_NULL",
    "DT_PREINIT_ARRAY",
    "DT_PREINIT_ARRAYSZ",
    "DT_RPATH",
    "DT_RUNPATH",
    "DT_SONAME",
    "DT_STRSZ",
    "DT_STRTAB",
    "DT_SYMTAB",
    "EM_386",
    "EM_AARCH64",
    "EM_BPF",
    "EM_RISCV",
    "EM_X86_64",
    "MAX_BYTECODE_SCAN_BYTES",
    "analyze_binary_and_bytecode",
    "chi2_uniformity",
    "max_window_entropy",
    "shannon_entropy",
    "slice_arm64_syscalls",
    "slice_ia32_syscalls",
    "slice_riscv_syscalls",
    "slice_x64_syscalls",
    "slice_x64_trampoline_and_tables",
]


def analyze_binary_and_bytecode(path: Path, data: bytes) -> dict[str, Any]:
    """Deep zero-symbol binary, disassembly, entropy & bytecode analyzer.

    Args:
        path: File path (or virtual name) for extension/context hints.
        data: Raw file bytes (read-only, never executed).

    Returns:
        dict with keys:
          - format: "elf" | "ebpf" | "wasm" | "pyc" | "jvm_class" | "lua_bc" | "other"
          - signals: list[(code: str, severity: float, mitre: str, detail: str)]
          - recovered_views: list[(view_tag: str, text_bytes: bytes)]
          - features: dict[str, Any]
    """
    p = path if isinstance(path, Path) else Path(str(path))
    raw = bytes(data) if not isinstance(data, bytes) else data

    if len(raw) < 4:
        return {
            "format": "other",
            "signals": [],
            "recovered_views": [],
            "features": {"size": len(raw)},
        }

    if raw[:4] == b"\x7fELF":
        return _analyze_elf(p, raw)

    if len(raw) >= 8 and raw[:8] == b"\x00asm\x01\x00\x00\x00":
        return _analyze_wasm(p, raw)

    if _is_jvm_class(raw):
        return _analyze_jvm_class(p, raw)

    if raw[:4] == b"\x1bLua" or raw[:3] == b"\x1bLJ":
        return _analyze_lua_bc(p, raw)

    if _is_pyc(p, raw):
        return _analyze_pyc(p, raw)

    return {
        "format": "other",
        "signals": [],
        "recovered_views": [],
        "features": {"size": len(raw)},
    }


if __name__ == "__main__":
    import json
    import sys
    import time

    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <corpus_dir>")
    corpus_root = Path(sys.argv[1]).resolve()
    if not corpus_root.is_dir():
        raise SystemExit(f"corpus directory not found: {corpus_root}")
    print(f"Stage 3 self-test (corpus={corpus_root})")

    def _run_case(fp: Path) -> tuple[dict[str, Any], float]:
        t0 = time.perf_counter()
        res = analyze_binary_and_bytecode(fp, fp.read_bytes())
        return res, (time.perf_counter() - t0) * 1000.0

    for label, sub, exts in (
        ("compiled_binaries (14)", "redteam/compiled_binaries", None),
        ("exotic_languages binaries/bytecodes", "redteam/exotic_languages", {".elf", ".o", ".pyc", ".wasm", ".class", ".luac"}),
        ("benign_lookalikes binaries/bytecodes", "benign/benign_lookalikes", {".elf", ".o", ".pyc", ".wasm", ".class", ".luac"}),
        ("dos_fuzz", "redteam/dos_fuzz", None),
    ):
        print(f"\n=== {label} ===")
        hits = total = 0
        for fp in sorted((corpus_root / sub).iterdir()):
            if not fp.is_file() or (exts is not None and fp.suffix not in exts):
                continue
            total += 1
            res, ms = _run_case(fp)
            codes = [s[0] for s in res["signals"]]
            if codes:
                hits += 1
            print(f"  {fp.name:44s} fmt={res['format']:9s} {ms:6.2f}ms views={len(res['recovered_views'])} signals={codes}")
        print(f"{label}: {hits}/{total}")

    sys_list = json.loads((corpus_root / "benign_system_list.json").read_text())
    usr_elfs = [Path(e["path"]) for e in sys_list["entries"] if e["subtype"] == "usr_bin_elf"]
    usr_fps = []
    max_ms = total_ms = 0.0
    for fp in usr_elfs:
        res, ms = _run_case(fp)
        total_ms += ms
        max_ms = max(max_ms, ms)
        if res["signals"]:
            usr_fps.append((str(fp), res["signals"], res["features"].get("syscalls")))
    print(f"\n=== /usr/bin ELFs ({len(usr_elfs)}) ===")
    print(f"  FPs: {len(usr_fps)}/{len(usr_elfs)}, total={total_ms:.1f}ms, avg={total_ms/len(usr_elfs):.2f}ms, max={max_ms:.2f}ms")
    for item in usr_fps:
        print("  FP:", item)

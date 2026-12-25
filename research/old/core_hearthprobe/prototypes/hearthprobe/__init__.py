"""HearthProbe-Py v4 — Unified Multi-Stage Static File Inspection Prototype."""

from .engine import scan_file
from .stage0_containers import inspect_containers_and_carve
from .stage1_deobfuscate import deobfuscate_views
from .stage2_acg import analyze_script_acg
from .stage3_binary import analyze_binary_and_bytecode
from .stage4_unknown_ml import score_unknown_script_obfuscation

__all__ = [
    "analyze_binary_and_bytecode",
    "analyze_script_acg",
    "deobfuscate_views",
    "inspect_containers_and_carve",
    "scan_file",
    "score_unknown_script_obfuscation",
]

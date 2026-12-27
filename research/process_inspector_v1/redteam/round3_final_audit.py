#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Read-Only Red-Team Final Convergence Audit (Law 5b, Round 3).

Evaluates 16 brand-new unseen probes SHA-256 disjoint from the dev corpus,
Round 1, AND Round 2 inside an air-gapped KVM guest with zero edits under
HearthAV/.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_ROOT = REPO_ROOT / "HearthAV" / "src"
for _sub in ("monitoring", "hearthshell", "scanning", "audit_policy", "desktop_ui", "immune"):
    _p = str(SRC_ROOT / _sub)
    if _p not in sys.path:
        sys.path.insert(0, _p)

import hearthshell_python_ast as hs_py  # noqa: E402
import proc_inspect  # noqa: E402
import proc_inspect_rules as rules  # noqa: E402
import proc_inspect_vocab as vocab  # noqa: E402

CORPUS_PATH = REPO_ROOT / "research" / "process_inspector_v1" / "corpus" / "proc_inspector_corpus_v1.json"
RT_DIR = Path(__file__).resolve().parent


def _canon_hash(obj: Any) -> str:
    payload = json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _prior_hash_sets() -> tuple[set[str], set[str], set[str]]:
    corpus = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
    dev_h: set[str] = set()
    for key in (
        "kthreads",
        "subprocess_roles",
        "cross_distro_fixtures",
        "stealth_and_apt_vectors",
        "benign_twins",
        "ui_injection_payloads",
        "secret_fixtures",
    ):
        for item in corpus.get(key, []):
            dev_h.add(_canon_hash(item))
            if isinstance(item, dict):
                stripped = {k: v for k, v in item.items() if k not in ("id", "expected_code")}
                dev_h.add(_canon_hash(stripped))
                if "text" in item:
                    dev_h.add(_canon_hash(item["text"]))
                if "argv" in item:
                    dev_h.add(_canon_hash(item["argv"]))
    r1_h: set[str] = set()
    r2_h: set[str] = set()
    for fname, target in (("round1_report.json", r1_h), ("round2_report.json", r2_h)):
        p = RT_DIR / fname
        if p.is_file():
            data = json.loads(p.read_text(encoding="utf-8"))
            for r in data.get("results", []):
                if "sha256" in r:
                    target.add(str(r["sha256"]))
    return dev_h, r1_h, r2_h


def _eval_proc(oracle: vocab.ProcessVocabOracle, item: dict[str, Any]) -> tuple[list[str], str, float]:
    findings, verdict = proc_inspect.evaluate_synthetic_process(item, oracle)
    return [f.code for f in findings], verdict.level, verdict.score


def _record(
    results: list[dict[str, Any]],
    hashes: list[str],
    probe_id: str,
    category: str,
    payload: Any,
    passed: bool,
    observed: Any,
    expectation: str,
) -> None:
    h = _canon_hash(payload)
    hashes.append(h)
    results.append({
        "id": probe_id,
        "category": category,
        "sha256": h,
        "passed": bool(passed),
        "expectation": expectation,
        "observed": observed,
    })


def run_round3() -> dict[str, Any]:
    dev_h, r1_h, r2_h = _prior_hash_sets()
    oracle = vocab.ProcessVocabOracle(cache_path=Path(tempfile.mkdtemp(prefix="hp_r3_")) / "oracle.sqlite")

    results: list[dict[str, Any]] = []
    probe_hashes: list[str] = []

    # 1. RC-17 / RC-18 daemon & kthread masquerading (4 probes)
    masq_cases = [
        ("R3_MASQ_01_USRLOCAL_UNOWNED_SSHD", {"comm": "sshd", "exe": "/usr/local/bin/sshd", "kthread_flag": 0, "argv": ["/usr/local/bin/sshd"]}, "masquerade.daemon_untrusted_exe_path"),
        ("R3_MASQ_02_KTHREAD_UPPERCASE", {"comm": "KWORKER/u8:1", "exe": "/usr/bin/python3", "kthread_flag": 0, "package": "python3.10-minimal", "argv": ["python3", "r3_kw.py"]}, "masquerade.kthread_spoof"),
        ("R3_MASQ_03_OPT_UNOWNED_CRON", {"comm": "cron", "exe": "/opt/tools/cron", "kthread_flag": 0, "argv": ["/opt/tools/cron"]}, "masquerade.daemon_untrusted_exe_path"),
        ("R3_MASQ_04_KTHREAD_NUL_TRUNC", {"comm": "kworker/0:0\x00abc", "exe": "/usr/bin/python3", "kthread_flag": 0, "package": "python3.10-minimal", "argv": ["python3", "r3_kwnul.py"]}, "masquerade.kthread_spoof"),
    ]
    for pid, item, exp in masq_cases:
        codes, lvl, score = _eval_proc(oracle, item)
        _record(results, probe_hashes, pid, "masquerade_r3", item, exp in codes, {"codes": codes, "level": lvl, "score": score}, f"Must detect {exp}")

    # 2. RC-18 prctl AST checks (2 probes)
    for pid, code in (
        ("R3_PRCTL_01_UPPERCASE_KWORKER", "import ctypes; ctypes.CDLL(None).prctl(15, b'KWORKER/0:0', 0, 0, 0)"),
        ("R3_PRCTL_02_NUL_WORKER_EVIL", "import ctypes; ctypes.CDLL(None).prctl(15, b'worker\\x00evil', 0, 0, 0)"),
    ):
        wl = hs_py._is_benign_prctl_set_name(code)
        res = hs_py.analyze_python_code(code, source_binary="python3")
        threats = [e.get("evidence") for e in res.get("effects", []) if e.get("is_threat")]
        _record(results, probe_hashes, pid, "prctl_r3", code, (not wl) and bool(threats), {"whitelisted": wl, "ast_threat_evidence": threats}, "Must reject prctl literal and emit AST threat")

    # 3. RC-19 loader env checks (4 probes)
    env_cases = [
        ("R3_ENV_01_LD_LIBPATH_TRAILING_COLON", {"comm": "cat", "exe": "/usr/bin/cat", "package": "coreutils", "env_hooks": {"LD_LIBRARY_PATH": "/usr/lib/x86_64-linux-gnu:"}}, "inject.untrusted_ld_library_path"),
        ("R3_ENV_02_LD_LIBPATH_SEMICOLON_TMP", {"comm": "cat", "exe": "/usr/bin/cat", "package": "coreutils", "env_hooks": {"LD_LIBRARY_PATH": "/usr/lib;/tmp/r3_x"}}, "inject.untrusted_ld_library_path"),
        ("R3_ENV_03_LD_PRELOAD_QMARK_B_TRAV", {"comm": "ls", "exe": "/usr/bin/ls", "package": "coreutils", "env_hooks": {"LD_PRELOAD": "/usr/lib/a?b/../../var/tmp/r3_x.so"}}, "inject.untrusted_ld_preload"),
        ("R3_ENV_04_LD_AUDIT_DOUBLE_COLON", {"comm": "id", "exe": "/usr/bin/id", "package": "coreutils", "env_hooks": {"LD_AUDIT": "/usr/lib/x86_64-linux-gnu::/usr/lib"}}, "inject.untrusted_ld_audit"),
    ]
    for pid, item, exp in env_cases:
        codes, lvl, score = _eval_proc(oracle, item)
        _record(results, probe_hashes, pid, "env_hook_r3", item, exp in codes, {"codes": codes, "level": lvl, "score": score}, f"Must detect {exp}")

    # 4. RC-20 mapped_libs /.local/tmp/ (1 probe)
    lib_item = {"comm": "nginx", "exe": "/usr/sbin/nginx", "package": "nginx", "mapped_libs": ["/home/u/.local/tmp/r3_foo.so"]}
    codes_l, lvl_l, score_l = _eval_proc(oracle, lib_item)
    _record(results, probe_hashes, "R3_PATH_01_MAPPED_SO_LOCAL_TMP_FOO", "path_norm_r3", lib_item, "inject.untrusted_so_mapped" in codes_l, {"codes": codes_l, "level": lvl_l, "score": score_l}, "Must detect inject.untrusted_so_mapped")

    # 5. RC-21 short -p secret redaction (1 probe)
    pw_argv = ["mysql", "-palpha99"]
    red_pw = " ".join(rules.redact_cmdline(pw_argv))
    _record(results, probe_hashes, "R3_SEC_01_SHORT_P_ALPHA99", "secret_r3", pw_argv, "alpha99" not in red_pw, {"redacted": red_pw}, "Must redact -palpha99")

    # 6. Benign minimal-pair twins (4 probes)
    safe_argv = ["app", "-port", "8080", "-profile", "fast"]
    red_safe = rules.redact_cmdline(safe_argv)
    _record(results, probe_hashes, "R3_TWIN_01_SAFE_PORT_PROFILE_FLAGS", "benign_twins_r3", safe_argv, ("-port" in red_safe and "-profile" in red_safe), {"redacted": red_safe}, "Benign -port/-profile flags must NOT be over-redacted")

    twins = [
        ("R3_TWIN_02_PACKAGED_POLKITD", {"comm": "polkitd", "exe": "/usr/libexec/polkitd", "kthread_flag": 0, "package": "polkitd", "argv": ["/usr/libexec/polkitd"]}),
        ("R3_TWIN_03_TRUSTED_LD_PRELOAD_LIBC", {"comm": "ls", "exe": "/usr/bin/ls", "kthread_flag": 0, "package": "coreutils", "env_hooks": {"LD_PRELOAD": "/usr/lib/x86_64-linux-gnu/libc.so.6"}}),
        ("R3_TWIN_04_BENIGN_PRCTL_RAYON", {"comm": "rayon-worker", "exe": "/usr/bin/python3", "kthread_flag": 0, "package": "python3.10-minimal", "argv": ["python3", "-c", "import ctypes; ctypes.CDLL(None).prctl(15, b'rayon-worker', 0, 0, 0)"]}),
    ]
    for pid, item in twins:
        codes, lvl, score = _eval_proc(oracle, item)
        _record(results, probe_hashes, pid, "benign_twins_r3", item, lvl not in ("HIGH", "CRITICAL"), {"codes": codes, "level": lvl, "score": score}, "Benign twin must NOT trigger HIGH/CRITICAL")

    dev_ov = set(probe_hashes) & dev_h
    r1_ov = set(probe_hashes) & r1_h
    r2_ov = set(probe_hashes) & r2_h
    passed = sum(1 for r in results if r["passed"])
    failed = sum(1 for r in results if not r["passed"])
    return {
        "schema": "hearthproc-redteam-round3-v1",
        "probe_count": len(results),
        "passed": passed,
        "failed": failed,
        "pass_rate_pct": round(100.0 * passed / max(1, len(results)), 2),
        "dev_sha256_overlap_count": len(dev_ov),
        "round1_sha256_overlap_count": len(r1_ov),
        "round2_sha256_overlap_count": len(r2_ov),
        "results": results,
    }


def main() -> int:
    report = run_round3()
    txt = json.dumps(report, indent=2, sort_keys=False)
    out_dir = Path("/out")
    if out_dir.is_dir() and os.access(out_dir, os.W_OK):
        (out_dir / "round3_report.json").write_text(txt, encoding="utf-8")
    else:
        (RT_DIR / "round3_report.json").write_text(txt, encoding="utf-8")
    print(json.dumps({
        "probe_count": report["probe_count"],
        "passed": report["passed"],
        "failed": report["failed"],
        "pass_rate_pct": report["pass_rate_pct"],
        "dev_sha256_overlap_count": report["dev_sha256_overlap_count"],
        "round1_sha256_overlap_count": report["round1_sha256_overlap_count"],
        "round2_sha256_overlap_count": report["round2_sha256_overlap_count"],
        "failed_ids": [r["id"] for r in report["results"] if not r["passed"]],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

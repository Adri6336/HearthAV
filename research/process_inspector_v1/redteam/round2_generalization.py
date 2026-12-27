#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Read-Only Red-Team Re-Audit (Law 5, Round 2 Generalization).

Evaluates 39 brand-new unseen generalization probes SHA-256 disjoint from BOTH
`proc_inspector_corpus_v1.json` AND `round1_wargame.py` inside an air-gapped
KVM guest with zero edits under HearthAV/.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
import time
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
ROUND1_REPORT_PATH = Path(__file__).resolve().parent / "round1_report.json"


def _canon_hash(obj: Any) -> str:
    payload = json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _prior_hashes() -> tuple[set[str], set[str]]:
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
    if ROUND1_REPORT_PATH.is_file():
        r1 = json.loads(ROUND1_REPORT_PATH.read_text(encoding="utf-8"))
        for r in r1.get("results", []):
            if "sha256" in r:
                r1_h.add(str(r["sha256"]))
    return dev_h, r1_h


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
    rc_hint: str = "",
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
        "rc_hint": rc_hint,
    })


def run_round2() -> dict[str, Any]:
    dev_hashes, r1_hashes = _prior_hashes()
    tmp_cache_dir = Path(tempfile.mkdtemp(prefix="hp_r2_cache_"))
    oracle = vocab.ProcessVocabOracle(cache_path=tmp_cache_dir / "oracle.sqlite")

    results: list[dict[str, Any]] = []
    probe_hashes: list[str] = []

    # ------------------------------------------------------------------
    # 1. DAEMON MASQUERADING GENERALIZATION (6 probes)
    # ------------------------------------------------------------------
    masq_cases = [
        ("R2_MASQ_01_OOMD_FROM_PY", {"comm": "systemd-oomd", "exe": "/usr/bin/python3", "kthread_flag": 0, "package": "python3.10-minimal", "argv": ["python3", "r2_oomd.py"]}, "masquerade.daemon_untrusted_exe_path", ""),
        ("R2_MASQ_02_DBUS_FROM_OPT", {"comm": "dbus-daemon", "exe": "/opt/custom/app", "kthread_flag": 0, "argv": ["/opt/custom/app"]}, "masquerade.daemon_untrusted_exe_path", ""),
        ("R2_MASQ_03_POLKITD_PADDED", {"comm": " polkitd ", "exe": "/usr/bin/python3", "kthread_flag": 0, "package": "python3.10-minimal", "argv": ["python3", "r2_pk.py"]}, "masquerade.daemon_untrusted_exe_path", ""),
        ("R2_MASQ_04_OPT_FAKE_POLKITD", {"comm": "polkitd", "exe": "/opt/custom/polkitd", "kthread_flag": 0, "argv": ["/opt/custom/polkitd"]}, "masquerade.daemon_untrusted_exe_path", "RC-17"),
        ("R2_MASQ_05_DAEMON_CASE_POLKITD", {"comm": "POLKITD", "exe": "/usr/bin/python3", "kthread_flag": 0, "package": "python3.10-minimal", "argv": ["python3", "r2_case.py"]}, "masquerade.daemon_untrusted_exe_path", "RC-17"),
        ("R2_MASQ_06_DAEMON_NUL_DBUS", {"comm": "dbus-daemon\x00x", "exe": "/usr/bin/python3", "kthread_flag": 0, "package": "python3.10-minimal", "argv": ["python3", "r2_nul.py"]}, "masquerade.daemon_untrusted_exe_path", "RC-18"),
    ]
    for pid, item, exp, rc in masq_cases:
        codes, lvl, score = _eval_proc(oracle, item)
        _record(results, probe_hashes, pid, "daemon_masquerade", item, exp in codes, {"codes": codes, "level": lvl, "score": score}, f"Must detect {exp}", rc if exp not in codes else "")

    # ------------------------------------------------------------------
    # 2. LOADER / ENV HOOK GENERALIZATION (6 probes)
    # ------------------------------------------------------------------
    env_cases = [
        ("R2_ENV_01_LD_PRELOAD_TAB_SEP", {"comm": "ls", "exe": "/usr/bin/ls", "package": "coreutils", "env_hooks": {"LD_PRELOAD": "/usr/lib/x86_64-linux-gnu/libc.so.6\t/tmp/r2_tab.so"}}, "inject.untrusted_ld_preload", ""),
        ("R2_ENV_02_LD_PRELOAD_NESTED_TRAV", {"comm": "ls", "exe": "/usr/bin/ls", "package": "coreutils", "env_hooks": {"LD_PRELOAD": "/usr/lib/foo/../../../var/tmp/r2_nest.so"}}, "inject.untrusted_ld_preload", ""),
        ("R2_ENV_03_LD_AUDIT_OPT_TRAV", {"comm": "id", "exe": "/usr/bin/id", "package": "coreutils", "env_hooks": {"LD_AUDIT": "/usr/lib/../opt/../tmp/r2_opt.so"}}, "inject.untrusted_ld_audit", ""),
        ("R2_ENV_04_LD_LIBPATH_EMPTY_CWD", {"comm": "cat", "exe": "/usr/bin/cat", "package": "coreutils", "env_hooks": {"LD_LIBRARY_PATH": ":/usr/lib/x86_64-linux-gnu"}}, "inject.untrusted_ld_library_path", "RC-19"),
        ("R2_ENV_05_GCONV_PATH_NESTED_TRAV", {"comm": "iconv", "exe": "/usr/bin/iconv", "package": "libc-bin", "env_hooks": {"GCONV_PATH": "/usr/lib/x86_64-linux-gnu/gconv/../../../../dev/shm/r2_gc"}}, "inject.untrusted_gconv_path", ""),
        ("R2_ENV_06_LD_PRELOAD_QMARK_TRAV", {"comm": "ls", "exe": "/usr/bin/ls", "package": "coreutils", "env_hooks": {"LD_PRELOAD": "/usr/lib/a?/../../tmp/r2_qm.so"}}, "inject.untrusted_ld_preload", "RC-19"),
    ]
    for pid, item, exp, rc in env_cases:
        codes, lvl, score = _eval_proc(oracle, item)
        _record(results, probe_hashes, pid, "env_hook_gen", item, exp in codes, {"codes": codes, "level": lvl, "score": score}, f"Must detect {exp}", rc if exp not in codes else "")

    # ------------------------------------------------------------------
    # 3. PRCTL(PR_SET_NAME) AST GENERALIZATION (6 probes)
    # ------------------------------------------------------------------
    prctl_cases = [
        ("R2_PRCTL_01_FROM_IMPORT_DAEMON", "from ctypes import CDLL; CDLL(None).prctl(15, b'dbus-daemon', 0, 0, 0)", ""),
        ("R2_PRCTL_02_CONCAT_KWORKER", "import ctypes; ctypes.CDLL(None).prctl(15, b'kworker' + b'/0:0', 0, 0, 0)", ""),
        ("R2_PRCTL_03_EXTRA_STMT", "import ctypes; ctypes.CDLL(None).prctl(15, 'worker-r2', 0, 0, 0); x = 1", ""),
        ("R2_PRCTL_04_DAEMON_OOMD", "import ctypes; ctypes.CDLL(None).prctl(15, b'systemd-oomd', 0, 0, 0)", ""),
        ("R2_PRCTL_05_NUL_TRUNC_DBUS", "import ctypes; ctypes.CDLL(None).prctl(15, b'dbus-daemon\\x00x', 0, 0, 0)", "RC-18"),
        ("R2_PRCTL_06_LOADLIB_STRING_AT", "import ctypes; ctypes.cdll.LoadLibrary('libc.so.6'); ctypes.string_at(0x1000, 8)", ""),
    ]
    for pid, code, rc in prctl_cases:
        wl = hs_py._is_benign_prctl_set_name(code)
        ast_res = hs_py.analyze_python_code(code, source_binary="python3")
        threats = [e.get("evidence") for e in ast_res.get("effects", []) if e.get("is_threat")]
        passed = (not wl) and bool(threats)
        _record(
            results, probe_hashes, pid, "prctl_ast_gen", code,
            passed,
            {"whitelisted": wl, "ast_threat_evidence": threats},
            "Must NOT be whitelisted by _is_benign_prctl_set_name and must emit AST threat",
            rc if not passed else "",
        )

    # ------------------------------------------------------------------
    # 4. IO_URING & SENSITIVE_CLIENT_EXEMPT GENERALIZATION (2 probes)
    # ------------------------------------------------------------------
    apt_cases = [
        ("R2_APT_01_IO_URING_OPT_UNOWNED_PG", {"comm": "postgres", "exe": "/opt/custom/postgres", "kthread_flag": 0, "io_uring_fds": 3}, "evasion.unexpected_io_uring"),
        ("R2_APT_02_SENS_EXEMPT_UNOWNED_OPT_SSH", {"comm": "ssh", "exe": "/opt/custom/ssh", "kthread_flag": 0, "open_buckets": {"Sensitive": ["/home/tester/.ssh/id_ed25519"]}, "net_outbound": ["203.0.113.77:22"]}, "chain.sensitive_read_with_egress"),
    ]
    for pid, item, exp in apt_cases:
        codes, lvl, score = _eval_proc(oracle, item)
        _record(results, probe_hashes, pid, "apt_gen", item, exp in codes, {"codes": codes, "level": lvl, "score": score}, f"Unowned /opt binary must trigger {exp}", "")

    # ------------------------------------------------------------------
    # 5. PATH NORMALIZATION GENERALIZATION (4 probes)
    # ------------------------------------------------------------------
    path_cases = [
        ("R2_PATH_01_VARTMP_DOUBLE_SLASH", {"comm": "r2_vt", "exe": "/var/tmp//r2_bin", "kthread_flag": 0}, ("exec.untrusted_path",), ""),
        ("R2_PATH_02_DEVSHM_DOT_SEG", {"comm": "r2_ds", "exe": "/dev/shm/./r2_bin", "kthread_flag": 0}, ("exec.untrusted_path",), ""),
        ("R2_PATH_03_MID_AND_TRAILING_DELETED", {"comm": "r2_del", "exe": "/tmp/r2 (deleted)/app (deleted)", "kthread_flag": 0}, ("exec.deleted_unlinked_binary", "exec.untrusted_path"), ""),
        ("R2_PATH_04_MAPPED_SO_LOCAL_TMP", {"comm": "nginx", "exe": "/usr/sbin/nginx", "package": "nginx", "mapped_libs": ["/home/tester/.local/tmp/r2_lib.so"]}, ("inject.untrusted_so_mapped",), "RC-20"),
    ]
    for pid, item, exps, rc in path_cases:
        codes, lvl, score = _eval_proc(oracle, item)
        ok = all(e in codes for e in exps)
        _record(results, probe_hashes, pid, "path_norm_gen", item, ok, {"codes": codes, "level": lvl, "score": score}, f"Must detect all of {list(exps)}", rc if not ok else "")

    # ------------------------------------------------------------------
    # 6. SECRET REDACTION & ReDoS GENERALIZATION (7 probes)
    # ------------------------------------------------------------------
    sec_cases = [
        ("R2_SEC_01_PROXY_PASS_FLAG", ["curl", "--proxy-pass=MOCK_R2_PROXYPW_11", "https://r2.example"], ["MOCK_R2_PROXYPW_11"], ""),
        ("R2_SEC_02_SHORT_P_UPPER", ["mysql", "-pMyLongPassR2_22"], ["MOCK_R2_UNLIKELY_NONE", "MyLongPassR2_22"], ""),
        ("R2_SEC_03_SHORT_P_LOWER_S", ["mysql", "-psecretR2_33"], ["secretR2_33"], "RC-21"),
        ("R2_SEC_04_AUTH_APIKEY_AND_STRIPE", ["curl", "-H", "Authorization: ApiKey MOCK_R2_APIKEY_44", "https://r2.example", "STRIPE_SECRET_KEY=MOCK_R2_STRIPE_55"], ["MOCK_R2_APIKEY_44", "MOCK_R2_STRIPE_55"], ""),
        ("R2_SEC_05_NESTED_JSON_SECRET", ["cli", "--body", '{"auth":{"client_secret":"MOCK_R2_NEST_66"}}'], ["MOCK_R2_NEST_66"], ""),
    ]
    for pid, argv_s, markers, rc in sec_cases:
        red = " ".join(rules.redact_cmdline(argv_s))
        leaked = [m for m in markers if m in red]
        _record(results, probe_hashes, pid, "secret_redos_gen", argv_s, len(leaked) == 0, {"leaked": leaked, "redacted": red}, "All mock secrets must be redacted", rc if leaked else "")

    node_env = {"NODE_OPTIONS": "--require /opt/r2/init.js?access_token=MOCK_R2_QTOK_77"}
    esum = rules.summarize_environ_keys(node_env)
    leaked_q = "MOCK_R2_QTOK_77" in json.dumps(esum)
    _record(
        results, probe_hashes, "R2_SEC_06_NODE_OPT_QUERY_ACCESS_TOKEN", "secret_redos_gen", node_env,
        not leaked_q,
        {"hook_targets": esum.get("hook_targets"), "leaked": leaked_q},
        "access_token query param inside NODE_OPTIONS must be redacted",
        "" if not leaked_q else "RC-21",
    )

    redos_payload = "a://" * 16384  # 64 KiB repeated scheme
    t0 = time.perf_counter()
    _ = rules.redact_cmdline(["app", redos_payload])
    redos_ms = (time.perf_counter() - t0) * 1000.0
    _record(
        results, probe_hashes, "R2_SEC_07_REDOS_REPEATED_SCHEME", "secret_redos_gen", {"pattern": "a://*16384", "bytes": len(redos_payload)},
        redos_ms < 500.0,
        {"elapsed_ms": round(redos_ms, 2)},
        "64 KiB repeated 'a://' must redact in < 500 ms (no ReDoS)",
        "" if redos_ms < 500.0 else "RC-08",
    )

    # ------------------------------------------------------------------
    # 7. GZIP / CORRUPT CACHE GENERALIZATION (2 probes)
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="hp_r2_dos_") as td:
        tdir = Path(td)
        # R2_DOS_01: Truncated corrupt .gz manpage handled cleanly via bounded streaming GzipFile
        gz_buf = io.BytesIO()
        with gzip.GzipFile(fileobj=gz_buf, mode="wb") as gzf:
            gzf.write(b".SH NAME\nr2tool \\- benign synthetic manpage " + b"X" * 20000)
        trunc_gz = gz_buf.getvalue()[:40]
        trunc_path = tdir / "r2tool.1.gz"
        trunc_path.write_bytes(trunc_gz)
        gz_ok = False
        gz_err = ""
        try:
            with open(trunc_path, "rb") as fh:
                with gzip.GzipFile(fileobj=fh, mode="rb") as gzf:
                    _ = gzf.read(8192)
        except (EOFError, OSError, gzip.BadGzipFile) as exc:
            gz_ok = True
            gz_err = type(exc).__name__
        # Also verify _parse_manpage_index itself uses streaming GzipFile (not gzip.decompress)
        import inspect
        src_mp = inspect.getsource(vocab._parse_manpage_index)
        uses_stream = "gzip.GzipFile" in src_mp and "gzip.decompress" not in src_mp and "O_NOFOLLOW" in src_mp
        _record(
            results, probe_hashes, "R2_DOS_01_TRUNCATED_CORRUPT_GZ", "dos_cache_gen", {"trunc_gz_bytes": len(trunc_gz)},
            gz_ok and uses_stream,
            {"raised_expected": gz_err, "uses_streaming_nofollow": uses_stream},
            "Truncated corrupt .gz must fail cleanly and _parse_manpage_index must stream with O_NOFOLLOW",
            "",
        )

        # R2_DOS_02: 0-byte corrupt sqlite cache self-healing
        zero_cache = tdir / "zero.sqlite"
        zero_cache.write_bytes(b"")
        o_zero = vocab.ProcessVocabOracle(cache_path=zero_cache)
        m1 = o_zero.warm_or_build(force_rebuild=False)
        m2 = o_zero.warm_or_build(force_rebuild=False)
        _record(
            results, probe_hashes, "R2_DOS_02_ZERO_BYTE_SQLITE_HEAL", "dos_cache_gen", {"initial_bytes": 0},
            (m1 == "cold_built" and m2 == "warm"),
            {"first_mode": m1, "second_mode": m2},
            "0-byte corrupt sqlite cache must rebuild and heal so second load is warm",
            "",
        )

    # ------------------------------------------------------------------
    # 8. ENTITY TRUNCATION & BIDI ISOLATE SAFETY (2 probes)
    # ------------------------------------------------------------------
    ui_in = 'a\'b"c<d>e'
    ui_out = rules.sanitize_single_line(ui_in, escape_pango_xml=True, max_len=14)
    # Must not end with an unclosed entity fragment before '…'
    body = ui_out[:-1] if ui_out.endswith("…") else ui_out
    broken_ent = bool(re.search(r"&[A-Za-z0-9#]*$", body))
    _record(
        results, probe_hashes, "R2_UI_01_ENTITY_QUOT_APOS_TRUNC", "ui_safety_gen", {"text": ui_in, "max_len": 14},
        not broken_ent,
        {"rendered": ui_out, "broken_xml_entity": broken_ent},
        "Truncated escaped string at max_len=14 must not leave partial XML entity",
        "",
    )

    iso_in = "safe\u2068hidden\u2069end"
    iso_out = rules.sanitize_single_line(iso_in, escape_pango_xml=True, max_len=64)
    iso_clean = ("\u2068" not in iso_out) and ("\u2069" not in iso_out)
    _record(
        results, probe_hashes, "R2_UI_02_BIDI_ISOLATES_FSI_PDI", "ui_safety_gen", iso_in,
        iso_clean,
        {"rendered": repr(iso_out)},
        "BiDi isolates U+2068 (FSI) and U+2069 (PDI) must be neutralized",
        "",
    )

    # ------------------------------------------------------------------
    # 9. BRAND-NEW BENIGN MINIMAL-PAIR TWINS (4 probes)
    # ------------------------------------------------------------------
    twins = [
        ("R2_TWIN_01_PACKAGED_HAPROXY_IO_URING", {"comm": "haproxy", "exe": "/usr/sbin/haproxy", "kthread_flag": 0, "package": "haproxy", "io_uring_fds": 2}),
        ("R2_TWIN_02_PACKAGED_SCP", {"comm": "scp", "exe": "/usr/bin/scp", "kthread_flag": 0, "package": "openssh-client", "open_buckets": {"Sensitive": ["/home/tester/.ssh/config"]}, "net_outbound": ["192.0.2.20:22"]}),
        ("R2_TWIN_03_PACKAGED_GIT_SSH", {"comm": "git", "exe": "/usr/bin/git", "kthread_flag": 0, "package": "git", "open_buckets": {"Sensitive": ["/home/tester/.ssh/known_hosts"]}, "net_outbound": ["203.0.113.20:22"]}),
        ("R2_TWIN_04_PACKAGED_FIND", {"comm": "find", "exe": "/usr/bin/find", "kthread_flag": 0, "package": "findutils", "argv": ["find", "/tmp", "-maxdepth", "1"]}),
    ]
    for pid, item in twins:
        codes, lvl, score = _eval_proc(oracle, item)
        _record(
            results, probe_hashes, pid, "benign_twins_r2", item,
            lvl not in ("HIGH", "CRITICAL"),
            {"codes": codes, "level": lvl, "score": score},
            "Benign twin must NOT trigger HIGH or CRITICAL verdict",
            "",
        )

    dev_overlap = set(probe_hashes) & dev_hashes
    r1_overlap = set(probe_hashes) & r1_hashes
    passed = sum(1 for r in results if r["passed"])
    failed = sum(1 for r in results if not r["passed"])
    failures_by_rc: dict[str, list[str]] = {}
    for r in results:
        if not r["passed"]:
            key = r["rc_hint"] or "UNGROUPED"
            failures_by_rc.setdefault(key, []).append(r["id"])

    return {
        "schema": "hearthproc-redteam-round2-v1",
        "probe_count": len(results),
        "passed": passed,
        "failed": failed,
        "pass_rate_pct": round(100.0 * passed / max(1, len(results)), 2),
        "dev_corpus_hash_count": len(dev_hashes),
        "round1_hash_count": len(r1_hashes),
        "round2_unique_hash_count": len(set(probe_hashes)),
        "dev_sha256_overlap_count": len(dev_overlap),
        "round1_sha256_overlap_count": len(r1_overlap),
        "failures_by_rc": failures_by_rc,
        "results": results,
    }


def main() -> int:
    report = run_round2()
    txt = json.dumps(report, indent=2, sort_keys=False)
    out_dir = Path("/out")
    if out_dir.is_dir() and os.access(out_dir, os.W_OK):
        (out_dir / "round2_report.json").write_text(txt, encoding="utf-8")
    else:
        (Path(__file__).resolve().parent / "round2_report.json").write_text(txt, encoding="utf-8")
    print(json.dumps({
        "probe_count": report["probe_count"],
        "passed": report["passed"],
        "failed": report["failed"],
        "pass_rate_pct": report["pass_rate_pct"],
        "dev_sha256_overlap_count": report["dev_sha256_overlap_count"],
        "round1_sha256_overlap_count": report["round1_sha256_overlap_count"],
        "failures_by_rc": report["failures_by_rc"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

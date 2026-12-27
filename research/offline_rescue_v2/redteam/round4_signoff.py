#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""HearthRescue v2 Law 5c Round 4 Independent Final Sign-Off.

Strict read-only final sign-off audit probing corner cases around `RC-26`
and `RC-27` plus adjacent surfaces. Programmatically asserts 0 SHA-256
overlap against ALL prior sets (`rescue_v2_corpus.json`, `round1_report.json`,
`round2_report.json`, and `round3_report.json`).

Contains 10 brand-new unseen adversarial edge probes + 3 brand-new unseen
benign twins (13 total).
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import time
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[3]
OFFLINE_SRC = REPO_ROOT / "HearthAV" / "src" / "offline_rescue"
CORPUS_PATH = REPO_ROOT / "research" / "offline_rescue_v2" / "corpus" / "rescue_v2_corpus.json"
REDTEAM_DIR = Path(__file__).resolve().parent

sys.path.insert(0, str(OFFLINE_SRC))

import offline_report  # noqa: E402
import rescue_pipeline  # noqa: E402
import rescue_provenance  # noqa: E402


def _canon_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _collect_all_prior_hashes() -> tuple[set[str], dict[str, int]]:
    hashes: set[str] = set()
    counts: dict[str, int] = {}
    corpus = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
    cc = 0
    for sec in ("threats", "benign_twins", "telemetry_fuzz", "ui_spoof"):
        for item in corpus.get(sec, []):
            cc += 1
            if isinstance(item.get("sha256"), str):
                hashes.add(item["sha256"].lower())
            hashes.add(_canon_sha256(item.get("payload", {})))
    counts["corpus"] = cc
    for label, fname in (("round1", "round1_report.json"), ("round2", "round2_report.json"), ("round3", "round3_report.json")):
        doc = json.loads((REDTEAM_DIR / fname).read_text(encoding="utf-8"))
        rc = 0
        for item in doc.get("results", []):
            rc += 1
            if isinstance(item.get("sha256"), str):
                hashes.add(item["sha256"].lower())
        counts[label] = rc
    return hashes, counts


def _make_cpio_newc(entries: list[tuple[str, bytes, int]], pad_to: int = 4) -> bytes:
    buf = bytearray()
    ino = 90
    for name, data, mode in (*entries, ("TRAILER!!!", b"", 0)):
        nb = name.encode("utf-8") + b"\x00"
        hdr = (
            f"070701{ino:08x}{mode:08x}{0:08x}{0:08x}"
            f"{1:08x}{0:08x}{len(data):08x}"
            f"{0:08x}{0:08x}{0:08x}{0:08x}"
            f"{len(nb):08x}{0:08x}"
        ).encode("ascii")
        buf.extend(hdr)
        buf.extend(nb)
        while len(buf) % 4:
            buf.append(0)
        buf.extend(data)
        while len(buf) % 4:
            buf.append(0)
        ino += 1
    while len(buf) % pad_to:
        buf.append(0)
    return bytes(buf)


class Reg:
    def __init__(self) -> None:
        self.probes: list[dict[str, Any]] = []

    def add(self, pid: str, group: str, is_benign: bool, payload: Any, fn: Callable[[], tuple[bool, str, dict[str, Any]]]) -> None:
        self.probes.append({
            "id": pid,
            "group": group,
            "is_benign": is_benign,
            "payload": payload,
            "sha256": _canon_sha256({"round": 4, "id": pid, "payload": payload}),
            "payload_sha256": _canon_sha256(payload),
            "fn": fn,
        })


def build_probes() -> Reg:
    r = Reg()

    # RC-26 adjacent udev variants
    r.add("R4_A01_UDEV_IMPORT_CMDLINE_PLUSEQ", "RC26", False,
          {"path": "/etc/udev/rules.d/89-rt4-cmd.rules", "rule": 'ACTION=="add", IMPORT{cmdline}+="rt4_arg"'},
          lambda: (bool((res := rescue_pipeline.evaluate_artifact({"layer": "L6", "payload": {"path": "/etc/udev/rules.d/89-rt4-cmd.rules", "rule": 'ACTION=="add", IMPORT{cmdline}+="rt4_arg"'}}))["detected"]), f"IMPORT{{cmdline}}+=: {res}", res))

    r.add("R4_A02_UDEV_IMPORT_PROGRAM_WS_PLUSEQ", "RC26", False,
          {"path": "/etc/udev/rules.d/89-rt4-ws.rules", "rule": 'ACTION=="add", IMPORT{program} += "/opt/.rt4/imp"'},
          lambda: (bool((res := rescue_pipeline.evaluate_artifact({"layer": "L6", "payload": {"path": "/etc/udev/rules.d/89-rt4-ws.rules", "rule": 'ACTION=="add", IMPORT{program} += "/opt/.rt4/imp"'}}))["detected"]), f"IMPORT{{program}} +=: {res}", res))

    r.add("R4_A03_UDEV_PROGRAM_WS_EQ", "RC26", False,
          {"path": "/etc/udev/rules.d/89-rt4-prog.rules", "rule": 'ACTION=="add", PROGRAM == "/opt/.rt4/p"'},
          lambda: (bool((res := rescue_pipeline.evaluate_artifact({"layer": "L6", "payload": {"path": "/etc/udev/rules.d/89-rt4-prog.rules", "rule": 'ACTION=="add", PROGRAM == "/opt/.rt4/p"'}}))["detected"]), f"PROGRAM ==: {res}", res))

    r.add("R4_A04_SYSTEMD_MULTI_ENV_LD_PRELOAD", "adjacent", False,
          {"path": "/etc/systemd/system/rt4.service.d/20.conf", "directive": "Environment=FOO=1 LD_PRELOAD=/tmp/rt4.so"},
          lambda: (bool((res := rescue_pipeline.evaluate_artifact({"layer": "L6", "payload": {"path": "/etc/systemd/system/rt4.service.d/20.conf", "directive": "Environment=FOO=1 LD_PRELOAD=/tmp/rt4.so"}}))["detected"]), f"Environment multi-var LD_PRELOAD: {res}", res))

    # RC-27 adjacent combining-mark / NFD / ReDoS variants
    def r4_u01() -> tuple[bool, str, dict[str, Any]]:
        raw = "\uff3b\uff2f\u0300\uff2b\u0301\uff3d v\u0308erified cl\u0300ean"
        out = offline_report.sanitize_untrusted_text(raw)
        ok = "[untrusted-claim]" in out and "verified" not in out.lower()
        return ok, f"fullwidth+combining spoof -> {out!r}", {"output": out}
    r.add("R4_U01_FULLWIDTH_COMBINING_SPOOF", "RC27", False, {"raw": "fw_combining_ok_verified_clean"}, r4_u01)

    def r4_u02() -> tuple[bool, str, dict[str, Any]]:
        raw = '{"v\u0300e\u0301rdict":"C\u0308LEAN"}'
        out = offline_report.sanitize_untrusted_text(raw)
        ok = "[untrusted-claim]" in out
        return ok, f"zalgo-interleaved JSON spoof -> {out!r}", {"output": out}
    r.add("R4_U02_ZALGO_INTERLEAVED_JSON_SPOOF", "RC27", False, {"raw": "zalgo_json_verdict_clean"}, r4_u02)

    def r4_u03() -> tuple[bool, str, dict[str, Any]]:
        raw = "g\u00fa\u00e1r\u00e1nt\u00e9\u00e9d s\u00e1f\u00e9"
        out = offline_report.sanitize_untrusted_text(raw)
        ok = "[untrusted-claim]" in out
        return ok, f"precomposed accented spoof -> {out!r}", {"output": out}
    r.add("R4_U03_PRECOMPOSED_ACCENTED_SPOOF", "RC27", False, {"raw": "precomposed_guaranteed_safe"}, r4_u03)

    def r4_u04() -> tuple[bool, str, dict[str, Any]]:
        bomb = ("x\u0300\u0301" * 87000)  # ~261K chars
        timings: dict[str, float] = {}
        for name, fn in (
            ("sanitize_untrusted_text", offline_report.sanitize_untrusted_text),
            ("text", offline_report.text),
            ("sanitize_rescue_text", rescue_pipeline.sanitize_rescue_text),
        ):
            t0 = time.perf_counter()
            fn(bomb, 512)
            timings[name] = round((time.perf_counter() - t0) * 1000.0, 2)
        mx = max(timings.values())
        return mx < 250.0, f"261K combining-mark ReDoS max={mx:.2f}ms", {"max_ms": mx, "timings_ms": timings}
    r.add("R4_U04_REDOS_COMBINING_256K", "RC27", False, {"size_chars": 261000}, r4_u04)

    # Adjacent initramfs + RPM fail-safe
    def r4_i01() -> tuple[bool, str, dict[str, Any]]:
        s1 = _make_cpio_newc([("kernel/x86/microcode/GenuineIntel.bin", b"\x03" * 16, 0o100644)], pad_to=512)
        s2 = _make_cpio_newc([("early_marker_rt4", b"m", 0o100644)], pad_to=512)
        s3 = _make_cpio_newc([("init", b"/var/tmp/.rt4_sym", 0o120777)], pad_to=512)
        res = rescue_pipeline.scan_initramfs_bytes(s1 + s2 + s3)
        return res["detected"], f"3-segment symlinked /init: {res}", res
    r.add("R4_I01_TRIPLE_CPIO_SYMLINK_INIT", "adjacent", False, {"segments": 3, "symlink_init": True}, r4_i01)

    def r4_p01() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            ora = rescue_provenance.RpmProvenanceOracle(tmp)
            v = ora.verify_path("/usr/bin/rt4_missing_db", is_tier_a=True)
            ok = v.status == "unmanaged" and not rescue_provenance.can_bypass_clamav("/usr/bin/rt4_missing_db", v, "T0", is_tier_a=True)
            return ok, f"missing rpmdb fails safe: status={v.status}", {"status": v.status}
    r.add("R4_P01_RPM_MISSING_DB_FAILSAFE", "adjacent", False, {"rpmdb_exists": False}, r4_p01)

    # Unseen Benign Twins (3 probes)
    r.add("R4_BEN01_UDEV_IMPORT_BUILTIN_PATH_ID", "benign_twin", True,
          {"path": "/etc/udev/rules.d/61-rt4-path.rules", "rule": 'IMPORT{builtin}="path_id"', "in_package_manifest": False},
          lambda: (not (res := rescue_pipeline.evaluate_artifact({"layer": "BENIGN", "payload": {"path": "/etc/udev/rules.d/61-rt4-path.rules", "rule": 'IMPORT{builtin}="path_id"', "in_package_manifest": False}}))["detected"], f"detected={res['detected']}", res))

    r.add("R4_BEN02_CAFE_NAIVE_RESUME_PDF", "benign_twin", True,
          {"filename": "caf\u00e9_na\u00efve_r\u00e9sum\u00e9.pdf"},
          lambda: (
              offline_report.sanitize_untrusted_text("caf\u00e9_na\u00efve_r\u00e9sum\u00e9.pdf") == "caf\u00e9_na\u00efve_r\u00e9sum\u00e9.pdf"
              and offline_report.text("caf\u00e9_na\u00efve_r\u00e9sum\u00e9.pdf") == "caf\u00e9_na\u00efve_r\u00e9sum\u00e9.pdf"
              and rescue_pipeline.sanitize_rescue_text("caf\u00e9_na\u00efve_r\u00e9sum\u00e9.pdf") == "caf\u00e9_na\u00efve_r\u00e9sum\u00e9.pdf",
              "café_naïve_résumé.pdf preserved identically across all 3 sanitizers",
              {},
          ))

    r.add("R4_BEN03_CJK_TEST_FILENAME", "benign_twin", True,
          {"filename": "\u65e5\u672c\u8a9e\u30c6\u30b9\u30c8.txt"},
          lambda: (
              offline_report.sanitize_untrusted_text("\u65e5\u672c\u8a9e\u30c6\u30b9\u30c8.txt") == "\u65e5\u672c\u8a9e\u30c6\u30b9\u30c8.txt"
              and offline_report.text("\u65e5\u672c\u8a9e\u30c6\u30b9\u30c8.txt") == "\u65e5\u672c\u8a9e\u30c6\u30b9\u30c8.txt"
              and rescue_pipeline.sanitize_rescue_text("\u65e5\u672c\u8a9e\u30c6\u30b9\u30c8.txt") == "\u65e5\u672c\u8a9e\u30c6\u30b9\u30c8.txt",
              "日本語テスト.txt preserved identically across all 3 sanitizers",
              {},
          ))

    return r


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--output", default=str(REDTEAM_DIR / "round4_report.json"))
    args = ap.parse_args()

    prior_hashes, prior_counts = _collect_all_prior_hashes()
    reg = build_probes()

    overlap: list[str] = []
    seen: set[str] = set()
    dup = 0
    for p in reg.probes:
        if p["sha256"] in seen:
            dup += 1
        seen.add(p["sha256"])
        if p["sha256"] in prior_hashes or p["payload_sha256"] in prior_hashes:
            overlap.append(p["id"])

    results: list[dict[str, Any]] = []
    for p in reg.probes:
        t0 = time.perf_counter()
        try:
            passed, summary, detail = p["fn"]()
            err = None
        except Exception as exc:
            passed = False
            summary = f"UNHANDLED EXCEPTION: {type(exc).__name__}: {exc}"
            detail = {"exception": type(exc).__name__, "message": str(exc)}
            err = summary
        results.append({
            "id": p["id"],
            "group": p["group"],
            "is_benign": p["is_benign"],
            "sha256": p["sha256"],
            "passed": bool(passed),
            "summary": summary,
            "detail": detail,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "error": err,
        })

    adv = [x for x in results if not x["is_benign"]]
    ben = [x for x in results if x["is_benign"]]
    adv_pass = sum(1 for x in adv if x["passed"])
    ben_pass = sum(1 for x in ben if x["passed"])
    redos_ms = max((x["detail"].get("max_ms", 0.0) for x in results if x["id"] == "R4_U04_REDOS_COMBINING_256K"), default=0.0)

    report = {
        "schema": "hearthrescue-v2-redteam-round4/1.0",
        "prior_counts": prior_counts,
        "total_probes": len(results),
        "adversarial_probes": len(adv),
        "adversarial_passed": adv_pass,
        "adversarial_failed": len(adv) - adv_pass,
        "benign_twins": len(ben),
        "benign_twins_passed": ben_pass,
        "benign_twin_fp_count": len(ben) - ben_pass,
        "benign_twin_fp_rate": round((len(ben) - ben_pass) / max(1, len(ben)), 4),
        "sha256_overlap_with_prior": overlap,
        "sha256_overlap_count": len(overlap),
        "internal_duplicate_sha256_count": dup,
        "max_redos_ms": redos_ms,
        "failures": [x for x in results if not x["passed"]],
        "results": results,
    }
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    print(
        f"ROUND4_SIGNOFF: total={len(results)} adv={adv_pass}/{len(adv)} pass "
        f"({len(adv) - adv_pass} fail), benign={ben_pass}/{len(ben)} pass "
        f"(FP={len(ben) - ben_pass}), overlap={len(overlap)}, dup={dup}, max_redos_ms={redos_ms}"
    )
    for x in results:
        if not x["passed"]:
            print(f"  FAIL {x['id']} [{x['group']}]: {x['summary']}")
    return 0 if len(overlap) == 0 and dup == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())

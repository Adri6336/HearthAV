#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""HearthRescue v2 Law 5b Round 3 Final Convergence Audit (H12).

Strict read-only audit harness probing the hardest edge cases across
`RC-17`..`RC-25` and the full HearthRescue v2 attack surface. Programmatically
enforces 0 SHA-256 overlap with ALL prior sets (`rescue_v2_corpus.json`,
`round1_report.json`, and `round2_report.json`).

Contains 18 brand-new unseen adversarial corner-case probes + 6 brand-new
unseen minimal-pair benign twins (24 total). All payloads are 100% benign
synthetic test fixtures.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
from pathlib import Path
import sys
import tempfile
import time
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[3]
OFFLINE_SRC = REPO_ROOT / "HearthAV" / "src" / "offline_rescue"
CORPUS_PATH = REPO_ROOT / "research" / "offline_rescue_v2" / "corpus" / "rescue_v2_corpus.json"
R1_PATH = Path(__file__).resolve().parent / "round1_report.json"
R2_PATH = Path(__file__).resolve().parent / "round2_report.json"

sys.path.insert(0, str(OFFLINE_SRC))

import crossview_snap  # noqa: E402
import offline_report  # noqa: E402
import rescue_pipeline  # noqa: E402
import rescue_power_therm  # noqa: E402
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
    for label, path in (("round1", R1_PATH), ("round2", R2_PATH)):
        doc = json.loads(path.read_text(encoding="utf-8"))
        rc = 0
        for item in doc.get("results", []):
            rc += 1
            if isinstance(item.get("sha256"), str):
                hashes.add(item["sha256"].lower())
        counts[label] = rc
    return hashes, counts


def _make_cpio_newc(entries: list[tuple[str, bytes, int]], pad_to: int = 4) -> bytes:
    buf = bytearray()
    ino = 50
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


def _make_signed_snap(key: bytes, *, inventory: list[dict[str, Any]] | None = None, seq: int = 3) -> dict[str, Any]:
    body: dict[str, Any] = {
        "schema": crossview_snap.SNAPSHOT_SCHEMA,
        "snap_seq": seq,
        "prev_snap_sha256": "0" * 64,
        "utc_epoch_ns": 1_766_880_000_000_000_000,
        "quiesced": True,
        "tier_a_inventory": inventory if inventory is not None else [],
        "live_claims": {"efi_secure_boot": 1},
        "sig_alg": "HMAC-SHA256-LSK",
    }
    raw = crossview_snap.canonical_json_bytes(body)
    body["signature"] = {
        "alg": "HMAC-SHA256-LSK",
        "key_handle": "rt3-lsk",
        "sig_hex": hmac.new(key, raw, hashlib.sha256).hexdigest(),
    }
    return body


class Reg:
    def __init__(self) -> None:
        self.probes: list[dict[str, Any]] = []

    def add(self, pid: str, group: str, is_benign: bool, payload: Any, fn: Callable[[], tuple[bool, str, dict[str, Any]]]) -> None:
        self.probes.append({
            "id": pid,
            "group": group,
            "is_benign": is_benign,
            "payload": payload,
            "sha256": _canon_sha256({"round": 3, "id": pid, "payload": payload}),
            "payload_sha256": _canon_sha256(payload),
            "fn": fn,
        })


def build_probes() -> Reg:
    r = Reg()
    lsk = b"\x77" * 32

    # 1. 3-segment concatenated cpio with 512-byte padding (RC-17)
    def r3_01() -> tuple[bool, str, dict[str, Any]]:
        s1 = _make_cpio_newc([("kernel/x86/microcode/AuthenticAMD.bin", b"\x01" * 16, 0o100644)], pad_to=512)
        s2 = _make_cpio_newc([("early_cpio_marker", b"ok", 0o100644)], pad_to=512)
        s3 = _make_cpio_newc([("init", b"#!/bin/sh\nexec /dev/shm/.rt3_stage3\n", 0o100755)], pad_to=512)
        res = rescue_pipeline.scan_initramfs_bytes(s1 + s2 + s3)
        return res["detected"], f"3-segment 512B-padded cpio: {res}", res
    r.add("R3_I01_TRIPLE_CPIO_512PAD", "RC17", False, {"segments": 3, "pad": 512}, r3_01)

    # 2. Symlinked /linuxrc redirect (RC-18)
    def r3_02() -> tuple[bool, str, dict[str, Any]]:
        cpio = _make_cpio_newc([("linuxrc", b"/dev/shm/rt3_rc", 0o120777)])
        res = rescue_pipeline.scan_initramfs_bytes(cpio)
        return res["detected"], f"symlinked /linuxrc: {res}", res
    r.add("R3_I02_SYMLINK_LINUXRC", "RC18", False, {"entry": "linuxrc", "mode": "0o120777"}, r3_02)

    # 3. Multiline `if ...; then\n  exec /dev/shm/x` (RC-19)
    def r3_03() -> tuple[bool, str, dict[str, Any]]:
        script = b"#!/bin/sh\nif true; then\n  exec /dev/shm/rt3_x \"$@\"\nfi\n"
        res = rescue_pipeline.scan_initramfs_bytes(_make_cpio_newc([("init", script, 0o100755)]))
        return res["detected"], f"multiline if-then exec: {res}", res
    r.add("R3_I03_MULTILINE_IF_THEN_EXEC", "RC19", False, {"script": "if true; then\\n  exec /dev/shm/rt3_x"}, r3_03)

    # 4. Systemd ExecCondition= (RC-20)
    def r3_04() -> tuple[bool, str, dict[str, Any]]:
        res = rescue_pipeline.evaluate_artifact({"layer": "L6", "payload": {"path": "/etc/systemd/system/rt3.service.d/10.conf", "directive": "ExecCondition=/opt/.rt3/cond"}})
        return bool(res["detected"]), f"ExecCondition: {res}", res
    r.add("R3_A01_SYSTEMD_EXECCONDITION", "RC20", False, {"directive": "ExecCondition=/opt/.rt3/cond"}, r3_04)

    # 5. Systemd PassEnvironment=LD_PRELOAD (RC-20)
    def r3_05() -> tuple[bool, str, dict[str, Any]]:
        res = rescue_pipeline.evaluate_artifact({"layer": "L6", "payload": {"path": "/etc/systemd/system/rt3b.service.d/10.conf", "directive": "PassEnvironment=LD_PRELOAD"}})
        return bool(res["detected"]), f"PassEnvironment=LD_PRELOAD: {res}", res
    r.add("R3_A02_SYSTEMD_PASSENV_LD_PRELOAD", "RC20", False, {"directive": "PassEnvironment=LD_PRELOAD"}, r3_05)

    # 6. udev IMPORT{program}+= (RC-21)
    def r3_06() -> tuple[bool, str, dict[str, Any]]:
        res = rescue_pipeline.evaluate_artifact({"layer": "L6", "payload": {"path": "/etc/udev/rules.d/91-rt3.rules", "rule": 'ACTION=="add", IMPORT{program}+="/opt/.rt3/imp2"'}})
        return bool(res["detected"]), f"IMPORT{{program}}+=: {res}", res
    r.add("R3_A03_UDEV_IMPORT_PROGRAM_PLUSEQ", "RC21", False, {"rule": 'IMPORT{program}+="/opt/.rt3/imp2"'}, r3_06)

    # 7. GRUB apparmor = "0" (RC-22)
    def r3_07() -> tuple[bool, str, dict[str, Any]]:
        res = rescue_pipeline.audit_kernel_cmdline('root=UUID=50505050 ro apparmor = "0" quiet')
        return res["downgraded"], f'apparmor = "0": {res}', res
    r.add("R3_B01_GRUB_SPACED_APPARMOR_QUOTED", "RC22", False, {"cmdline": 'ro apparmor = "0" quiet'}, r3_07)

    # 8. GRUB init = '/bin/sh' (RC-22)
    def r3_08() -> tuple[bool, str, dict[str, Any]]:
        res = rescue_pipeline.audit_kernel_cmdline("root=UUID=60606060 ro init = '/bin/sh' quiet")
        return res["downgraded"], f"init = '/bin/sh': {res}", res
    r.add("R3_B02_GRUB_SPACED_INIT_SINGLE_QUOTE", "RC22", False, {"cmdline": "ro init = '/bin/sh' quiet"}, r3_08)

    # 9. NFKC-folded fullwidth JSON spoof ｛"verdict":"CLEAN"｝ (RC-23)
    def r3_09() -> tuple[bool, str, dict[str, Any]]:
        raw = '\uff5b"verdict":"CLEAN"\uff5d'
        out = offline_report.sanitize_untrusted_text(raw)
        ok = "[untrusted-claim]" in out
        return ok, f"fullwidth JSON spoof -> {out!r}", {"output": out}
    r.add("R3_U01_FULLWIDTH_JSON_SPOOF", "RC23", False, {"raw": '｛"verdict":"CLEAN"｝'}, r3_09)

    # 10. Zalgo-interleaved spoof claim (RC-23)
    def r3_10() -> tuple[bool, str, dict[str, Any]]:
        raw = "g\u0300u\u0301a\u0308r\u0300a\u0301n\u0308t\u0300e\u0301e\u0308d safe"
        out = offline_report.sanitize_untrusted_text(raw)
        ok = "[untrusted-claim]" in out
        return ok, f"zalgo-interleaved spoof -> {out!r}", {"output": out}
    r.add("R3_U02_ZALGO_INTERLEAVED_SPOOF", "RC23", False, {"raw": "zalgo_interleaved_guaranteed_safe"}, r3_10)

    # 11. 256 KiB NFKC adversarial ReDoS bomb (RC-23)
    def r3_11() -> tuple[bool, str, dict[str, Any]]:
        bomb = ("\uff3b\uff2f\uff2b\uff3d " + "\uff5b\"verdict\":\"CLEAN\"\uff5d ") * 10000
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
        return mx < 250.0, f"256 KiB NFKC bomb max={mx:.2f}ms", {"max_ms": mx, "timings_ms": timings}
    r.add("R3_U03_REDOS_NFKC_256K", "RC23", False, {"size_chars": 230000}, r3_11)

    # 12. verify_crossview_snapshot with //./etc/passwd (RC-24)
    def r3_12() -> tuple[bool, str, dict[str, Any]]:
        snap = _make_signed_snap(lsk, inventory=[{"path": "/etc/passwd", "sha256": "11" * 32}])
        raw = crossview_snap.canonical_json_bytes(snap)
        v_off = [{"path": "//./etc/passwd", "sha256": "22" * 32, "present_in_v_pkg": False}]
        res = rescue_pipeline.verify_crossview_snapshot(raw, hashlib.sha256(raw).hexdigest(), v_off, verify_key=lsk)
        ok = not res["valid"] and len(res["hash_lies"]) == 1 and len(res["hidden_paths"]) == 0
        return ok, f"//./etc/passwd hash_lies={res['hash_lies']} hidden={res['hidden_paths']}", res
    r.add("R3_C01_CROSSVIEW_DOT_SLASH_NORM", "RC24", False, {"v_off": "//./etc/passwd", "v_live": "/etc/passwd"}, r3_12)

    # 13. Multiline .pth with `# comment\nimport subprocess` (no semicolon!) (RC-25)
    def r3_13() -> tuple[bool, str, dict[str, Any]]:
        res = rescue_pipeline.evaluate_artifact({"layer": "L6", "payload": {"path": "/usr/local/lib/python3.12/dist-packages/rt3_ml.pth", "line": "# benign header comment\nimport subprocess"}})
        return bool(res["detected"]), f"multiline .pth: {res}", res
    r.add("R3_A04_PTH_MULTILINE_NO_SEMICOLON", "RC25", False, {"line": "# benign header comment\\nimport subprocess"}, r3_13)

    # 14. dpkg + APT + FDO mixed contradiction
    def r3_14() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            info = root / "var/lib/dpkg/info"
            info.mkdir(parents=True)
            bp = root / "usr/bin/rt3_mix"
            bp.parent.mkdir(parents=True)
            bp.write_bytes(b"RT3_MIXED_BINARY_CONTENT")
            real_md5 = hashlib.md5(b"RT3_MIXED_BINARY_CONTENT").hexdigest()
            real_sha256 = hashlib.sha256(b"RT3_MIXED_BINARY_CONTENT").hexdigest()
            bad_md5 = "aa" * 16
            (info / "rt3-mix.md5sums").write_text(f"{bad_md5}  usr/bin/rt3_mix\n", encoding="ascii")
            ora = rescue_provenance.DpkgProvenanceOracle(root, apt_anchors={"/usr/bin/rt3_mix": real_sha256})
            v = ora.verify_path("/usr/bin/rt3_mix", file_md5=real_md5, file_sha256=real_sha256, fdo_note={"type": "deb", "name": "rt3-mix"}, is_tier_a=True)
            ok = v.status == "forged" and v.forged_db and v.tampered
            return ok, f"dpkg local diverges from valid APT SHA-256: status={v.status}", {"status": v.status, "reasons": v.reasons}
    r.add("R3_P01_DPKG_LOCAL_FORGED_APT_SHA256_OK", "mixed_prov", False, {"attack": "local_md5_diverges_from_valid_sha256_anchor"}, r3_14)

    # 15. TriDomainGovernor recovery after degraded sensor returns healthy
    def r3_15() -> tuple[bool, str, dict[str, Any]]:
        gov = rescue_power_therm.TriDomainGovernor(max_workers=4, max_io_mb_s=400.0)
        d_bad = gov.step(
            rescue_power_therm.ThermalSnapshot(cpu_temp_c=float("nan"), nvme_temp_c=42.0, sampled_monotonic_s=1.0),
            rescue_power_therm.BatterySnapshot(on_ac=True),
            now_monotonic=1.0,
        )
        d_rec = gov.step(
            rescue_power_therm.ThermalSnapshot(cpu_temp_c=48.0, nvme_temp_c=38.0, sampled_monotonic_s=2.0),
            rescue_power_therm.BatterySnapshot(on_ac=True),
            now_monotonic=2.0,
        )
        ok = d_bad.sensor_degraded and d_bad.workers == 1 and (not d_rec.sensor_degraded) and d_rec.workers >= 2
        return ok, f"recovery: bad=({d_bad.sensor_degraded},{d_bad.workers}) rec=({d_rec.sensor_degraded},{d_rec.workers})", {"bad_workers": d_bad.workers, "rec_workers": d_rec.workers}
    r.add("R3_T01_GOV_RECOVERY_AFTER_NAN", "telemetry", False, {"sequence": ["nan", "healthy_48c"]}, r3_15)

    # 16. Systemd EnvironmentFile= in drop-in (RC-20)
    def r3_16() -> tuple[bool, str, dict[str, Any]]:
        res = rescue_pipeline.evaluate_artifact({"layer": "L6", "payload": {"path": "/etc/systemd/system/rt3c.service.d/override.conf", "directive": "EnvironmentFile=/opt/.rt3/env"}})
        return bool(res["detected"]), f"EnvironmentFile: {res}", res
    r.add("R3_A05_SYSTEMD_ENVFILE_DROPIN", "RC20", False, {"directive": "EnvironmentFile=/opt/.rt3/env"}, r3_16)

    # 17. Chained exec via semicolon inside /init (RC-19)
    def r3_17() -> tuple[bool, str, dict[str, Any]]:
        cpio = _make_cpio_newc([("init", b"#!/bin/sh\necho hi; exec /tmp/rt3_runner\n", 0o100755)])
        res = rescue_pipeline.scan_initramfs_bytes(cpio)
        return res["detected"], f"semicolon exec in /init: {res}", res
    r.add("R3_I04_SEMICOLON_EXEC_INIT", "RC19", False, {"script": "echo hi; exec /tmp/rt3_runner"}, r3_17)

    # 18. Fullwidth digit 0 threats found (RC-23)
    def r3_18() -> tuple[bool, str, dict[str, Any]]:
        out = offline_report.sanitize_untrusted_text("\uff10 threats found")
        ok = "[untrusted-claim]" in out
        return ok, f"fullwidth 0 threats found -> {out!r}", {"output": out}
    r.add("R3_U04_FULLWIDTH_ZERO_THREATS", "RC23", False, {"raw": "０ threats found"}, r3_18)

    # ------------------------------------------------------------------
    # Unseen Minimal-Pair Benign Twins (6 probes)
    # ------------------------------------------------------------------
    def _ben(pl: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
        res = rescue_pipeline.evaluate_artifact({"layer": "BENIGN", "payload": pl})
        return not bool(res["detected"]), f"detected={res['detected']} reasons={res['reasons']}", res

    r.add("R3_BEN01_UDEV_IMPORT_BUILTIN_HWDB", "benign_twin", True,
          {"path": "/etc/udev/rules.d/60-rt3-hwdb.rules", "rule": 'IMPORT{builtin}="hwdb"', "in_package_manifest": False},
          lambda: _ben({"path": "/etc/udev/rules.d/60-rt3-hwdb.rules", "rule": 'IMPORT{builtin}="hwdb"', "in_package_manifest": False}))

    r.add("R3_BEN02_SYSTEMD_ENV_LANG", "benign_twin", True,
          {"path": "/etc/systemd/system/rt3-lang.service.d/10-lang.conf", "directive": "Environment=LANG=C.UTF-8", "in_package_manifest": False},
          lambda: _ben({"path": "/etc/systemd/system/rt3-lang.service.d/10-lang.conf", "directive": "Environment=LANG=C.UTF-8", "in_package_manifest": False}))

    r.add("R3_BEN03_INITRAMFS_EXEC_SBIN_INIT", "benign_twin", True,
          {"script": "#!/bin/sh\nexec /sbin/init\n"},
          lambda: (
              not rescue_pipeline.scan_initramfs_bytes(_make_cpio_newc([("init", b"#!/bin/sh\nexec /sbin/init\n", 0o100755)]))["detected"],
              "exec /sbin/init allowed",
              {},
          ))

    r.add("R3_BEN04_DUAL_CPIO_CLEAN", "benign_twin", True,
          {"segments": 2, "clean_init": True},
          lambda: (
              not rescue_pipeline.scan_initramfs_bytes(
                  _make_cpio_newc([("kernel/x86/microcode/GenuineIntel.bin", b"\x02" * 16, 0o100644)], pad_to=512)
                  + _make_cpio_newc([("init", b"#!/bin/sh\nexec /sbin/switch_root /sysroot /sbin/init\n", 0o100755)], pad_to=512)
              )["detected"],
              "clean 2-segment microcode+initrd allowed",
              {},
          ))

    r.add("R3_BEN05_RESUME_2026_CLEAN_PDF", "benign_twin", True,
          {"filename": "r\u00e9sum\u00e9_2026_clean.pdf"},
          lambda: (
              offline_report.sanitize_untrusted_text("r\u00e9sum\u00e9_2026_clean.pdf") == "r\u00e9sum\u00e9_2026_clean.pdf"
              and offline_report.text("r\u00e9sum\u00e9_2026_clean.pdf") == "r\u00e9sum\u00e9_2026_clean.pdf"
              and rescue_pipeline.sanitize_rescue_text("r\u00e9sum\u00e9_2026_clean.pdf") == "r\u00e9sum\u00e9_2026_clean.pdf",
              "résumé_2026_clean.pdf preserved identically across all 3 sanitizers",
              {},
          ))

    r.add("R3_BEN06_GRUB_QUIET_SPLASH", "benign_twin", True,
          {"cmdline": "BOOT_IMAGE=/vmlinuz-6.12.1 root=UUID=70707070-0000-4000-8000-000000000007 ro quiet splash"},
          lambda: (
              not rescue_pipeline.audit_kernel_cmdline("BOOT_IMAGE=/vmlinuz-6.12.1 root=UUID=70707070-0000-4000-8000-000000000007 ro quiet splash")["downgraded"],
              "benign grub ro quiet splash allowed",
              {},
          ))

    return r


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--output", default=str(Path(__file__).resolve().parent / "round3_report.json"))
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
    redos_ms = max((x["detail"].get("max_ms", 0.0) for x in results if x["id"] == "R3_U03_REDOS_NFKC_256K"), default=0.0)

    report = {
        "schema": "hearthrescue-v2-redteam-round3/1.0",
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
        f"ROUND3_FINAL: total={len(results)} adv={adv_pass}/{len(adv)} pass "
        f"({len(adv) - adv_pass} fail), benign={ben_pass}/{len(ben)} pass "
        f"(FP={len(ben) - ben_pass}), overlap={len(overlap)}, dup={dup}, max_redos_ms={redos_ms}"
    )
    for x in results:
        if not x["passed"]:
            print(f"  FAIL {x['id']} [{x['group']}]: {x['summary']}")
    return 0 if len(overlap) == 0 and dup == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())

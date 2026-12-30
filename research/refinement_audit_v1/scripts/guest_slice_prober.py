#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""In-guest targeted read-only ISO slice re-prober (ZERO ClamAV).

Runs inside the air-gapped KVM guest (`hearthav-iso-probe-kvm:v1`) with
`/iso` and `/target_rootfs` mounted strictly read-only (`nosuid,nodev,noexec`).
Reads `/workspace/manifest.json` containing target records (`rel_path`, `package`,
`stratum`, `content_sha256`, `old_*`) and re-evaluates each file with:
  - Python `hearthprobe.scan_bytes` (current working tree)
  - Rust `/usr/local/bin/probe_cli --mode both` (rebuilt offline image)
  - Python `hearthprobe_deep.deep_probe_bytes` (for flagged/sampled Deep subset)

Zero host execution, zero ClamAV imports, zero raw file bytes emitted.
"""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

for _p in (
    "/workspace/HearthAV/src/scanning",
    "/workspace/HearthAV/src/hearthshell",
    "/workspace/HearthAV/src/audit_policy",
):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import hearthprobe  # type: ignore[import-not-found]
import hearthprobe_deep  # type: ignore[import-not-found]

MAX_SCAN_BYTES = 16 * 1024 * 1024
RUST_BIN = Path("/usr/local/bin/probe_cli")


def _safe_read_regular(path: Path) -> tuple[bytes, int, str] | None:
    """Safely open regular file with O_NOFOLLOW + O_RDONLY + O_NONBLOCK + O_CLOEXEC."""
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        size = int(st.st_size)
        remaining = min(size, MAX_SCAN_BYTES)
        chunks: list[bytes] = []
        while remaining > 0:
            buf = os.read(fd, min(remaining, 1024 * 1024))
            if not buf:
                break
            chunks.append(buf)
            remaining -= len(buf)
        data = b"".join(chunks)
        sha = hashlib.sha256(data).hexdigest() if len(data) == size else ""
        return data, size, sha
    except OSError:
        return None
    finally:
        os.close(fd)


def _run_rust_batch(entries: list[tuple[str, str]]) -> dict[str, dict[str, Any]]:
    if not entries or not RUST_BIN.is_file():
        return {}
    lines = [json.dumps({"path": fpath, "hint_name": hint}) for fpath, hint in entries]
    proc = subprocess.run(
        [str(RUST_BIN), "--mode", "both", "--max-bytes", str(MAX_SCAN_BYTES), "--manifest-jsonl", "-"],
        input="\n".join(lines) + "\n",
        capture_output=True,
        text=True,
        check=False,
    )
    out: dict[str, dict[str, Any]] = {}
    for ln in proc.stdout.splitlines():
        if not ln.strip():
            continue
        try:
            row = json.loads(ln)
            out[row["path"]] = row
        except (ValueError, KeyError):
            continue
    return out


def _probe_targets(targets: list[dict[str, Any]], file_map: dict[str, Path], results: list[dict[str, Any]]) -> None:
    batch_files: list[tuple[str, str]] = []
    loaded: list[tuple[dict[str, Any], Path, bytes, int]] = []
    for t in targets:
        rp = t["rel_path"]
        fpath = file_map.get(rp)
        if fpath is None:
            continue
        rd = _safe_read_regular(fpath)
        if rd is None:
            continue
        data, size, _sha = rd
        loaded.append((t, fpath, data, size))
        batch_files.append((str(fpath), posixpath.basename(rp)))

    rs_out = _run_rust_batch(batch_files)
    for t, fpath, data, size in loaded:
        rp = t["rel_path"]
        hint = posixpath.basename(rp)
        t0 = time.perf_counter()
        try:
            py_r = hearthprobe.scan_bytes(hint, data, raw_size=size)
        except Exception as exc:
            py_r = {"detected": False, "score": 0.0, "tier": "T0", "signals": [{"code": f"ERR:{type(exc).__name__}"}]}
        py_ms = (time.perf_counter() - t0) * 1000.0
        py_sigs = sorted(s.get("code", "") for s in (py_r.get("signals") or []))
        rs_r = rs_out.get(str(fpath)) or {}

        deep_info = None
        if t.get("do_deep"):
            prov_unowned = {"status": "unowned", "package": "", "source": "none", "verified": False, "tampered": False, "benign_evidence": 0.0}
            prov_iso = {"status": "verified", "package": t.get("package") or "os", "source": "dpkg", "verified": True, "tampered": False, "benign_evidence": 5.2}
            try:
                du = hearthprobe_deep.deep_probe_bytes(data, name=hint, provenance_override=prov_unowned, declared_size=size)
                di = hearthprobe_deep.deep_probe_bytes(data, name=hint, provenance_override=prov_iso, declared_size=size)
                deep_info = {
                    "unowned_risk": float(du.get("risk_score_100", 0.0) or 0.0),
                    "unowned_mvm": bool(du.get("microvm_recommended")),
                    "unowned_nature": du.get("file_nature"),
                    "iso_risk": float(di.get("risk_score_100", 0.0) or 0.0),
                    "iso_mvm": bool(di.get("microvm_recommended")),
                    "iso_dissonance": float((di.get("opinion") or {}).get("dissonance", 0.0) or 0.0),
                }
            except Exception:
                deep_info = None

        results.append({
            "rel_path": rp,
            "package": t.get("package", ""),
            "stratum": t.get("stratum", ""),
            "buckets": t.get("buckets", []),
            "size_bytes": size,
            "old_py_det": bool(t.get("old_py_det")),
            "old_rs_det": bool(t.get("old_rs_det")),
            "old_py_ms": float(t.get("old_py_ms", 0.0) or 0.0),
            "old_rs_ms": float(t.get("old_rs_ms", 0.0) or 0.0),
            "old_py_sigs": t.get("old_py_sigs", ""),
            "old_rs_sig": t.get("old_rs_sig", ""),
            "new_py_det": bool(py_r.get("detected")),
            "new_py_score": round(float(py_r.get("score", 0.0) or 0.0), 3),
            "new_py_ms": round(py_ms, 3),
            "new_py_sigs": py_sigs,
            "new_rs_det": bool(rs_r.get("detected")),
            "new_rs_score": round(float(rs_r.get("score", 0.0) or 0.0), 3),
            "new_rs_ms": round(float(rs_r.get("elapsed_ms", 0.0) or 0.0), 3),
            "new_rs_sig": str(rs_r.get("top_signal") or ""),
            "deep": deep_info,
        })


def _run_squashfs(targets: list[dict[str, Any]], results: list[dict[str, Any]]) -> None:
    root = Path("/target_rootfs")
    file_map: dict[str, Path] = {}
    for t in targets:
        rp = t["rel_path"].lstrip("/")
        cand = root / rp
        if cand.is_file() and not cand.is_symlink():
            file_map[t["rel_path"]] = cand
    # Batch Rust in chunks of 250
    for i in range(0, len(targets), 250):
        _probe_targets(targets[i : i + 250], file_map, results)
        print(f"[prober] squashfs progress: {min(i + 250, len(targets))}/{len(targets)}", flush=True)


def _run_deb_pool(targets: list[dict[str, Any]], results: list[dict[str, Any]]) -> None:
    iso_root = Path("/iso")
    by_pkg: dict[str, list[dict[str, Any]]] = {}
    for t in targets:
        by_pkg.setdefault(t.get("package") or "", []).append(t)

    # Index .deb / .udeb files under /iso/pool by package name prefix
    deb_index: dict[str, list[Path]] = {}
    for dp in sorted(iso_root.rglob("*.deb")) + sorted(iso_root.rglob("*.udeb")):
        if not dp.is_file():
            continue
        pkg = dp.name.split("_", 1)[0]
        deb_index.setdefault(pkg, []).append(dp)

    scratch = Path("/scratch/slice_pkg")
    done = 0
    for pkg, pkg_targets in sorted(by_pkg.items()):
        cands = deb_index.get(pkg) or []
        if not cands:
            done += len(pkg_targets)
            continue
        for deb_path in cands:
            if scratch.exists():
                shutil.rmtree(scratch, ignore_errors=True)
            scratch.mkdir(parents=True, exist_ok=True)
            p = subprocess.run(
                ["dpkg-deb", "-x", str(deb_path), str(scratch)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            if p.returncode != 0:
                continue
            file_map: dict[str, Path] = {}
            for t in pkg_targets:
                rp = t["rel_path"].lstrip("/")
                cand = scratch / rp
                if not cand.is_file() or cand.is_symlink():
                    # Handle merged-usr alias
                    if rp.startswith("usr/"):
                        alt = scratch / rp[4:]
                        if alt.is_file() and not alt.is_symlink():
                            cand = alt
                    else:
                        alt = scratch / "usr" / rp
                        if alt.is_file() and not alt.is_symlink():
                            cand = alt
                if cand.is_file() and not cand.is_symlink():
                    file_map[t["rel_path"]] = cand
            if file_map:
                matched = [t for t in pkg_targets if t["rel_path"] in file_map]
                _probe_targets(matched, file_map, results)
        shutil.rmtree(scratch, ignore_errors=True)
        done += len(pkg_targets)
        if done % 200 < len(pkg_targets):
            print(f"[prober] deb_pool progress: {done}/{len(targets)}", flush=True)


def main() -> int:
    manifest = json.loads(Path("/workspace/manifest.json").read_text(encoding="utf-8"))
    mode = manifest["mode"]
    targets = manifest["targets"]
    results: list[dict[str, Any]] = []
    if mode == "squashfs":
        _run_squashfs(targets, results)
    else:
        _run_deb_pool(targets, results)
    out_path = Path("/out/slice_results.jsonl")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as fh:
        for r in results:
            fh.write(json.dumps(r) + "\n")
    print(f"[prober] wrote {len(results)}/{len(targets)} results to {out_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

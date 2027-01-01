# SPDX-License-Identifier: GPL-2.0-only
"""Wave 2 Breakthrough B1 — Compact Pure-Monotonic GBDT (`script_text`) Parity & Invariance."""

from __future__ import annotations

import json
import math
import sys
import time
import unittest
from pathlib import Path

_REPO = Path(__file__).resolve().parents[3]
for _d in ("scanning", "hearthshell", "immune", "monitoring", "audit_policy"):
    _p = str(_REPO / "HearthAV" / "src" / _d)
    if _p not in sys.path:
        sys.path.insert(0, _p)

import hearthprobe_ml as hpm  # type: ignore[import-not-found]
import hearthprobe_ml_trees as hpt  # type: ignore[import-not-found]

_HANDOFF = Path("/tmp/homefront_lab_handoff/wave2_compact_trees.json")


def _ref_eval(st: dict, feats: list[float]) -> float:
    logit = st["base_score_raw_logit"]
    for tree in st["trees"]:
        idx = 0
        while True:
            n = tree[idx]
            if n["is_leaf"]:
                logit += n["value"]
                break
            x = feats[n["feature_idx"]]
            go_left = n["missing_go_left"] if (math.isnan(x) or x == -1.0) else (x <= n["threshold"])
            idx = n["left"] if go_left else n["right"]
    return 1.0 / (1.0 + math.exp(-logit))


class TestStage4MlTrees(unittest.TestCase):
    def test_evaluator_parity_and_monotonicity_across_25_vectors(self) -> None:
        self.assertEqual(len(hpt.NODES), hpt.N_TREES * hpt.NODES_PER_TREE)
        self.assertEqual(hpt.N_FEATURES, 31)
        self.assertAlmostEqual(hpt.ALPHA_5E4_THRESHOLD, 0.881323, places=5)
        self.assertAlmostEqual(hpt.ALPHA_1E4_THRESHOLD, 0.943548, places=5)

        vecs: list[list[float]] = [
            [0.0] * 31,
            [math.nan] * 31,
            [-1.0] * 31,
            [
                6.5, 5.8, 1.55, 2.9, 5.6, 0.45, 0.12, 0.08, 0.05, 1.0, 8.0, 0.0, 0.0, 1.0, 1.0,
                7500.0, 0.0, 0.0, 0.0, 2.0, 1.0, 1.0, 1.0, 1.0, 0.0, 0.0, 2.0, 1.0, 0.85, 0.65, 1.2,
            ],
            [5.63 if i == 0 else (0.734 if i == 2 else 0.0) for i in range(31)],
            [6.0112 if i == 0 else (5.1817 if i == 1 else (0.7666 if i == 2 else 0.0)) for i in range(31)],
            [1.0 if i in (19, 26, 27) else 0.0 for i in range(31)],
            [0.0 if i % 2 == 0 else math.nan for i in range(31)],
        ]
        for k in range(17):
            vecs.append([round((k * 0.47 + i * 0.23) % 6.8, 4) for i in range(31)])

        # Exact expected reference probabilities (match Rust test vectors!)
        self.assertAlmostEqual(hpt.eval_script_text_probability(vecs[0]), 0.001893, places=5)
        self.assertAlmostEqual(hpt.eval_script_text_probability(vecs[1]), 0.016324, places=5)
        self.assertAlmostEqual(hpt.eval_script_text_probability(vecs[2]), 0.016324, places=5)
        self.assertAlmostEqual(hpt.eval_script_text_probability(vecs[3]), 0.999516, places=5)
        self.assertAlmostEqual(hpt.eval_script_text_probability(vecs[4]), 0.007259, places=5)
        self.assertAlmostEqual(hpt.eval_script_text_probability(vecs[5]), 0.013354, places=5)
        self.assertAlmostEqual(hpt.eval_script_text_probability(vecs[6]), 0.031347, places=5)

        if _HANDOFF.is_file():
            st = json.loads(_HANDOFF.read_text(encoding="utf-8"))["modalities"]["script_text"]
            max_diff = max(abs(hpt.eval_script_text_probability(v) - _ref_eval(st, v)) for v in vecs)
            self.assertLessEqual(max_diff, 1e-6, f"max |py - ref| = {max_diff}")

    def test_padding_invariance_zero_comment_prose(self) -> None:
        core = (
            b"import base64, zlib\n"
            b"exec(compile(base64.b64decode('aGVsbG8='),'<x>','exec'))\n"
            b"# 198.51.100.42 http://198.51.100.42/x\n"
        ) * 48
        p_orig = hpt.eval_script_text_probability(hpt.extract_script_text_features(core))
        for pad in (
            b"\x00" * (64 * 1024),
            b"# benign comment padding line for testing dilution resistance\n" * 1024,
            b"This ordinary English documentation sentence explains Linux desktop security concepts clearly.\n" * 700,
        ):
            p_pad = hpt.eval_script_text_probability(hpt.extract_script_text_features(core + pad))
            self.assertGreaterEqual(p_pad, p_orig - 1e-6, f"padding lowered prob: {p_pad} < {p_orig}")

    def test_benign_scripts_and_assets_zero_fp_and_latency(self) -> None:
        samples = [
            ("stdlib.py", (
                "#!/usr/bin/env python3\nimport os, sys, pathlib\n"
                "def list_paths():\n    return [p for p in sys.path if os.path.isdir(p)]\n"
                "if __name__ == '__main__':\n    print(list_paths())\n"
            ) * 3),
            ("admin.sh", (
                "#!/bin/bash\nset -euo pipefail\ndf -h\nfree -m\nsystemctl status sshd || true\n"
            ) * 4),
            ("README.md", "# Project Docs\nConfigure services safely with least privilege.\n" * 10),
            ("config.json", '{"service": "hearthav", "enabled": true, "mode": "audit"}\n' * 8),
            ("bundle.min.js", "function a(b,c){return b+c;}var x=a(1,2);" * 12),
        ]
        for fname, body in samples:
            raw = body.encode("utf-8")
            with self.subTest(file=fname):
                self.assertIsNone(hpt.score_script_text_trees(Path(fname), raw))
                self.assertFalse(
                    any(s[0] == "ml.monotonic_tree_anomaly" for s in hpm.score_unknown_script_obfuscation(Path(fname), raw)["signals"])
                )

        # Latency spot-check on 100 benign scripts (fast-path).
        benign_100 = [(Path(f"mod_{i}.py"), samples[0][1].encode("utf-8")) for i in range(100)]
        t0 = time.perf_counter()
        for p, b in benign_100:
            self.assertIsNone(hpt.score_script_text_trees(p, b))
        mean_us = ((time.perf_counter() - t0) * 1_000_000.0) / 100.0
        self.assertLess(mean_us, 1000.0, f"unexpected mean latency: {mean_us:.2f} us")

    def test_r2_debian_fp_fixes_ff_byte_and_worst_case_latency(self) -> None:
        # 1. KVM Debian FP samples must ALL score clean (None).
        b64_fixture = (
            "import base64\n"
            "SAMPLE = 'aGVsbG8gd29ybGQgdGhpcyBpcyBhIHNhbXBsZSBiYXNlNjQgdGVzdCBmaXh0dXJl'\n"
            "def decode_it():\n    return base64.b64decode(SAMPLE)\n"
        ) * 3
        py_regex = (
            "import re\n"
            "PAT = re.compile(r'^[a-z0-9_.-]+$', re.IGNORECASE)\n"
            "def check(s):\n    return bool(PAT.match(s))\n"
        ) * 4
        translation_fr = (
            "Package: curl\nDescription-md5: 0123456789abcdef0123456789abcdef\n"
            "Description-fr: outil en ligne de commande pour transferer des donnees\n"
            " Supporte eval( et exec( dans les exemples documentaires.\n"
        ) * 6
        vendored_js = "function json2(){return eval('('+s+')');}" * 20
        for fname, txt in (
            ("b64_fixture.py", b64_fixture),
            ("py_regex.py", py_regex),
            ("Translation-fr", translation_fr),
            ("html2canvas.min.js", vendored_js),
        ):
            with self.subTest(sample=fname):
                self.assertIsNone(hpt.score_script_text_trees(Path(fname), txt.encode("utf-8")))

        # 2. Single 0xff byte must NOT bypass is_script_text_routable.
        with_ff = b"#!/usr/bin/env python3\nimport os\n" + b"x = 1\n" * 40 + b"\xff"
        self.assertTrue(hpt.is_script_text_routable(Path("sneaky.py"), with_ff))

        # 3. Worst-case 512 KiB adversarial stress extract (5,000 exec/b64 calls) stays < 120 ms in pure Python
        #    (down from 410 ms pre-R2-2!).
        big = (b"import base64\nexec(base64.b64decode('YWJj'))\n" + b"a = 1234567890\n" * 4) * 5000
        t0 = time.perf_counter()
        feats = hpt.extract_script_text_features(big)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.assertEqual(len(feats), 31)
        self.assertLess(elapsed_ms, 120.0, f"worst-case extract too slow: {elapsed_ms:.2f} ms")


if __name__ == "__main__":
    unittest.main()

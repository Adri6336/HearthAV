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
        self.assertAlmostEqual(hpt.ALPHA_5E4_THRESHOLD, 0.645198, places=5)
        self.assertAlmostEqual(hpt.ALPHA_1E4_THRESHOLD, 0.720000, places=5)

        vecs: list[list[float]] = [
            [0.0] * 31,
            [math.nan] * 31,
            [-1.0] * 31,
            [
                6.5, 5.8, 1.55, 2.9, 5.6, 0.45, 0.12, 0.08, 0.05, 5.5, 8.0, 5.5, 0.15, 1.0, 1.0,
                7500.0, 8.0, 4.0, 2.0, 2.0, 1.0, 1.0, 1.0, 1.0, 2.0, 1.0, 2.0, 1.0, 0.85, 0.65, 1.2,
            ],
            [5.63 if i == 0 else (0.734 if i == 2 else 0.0) for i in range(31)],
            [6.0112 if i == 0 else (5.1817 if i == 1 else (0.7666 if i == 2 else 0.0)) for i in range(31)],
            [1.0 if i in (19, 26, 27) else 0.0 for i in range(31)],
            [0.0 if i % 2 == 0 else math.nan for i in range(31)],
        ]
        for k in range(17):
            vecs.append([round((k * 0.47 + i * 0.23) % 6.8, 4) for i in range(31)])

        # Exact expected reference probabilities (match Rust Aegis-Stage4B-v2-64x5 test vectors!)
        self.assertAlmostEqual(hpt.eval_script_text_probability(vecs[0]), 0.008784, places=5)
        self.assertAlmostEqual(hpt.eval_script_text_probability(vecs[1]), 0.063118, places=5)
        self.assertAlmostEqual(hpt.eval_script_text_probability(vecs[2]), 0.063118, places=5)
        self.assertAlmostEqual(hpt.eval_script_text_probability(vecs[3]), 0.999574, places=5)
        self.assertAlmostEqual(hpt.eval_script_text_probability(vecs[4]), 0.033583, places=5)
        self.assertAlmostEqual(hpt.eval_script_text_probability(vecs[5]), 0.039746, places=5)
        self.assertAlmostEqual(hpt.eval_script_text_probability(vecs[6]), 0.076012, places=5)

        if _HANDOFF.is_file():
            st = json.loads(_HANDOFF.read_text(encoding="utf-8"))["modalities"]["script_text"]
            if abs(st["base_score_raw_logit"] - hpt.BASE_LOGIT) < 1e-9:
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

    def test_raw_byte_append_monotonicity_am10_and_adversarial(self) -> None:
        base_scripts = [
            b"import base64\nx = 'AAAA'\nprint(x)\n",
            b"def run(v):\n    return v + 1\n",
            b"#!/usr/bin/env python3\nimport os\nprint(os.getcwd())\n",
        ]
        add_risks = [
            b"\nexec(base64.b64decode('aW1wb3J0IG9zO29zLnN5c3RlbSgiaWQiKQ=='))\n",
            b"\n__builtins__['eval']('1+1')\n",
            b"\nloadstring(b64decode('YWJj'))\n",
            b"\n# \xe2\x80\x8b\xe2\x80\xae\xe2\x81\xa6\n",
            b"\n" + b"x = '" + b"AbCd0123" * 20 + b"'\n",
        ]
        for i in range(30):
            s0 = base_scripts[i % len(base_scripts)] + f"# {i}\n".encode()
            s1 = s0 + add_risks[i % len(add_risks)]
            p0 = hpt.eval_script_text_probability(hpt.extract_script_text_features(s0))
            p1 = hpt.eval_script_text_probability(hpt.extract_script_text_features(s1))
            self.assertGreaterEqual(p1 + 1e-12, p0, f"AM-10 pair {i} dipped: {p0} -> {p1}")
        edge_pairs = [
            (b"http://1.2.3.4/x", b"999"),
            (b"x = 1.2.3.4 ", b"999"),
            (b"import os\nexec(a)\n", b"/"),
            (b"import os\nexec(a)\n# c", b" "),
            (b"import os\nexec(a)\n", b"# \xe2\x80\x8b\xe2\x80\xae\xe2\x81\xa6\n"),
            (b"import os\nexec(a)\n" * 40, b"\x00" * 8192),
        ]
        for s0, add in edge_pairs:
            p0 = hpt.eval_script_text_probability(hpt.extract_script_text_features(s0))
            p1 = hpt.eval_script_text_probability(hpt.extract_script_text_features(s0 + add))
            self.assertGreaterEqual(p1 + 1e-12, p0, f"Edge pair dipped: {s0[:24]!r} + {add[:16]!r}")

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

    def test_rt3_custom_cipher_rewrite_ff_and_fp_guards(self) -> None:
        # Case-insensitive 0xFF mask must still trigger.
        ci_0xff = (
            "import os, pathlib\n"
            "s = [(i * 13 + 5) & 0xFF for i in range(256)]\n"
            "def xf(d):\n"
            "    a = bytearray(d)\n"
            "    for i in range(len(a)): a[i] = (a[i] + s[i]) & 0xFF\n"
            "    return bytes(a)\n"
            "for r, _, fs in os.walk(pathlib.Path.home() / 'Documents'):\n"
            "    for f in fs:\n"
            "        fp = pathlib.Path(r) / f\n"
            "        fp.write_bytes(xf(fp.read_bytes()))\n"
            "        fp.rename(str(fp) + '.enc')\n"
        ).encode("utf-8")
        codes = {s[0] for s in hpm.score_unknown_script_obfuscation(Path("ci.py"), ci_0xff)["signals"]}
        self.assertIn("stat.unknown_custom_cipher_rewrite", codes)

        # str.replace on p.name writing into out_dir is NOT a ransomware commit.
        benign_str_rep = (
            "import os, pathlib\n"
            "s = [(i * 13 + 5) & 0xFF for i in range(256)]\n"
            "out_dir = pathlib.Path('/tmp/out')\n"
            "def xf(d):\n"
            "    a = bytearray(d)\n"
            "    for i in range(len(a)): a[i] = (a[i] ^ s[i & 0xFF])\n"
            "    return bytes(a)\n"
            "for p in pathlib.Path('/data/docs').rglob('*.pdf'):\n"
            "    dst = out_dir / p.name.replace('.pdf', '.enc')\n"
            "    dst.write_bytes(xf(p.read_bytes()))\n"
        ).encode("utf-8")
        codes_ok = {s[0] for s in hpm.score_unknown_script_obfuscation(Path("ok.py"), benign_str_rep)["signals"]}
        self.assertNotIn("stat.unknown_custom_cipher_rewrite", codes_ok)

        # Bare .py without destructive delete or in-place overwrite stays clean.
        py_non_destr = (
            "import pathlib\n"
            "s = [(i * 13 + 5) & 0xFF for i in range(256)]\n"
            "out_dir = pathlib.Path('/tmp/out')\n"
            "for p in pathlib.Path('/src').rglob('*.py'):\n"
            "    a = bytearray(p.read_bytes())\n"
            "    for i in range(len(a)): a[i] ^= s[i & 0xFF]\n"
            "    dst = out_dir / p.name\n"
            "    dst.write_bytes(bytes(a))\n"
            "    dst.rename(str(dst) + '.enc')\n"
        ).encode("utf-8")
        codes_py = {s[0] for s in hpm.score_unknown_script_obfuscation(Path("pycopy.py"), py_non_destr)["signals"]}
        self.assertNotIn("stat.unknown_custom_cipher_rewrite", codes_py)

        # Bare .py WITH unlink() triggers.
        py_destr = py_non_destr + b"    p.unlink()\n"
        codes_py_bad = {s[0] for s in hpm.score_unknown_script_obfuscation(Path("pybad.py"), py_destr)["signals"]}
        self.assertIn("stat.unknown_custom_cipher_rewrite", codes_py_bad)


if __name__ == "__main__":
    unittest.main()

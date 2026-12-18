#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""CPU-only smoke test using invented numeric categories in a private folder."""
import json
import os
from pathlib import Path
from random import Random
import stat
import subprocess
import sys
import tempfile
import unittest

from train import HEADER, SIZES, read_rows

TRAIN = Path(__file__).resolve().with_name("train.py")


class ExperimentTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.data = Path(folder.name) / "features.csv"
        self.target = Path(folder.name) / "pilot.onnx"
        rng = Random(381)
        with self.data.open("wb") as stream:
            stream.write(HEADER + b"\n")
            for _ in range(181):
                values = (str(rng.randrange(n)).encode("ascii") for n in SIZES)
                stream.write(b",".join(values) + b"\n")
        self.data.chmod(0o600)

    def invoke(self, *options):
        return subprocess.run([sys.executable, "-B", TRAIN, *options, self.data, self.target],
                              capture_output=True, timeout=180)

    def test_private_well_formed_input_required(self):
        self.assertNotEqual(self.invoke().returncode, 0)
        self.assertFalse(self.target.exists())
        secure = self.data.with_suffix(".link")
        secure.symlink_to(self.data)
        with self.assertRaises(OSError):
            read_rows(secure)
        self.data.chmod(0o644)
        with self.assertRaises(ValueError):
            read_rows(self.data)
        self.data.chmod(0o600)
        with self.data.open("ab") as stream:
            stream.write(b"0,0,20,0,0,0,0,0,0,0,0\n")
        with self.assertRaises(ValueError):
            read_rows(self.data)

    def test_paired_held_out_cases(self):
        cases = self.data.with_name("evaluation.csv")
        rng = Random(451)
        with self.data.open("wb") as training, cases.open("wb") as evaluation:
            training.write(HEADER + b"\n")
            evaluation.write(HEADER + b",case,node,positive\n")
            for i in range(557):
                row = [rng.randrange(n) for n in SIZES]
                row[0] = row[6] = 0  # one regime, 105 calibration rows
                if i < 525:
                    stream = training
                else:
                    stream = evaluation
                    case, node = divmod(i - 525, 8)
                    row += [case, node, int(node == 0)]
                stream.write(b",".join(str(v).encode("ascii") for v in row) + b"\n")
        cases.chmod(0o600)
        output = self.invoke("--consent", "--cases", cases)
        self.assertEqual(output.returncode, 0, output.stderr)
        comparison = Path(str(self.target) + ".comparison")
        self.assertEqual(stat.S_IMODE(os.stat(comparison).st_mode), 0o600)
        lines = comparison.read_text().splitlines()
        self.assertEqual([line[0] for line in lines], ["T"] * 420 + ["C"] * 105 + ["E"] * 32)
        if binary := os.environ.get("HEARTH_COMPARE"):
            def compare(data):
                return subprocess.run([binary, "--consent"], input=data, capture_output=True, timeout=5)

            result = compare(comparison.read_bytes())
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(result.stdout.splitlines()), 4)
            self.assertTrue(all(line.startswith(b"case 1 ") for line in result.stdout.splitlines()))
            self.assertNotEqual(compare(comparison.read_bytes() + lines[-1].encode()).returncode, 0)

    def test_context_cannot_read_target_or_another_event(self):
        import torch
        from model import Experiment
        torch.set_num_threads(2)
        torch.manual_seed(5)
        model = Experiment().eval()
        x = torch.tensor(read_rows(self.data)[:4], dtype=torch.long)
        y = x.clone()
        y[:, 2:5] = 0
        y[1:] = 0
        with torch.no_grad():
            torch.testing.assert_close(model.context(x)[0], model.context(y)[0])
            self.assertTrue(any(not torch.equal(a, b) for a, b in zip(model(x), model(y))))

    def test_train_quantize_and_execute_holdout(self):
        result = self.invoke("--consent")
        self.assertEqual(result.returncode, 0, result.stderr)
        stats = json.loads(result.stdout)
        self.assertGreaterEqual(stats["trainable_parameters"], 2_000_000)
        self.assertLessEqual(stats["trainable_parameters"], 8_000_000)
        self.assertEqual(stats["holdout"], 36)  # two different inference batch sizes
        self.assertFalse(stats["promoted"])
        self.assertGreater(stats["holdout_error"], 0)
        self.assertLess(stats["quantization_mean_absolute_delta"], .1 * stats["holdout_error"])
        self.assertEqual(stat.S_IMODE(os.stat(self.target).st_mode), 0o600)
        before = self.target.read_bytes()
        self.assertNotEqual(self.invoke("--consent").returncode, 0)
        self.assertEqual(before, self.target.read_bytes())


if __name__ == "__main__":
    unittest.main()

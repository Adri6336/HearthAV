"""Seal, quantile and timing failure controls for public C1 evidence."""

import json
import unittest

from report import measure, quantiles, validate_corpus, verify
from seal import commitment, read
from sources import HERE
from stress import LIMIT_NS
from wire import canonical

EVIDENCE = HERE / "evidence"


class EvidenceTests(unittest.TestCase):
    def test_registered_measurement_complete(self):
        summary = verify(EVIDENCE)
        self.assertEqual(summary["distinct_batches"], 1320)
        self.assertEqual((summary["measured"], summary["warmups"]), (7200, 720))
        self.assertEqual(summary["at_or_above_limit"], 0)
        self.assertEqual(summary["outputs"]["static"]["programs"], 885)

    def test_seal_rejects_drift_and_inconsistent_guest(self):
        raw = read(EVIDENCE)
        with self.assertRaises(ValueError):
            commitment(raw | {"replies.jsonl": raw["replies.jsonl"] + b"[]\n"})
        with self.assertRaises(ValueError):
            commitment(raw | {"static.jsonl": raw["static.jsonl"].replace(b"python", b"other")})
        guest = json.loads(raw["guest-phase2-1.json"])
        guest["phase2"]["landlock_active"] = 0
        with self.assertRaises(ValueError):
            commitment(raw | {"guest-phase2-1.json": canonical(guest)})

    def test_corpus_rejects_missing_or_repeated_fixtures(self):
        corpus = json.loads((EVIDENCE / "corpus.json").read_bytes())
        group = corpus["H8-128-simple"]
        group[3] = group[4]
        with self.assertRaises(ValueError):
            validate_corpus(corpus)
        del group[3]
        with self.assertRaises(ValueError):
            validate_corpus(corpus)


class TimingTests(unittest.TestCase):
    def test_nearest_rank(self):
        self.assertEqual(quantiles(list(range(100, 0, -1))),
                         {"p50_ns": 50, "p95_ns": 95, "p99_ns": 99, "max_ns": 100})
        self.assertEqual(quantiles([2, 8, 1])["p50_ns"], 2)
        for bad in ([1, False], [0], []):
            with self.assertRaises(ValueError):
                quantiles(bad)

    def test_exact_threshold_is_a_failure_and_warmups_are_separate(self):
        samples = [[LIMIT_NS + 1, 100]] * 10 + [[LIMIT_NS - 1, 101]] * 99 + [[LIMIT_NS, 200]]
        row = measure("test", "H9-96-stress", samples)
        self.assertEqual(row["at_or_above_limit"], 1)
        self.assertEqual(row["max_ns"], LIMIT_NS)
        self.assertEqual(row["p99_ns"], LIMIT_NS - 1)
        self.assertEqual(row["peak_kib"], 200)
        with self.assertRaises(ValueError):
            measure("test", "H9-96-stress", samples[1:])

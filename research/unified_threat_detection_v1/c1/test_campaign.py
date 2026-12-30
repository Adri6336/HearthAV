"""Negative controls for the measurement harness, independent of public inputs."""

from copy import deepcopy
from unittest.mock import patch
import json
import unittest

import campaign
import history
import sources
import worker
from wire import canonical, digest


class CampaignTests(unittest.TestCase):
    def test_public_only_and_explicit_pack(self):
        with self.assertRaises(ValueError):
            sources.check_public(b"{}\n")
        self.assertEqual(len(sources.PUBLIC_SHA256), 64)
        self.assertEqual(sum(campaign.COUNTS.values()) - 885, sources.PUBLIC_ROWS)
        for path in sources.PACK:
            self.assertTrue(path.is_file())
            self.assertTrue({"review", "proofs", "evidence", "challenge"}.isdisjoint(path.parts))
        prior = history.original()
        paths = (*sources.PRODUCTION, *sources.LAB_FILES)
        current = sources._verify(paths, history.FIXED)
        self.assertEqual({k for k in current if current[k] != prior["production"][k]}, history.CHANGES)
        with self.assertRaises(ValueError):
            sources._verify(paths, sources.BASELINE)
        sources._verify(sources.CANDIDATES, sources.CANDIDATE)
        with patch("sources.subprocess.check_output", return_value=b"drift"):
            with self.assertRaises(ValueError):
                sources._verify(sources.CANDIDATES, sources.CANDIDATE)

    def test_local_unnumbered_replies_preserve_order(self):
        sample = [
            {"api": "summarize", "args": [["unsupported", "read"]]},
            {"api": "observe", "args": [[]]},
            {"api": "summarize", "args": [["branch", "skip", "read"]]},
            {"api": "adapt", "args": [{}]},
        ]
        response, static, times = worker.public_replay(b"".join(map(canonical, sample)))
        self.assertEqual(response, b'null\n[]\n["read"]\n{"status":"unknown"}\n')
        self.assertEqual(json.loads(static)["index"], 2)
        self.assertEqual(len(times["summarize"]), 2)
        self.assertEqual(len(times["static"]), 1)

    def test_bind_rejects_drift_or_missing_confinement(self):
        pin = {"production": {"a": "b"}, "adapters": {}, "harness": {}, "pack_roots": ["a"]}
        result = {
            "meta": {
                "memory_limit": sources.MEMORY, "public_sha256": sources.PUBLIC_SHA256,
                "mode": "phase2", "pack": {"a": "b"},
                "phase2": {"seccomp_active": 1, "landlock_active": 1,
                           "no_new_privs": 1, "stdout_devnull": 1},
                "public_ns": {k: [1] * n for k, n in campaign.COUNTS.items()},
            },
            "replies": "[]\n" * sources.PUBLIC_ROWS, "static": "{}\n" * 885, "corpus": {},
        }
        digests = {k: digest(result[k].encode("ascii")) for k in ("replies", "static")}
        result["meta"]["digests"] = digests | {"corpus": digest(canonical({}))}
        campaign.bind(result, "phase2", pin)
        for key, bad in (("phase2", None), ("pack", {}), ("public_sha256", "bad"), ("mode", "direct")):
            updated = deepcopy(result)
            updated["meta"][key] = bad
            with self.assertRaises(ValueError):
                campaign.bind(updated, "phase2", pin)
        result["corpus"] = {"changed": True}
        with self.assertRaises(ValueError):
            campaign.bind(result, "phase2", pin)

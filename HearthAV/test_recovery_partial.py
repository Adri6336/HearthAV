#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Standalone recovery output on inert files with mocked device and worker interfaces."""
from contextlib import contextmanager, ExitStack
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import offline_report
import recovery as r


class Receiver(io.BytesIO):
    def __init__(self, chunk):
        super().__init__()
        self.chunk = chunk
        self.writes = 0

    def write(self, data):
        self.writes += 1
        return super().write(data[:self.chunk])


class Output(unittest.TestCase):
    def setUp(self):
        self.report = dict(submitted=1, matches=1, reviews=0, gaps=0, incomplete=False,
                           note="Synthetic notice")
        self.messages = []
        mock = patch.object(r, "notify", side_effect=self.messages.append)
        mock.start()
        self.addCleanup(mock.stop)

    def test_successful_short_writes_include_every_byte_before_digest(self):
        output = Receiver(9)
        expected = r.encode(self.report) + b"\n"
        with patch.object(output, "flush", wraps=output.flush) as flush:
            self.assertEqual(r.write_report(self.report, output), 3)
            flush.assert_called_once()
        self.assertEqual(output.getvalue(), expected)
        self.assertEqual(output.writes, (len(expected)+8)//9)
        self.assertEqual(self.messages[-1], "Report SHA-256 " + hashlib.sha256(expected).hexdigest())

    def test_stalled_or_invalid_writes_never_announce_delivery(self):
        for reply in (None, False, True, 0, -1, 100000):
            output = Mock()
            output.write.return_value = reply
            with self.subTest(reply=reply), self.assertRaises((OSError, ValueError)):
                r.write_report(self.report, output)
            output.write.assert_called_once()
            output.flush.assert_not_called()
        self.assertEqual(self.messages, [])

    def test_interrupted_delivery_never_restarts_or_announces_a_digest(self):
        output = Receiver(13)
        write = output.write

        def interrupted(data):
            if output.writes:
                raise OSError("delivery interrupted")
            return write(data)

        with patch.object(output, "write", side_effect=interrupted), self.assertRaises(OSError):
            r.write_report(self.report, output)
        self.assertEqual(output.getvalue(), r.encode(self.report)[:13])
        result = Receiver(1024)
        with patch.object(result, "flush", side_effect=OSError("flush failed")), self.assertRaises(OSError):
            r.write_report(self.report, result)
        self.assertEqual(result.writes, 1)
        self.assertEqual(self.messages, [])

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Unit tests for pure-stdlib TPM 2.0 LSK signing (`tpm2_lsk.py`) and `crossview_snap.py` integration."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True

TESTS_DIR = Path(__file__).resolve().parents[1]
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))
import _paths  # noqa: F401

import crossview_snap as snap
import tpm2_lsk


class MockTpm2WireTransport:
    """In-memory TCG TPM 2.0 wire-protocol simulator for offline CI testing."""

    def __init__(
        self,
        lsk_secret: bytes,
        *,
        provisioned: bool = True,
        fail_on_update: bool = False,
        sealed_secret: bytes = b"sealed-lsk-secret-32-bytes-01234",
    ) -> None:
        self.lsk_secret = lsk_secret
        self.provisioned = provisioned
        self.fail_on_update = fail_on_update
        self.sealed_secret = sealed_secret
        self._next_handle = 0x80000010
        self._sequences: dict[int, bytearray] = {}
        self._loaded: dict[int, bytes] = {}
        self.commands_seen: list[int] = []
        self.flushed_handles: list[int] = []
        self.update_chunks: list[int] = []

    @staticmethod
    def _resp(tag: int, rc: int, body: bytes = b"") -> bytes:
        return struct.pack(">HII", tag, 10 + len(body), rc) + body

    @staticmethod
    def _skip_auth_area(buf: bytes, off: int) -> int:
        (auth_len,) = struct.unpack_from(">I", buf, off)
        return off + 4 + auth_len

    @staticmethod
    def _read_tpm2b(buf: bytes, off: int) -> tuple[bytes, int]:
        (n,) = struct.unpack_from(">H", buf, off)
        return buf[off + 2 : off + 2 + n], off + 2 + n

    def transact(self, command: bytes) -> bytes:
        tag, size, cc = struct.unpack_from(">HII", command, 0)
        assert size == len(command), f"framed size mismatch: {size} != {len(command)}"
        self.commands_seen.append(cc)
        body = command[10:]

        if cc == tpm2_lsk.TPM_CC_READ_PUBLIC:
            (handle,) = struct.unpack_from(">I", body, 0)
            if not self.provisioned or handle != tpm2_lsk.LSK_HANDLE:
                return self._resp(tpm2_lsk.TPM_ST_NO_SESSIONS, 0x0000018B)  # TPM_RC_HANDLE
            pub = struct.pack(">H", 4) + b"PUBK"
            name = struct.pack(">H", 0)
            qname = struct.pack(">H", 0)
            return self._resp(tpm2_lsk.TPM_ST_NO_SESSIONS, tpm2_lsk.TPM_RC_SUCCESS, pub + name + qname)

        if cc == tpm2_lsk.TPM_CC_HMAC_START:
            assert tag == tpm2_lsk.TPM_ST_SESSIONS
            (handle,) = struct.unpack_from(">I", body, 0)
            if not self.provisioned or handle != tpm2_lsk.LSK_HANDLE:
                return self._resp(tpm2_lsk.TPM_ST_NO_SESSIONS, 0x0000018B)
            seq_h = self._next_handle
            self._next_handle += 1
            self._sequences[seq_h] = bytearray()
            return self._resp(tpm2_lsk.TPM_ST_SESSIONS, tpm2_lsk.TPM_RC_SUCCESS, struct.pack(">I", seq_h))

        if cc == tpm2_lsk.TPM_CC_SEQUENCE_UPDATE:
            assert tag == tpm2_lsk.TPM_ST_SESSIONS
            (seq_h,) = struct.unpack_from(">I", body, 0)
            if seq_h not in self._sequences:
                return self._resp(tpm2_lsk.TPM_ST_NO_SESSIONS, 0x0000018B)
            if self.fail_on_update:
                return self._resp(tpm2_lsk.TPM_ST_NO_SESSIONS, 0x00000101)
            pos = self._skip_auth_area(body, 4)
            chunk, _ = self._read_tpm2b(body, pos)
            self.update_chunks.append(len(chunk))
            self._sequences[seq_h].extend(chunk)
            return self._resp(tpm2_lsk.TPM_ST_SESSIONS, tpm2_lsk.TPM_RC_SUCCESS, struct.pack(">I", 0))

        if cc == tpm2_lsk.TPM_CC_SEQUENCE_COMPLETE:
            assert tag == tpm2_lsk.TPM_ST_SESSIONS
            (seq_h,) = struct.unpack_from(">I", body, 0)
            buf = self._sequences.pop(seq_h, None)
            if buf is None:
                return self._resp(tpm2_lsk.TPM_ST_NO_SESSIONS, 0x0000018B)
            pos = self._skip_auth_area(body, 4)
            tail, _ = self._read_tpm2b(body, pos)
            buf.extend(tail)
            mac = hmac.new(self.lsk_secret, bytes(buf), hashlib.sha256).digest()
            params = struct.pack(">H", len(mac)) + mac
            resp_body = struct.pack(">I", len(params)) + params
            return self._resp(tpm2_lsk.TPM_ST_SESSIONS, tpm2_lsk.TPM_RC_SUCCESS, resp_body)

        if cc == tpm2_lsk.TPM_CC_LOAD:
            assert tag == tpm2_lsk.TPM_ST_SESSIONS
            obj_h = self._next_handle
            self._next_handle += 1
            self._loaded[obj_h] = self.sealed_secret
            return self._resp(tpm2_lsk.TPM_ST_SESSIONS, tpm2_lsk.TPM_RC_SUCCESS, struct.pack(">I", obj_h))

        if cc == tpm2_lsk.TPM_CC_UNSEAL:
            assert tag == tpm2_lsk.TPM_ST_SESSIONS
            (obj_h,) = struct.unpack_from(">I", body, 0)
            secret = self._loaded.get(obj_h)
            if secret is None:
                return self._resp(tpm2_lsk.TPM_ST_NO_SESSIONS, 0x0000018B)
            params = struct.pack(">H", len(secret)) + secret
            resp_body = struct.pack(">I", len(params)) + params
            return self._resp(tpm2_lsk.TPM_ST_SESSIONS, tpm2_lsk.TPM_RC_SUCCESS, resp_body)

        if cc == tpm2_lsk.TPM_CC_FLUSH_CONTEXT:
            (handle,) = struct.unpack_from(">I", body, 0)
            self._sequences.pop(handle, None)
            self._loaded.pop(handle, None)
            self.flushed_handles.append(handle)
            return self._resp(tpm2_lsk.TPM_ST_NO_SESSIONS, tpm2_lsk.TPM_RC_SUCCESS)

        return self._resp(tpm2_lsk.TPM_ST_NO_SESSIONS, 0x00000143)  # TPM_RC_COMMAND_CODE

    def close(self) -> None:
        pass


class TestTpm2Lsk(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.root = self.tmp / "rootfs"
        self.root.mkdir()
        self.secret = b"tpm2-hardware-lsk-key-32-bytes!!"

    def _write(self, rel: str, data: bytes, mode: int = 0o644) -> Path:
        p = self.root / rel.lstrip("/")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        p.chmod(mode)
        return p

    def test_tpm2_chunked_hmac_parity_and_crossview_snapshot_verify(self) -> None:
        # Populate enough Tier A files so canonical snapshot JSON exceeds 2048 bytes (multi-chunk SequenceUpdate!)
        for idx in range(12):
            self._write(f"usr/bin/tool_{idx:02d}", f"binary-content-{idx}".encode("ascii"), mode=0o755)
        self._write("var/lib/dpkg/info/tool.md5sums", b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  usr/bin/tool_00\n")

        mock = MockTpm2WireTransport(self.secret)
        doc = snap.collect_live_snapshot(
            self.root,
            quiesced=True,
            tpm_transport=mock,
            require_tpm=True,
        )

        self.assertTrue(doc["tpm_backed"])
        self.assertEqual(doc["sig_alg"], "HMAC-SHA256-LSK")
        self.assertEqual(doc["signature"]["alg"], "HMAC-SHA256-LSK")
        self.assertEqual(doc["signature"]["key_handle"], "0x81000042")
        self.assertIn(tpm2_lsk.TPM_CC_HMAC_START, mock.commands_seen)
        self.assertIn(tpm2_lsk.TPM_CC_SEQUENCE_UPDATE, mock.commands_seen)
        self.assertIn(tpm2_lsk.TPM_CC_SEQUENCE_COMPLETE, mock.commands_seen)
        self.assertTrue(len(mock.update_chunks) >= 2)
        self.assertTrue(all(c == tpm2_lsk.MAX_SEQUENCE_CHUNK for c in mock.update_chunks))

        # Verify /var/lib/dpkg/ is now covered by Tier A
        paths = {e["path"] for e in doc["tier_a_inventory"]}
        self.assertIn("/var/lib/dpkg/info/tool.md5sums", paths)

        # Bit-exact HMAC-SHA256-LSK verification via verify_live_snapshot!
        vres = snap.verify_live_snapshot(doc, verify_key=self.secret)
        self.assertTrue(vres["valid"], vres)
        self.assertEqual(vres["findings"], [])

    def test_sequence_error_flushes_transient_handle(self) -> None:
        mock = MockTpm2WireTransport(self.secret, fail_on_update=True)
        client = tpm2_lsk.Tpm2LskClient(mock)
        with self.assertRaises(tpm2_lsk.Tpm2Error):
            client.hmac_sha256(b"A" * 2500)
        self.assertEqual(len(mock.flushed_handles), 1)
        self.assertIn(tpm2_lsk.TPM_CC_FLUSH_CONTEXT, mock.commands_seen)

    def test_load_unseal_zeroizes_bytearray_and_flushes_handle(self) -> None:
        mock = MockTpm2WireTransport(self.secret, sealed_secret=b"top-secret-sealed-lsk-material!!")
        client = tpm2_lsk.Tpm2LskClient(mock)
        captured_ref = None
        with tpm2_lsk.unseal_lsk_context(client, 0x81000001, b"privblob", b"pubblob") as buf:
            captured_ref = buf
            self.assertEqual(bytes(buf), b"top-secret-sealed-lsk-material!!")
        self.assertIsNotNone(captured_ref)
        assert captured_ref is not None
        self.assertEqual(bytes(captured_ref), b"\x00" * len(b"top-secret-sealed-lsk-material!!"))
        self.assertEqual(len(mock.flushed_handles), 1)

    def test_open_tpm_device_rejects_regular_file_and_symlink(self) -> None:
        fake_reg = self.tmp / "fake_tpmrm0"
        fake_reg.write_bytes(b"not-a-char-dev")
        with self.assertRaises(tpm2_lsk.Tpm2Error):
            tpm2_lsk.TpmFileTransport.open(str(fake_reg))

        fake_link = self.tmp / "link_tpmrm0"
        fake_link.symlink_to(fake_reg)
        with self.assertRaises(tpm2_lsk.Tpm2Error):
            tpm2_lsk.TpmFileTransport.open(str(fake_link))

    def test_graceful_software_fallback_and_require_tpm_fail_closed(self) -> None:
        self._write("usr/bin/sudo", b"sudo-bytes", mode=0o755)
        unprov = MockTpm2WireTransport(self.secret, provisioned=False)

        # Graceful fallback to software LSK when TPM handle is unprovisioned
        sw_key = b"software-fallback-key-32-bytes!!"
        doc_sw = snap.collect_live_snapshot(
            self.root,
            signing_key=sw_key,
            tpm_transport=unprov,
            require_tpm=False,
        )
        self.assertFalse(doc_sw["tpm_backed"])
        self.assertEqual(doc_sw["signature"]["key_handle"], snap.DEFAULT_KEY_HANDLE)
        self.assertTrue(snap.verify_live_snapshot(doc_sw, verify_key=sw_key)["valid"])

        # Fail closed when require_tpm=True
        with self.assertRaises(RuntimeError):
            snap.collect_live_snapshot(
                self.root,
                signing_key=sw_key,
                tpm_transport=unprov,
                require_tpm=True,
            )

        # CLI --require-tpm with nonexistent device must exit non-zero (fail closed)
        script = str(_paths.source_path("crossview_snap.py"))
        out_path = self.tmp / "fail_closed.json"
        res = subprocess.run(
            [
                sys.executable,
                script,
                "--root",
                str(self.root),
                "--out",
                str(out_path),
                "--require-tpm",
                "--tpm-device",
                str(self.tmp / "nonexistent_tpmrm0"),
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(res.returncode, 2)
        self.assertFalse(out_path.exists())

    def test_extended_uefi_live_claims_pk_db_and_boot_order(self) -> None:
        self._write("usr/bin/sudo", b"sudo-bytes", mode=0o755)
        pk_payload = b"PLATFORM-KEY-DER-BYTES"
        db_payload = b"SIGNATURE-DATABASE-BYTES"
        self._write(
            f"sys/firmware/efi/efivars/SecureBoot-{snap.EFI_GLOBAL_GUID}",
            b"\x06\x00\x00\x00\x01",
        )
        self._write(
            f"sys/firmware/efi/efivars/PK-{snap.EFI_GLOBAL_GUID}",
            b"\x27\x00\x00\x00" + pk_payload,
        )
        self._write(
            f"sys/firmware/efi/efivars/db-{snap.EFI_IMAGE_SECURITY_DB_GUID}",
            b"\x27\x00\x00\x00" + db_payload,
        )
        self._write(
            f"sys/firmware/efi/efivars/BootOrder-{snap.EFI_GLOBAL_GUID}",
            b"\x07\x00\x00\x00" + struct.pack("<HH", 0x0001, 0x0004),
        )

        doc = snap.collect_live_snapshot(
            self.root,
            signing_key=self.secret,
            tpm_device=str(self.tmp / "no_tpm"),
        )
        claims = doc["live_claims"]
        self.assertEqual(claims["efi_secure_boot"], 1)
        self.assertEqual(claims["efi_pk_sha256"], hashlib.sha256(pk_payload).hexdigest())
        self.assertEqual(claims["efi_db_sha256"], hashlib.sha256(db_payload).hexdigest())
        self.assertEqual(claims["efi_boot_order"], ["0001", "0004"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

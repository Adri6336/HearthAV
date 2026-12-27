#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""
Pure-stdlib TPM 2.0 Live Snapshot Key (LSK) wire-protocol client for HearthAV.

Speaks raw TCG PC Client TPM 2.0 commands directly over `/dev/tpmrm0` (or an
injectable mock transport for offline CI verification) with zero external
dependencies (`python3` standard library only):
  - Hardened `/dev/tpmrm0` opener: `O_NOFOLLOW`, `S_ISCHR`, `uid == 0`,
    non-TTY/PTY device major enforcement, and post-open `fstat` `(st_dev,
    st_ino, st_rdev)` TOCTOU verification.
  - `TPM2_ReadPublic` (`0x0173`) to probe provisioned `LSK_HANDLE` (`0x81000042`).
  - `TPM2_HMAC_Start` (`0x015B`) + chunked `TPM2_SequenceUpdate` (`0x015C`,
    1024-byte chunks) + `TPM2_SequenceComplete` (`0x013E`) producing wire-exact
    32-byte `HMAC-SHA256-LSK` signatures bit-for-bit interoperable with
    `hearth-crossview` and `crossview_snap.verify_live_snapshot`.
  - Automatic `TPM2_FlushContext` (`0x0165`) cleanup on any sequence error.
  - Optional sealed-blob `TPM2_Load` (`0x0157`) + `TPM2_Unseal` (`0x015E`) into
    a mutable `bytearray` with deterministic in-place zeroization.
"""

from __future__ import annotations

from contextlib import contextmanager
import errno
import os
import stat
import struct
from typing import Iterator, Optional, Protocol, Tuple


DEFAULT_TPM_DEVICE = "/dev/tpmrm0"
LSK_HANDLE = 0x81000042

TPM_ST_NO_SESSIONS = 0x8001
TPM_ST_SESSIONS = 0x8002
TPM_RS_PW = 0x40000009
TPM_RH_NULL = 0x40000007
TPM_ALG_SHA256 = 0x000B

TPM_CC_SEQUENCE_COMPLETE = 0x0000013E
TPM_CC_LOAD = 0x00000157
TPM_CC_HMAC_START = 0x0000015B
TPM_CC_SEQUENCE_UPDATE = 0x0000015C
TPM_CC_UNSEAL = 0x0000015E
TPM_CC_FLUSH_CONTEXT = 0x00000165
TPM_CC_READ_PUBLIC = 0x00000173

TPM_RC_SUCCESS = 0x00000000
MAX_SEQUENCE_CHUNK = 1024
MAX_TPM_RESPONSE_SIZE = 8192

# Linux TTY / PTY major device numbers rejected even if root-owned char devices
_FORBIDDEN_TTY_MAJORS = frozenset({2, 3, 4, 5, 136, 137, 138, 139, 140, 141, 142, 143})


class Tpm2Error(RuntimeError):
    """Raised when TPM 2.0 device access or command execution fails."""


class TpmTransport(Protocol):
    """Minimal byte-oriented TPM 2.0 command/response transport interface."""

    def transact(self, command: bytes) -> bytes:
        """Send one framed TPM 2.0 command and return the framed response."""

    def close(self) -> None:
        """Release underlying device resources."""


def zeroize_bytearray(buf: bytearray) -> None:
    """Overwrite every byte of a mutable bytearray in place with zeros."""
    for idx in range(len(buf)):
        buf[idx] = 0


def _validate_tpm_stat(st: os.stat_result, path: str) -> None:
    if not stat.S_ISCHR(st.st_mode):
        raise Tpm2Error(f"TPM device is not a character device: {path}")
    if st.st_uid != 0:
        raise Tpm2Error(f"TPM device is not owned by uid 0: {path} (uid={st.st_uid})")
    major = os.major(st.st_rdev)
    if major in _FORBIDDEN_TTY_MAJORS:
        raise Tpm2Error(f"TPM device has forbidden TTY/PTY major {major}: {path}")


class TpmFileTransport:
    """Hardened `/dev/tpmrm0` character-device transport with TOCTOU verification."""

    def __init__(self, fd: int, path: str) -> None:
        self._fd = fd
        self.path = path

    @classmethod
    def open(cls, device_path: str = DEFAULT_TPM_DEVICE) -> "TpmFileTransport":
        """Open `/dev/tpmrm0` with `O_NOFOLLOW`, `S_ISCHR`, `uid==0`, and post-open `fstat`."""
        try:
            pre_st = os.lstat(device_path)
        except OSError as exc:
            raise Tpm2Error(f"Cannot lstat TPM device {device_path}: {exc}") from exc
        _validate_tpm_stat(pre_st, device_path)

        flags = os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0)
        try:
            fd = os.open(device_path, flags)
        except OSError as exc:
            raise Tpm2Error(f"Cannot open TPM device {device_path}: {exc}") from exc

        try:
            post_st = os.fstat(fd)
            _validate_tpm_stat(post_st, device_path)
            if (
                post_st.st_dev != pre_st.st_dev
                or post_st.st_ino != pre_st.st_ino
                or post_st.st_rdev != pre_st.st_rdev
            ):
                raise Tpm2Error(f"TOCTOU mismatch opening TPM device {device_path}")
        except Exception:
            os.close(fd)
            raise

        return cls(fd, device_path)

    def _read_exact(self, nbytes: int) -> bytes:
        chunks = bytearray()
        while len(chunks) < nbytes:
            try:
                part = os.read(self._fd, nbytes - len(chunks))
            except OSError as exc:
                if exc.errno == errno.EINTR:
                    continue
                raise Tpm2Error(f"TPM read failed on {self.path}: {exc}") from exc
            if not part:
                raise Tpm2Error(f"Unexpected EOF reading TPM response from {self.path}")
            chunks.extend(part)
        return bytes(chunks)

    def transact(self, command: bytes) -> bytes:
        if self._fd < 0:
            raise Tpm2Error("TPM transport is closed")
        mv = memoryview(command)
        written = 0
        while written < len(command):
            try:
                n = os.write(self._fd, mv[written:])
            except OSError as exc:
                if exc.errno == errno.EINTR:
                    continue
                raise Tpm2Error(f"TPM write failed on {self.path}: {exc}") from exc
            if n <= 0:
                raise Tpm2Error(f"Zero-byte write to TPM device {self.path}")
            written += n

        hdr = self._read_exact(10)
        _tag, resp_size, _rc = struct.unpack(">HII", hdr)
        if resp_size < 10 or resp_size > MAX_TPM_RESPONSE_SIZE:
            raise Tpm2Error(f"Invalid TPM response length: {resp_size}")
        if resp_size == 10:
            return hdr
        return hdr + self._read_exact(resp_size - 10)

    def close(self) -> None:
        if self._fd >= 0:
            fd = self._fd
            self._fd = -1
            try:
                os.close(fd)
            except OSError:
                pass

    def __enter__(self) -> "TpmFileTransport":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def _pack_tpm2b(data: bytes) -> bytes:
    if len(data) > 0xFFFF:
        raise Tpm2Error(f"TPM2B buffer too large: {len(data)}")
    return struct.pack(">H", len(data)) + data


def _unpack_tpm2b(buf: bytes, offset: int) -> Tuple[bytes, int]:
    if offset + 2 > len(buf):
        raise Tpm2Error("Truncated TPM2B length prefix")
    (size,) = struct.unpack_from(">H", buf, offset)
    start = offset + 2
    end = start + size
    if end > len(buf):
        raise Tpm2Error(f"Truncated TPM2B payload (need {size} bytes)")
    return buf[start:end], end


def _build_pw_auth_area(auth: bytes = b"") -> bytes:
    """Encode a TPM 2.0 Password Session (`TPM_RS_PW`) authorization area."""
    session = struct.pack(">IHB", TPM_RS_PW, 0, 0x00) + _pack_tpm2b(auth)
    return struct.pack(">I", len(session)) + session


def _frame_command(tag: int, command_code: int, body: bytes) -> bytes:
    total = 10 + len(body)
    return struct.pack(">HII", tag, total, command_code) + body


def _check_response(resp: bytes, cmd_name: str) -> Tuple[int, bytes]:
    if len(resp) < 10:
        raise Tpm2Error(f"{cmd_name}: truncated TPM response ({len(resp)} bytes)")
    tag, size, rc = struct.unpack_from(">HII", resp, 0)
    if size != len(resp):
        raise Tpm2Error(f"{cmd_name}: response length mismatch ({size} != {len(resp)})")
    if rc != TPM_RC_SUCCESS:
        raise Tpm2Error(f"{cmd_name} failed with TPM_RC 0x{rc:08x}")
    return tag, resp[10:]


class Tpm2LskClient:
    """High-level TPM 2.0 wire client for LSK HMAC-SHA256 signing and sealed-blob unseal."""

    def __init__(self, transport: TpmTransport) -> None:
        self.transport = transport

    def read_public(self, handle: int = LSK_HANDLE) -> bytes:
        """Execute `TPM2_ReadPublic` (`0x0173`) and return raw `TPM2B_PUBLIC` bytes."""
        cmd = _frame_command(TPM_ST_NO_SESSIONS, TPM_CC_READ_PUBLIC, struct.pack(">I", handle))
        _tag, body = _check_response(self.transport.transact(cmd), "TPM2_ReadPublic")
        pub_area, _ = _unpack_tpm2b(body, 0)
        return pub_area

    def flush_context(self, handle: int) -> None:
        """Execute `TPM2_FlushContext` (`0x0165`), suppressing transport errors on cleanup."""
        cmd = _frame_command(TPM_ST_NO_SESSIONS, TPM_CC_FLUSH_CONTEXT, struct.pack(">I", handle))
        try:
            self.transport.transact(cmd)
        except Exception:
            pass

    def hmac_sha256(
        self,
        payload: bytes,
        *,
        handle: int = LSK_HANDLE,
        auth: bytes = b"",
    ) -> bytes:
        """
        Compute 32-byte HMAC-SHA256 inside the TPM over arbitrary-length `payload` using
        `TPM2_HMAC_Start` + chunked `TPM2_SequenceUpdate` (1024B) + `TPM2_SequenceComplete`.
        Always flushes the sequence handle via `TPM2_FlushContext` if an error occurs.
        """
        start_body = (
            struct.pack(">I", handle)
            + _build_pw_auth_area(auth)
            + _pack_tpm2b(b"")
            + struct.pack(">H", TPM_ALG_SHA256)
        )
        start_cmd = _frame_command(TPM_ST_SESSIONS, TPM_CC_HMAC_START, start_body)
        _tag, resp_body = _check_response(self.transport.transact(start_cmd), "TPM2_HMAC_Start")
        if len(resp_body) < 4:
            raise Tpm2Error("TPM2_HMAC_Start: missing sequenceHandle")
        (seq_handle,) = struct.unpack_from(">I", resp_body, 0)

        try:
            offset = 0
            total_len = len(payload)
            while total_len - offset > MAX_SEQUENCE_CHUNK:
                chunk = payload[offset : offset + MAX_SEQUENCE_CHUNK]
                upd_body = (
                    struct.pack(">I", seq_handle)
                    + _build_pw_auth_area(b"")
                    + _pack_tpm2b(chunk)
                )
                upd_cmd = _frame_command(TPM_ST_SESSIONS, TPM_CC_SEQUENCE_UPDATE, upd_body)
                _check_response(self.transport.transact(upd_cmd), "TPM2_SequenceUpdate")
                offset += MAX_SEQUENCE_CHUNK

            tail = payload[offset:]
            comp_body = (
                struct.pack(">I", seq_handle)
                + _build_pw_auth_area(b"")
                + _pack_tpm2b(tail)
                + struct.pack(">I", TPM_RH_NULL)
            )
            comp_cmd = _frame_command(TPM_ST_SESSIONS, TPM_CC_SEQUENCE_COMPLETE, comp_body)
            tag, comp_resp = _check_response(self.transport.transact(comp_cmd), "TPM2_SequenceComplete")

            pos = 0
            if tag == TPM_ST_SESSIONS:
                if len(comp_resp) < 4:
                    raise Tpm2Error("TPM2_SequenceComplete: missing parameterSize")
                pos = 4
            digest, _ = _unpack_tpm2b(comp_resp, pos)
            if len(digest) != 32:
                raise Tpm2Error(f"TPM2_SequenceComplete: expected 32-byte HMAC, got {len(digest)}")
            return digest
        except Exception:
            self.flush_context(seq_handle)
            raise

    def load_and_unseal(
        self,
        parent_handle: int,
        in_private: bytes,
        in_public: bytes,
        *,
        parent_auth: bytes = b"",
        item_auth: bytes = b"",
    ) -> bytearray:
        """
        Execute `TPM2_Load` (`0x0157`) + `TPM2_Unseal` (`0x015E`) and return secret bytes
        in a mutable `bytearray` (caller MUST wipe via `zeroize_bytearray` after use).
        Always flushes the transient loaded handle via `TPM2_FlushContext`.
        """
        load_body = (
            struct.pack(">I", parent_handle)
            + _build_pw_auth_area(parent_auth)
            + _pack_tpm2b(in_private)
            + _pack_tpm2b(in_public)
        )
        load_cmd = _frame_command(TPM_ST_SESSIONS, TPM_CC_LOAD, load_body)
        _tag, load_resp = _check_response(self.transport.transact(load_cmd), "TPM2_Load")
        if len(load_resp) < 4:
            raise Tpm2Error("TPM2_Load: missing objectHandle")
        (obj_handle,) = struct.unpack_from(">I", load_resp, 0)

        try:
            unseal_body = struct.pack(">I", obj_handle) + _build_pw_auth_area(item_auth)
            unseal_cmd = _frame_command(TPM_ST_SESSIONS, TPM_CC_UNSEAL, unseal_body)
            tag, unseal_resp = _check_response(self.transport.transact(unseal_cmd), "TPM2_Unseal")
            pos = 4 if tag == TPM_ST_SESSIONS else 0
            secret, _ = _unpack_tpm2b(unseal_resp, pos)
            return bytearray(secret)
        finally:
            self.flush_context(obj_handle)


@contextmanager
def unseal_lsk_context(
    client: Tpm2LskClient,
    parent_handle: int,
    in_private: bytes,
    in_public: bytes,
    *,
    parent_auth: bytes = b"",
    item_auth: bytes = b"",
) -> Iterator[bytearray]:
    """Context manager yielding unsealed LSK `bytearray` and wiping it unconditionally on exit."""
    buf = client.load_and_unseal(
        parent_handle,
        in_private,
        in_public,
        parent_auth=parent_auth,
        item_auth=item_auth,
    )
    try:
        yield buf
    finally:
        zeroize_bytearray(buf)


def try_sign_hmac_tpm2(
    payload: bytes,
    *,
    device_path: str = DEFAULT_TPM_DEVICE,
    handle: int = LSK_HANDLE,
    auth: bytes = b"",
    transport: Optional[TpmTransport] = None,
) -> Tuple[Optional[str], Optional[str]]:
    """
    Attempt hardware TPM 2.0 `HMAC-SHA256-LSK` signing over `payload`.

    Returns `(sig_hex, None)` on success, or `(None, reason)` if `/dev/tpmrm0`
    is inaccessible, `LSK_HANDLE` is unprovisioned, or TPM execution fails.
    """
    owned_transport: Optional[TpmFileTransport] = None
    try:
        if transport is None:
            owned_transport = TpmFileTransport.open(device_path)
            active_transport: TpmTransport = owned_transport
        else:
            active_transport = transport
        client = Tpm2LskClient(active_transport)
        client.read_public(handle)
        digest = client.hmac_sha256(payload, handle=handle, auth=auth)
        return digest.hex(), None
    except Exception as exc:
        return None, str(exc)
    finally:
        if owned_transport is not None:
            owned_transport.close()

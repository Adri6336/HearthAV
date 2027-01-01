# SPDX-License-Identifier: GPL-2.0-only
"""Background clipboard access on a dedicated Wayland connection.

Version 1 of ext-data-control and wlr-data-control have the same wire
layout for the regular clipboard. Use neither GTK's display socket nor
a surface to acquire focus. Only bind a seat and a clipboard manager.
"""
import array
from collections import deque
import os
import secrets
import socket
import struct
import sys
import time

from gi.repository import GLib

from hearthshell_gate import _has_smuggled_shell_exec
from hearthshell_sandbox import MAX_PASTE_BYTES

MANAGERS = ("ext_data_control_manager_v1", "zwlr_data_control_manager_v1")
TEXT = ("text/plain;charset=utf-8", "UTF8_STRING", "text/plain")
DISPLAY, REGISTRY, SYNC, SEAT, MANAGER, DEVICE = range(1, 7)
IN = GLib.IO_IN | GLib.IO_ERR | GLib.IO_HUP
SAMPLE_SLICE_BYTES = 8192
SAMPLE_OVERLAP_BYTES = 512
MAX_SAMPLE_DRAIN_BYTES = 16 * 1024 * 1024


_BINARY_MAGICS = (b"\x89PNG\r\n\x1a\n", b"\x7fELF", b"PK\x03\x04", b"GIF8", b"\x1f\x8b\x08", b"\xfd7zXZ\x00")


def _chunk_smuggled_slice(buf: bytes) -> bytes | None:
    """Best-effort linear scan returning a bounded slice around smuggled shell execution."""
    if not buf or buf.startswith(_BINARY_MAGICS):
        return None
    stripped = buf.replace(b"\0", b"")
    if not stripped:
        return None
    decoded = stripped.decode("utf-8", errors="replace")
    ctrl = sum(1 for ch in decoded if ord(ch) < 0x20 and ch not in "\t\r\n")
    repl = decoded.count("\ufffd")
    if ctrl * 10 > len(decoded) or (repl > 2 and repl * 5 > len(decoded)):
        ascii_lines = [
            cleaned_ln
            for ln in decoded.split("\n")
            if len(cleaned_ln := "".join(c for c in ln if 0x20 <= ord(c) < 0x7F or c == "\t").strip()) >= 4
        ]
        decoded = "\n".join(ascii_lines)
        if not decoded:
            return None
    if not _has_smuggled_shell_exec(decoded):
        return None
    lines = decoded.split("\n")
    for idx, ln in enumerate(lines):
        s = ln.lstrip("\ufffd \t\r")
        if not s or (s.startswith("#") and not s.startswith("#!")):
            continue
        if _has_smuggled_shell_exec(s):
            return s.encode("utf-8", errors="replace")[:SAMPLE_SLICE_BYTES]
        if idx + 1 < len(lines) and _has_smuggled_shell_exec(s + "\n" + lines[idx + 1]):
            return (s + "\n" + lines[idx + 1]).encode("utf-8", errors="replace")[:SAMPLE_SLICE_BYTES]
    return decoded.encode("utf-8", errors="replace")[:SAMPLE_SLICE_BYTES]


def uint(*args):
    return struct.pack(f"={len(args)}I", *args)


def string(value):
    data = value.encode() + b"\0"
    return uint(len(data)) + data + bytes(-len(data) % 4)


def number(data):
    return int.from_bytes(data[:4], byteorder=sys.byteorder)


def name(data):
    return data[4:3 + number(data)].decode("utf-8", "replace")


class Connection:
    def __init__(self):
        self.buffer = bytearray()
        self.fds = deque()
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            self.sock.settimeout(0.4)
            path = os.environ.get("WAYLAND_DISPLAY", "wayland-0")
            if not os.path.isabs(path):
                runtime = os.environ.get("XDG_RUNTIME_DIR", "")
                if not os.path.isabs(runtime):
                    raise OSError("No Wayland runtime directory")
                path = os.path.join(runtime, path)
            self.sock.connect(path)
            self.send(DISPLAY, 1, uint(REGISTRY))
            self.send(DISPLAY, 0, uint(SYNC))
            self.globals = {}
            deadline = time.monotonic() + 0.4
            while time.monotonic() < deadline:
                self.receive()
                for obj, op, data in self.messages():
                    if obj == REGISTRY and op == 0:
                        self.globals.setdefault(name(data[4:]), number(data))
                    elif obj == SYNC:
                        self.sock.setblocking(False)
                        return
            raise TimeoutError
        except Exception:
            self.close()
            raise

    def manager(self):
        if "wl_seat" in self.globals:
            return next((key for key in MANAGERS if key in self.globals), None)

    def send(self, obj, op, data=b"", fd=None):
        packet = uint(obj, ((len(data) + 8) << 16) | op) + data
        extra = [] if fd is None else [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [fd]))]
        if self.sock.sendmsg([packet], extra) != len(packet):
            raise OSError("Incomplete Wayland request")

    def receive(self):
        data, ancillary, flags, _ = self.sock.recvmsg(65536, socket.CMSG_SPACE(256 * 4),
                                                     socket.MSG_CMSG_CLOEXEC)
        for level, kind, payload in ancillary:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                self.fds.extend(array.array("i", payload))
        if not data or flags & socket.MSG_CTRUNC or len(self.fds) > 512:
            raise OSError("Wayland disconnected")
        self.buffer.extend(data)

    def messages(self):
        while len(self.buffer) >= 8:
            obj, header = struct.unpack_from("=II", self.buffer)
            size = header >> 16
            if size < 8 or size % 4:
                raise OSError("Invalid Wayland event")
            if size > len(self.buffer):
                break
            data = bytes(self.buffer[8:size])
            del self.buffer[:size]
            yield obj, header & 0xffff, data

    def close(self):
        self.sock.close()
        while self.fds:
            os.close(self.fds.popleft())


def available():
    """Registry query only. Never subscribe or read a selection during setup."""
    try:
        connection = Connection()
    except OSError:
        return False
    connection.close()
    return bool(connection.manager())


class Transfer:
    """Bound both ends of a clipboard pipe. A slow client must not block GTK."""
    def __init__(self, fd, done, outgoing=None):
        self.fd, self.done = fd, done
        self.output = outgoing
        self.data = bytearray()
        self.total = 0
        self.overflow = False
        self.had_nul = False
        self.head = b""
        self.middle = b""
        self.tail = bytearray()
        self.carry = bytearray()
        self.matched = b""
        self.watch = None
        try:
            os.set_blocking(fd, False)
            mode = IN if outgoing is None else GLib.IO_OUT | GLib.IO_ERR | GLib.IO_HUP
            # Process queued ownership changes before completing a previous read.
            self.watch = GLib.io_add_watch(fd, GLib.PRIORITY_DEFAULT_IDLE, mode, self.ready)
            self.timeout = GLib.timeout_add(2500, self._on_timeout)
        except (OSError, GLib.Error):
            if self.watch:
                GLib.source_remove(self.watch)
            os.close(fd)
            raise

    def _update_tail(self, chunk):
        if len(chunk) >= SAMPLE_SLICE_BYTES:
            self.tail = bytearray(chunk[-SAMPLE_SLICE_BYTES:])
        else:
            self.tail.extend(chunk)
            excess = len(self.tail) - SAMPLE_SLICE_BYTES
            if excess > 0:
                del self.tail[:excess]

    def _scan_stream_chunk(self, chunk):
        if self.matched or not chunk:
            return
        scan_buf = bytes(self.carry) + chunk
        hit = _chunk_smuggled_slice(scan_buf)
        if hit is not None:
            self.matched = hit
        if len(chunk) >= SAMPLE_OVERLAP_BYTES:
            self.carry = bytearray(chunk[-SAMPLE_OVERLAP_BYTES:])
        else:
            self.carry.extend(chunk)
            excess = len(self.carry) - SAMPLE_OVERLAP_BYTES
            if excess > 0:
                del self.carry[:excess]

    def _make_sample(self):
        return {
            "__hearthshell_sample__": True,
            "head": self.head,
            "middle": self.middle,
            "tail": bytes(self.tail),
            "matched": self.matched,
            "had_nul": self.had_nul,
            "oversized": self.overflow,
        }

    def _on_timeout(self):
        return self.close(self._make_sample() if self.overflow else None)

    def _handle_incoming(self, chunk):
        if self.overflow:
            if not chunk:
                return self.close(self._make_sample())
            self.total += len(chunk)
            if not self.had_nul and b"\0" in chunk:
                self.had_nul = True
            self._scan_stream_chunk(chunk)
            if not self.middle and self.total >= MAX_PASTE_BYTES * 2:
                self.middle = chunk[:SAMPLE_SLICE_BYTES]
            self._update_tail(chunk)
            if self.total >= MAX_SAMPLE_DRAIN_BYTES:
                return self.close(self._make_sample())
            return True

        self.data.extend(chunk)
        self.total = len(self.data)
        if self.total > MAX_PASTE_BYTES:
            self.overflow = True
            self.head = bytes(self.data[:SAMPLE_SLICE_BYTES])
            mid_start = max(SAMPLE_SLICE_BYTES, (self.total - SAMPLE_SLICE_BYTES) // 2)
            self.middle = bytes(self.data[mid_start : mid_start + SAMPLE_SLICE_BYTES])
            self.tail = bytearray(self.data[-SAMPLE_SLICE_BYTES:])
            self.had_nul = b"\0" in self.data
            # Scan buffered body in 64 KiB slices with 512-byte overlap
            buf = bytes(self.data)
            self.data.clear()
            for off in range(0, len(buf), 65536):
                self._scan_stream_chunk(buf[off : off + 65536])
                if self.matched:
                    break
            if not chunk or self.total >= MAX_SAMPLE_DRAIN_BYTES:
                return self.close(self._make_sample())
            return True
        if chunk:
            return True
        if b"\0" in self.data:
            self.had_nul = True
            self.head = bytes(self.data[:SAMPLE_SLICE_BYTES])
            if self.total > SAMPLE_SLICE_BYTES * 2:
                mid_start = (self.total - SAMPLE_SLICE_BYTES) // 2
                self.middle = bytes(self.data[mid_start : mid_start + SAMPLE_SLICE_BYTES])
            self.tail = bytearray(self.data[-SAMPLE_SLICE_BYTES:]) if self.total > SAMPLE_SLICE_BYTES else bytearray()
            self.data.clear()
            return self.close(self._make_sample())
        return self.close(self.data.decode())

    def ready(self, *_):
        try:
            if self.output is not None:
                self.output = self.output[os.write(self.fd, self.output):]
                if self.output:
                    return True
                return self.close()
            chunk = os.read(self.fd, 65536)
            return self._handle_incoming(chunk)
        except BlockingIOError:
            return True
        except (OSError, UnicodeError):
            pass
        return self.close(self._make_sample() if self.overflow else None)

    def close(self, value=None):
        GLib.source_remove(self.watch)
        GLib.source_remove(self.timeout)
        os.close(self.fd)
        self.done(self, value)
        return False


class Clipboard(Connection):
    def __init__(self):
        # Connection closes the whole instance if the handshake fails.
        self.offers = {}
        self.sources = {}
        self.transfers = set()
        self.current = self.reader = self.pending = self.watch = None
        self.late_marker = None
        self.next_id = DEVICE + 1
        self.reusable = []
        self.initial = True
        super().__init__()

    def allocate(self):
        if self.reusable:
            return self.reusable.pop()
        self.next_id += 1
        return self.next_id - 1

    def subscribe(self, changed, lost):
        self.changed, self.lost = changed, lost
        manager = self.manager()
        if not manager:
            self.close()
            raise OSError("No Wayland data control")
        try:
            for obj, key in ((SEAT, "wl_seat"), (MANAGER, manager)):
                self.send(REGISTRY, 0, uint(self.globals[key]) + string(key) + uint(1, obj))
            self.send(MANAGER, 1, uint(DEVICE, SEAT))
            # Complete the initial selection snapshot without reading its text.
            self.initial = self.allocate()
            self.send(DISPLAY, 0, uint(self.initial))
            self.watch = GLib.io_add_watch(self.sock.fileno(), GLib.PRIORITY_DEFAULT, IN, self.ready)
        except OSError:
            self.close()
            raise

    def close(self):
        if self.watch:
            GLib.source_remove(self.watch)
            self.watch = None
        self.revoke()
        self.late_marker = None
        self.sources.clear()
        for transfer in list(self.transfers):
            transfer.close()
        super().close()

    def ready(self, *_):
        try:
            self.receive()
            for obj, op, data in self.messages():
                self.event(obj, op, data)
            return True
        except OSError:
            self.close()
            self.lost()
            return False

    def event(self, obj, op, data):
        ident = number(data)
        if obj == DISPLAY:
            if op == 0:
                raise OSError("Wayland protocol error")
            if op == 1:
                self.reusable.append(ident)
        elif obj == DEVICE:
            if op == 0:  # data_offer
                self.offers[ident] = []
            elif op == 1:
                self.selection(ident)
            elif op == 2:  # finished
                raise OSError("Seat disconnected")
            elif op == 3 and ident:  # primary selection, never read
                self.destroy_offer(ident)
        elif obj in self.offers:
            self.offers[obj].append(name(data))
        elif obj in self.sources:
            if op == 1:  # cancelled
                del self.sources[obj]
                self.send(obj, 1)
            elif op == 0 and self.fds:  # send
                fd = self.fds.popleft()
                if name(data) in TEXT and len(self.transfers) < 16 and self.sources[obj]:
                    try:
                        transfer = Transfer(fd, lambda t, _: self.transfers.discard(t), self.sources[obj])
                    except (OSError, GLib.Error):
                        return  # This client sees EOF. Other transfers remain usable.
                    self.transfers.add(transfer)
                else:
                    os.close(fd)
        elif obj == self.initial:  # wl_callback.done
            self.initial = False
        elif self.pending and obj == self.pending[0]:
            self.confirm(False)

    def destroy_offer(self, ident):
        self.offers.pop(ident, None)
        self.send(ident, 1)

    def selection(self, ident):
        if self.current:
            self.destroy_offer(self.current)
        self.current = ident
        if self.reader:
            self.reader.close()
        if self.initial:
            return
        late, self.late_marker = self.late_marker, None
        offered = self.offers.get(ident, ())
        if late and late in offered:
            return  # A delayed echo after a timeout is still our own write.
        if self.pending and self.pending[1] in offered:
            self.confirm(True)
        else:
            self.revoke()
            self.changed()

    def read(self, private, done):
        if self.pending:
            self.pending = (*self.pending[:4], (private, done))
            return
        types = self.offers.get(self.current, ())
        if any(t.lower() in private for t in types):
            return done(None)
        mime = next((t for fmt in TEXT for t in types if fmt.lower() == t.lower()), None)
        if not mime:
            return done(None)
        if self.reader:
            self.reader.close()

        def received(transfer, value):
            self.transfers.discard(transfer)
            self.reader = None
            if self.watch:
                done(value)

        try:
            r, w = os.pipe2(os.O_CLOEXEC)
        except OSError:
            return done(None)
        try:
            self.send(self.current, 0, string(mime), w)
        except OSError:
            os.close(r)
            return done(None)
        finally:
            os.close(w)
        try:
            self.reader = Transfer(r, received)
        except (OSError, GLib.Error):
            return done(None)
        self.transfers.add(self.reader)

    def write(self, text, done):
        # Only the compositor's selection event containing this one-shot
        # type confirms ownership. An unrelated copy revokes the decision.
        source, sync = self.allocate(), self.allocate()
        marker = "application/x-hearthav-" + secrets.token_hex(16)
        self.revoke()
        timer = GLib.timeout_add(2500, self.confirm, False, True)
        self.pending = sync, marker, done, timer, None
        try:
            self.send(MANAGER, 0, uint(source))
            for mime in (*TEXT, marker):
                self.send(source, 0, string(mime))
            self.send(DEVICE, 0, uint(source))
            self.sources[source] = text.encode()
            self.send(DISPLAY, 0, uint(sync))
        except OSError:
            if source in self.sources:
                self.late_marker = marker
            self.confirm(False)

    def revoke(self):
        if self.pending:
            GLib.source_remove(self.pending[3])
            self.pending = None

    def confirm(self, ok, expired=False):
        _, marker, done, _, waiting = self.pending
        if expired:
            self.late_marker = marker
            self.pending = None
        else:
            self.revoke()
        done(ok)
        if waiting:
            private, callback = waiting
            if expired:
                callback(None)
            else:
                self.read(private, callback)
        return False

"""C11 visual-spoofing checks and display escaping for the confined worker."""

from __future__ import annotations

import ctypes
from pathlib import Path
import threading
from typing import Any

_ESC_TLS = threading.local()
_ESC_SMALL_CAP = 4096

# Hard constants matching hs_lex_core.h
HS_MAX_INPUT_BYTES = 262144
HS_MAX_FINDINGS = 128
HS_MAX_TAG_PAYLOAD = 256
HS_BENCH_MAX_ITERS = 4096

# Flag bitmasks matching hs_lex_core.h
HS_FLAG_TRUNCATED = 1 << 0
HS_FLAG_BRACKETED_PASTE_BREAK = 1 << 1
HS_FLAG_ANSI_CSI = 1 << 2
HS_FLAG_ANSI_CURSOR_ERASE = 1 << 3
HS_FLAG_ANSI_CONCEAL = 1 << 4
HS_FLAG_ANSI_OSC = 1 << 5
HS_FLAG_OSC52_CLIPBOARD = 1 << 6
HS_FLAG_OSC8_HYPERLINK = 1 << 7
HS_FLAG_OSC_TITLE = 1 << 8
HS_FLAG_ANSI_DCS_APC_SOS_PM = 1 << 9
HS_FLAG_RAW_CR = 1 << 10
HS_FLAG_CR_OVERWRITE = 1 << 11
HS_FLAG_NONSTANDARD_NEWLINE = 1 << 12
HS_FLAG_EMBEDDED_LF = 1 << 13
HS_FLAG_TRAILING_LF_ONLY = 1 << 14
HS_FLAG_BIDI_OVERRIDE = 1 << 15
HS_FLAG_UNICODE_TAGS = 1 << 16
HS_FLAG_ZERO_WIDTH = 1 << 17
HS_FLAG_NUL_BYTE = 1 << 18
HS_FLAG_C0_CONTROL = 1 << 19
HS_FLAG_ZALGO_DOS = 1 << 20
HS_FLAG_HOMOGLYPH_MIXED_SCRIPT = 1 << 21
HS_FLAG_HORIZONTAL_PADDING = 1 << 22
HS_FLAG_LONG_LINE = 1 << 23
HS_FLAG_INVALID_UTF8 = 1 << 24
HS_FLAG_FINDINGS_OVERFLOW = 1 << 25

FLAG_MAP: tuple[tuple[int, str], ...] = (
    (HS_FLAG_TRUNCATED, "HS_FLAG_TRUNCATED"),
    (HS_FLAG_BRACKETED_PASTE_BREAK, "HS_FLAG_BRACKETED_PASTE_BREAK"),
    (HS_FLAG_ANSI_CSI, "HS_FLAG_ANSI_CSI"),
    (HS_FLAG_ANSI_CURSOR_ERASE, "HS_FLAG_ANSI_CURSOR_ERASE"),
    (HS_FLAG_ANSI_CONCEAL, "HS_FLAG_ANSI_CONCEAL"),
    (HS_FLAG_ANSI_OSC, "HS_FLAG_ANSI_OSC"),
    (HS_FLAG_OSC52_CLIPBOARD, "HS_FLAG_OSC52_CLIPBOARD"),
    (HS_FLAG_OSC8_HYPERLINK, "HS_FLAG_OSC8_HYPERLINK"),
    (HS_FLAG_OSC_TITLE, "HS_FLAG_OSC_TITLE"),
    (HS_FLAG_ANSI_DCS_APC_SOS_PM, "HS_FLAG_ANSI_DCS_APC_SOS_PM"),
    (HS_FLAG_RAW_CR, "HS_FLAG_RAW_CR"),
    (HS_FLAG_CR_OVERWRITE, "HS_FLAG_CR_OVERWRITE"),
    (HS_FLAG_NONSTANDARD_NEWLINE, "HS_FLAG_NONSTANDARD_NEWLINE"),
    (HS_FLAG_EMBEDDED_LF, "HS_FLAG_EMBEDDED_LF"),
    (HS_FLAG_TRAILING_LF_ONLY, "HS_FLAG_TRAILING_LF_ONLY"),
    (HS_FLAG_BIDI_OVERRIDE, "HS_FLAG_BIDI_OVERRIDE"),
    (HS_FLAG_UNICODE_TAGS, "HS_FLAG_UNICODE_TAGS"),
    (HS_FLAG_ZERO_WIDTH, "HS_FLAG_ZERO_WIDTH"),
    (HS_FLAG_NUL_BYTE, "HS_FLAG_NUL_BYTE"),
    (HS_FLAG_C0_CONTROL, "HS_FLAG_C0_CONTROL"),
    (HS_FLAG_ZALGO_DOS, "HS_FLAG_ZALGO_DOS"),
    (HS_FLAG_HOMOGLYPH_MIXED_SCRIPT, "HS_FLAG_HOMOGLYPH_MIXED_SCRIPT"),
    (HS_FLAG_HORIZONTAL_PADDING, "HS_FLAG_HORIZONTAL_PADDING"),
    (HS_FLAG_LONG_LINE, "HS_FLAG_LONG_LINE"),
    (HS_FLAG_INVALID_UTF8, "HS_FLAG_INVALID_UTF8"),
    (HS_FLAG_FINDINGS_OVERFLOW, "HS_FLAG_FINDINGS_OVERFLOW"),
)

FINDING_KIND_NAMES: dict[int, str] = {
    0: "HS_FIND_NONE",
    1: "HS_FIND_BRACKETED_PASTE_BREAK",
    2: "HS_FIND_ANSI_CSI",
    3: "HS_FIND_ANSI_CURSOR_ERASE",
    4: "HS_FIND_ANSI_CONCEAL",
    5: "HS_FIND_ANSI_OSC",
    6: "HS_FIND_OSC52_CLIPBOARD",
    7: "HS_FIND_OSC8_HYPERLINK",
    8: "HS_FIND_OSC_TITLE",
    9: "HS_FIND_ANSI_DCS_APC_SOS_PM",
    10: "HS_FIND_RAW_CR",
    11: "HS_FIND_CR_OVERWRITE",
    12: "HS_FIND_NONSTANDARD_NEWLINE",
    13: "HS_FIND_BIDI_OVERRIDE",
    14: "HS_FIND_UNICODE_TAG",
    15: "HS_FIND_ZERO_WIDTH",
    16: "HS_FIND_NUL_BYTE",
    17: "HS_FIND_C0_CONTROL",
    18: "HS_FIND_ZALGO_DOS",
    19: "HS_FIND_HOMOGLYPH",
    20: "HS_FIND_HORIZONTAL_PADDING",
    21: "HS_FIND_LONG_LINE",
    22: "HS_FIND_INVALID_UTF8",
    23: "HS_FIND_TRUNCATED",
}

SEVERITY_NAMES: dict[int, str] = {
    0: "INFO",
    1: "LOW",
    2: "MEDIUM",
    3: "HIGH",
    4: "CRITICAL",
}


class HsFinding(ctypes.Structure):
    _fields_ = [
        ("kind", ctypes.c_uint32),
        ("severity", ctypes.c_uint32),
        ("offset", ctypes.c_uint32),
        ("length", ctypes.c_uint32),
        ("codepoint", ctypes.c_uint32),
        ("detail", ctypes.c_uint32),
    ]


if ctypes.sizeof(HsFinding) != 24:
    raise ImportError("HsFinding ABI size mismatch (expected 24 bytes)")


class HsScanResult(ctypes.Structure):
    _fields_ = [
        ("flags", ctypes.c_uint64),
        ("input_len", ctypes.c_uint32),
        ("scanned_len", ctypes.c_uint32),
        ("line_count", ctypes.c_uint32),
        ("max_line_len", ctypes.c_uint32),
        ("total_codepoints", ctypes.c_uint32),
        ("trailing_lf_only", ctypes.c_uint32),
        ("embedded_lf_count", ctypes.c_uint32),
        ("total_lf_count", ctypes.c_uint32),
        ("crlf_count", ctypes.c_uint32),
        ("raw_cr_count", ctypes.c_uint32),
        ("cr_overwrite_detected", ctypes.c_uint32),
        ("nonstandard_newline_count", ctypes.c_uint32),
        ("bracketed_paste_count", ctypes.c_uint32),
        ("ansi_csi_count", ctypes.c_uint32),
        ("ansi_cursor_erase_count", ctypes.c_uint32),
        ("ansi_conceal_count", ctypes.c_uint32),
        ("ansi_osc_count", ctypes.c_uint32),
        ("osc52_count", ctypes.c_uint32),
        ("osc8_count", ctypes.c_uint32),
        ("osc_title_count", ctypes.c_uint32),
        ("ansi_dcs_apc_count", ctypes.c_uint32),
        ("bidi_count", ctypes.c_uint32),
        ("unicode_tag_count", ctypes.c_uint32),
        ("zero_width_count", ctypes.c_uint32),
        ("nul_count", ctypes.c_uint32),
        ("c0_control_count", ctypes.c_uint32),
        ("invalid_utf8_count", ctypes.c_uint32),
        ("combining_mark_count", ctypes.c_uint32),
        ("max_combining_run", ctypes.c_uint32),
        ("homoglyph_count", ctypes.c_uint32),
        ("horizontal_padding_count", ctypes.c_uint32),
        ("max_horizontal_pad", ctypes.c_uint32),
        ("tag_payload_len", ctypes.c_uint32),
        ("tag_payload", ctypes.c_char * HS_MAX_TAG_PAYLOAD),
        ("finding_count", ctypes.c_uint32),
        ("total_findings_seen", ctypes.c_uint32),
        ("findings", HsFinding * HS_MAX_FINDINGS),
    ]


if ctypes.sizeof(HsScanResult) != 3480:
    raise ImportError("HsScanResult ABI size mismatch (expected 3480 bytes)")


class HsBenchResult(ctypes.Structure):
    _fields_ = [
        ("iterations", ctypes.c_uint32),
        ("payload_bytes", ctypes.c_uint32),
        ("p50_ns", ctypes.c_uint64),
        ("p95_ns", ctypes.c_uint64),
        ("p99_ns", ctypes.c_uint64),
        ("min_ns", ctypes.c_uint64),
        ("max_ns", ctypes.c_uint64),
        ("mean_ns", ctypes.c_uint64),
    ]


if ctypes.sizeof(HsBenchResult) != 56:
    raise ImportError("HsBenchResult ABI size mismatch (expected 56 bytes)")


def _resolve_native(here: Path, name: str) -> Path:
    direct = here / name
    if direct.is_file():
        return direct
    for root in (here, here.parent.parent if here.parent.name == "src" else here):
        cand = root / "prebuilt" / name
        if cand.is_file():
            return cand
    return direct


_BLUE_DIR = Path(__file__).resolve().parent
_SO_PATH = _resolve_native(_BLUE_DIR, "libhs_lex_core.so")
_LIB_CACHE: ctypes.CDLL | None = None


def flag_names(flags: int) -> list[str]:
    return [name for bit, name in FLAG_MAP if (flags & bit) != 0]


def finding_kind_name(kind: int) -> str:
    return FINDING_KIND_NAMES.get(kind, f"HS_FIND_UNKNOWN_{kind}")


def severity_name(sev: int) -> str:
    return SEVERITY_NAMES.get(sev, f"UNKNOWN_{sev}")


def load_lib() -> ctypes.CDLL:
    """Load libhs_lex_core.so and bind C11 function signatures."""
    global _LIB_CACHE
    if _LIB_CACHE is not None:
        return _LIB_CACHE

    import state_fs
    lib = state_fs.open_verified_shared_lib(_SO_PATH)

    lib.hs_scan_buffer.argtypes = [
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(HsScanResult),
    ]
    lib.hs_scan_buffer.restype = ctypes.c_int

    lib.hs_escape_display.argtypes = [
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_int,
        ctypes.POINTER(ctypes.c_int),
    ]
    lib.hs_escape_display.restype = ctypes.c_size_t

    lib.hs_bench_batch.argtypes = [
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_uint32,
        ctypes.POINTER(HsBenchResult),
    ]
    lib.hs_bench_batch.restype = ctypes.c_int

    lib.hs_secure_zero.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    lib.hs_secure_zero.restype = None

    _LIB_CACHE = lib
    return lib


def _to_bytes(raw: bytes | bytearray | str) -> bytes:
    if isinstance(raw, bytes):
        return raw
    if isinstance(raw, bytearray):
        return bytes(raw)
    if isinstance(raw, str):
        return raw.encode("utf-8", errors="surrogateescape")
    raise TypeError(f"Expected bytes or str, got {type(raw).__name__}")


def scan_buffer(raw: bytes | bytearray | str) -> dict[str, Any]:
    """Run zero-malloc C11 visual-spoofing forensics scan and return deterministic dict."""
    data = _to_bytes(raw)
    lib = load_lib()
    res = HsScanResult()
    rc = lib.hs_scan_buffer(data, len(data), ctypes.byref(res))
    if rc != 0:
        raise RuntimeError(f"hs_scan_buffer failed with rc={rc}")

    findings: list[dict[str, Any]] = []
    for idx in range(int(res.finding_count)):
        f = res.findings[idx]
        findings.append(
            {
                "kind": finding_kind_name(int(f.kind)),
                "severity": severity_name(int(f.severity)),
                "offset": int(f.offset),
                "length": int(f.length),
                "codepoint": int(f.codepoint),
                "detail": int(f.detail),
            }
        )

    tag_payload_bytes = bytes(res.tag_payload[: int(res.tag_payload_len)])
    out: dict[str, Any] = {
        "flags_mask": int(res.flags),
        "flags": flag_names(int(res.flags)),
        "input_len": int(res.input_len),
        "scanned_len": int(res.scanned_len),
        "line_count": int(res.line_count),
        "max_line_len": int(res.max_line_len),
        "total_codepoints": int(res.total_codepoints),
        "trailing_lf_only": bool(res.trailing_lf_only),
        "embedded_lf_count": int(res.embedded_lf_count),
        "total_lf_count": int(res.total_lf_count),
        "crlf_count": int(res.crlf_count),
        "raw_cr_count": int(res.raw_cr_count),
        "cr_overwrite_detected": bool(res.cr_overwrite_detected),
        "nonstandard_newline_count": int(res.nonstandard_newline_count),
        "bracketed_paste_count": int(res.bracketed_paste_count),
        "ansi_csi_count": int(res.ansi_csi_count),
        "ansi_cursor_erase_count": int(res.ansi_cursor_erase_count),
        "ansi_conceal_count": int(res.ansi_conceal_count),
        "ansi_osc_count": int(res.ansi_osc_count),
        "osc52_count": int(res.osc52_count),
        "osc8_count": int(res.osc8_count),
        "osc_title_count": int(res.osc_title_count),
        "ansi_dcs_apc_count": int(res.ansi_dcs_apc_count),
        "bidi_count": int(res.bidi_count),
        "unicode_tag_count": int(res.unicode_tag_count),
        "zero_width_count": int(res.zero_width_count),
        "nul_count": int(res.nul_count),
        "c0_control_count": int(res.c0_control_count),
        "invalid_utf8_count": int(res.invalid_utf8_count),
        "combining_mark_count": int(res.combining_mark_count),
        "max_combining_run": int(res.max_combining_run),
        "homoglyph_count": int(res.homoglyph_count),
        "horizontal_padding_count": int(res.horizontal_padding_count),
        "max_horizontal_pad": int(res.max_horizontal_pad),
        "tag_payload": tag_payload_bytes.decode("ascii", errors="replace"),
        "finding_count": int(res.finding_count),
        "total_findings_seen": int(res.total_findings_seen),
        "findings": findings,
    }
    lib.hs_secure_zero(ctypes.byref(res), ctypes.sizeof(res))
    return out


def _escape_display_once(
    lib: ctypes.CDLL,
    data: bytes,
    buf: Any,
    cap: int,
    escape_pango_xml: bool,
) -> tuple[str, bool]:
    trunc = ctypes.c_int(0)
    written = int(
        lib.hs_escape_display(
            data,
            len(data),
            buf,
            cap,
            1 if escape_pango_xml else 0,
            ctypes.byref(trunc),
        )
    )
    rendered = buf.raw[:written].decode("utf-8", errors="strict")
    wipe_len = min(cap, written + 1)
    if wipe_len > 0:
        lib.hs_secure_zero(buf, wipe_len)
    return rendered, bool(trunc.value)


def escape_display(
    raw: bytes | bytearray | str,
    escape_pango_xml: bool = True,
    out_cap: int = 524288,
) -> tuple[str, bool]:
    """Render raw bytes into a guaranteed escape-free UTF-8 display string via C11."""
    data = _to_bytes(raw)
    lib = load_lib()
    cap = max(64, min(int(out_cap), 1048576))
    # Tight O(len(data)) sizing avoids allocating & volatile-zeroing 512 KiB for tiny tokens.
    needed = min(cap, max(256, len(data) * 16 + 64))
    if needed <= _ESC_SMALL_CAP:
        buf = getattr(_ESC_TLS, "buf", None)
        if buf is None:
            buf = ctypes.create_string_buffer(_ESC_SMALL_CAP)
            _ESC_TLS.buf = buf
        rendered, truncated = _escape_display_once(lib, data, buf, needed, escape_pango_xml)
    else:
        buf = ctypes.create_string_buffer(needed)
        rendered, truncated = _escape_display_once(lib, data, buf, needed, escape_pango_xml)
    if truncated and needed < cap:
        full_buf = ctypes.create_string_buffer(cap)
        rendered, truncated = _escape_display_once(lib, data, full_buf, cap, escape_pango_xml)
    return rendered, truncated


def bench_batch(
    raw: bytes | bytearray | str,
    iterations: int = 200,
    escape_scratch_cap: int = 524288,
) -> dict[str, Any]:
    """Run native C11 hs_bench_batch and return p50/p95/p99 latency in ns and ms."""
    data = _to_bytes(raw)
    lib = load_lib()
    cap = max(1024, min(int(escape_scratch_cap), 1048576))
    scratch = ctypes.create_string_buffer(cap)
    bench = HsBenchResult()
    rc = lib.hs_bench_batch(
        data,
        len(data),
        scratch,
        cap,
        int(iterations),
        ctypes.byref(bench),
    )
    if rc != 0:
        raise RuntimeError(f"hs_bench_batch failed with rc={rc}")
    return {
        "iterations": int(bench.iterations),
        "payload_bytes": int(bench.payload_bytes),
        "p50_ns": int(bench.p50_ns),
        "p95_ns": int(bench.p95_ns),
        "p99_ns": int(bench.p99_ns),
        "min_ns": int(bench.min_ns),
        "max_ns": int(bench.max_ns),
        "mean_ns": int(bench.mean_ns),
        "p50_ms": round(bench.p50_ns / 1e6, 4),
        "p95_ms": round(bench.p95_ns / 1e6, 4),
        "p99_ms": round(bench.p99_ns / 1e6, 4),
    }

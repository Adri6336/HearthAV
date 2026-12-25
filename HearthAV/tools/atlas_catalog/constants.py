# SPDX-License-Identifier: GPL-2.0-only
"""Shared wire ABI constants and catalog builder for HearthShell atlas modules.

All role, flag-role, and embedded-DSL bitmasks match `HearthAV/native/hearthshell/hs_atlas.h`
bit-for-bit so `build_hs_atlas.py` compiles a deterministic `HSAT` v1 binary table.
"""

from __future__ import annotations

from typing import Iterable

# Command semantic role bitmasks (hs_atlas.h)
R_RO = 1 << 0
R_WR = 1 << 1
R_DEST = 1 << 2
R_NFETCH = 1 << 3
R_NSEND = 1 << 4
R_NLISTEN = 1 << 5
R_PRIV = 1 << 6
R_EXEC = 1 << 7
R_DSL = 1 << 8
R_PKG = 1 << 9
R_PERSIST = 1 << 10
R_CRED = 1 << 11
R_KERN = 1 << 12
R_CONT = 1 << 13
R_CRYPTO = 1 << 14
R_ARCH = 1 << 15
R_BUILD = 1 << 16
R_ADMIN = 1 << 17
R_TEXT = 1 << 18
R_VCS = 1 << 19

# Flag semantic role bitmasks (hs_atlas.h)
F_VAL = 1 << 0
F_SUB = 1 << 1
F_DEST = 1 << 2
F_WEAK = 1 << 3
F_PRIV = 1 << 4
F_EXEC = 1 << 5
F_URL = 1 << 6
F_PWRITE = 1 << 7
F_PREAD = 1 << 8
F_INPLACE = 1 << 9
F_DRY = 1 << 10
F_FORCE = 1 << 11
F_SILENT = 1 << 12
F_REC = 1 << 13
F_UPLOAD = 1 << 14
F_DOWN = 1 << 15
F_COMP = 1 << 16
F_DECOMP = 1 << 17
F_EXTRACT = 1 << 18
F_CREATE = 1 << 19

# Embedded mini-language kinds (hs_atlas.h)
DSL_NONE = 0
DSL_SED = 1
DSL_AWK = 2
DSL_JQ = 3
DSL_FIND = 4
DSL_CHMOD = 5
DSL_CRON = 6
DSL_FIREWALL = 7
DSL_OPENSSL = 8
DSL_TRANSFER = 9
DSL_INTERP = 10

FlagTuple = tuple[str, str, int, int, int, str]
CmdRecord = tuple[str, str, str, int, int, int, list[FlagTuple]]
SimpleRow = tuple[str, str, str, str, int, int]
CapRecord = tuple[str, str, str, str, int, int]


class CatalogBuilder:
    """Deterministic accumulator for commands and per-command flag specs."""

    def __init__(self) -> None:
        self.commands: dict[str, CmdRecord] = {}

    def add(
        self,
        name: str,
        summary: str,
        category: str,
        verb: str,
        role_mask: int,
        base_impact: int = 0,
        dsl_kind: int = DSL_NONE,
        flags: Iterable[FlagTuple] = (),
        *,
        overwrite: bool = False,
    ) -> None:
        """Register a command with optional flag/subcommand records."""
        if not name or "\x00" in name:
            raise ValueError(f"Invalid command name: {name!r}")
        if not overwrite and name in self.commands:
            # Merge any new flags without overwriting an already-curated primary entry
            existing = self.commands[name]
            seen = {f[0] for f in existing[6]}
            for fl in flags:
                if fl[0] and fl[0] not in seen:
                    existing[6].append(fl)
                    seen.add(fl[0])
            return
        dedup_flags: list[FlagTuple] = []
        seen_toks: set[str] = set()
        for fl in flags:
            tok = fl[0]
            if tok and tok not in seen_toks:
                seen_toks.add(tok)
                dedup_flags.append(fl)
        self.commands[name] = (
            summary,
            category,
            verb,
            int(role_mask),
            max(0, min(4, int(base_impact))),
            int(dsl_kind),
            dedup_flags,
        )

    def add_simple(
        self,
        rows: Iterable[SimpleRow],
        *,
        default_flags: Iterable[FlagTuple] = (),
        overwrite: bool = False,
    ) -> None:
        """Register compact `(name, summary, category, verb, role, impact)` rows."""
        df = tuple(default_flags)
        for name, summary, category, verb, role_mask, base_impact in rows:
            self.add(
                name,
                summary,
                category,
                verb,
                role_mask,
                base_impact,
                DSL_NONE,
                df,
                overwrite=overwrite,
            )

    def add_flags(
        self,
        names: str | Iterable[str],
        flags: Iterable[FlagTuple],
    ) -> None:
        """Attach additional deduplicated flags/subcommands to existing command(s)."""
        targets = (names,) if isinstance(names, str) else tuple(names)
        fl_list = list(flags)
        for name in targets:
            rec = self.commands.get(name)
            if rec is None:
                raise KeyError(f"Cannot attach flags to unregistered command: {name!r}")
            seen = {f[0] for f in rec[6]}
            for fl in fl_list:
                if fl[0] and fl[0] not in seen:
                    rec[6].append(fl)
                    seen.add(fl[0])


# SPDX-License-Identifier: GPL-2.0-only
"""Modular Linux & PowerShell-on-Linux semantic knowledge catalog for `hs_atlas.bin`."""

from __future__ import annotations

from atlas_catalog import (
    capabilities,
    containers_cloud_db,
    coreutils_posix,
    crypto_secrets_forensics,
    network_firewall_vpn,
    packages_dev_build,
    powershell_linux,
    security_auth_mac,
    storage_fs_disk,
    system_kernel_boot,
)
from atlas_catalog.constants import CapRecord, CatalogBuilder, CmdRecord


def collect_commands() -> dict[str, CmdRecord]:
    """Assemble the complete deduplicated Linux + PowerShell command & flag catalog."""
    builder = CatalogBuilder()
    # Register primary Linux domains first so PowerShell aliases never shadow Unix tools.
    coreutils_posix.register(builder)
    system_kernel_boot.register(builder)
    security_auth_mac.register(builder)
    storage_fs_disk.register(builder)
    network_firewall_vpn.register(builder)
    packages_dev_build.register(builder)
    containers_cloud_db.register(builder)
    crypto_secrets_forensics.register(builder)
    powershell_linux.register(builder)
    return builder.commands


def collect_capabilities() -> list[CapRecord]:
    """Return the deduplicated sorted binary/ELF/Go/Rust/Python/syscall capability table."""
    seen: dict[str, CapRecord] = {}
    for rec in capabilities.get_capabilities():
        seen.setdefault(rec[0], rec)
    return [seen[k] for k in sorted(seen.keys())]

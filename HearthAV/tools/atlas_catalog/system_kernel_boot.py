# SPDX-License-Identifier: GPL-2.0-only
"""Linux kernel, eBPF, boot/EFI/TPM2, systemd, init systems, schedulers, and hardware tools."""

from __future__ import annotations

from atlas_catalog.constants import (
    CatalogBuilder,
    DSL_CRON,
    DSL_NONE,
    F_CREATE,
    F_DEST,
    F_DRY,
    F_EXEC,
    F_FORCE,
    F_PREAD,
    F_PRIV,
    F_PWRITE,
    F_SUB,
    F_VAL,
    F_WEAK,
    R_ADMIN,
    R_CRED,
    R_CRYPTO,
    R_DEST,
    R_EXEC,
    R_KERN,
    R_PERSIST,
    R_PRIV,
    R_RO,
    R_WR,
)


def _register_kernel_and_boot(b: CatalogBuilder) -> None:
    """Register kernel module, eBPF, livepatch, boot, EFI, initramfs, firmware, and TPM2 tools."""
    b.add("insmod", "directly inserts a raw .ko module into the Linux kernel", "kernel", "insert kernel module", R_KERN | R_PRIV, 4, DSL_NONE, [
        ("-f", "forces module insertion despite kernel version mismatch", F_FORCE | F_WEAK, 4, 0, ""),
    ])
    b.add("rmmod", "unloads a module from the Linux kernel", "kernel", "unload kernel module", R_KERN | R_PRIV, 3, DSL_NONE, [
        ("-f", "forces removal of an in-use kernel module", F_FORCE | F_DEST, 3, 0, ""),
        ("-s", "sends errors to syslog instead of stderr", 0, 0, 0, ""),
    ])
    b.add("modprobe", "loads or removes Linux kernel modules and their dependencies", "kernel", "load kernel module", R_KERN | R_ADMIN, 2, DSL_NONE, [
        ("-r", "removes specified kernel module and unused dependencies", F_DEST, 2, 0, ""),
        ("--remove", "removes specified kernel module", F_DEST, 2, 0, ""),
        ("-f", "forces loading despite version/symbol mismatch", F_FORCE | F_WEAK, 3, 0, ""),
        ("--force", "forces loading despite version/symbol mismatch", F_FORCE | F_WEAK, 3, 0, ""),
        ("--force-vermagic", "ignores kernel vermagic checks when loading module", F_FORCE | F_WEAK, 3, 0, ""),
        ("-n", "dry-run without modifying kernel modules", F_DRY, 0, 0, ""),
        ("--dry-run", "dry-run without modifying kernel modules", F_DRY, 0, 0, ""),
        ("--show-depends", "displays module dependencies (read-only)", 0, 0, 0, ""),
    ])
    b.add("sysctl", "reads or modifies live Linux kernel parameters", "kernel", "configure kernel", R_KERN | R_ADMIN, 1, DSL_NONE, [
        ("-w", "writes a live kernel sysctl parameter value", F_VAL | F_PRIV, 2, 1, "param"),
        ("-p", "loads sysctl settings from a configuration file", F_PREAD | F_PRIV, 2, 0, ""),
        ("--system", "loads sysctl settings from all system directories", F_PRIV, 2, 0, ""),
        ("-a", "displays all live kernel parameters (read-only)", 0, 0, 0, ""),
        ("-n", "prints parameter values without key names (read-only)", 0, 0, 0, ""),
    ])
    b.add("kexec", "loads and directly boots into a replacement Linux kernel bypassing firmware", "kernel", "boot replacement kernel", R_KERN | R_PRIV, 3, DSL_NONE, [
        ("-l", "loads a new kernel image into memory for kexec", F_VAL | F_PRIV, 3, 1, "kernel_image"),
        ("--load", "loads a new kernel image into memory for kexec", F_VAL | F_PRIV, 3, 1, "kernel_image"),
        ("--initrd", "specifies initramfs image for the kexec kernel", F_VAL | F_PREAD, 2, 1, "initrd"),
        ("--command-line", "sets kernel boot command line for kexec", F_VAL, 2, 1, "cmdline"),
        ("-e", "executes the currently loaded kexec kernel immediately", F_EXEC | F_PRIV, 4, 0, ""),
        ("--exec", "executes the currently loaded kexec kernel immediately", F_EXEC | F_PRIV, 4, 0, ""),
        ("-u", "unloads a queued kexec kernel", 0, 1, 0, ""),
    ])
    b.add("bpftool", "inspects, loads, or attaches kernel eBPF programs and maps", "kernel", "manage eBPF", R_KERN | R_PRIV, 3, DSL_NONE, [
        ("prog", "operates on kernel eBPF programs", F_SUB, 2, 0, ""),
        ("map", "operates on kernel eBPF maps", F_SUB, 2, 0, ""),
        ("link", "operates on eBPF program attachment links", F_SUB, 2, 0, ""),
        ("cgroup", "operates on cgroup-attached eBPF programs", F_SUB, 2, 0, ""),
        ("net", "inspects or attaches network XDP/TC eBPF programs", F_SUB, 2, 0, ""),
        ("load", "loads an eBPF ELF object into the Linux kernel", F_SUB | F_PRIV | F_EXEC, 4, 0, ""),
        ("loadall", "loads all eBPF programs from an ELF object into the kernel", F_SUB | F_PRIV | F_EXEC, 4, 0, ""),
        ("attach", "attaches a loaded eBPF program to a kernel hook", F_SUB | F_PRIV | F_EXEC, 4, 0, ""),
        ("detach", "detaches an eBPF program from a kernel hook", F_SUB | F_DEST, 3, 0, ""),
        ("show", "displays loaded eBPF objects (read-only)", F_SUB, 0, 0, ""),
        ("list", "lists loaded eBPF objects (read-only)", F_SUB, 0, 0, ""),
        ("dump", "dumps eBPF program instructions or map entries (read-only)", F_SUB, 0, 0, ""),
    ])
    b.add("dkms", "builds and installs out-of-tree Linux kernel modules dynamically", "kernel", "manage DKMS module", R_KERN | R_ADMIN, 2, DSL_NONE, [
        ("status", "shows installed DKMS module status (read-only)", F_SUB, 0, 0, ""),
        ("add", "registers a kernel module source tree with DKMS", F_SUB, 1, 0, ""),
        ("build", "compiles a registered kernel module", F_SUB, 1, 0, ""),
        ("install", "installs a compiled kernel module into the running kernel tree", F_SUB, 2, 0, ""),
        ("remove", "removes a DKMS kernel module from the kernel tree", F_SUB | F_DEST, 2, 0, ""),
        ("-m", "specifies the DKMS module name", F_VAL, 0, 1, "module"),
        ("-v", "specifies the DKMS module version", F_VAL, 0, 1, "version"),
    ])
    b.add("grub-install", "installs the GRUB bootloader onto a disk or EFI system partition", "boot", "install GRUB", R_KERN | R_ADMIN | R_PRIV, 2, DSL_NONE, [
        ("--target", "sets target architecture/firmware platform (e.g. x86_64-efi)", F_VAL, 0, 1, "target"),
        ("--efi-directory", "specifies the mounted EFI system partition path", F_VAL | F_PWRITE, 1, 1, "efi_dir"),
        ("--bootloader-id", "sets the UEFI boot entry identifier name", F_VAL, 0, 1, "id"),
        ("--recheck", "re-probes device map before installing GRUB", 0, 0, 0, ""),
    ])
    b.add("efibootmgr", "inspects or modifies UEFI firmware boot entries and boot order", "boot", "manage UEFI boot", R_KERN | R_ADMIN | R_PRIV, 2, DSL_NONE, [
        ("-v", "displays verbose UEFI boot entry device paths (read-only)", 0, 0, 0, ""),
        ("--bootorder", "reorders UEFI firmware boot sequence", F_VAL | F_PRIV, 2, 1, "order"),
        ("-o", "reorders UEFI firmware boot sequence", F_VAL | F_PRIV, 2, 1, "order"),
        ("-c", "creates a new UEFI boot entry", F_CREATE | F_PRIV, 2, 0, ""),
        ("-b", "selects a UEFI boot entry number", F_VAL, 0, 1, "bootnum"),
        ("-B", "deletes a UEFI boot entry", F_DEST | F_PRIV, 3, 0, ""),
        ("-n", "sets one-time next boot entry", F_VAL, 1, 1, "bootnum"),
    ])
    b.add("update-initramfs", "creates or updates Linux initial RAM filesystem boot images", "boot", "rebuild initramfs", R_KERN | R_ADMIN | R_PRIV, 2, DSL_NONE, [
        ("-u", "updates an existing initramfs image", 0, 2, 0, ""),
        ("-c", "creates a new initramfs image", F_CREATE, 2, 0, ""),
        ("-d", "deletes an initramfs image", F_DEST, 3, 0, ""),
        ("-k", "targets a specific kernel version or 'all'", F_VAL, 0, 1, "kernel_ver"),
    ])
    b.add("mokutil", "manages UEFI Secure Boot Machine Owner Keys (MOK) and validation state", "boot", "manage Secure Boot", R_KERN | R_PRIV | R_CRYPTO, 2, DSL_NONE, [
        ("--sb-state", "shows whether UEFI Secure Boot is enabled (read-only)", 0, 0, 0, ""),
        ("--list-enrolled", "lists enrolled Secure Boot MOK keys (read-only)", 0, 0, 0, ""),
        ("--disable-validation", "disables shim UEFI Secure Boot signature validation", F_WEAK | F_PRIV, 3, 0, ""),
        ("--enable-validation", "re-enables shim UEFI Secure Boot validation", F_PRIV, 2, 0, ""),
        ("--import", "queues a new X.509 MOK certificate for Secure Boot trust", F_VAL | F_PRIV, 3, 1, "der_cert"),
        ("--delete", "queues deletion of an enrolled Secure Boot key", F_VAL | F_DEST, 3, 1, "der_cert"),
        ("--reset", "clears all enrolled Machine Owner Keys on next reboot", F_DEST | F_WEAK, 3, 0, ""),
    ])
    b.add("sbctl", "manages custom UEFI Secure Boot keys and signed EFI binaries", "boot", "manage Secure Boot", R_KERN | R_PRIV | R_CRYPTO, 2, DSL_NONE, [
        ("status", "displays Secure Boot setup and key status (read-only)", F_SUB, 0, 0, ""),
        ("verify", "verifies signatures on installed EFI binaries (read-only)", F_SUB, 0, 0, ""),
        ("create-keys", "generates custom Secure Boot signing keys", F_SUB | F_CREATE, 2, 0, ""),
        ("enroll-keys", "enrolls Secure Boot keys into UEFI firmware", F_SUB | F_PRIV, 3, 0, ""),
        ("sign", "signs an EFI executable with Secure Boot keys", F_SUB, 2, 0, ""),
    ])
    b.add("bootctl", "controls systemd-boot EFI bootloader and firmware boot settings", "boot", "manage systemd-boot", R_KERN | R_ADMIN, 2, DSL_NONE, [
        ("status", "displays current EFI bootloader status (read-only)", F_SUB, 0, 0, ""),
        ("list", "lists configured boot loader entries (read-only)", F_SUB, 0, 0, ""),
        ("install", "installs systemd-boot into the EFI system partition", F_SUB | F_PRIV, 2, 0, ""),
        ("update", "updates systemd-boot EFI binaries", F_SUB | F_PRIV, 2, 0, ""),
        ("remove", "removes systemd-boot from the EFI partition", F_SUB | F_DEST, 3, 0, ""),
    ])
    b.add("fwupdmgr", "queries and installs Linux UEFI/hardware firmware updates", "boot", "manage firmware", R_KERN | R_ADMIN, 2, DSL_NONE, [
        ("get-devices", "lists detected firmware-updatable hardware (read-only)", F_SUB, 0, 0, ""),
        ("get-updates", "checks available firmware updates (read-only)", F_SUB, 0, 0, ""),
        ("security", "displays platform HSI hardware security report (read-only)", F_SUB, 0, 0, ""),
        ("refresh", "downloads latest LVFS firmware metadata", F_SUB, 1, 0, ""),
        ("update", "flashes pending firmware updates to hardware", F_SUB | F_PRIV, 2, 0, ""),
    ])
    b.add_simple([
        ("lsmod", "lists currently loaded Linux kernel modules", "kernel", "list kernel modules", R_RO, 0),
        ("modinfo", "displays metadata and parameters of a Linux kernel module", "kernel", "inspect module", R_RO, 0),
        ("depmod", "generates Linux kernel module dependency maps", "kernel", "update module deps", R_KERN | R_ADMIN, 2),
        ("kmod", "manages Linux kernel modules (multi-call kmod binary)", "kernel", "manage kernel modules", R_KERN | R_ADMIN, 2),
        ("akmods", "builds kernel modules from akmod RPM packages", "kernel", "build kernel modules", R_KERN | R_ADMIN, 2),
        ("dmesg", "displays Linux kernel ring-buffer messages", "kernel", "read kernel log", R_RO, 0),
        ("bpftrace", "runs high-level kernel/user eBPF tracing scripts", "kernel", "trace with eBPF", R_KERN | R_PRIV, 3),
        ("perf", "profiles Linux kernel and user CPU/tracepoint performance events", "kernel", "profile performance", R_KERN | R_RO, 1),
        ("trace-cmd", "records and reports Linux ftrace kernel traces", "kernel", "trace kernel", R_KERN | R_PRIV, 2),
        ("kpatch", "applies or manages dynamic Linux kernel live patches", "kernel", "livepatch kernel", R_KERN | R_PRIV, 3),
        ("crash", "analyzes Linux kernel crash dumps and live kernel memory", "kernel", "debug kernel", R_KERN | R_PRIV, 3),
        ("makedumpfile", "filters and compresses Linux kernel crash dump files", "kernel", "dump kernel", R_KERN | R_PRIV, 2),
        ("kdumpctl", "manages Linux kdump crash-kernel capture service", "kernel", "manage kdump", R_KERN | R_ADMIN, 2),
        ("cpupower", "inspects or configures CPU frequency scaling and power states", "kernel", "tune CPU power", R_ADMIN, 1),
        ("turbostat", "reports processor topology, frequency, and power statistics", "kernel", "monitor CPU", R_RO | R_PRIV, 0),
        ("rdmsr", "reads x86 CPU model-specific hardware registers", "kernel", "read CPU MSR", R_KERN | R_PRIV, 2),
        ("wrmsr", "writes x86 CPU model-specific hardware registers", "kernel", "write CPU MSR", R_KERN | R_PRIV, 4),
        ("tuned-adm", "switches Linux system performance tuning profiles", "system", "tune system", R_ADMIN, 1),
        ("tlp", "applies Linux laptop power-management settings", "system", "manage power", R_ADMIN, 1),
        ("tlp-stat", "displays TLP battery and power settings", "system", "inspect power", R_RO, 0),
        ("powerprofilesctl", "queries or switches desktop power profiles", "system", "manage power profile", R_ADMIN, 1),
        ("zramctl", "sets up and controls compressed RAM block devices", "kernel", "manage zram", R_ADMIN, 2),
        ("vmtouch", "inspects or controls Linux page cache residency of files", "kernel", "manage page cache", R_RO, 0),
        ("grub2-install", "installs the GRUB2 bootloader onto a disk or EFI partition", "boot", "install GRUB2", R_KERN | R_ADMIN | R_PRIV, 2),
        ("update-grub", "regenerates /boot/grub/grub.cfg from system kernel configs", "boot", "update GRUB config", R_KERN | R_ADMIN | R_PRIV, 2),
        ("grub-mkconfig", "generates a GRUB bootloader configuration file", "boot", "generate GRUB config", R_KERN | R_ADMIN, 2),
        ("grub2-mkconfig", "generates a GRUB2 bootloader configuration file", "boot", "generate GRUB2 config", R_KERN | R_ADMIN, 2),
        ("grub-reboot", "sets default GRUB boot entry for the next reboot only", "boot", "set next boot", R_KERN | R_ADMIN, 2),
        ("grub-set-default", "sets persistent default GRUB boot entry", "boot", "set default boot", R_KERN | R_ADMIN, 2),
        ("grub-editenv", "views or modifies the GRUB environment block", "boot", "edit GRUB env", R_KERN | R_ADMIN, 2),
        ("grub2-editenv", "views or modifies the GRUB2 environment block", "boot", "edit GRUB2 env", R_KERN | R_ADMIN, 2),
        ("grub-mkimage", "builds a bootable GRUB core image", "boot", "build GRUB image", R_KERN | R_WR, 2),
        ("grub-mkrescue", "creates a bootable GRUB rescue ISO image", "boot", "build rescue ISO", R_WR, 1),
        ("grub-probe", "probes device information for GRUB", "boot", "probe GRUB device", R_RO, 0),
        ("grub-script-check", "validates GRUB configuration script syntax", "boot", "check GRUB config", R_RO, 0),
        ("grub-mkpasswd-pbkdf2", "generates PBKDF2 password hashes for GRUB protection", "boot", "hash GRUB password", R_CRYPTO, 0),
        ("grubby", "queries and updates bootloader configuration entries (Fedora/RHEL)", "boot", "configure boot entries", R_KERN | R_ADMIN, 2),
        ("mkinitramfs", "generates a Debian/Ubuntu initramfs archive", "boot", "build initramfs", R_KERN | R_ADMIN, 2),
        ("lsinitramfs", "lists contents of an initramfs archive", "boot", "inspect initramfs", R_RO, 0),
        ("unmkinitramfs", "extracts contents of an initramfs image", "boot", "extract initramfs", R_WR, 1),
        ("dracut", "generates a Linux initramfs image (Fedora/RHEL/SUSE)", "boot", "build initramfs", R_KERN | R_ADMIN, 2),
        ("lsinitrd", "displays contents of a dracut initramfs image", "boot", "inspect initramfs", R_RO, 0),
        ("mkinitcpio", "generates Arch Linux initial ramdisk boot images", "boot", "build initramfs", R_KERN | R_ADMIN, 2),
        ("lsinitcpio", "inspects Arch Linux mkinitcpio initramfs images", "boot", "inspect initramfs", R_RO, 0),
        ("kernel-install", "adds or removes kernel and initramfs boot images", "boot", "install kernel", R_KERN | R_ADMIN, 2),
        ("kernelstub", "manages systemd-boot EFI kernel stubs (Pop!_OS)", "boot", "manage kernelstub", R_KERN | R_ADMIN, 2),
        ("efivar", "inspects or modifies raw UEFI firmware NVRAM variables", "boot", "manage EFI variables", R_KERN | R_PRIV, 2),
        ("efibootdump", "decodes binary UEFI boot load options", "boot", "inspect EFI boot", R_RO, 0),
        ("efisecdb", "manages UEFI Secure Boot signature list databases", "boot", "manage EFI db", R_KERN | R_CRYPTO, 2),
        ("sbsign", "signs EFI binaries for UEFI Secure Boot", "boot", "sign EFI binary", R_CRYPTO | R_WR, 2),
        ("sbverify", "verifies UEFI Secure Boot Authenticode signatures", "boot", "verify EFI signature", R_RO | R_CRYPTO, 0),
        ("sbattach", "attaches or detaches Secure Boot signatures on EFI binaries", "boot", "attach EFI signature", R_CRYPTO | R_WR, 2),
        ("pesign", "signs or inspects PE/COFF UEFI binaries with NSS", "boot", "sign EFI binary", R_CRYPTO | R_WR, 2),
        ("ukify", "builds signed Unified Kernel Images (UKI)", "boot", "build UKI", R_KERN | R_WR, 2),
        ("fwupdtool", "runs standalone low-level fwupd firmware operations", "boot", "manage firmware", R_KERN | R_PRIV, 2),
        ("flashrom", "reads, writes, or verifies raw SPI BIOS/UEFI flash chips", "boot", "flash firmware", R_KERN | R_PRIV | R_DEST, 4),
        ("dmidecode", "decodes SMBIOS/DMI hardware and BIOS inventory tables", "system", "inspect BIOS/DMI", R_RO | R_PRIV, 0),
        ("biosdecode", "parses BIOS memory structures", "system", "inspect BIOS", R_RO | R_PRIV, 0),
        ("acpidump", "dumps system ACPI firmware tables", "system", "dump ACPI", R_RO | R_PRIV, 0),
        ("iasl", "compiles or disassembles ACPI ASL/AML tables", "system", "compile ACPI", R_WR, 1),
        ("tpm2_pcrread", "reads TPM 2.0 Platform Configuration Register (PCR) hashes", "boot", "read TPM PCRs", R_RO | R_CRYPTO, 0),
        ("tpm2_pcrextend", "extends a digest into a TPM 2.0 PCR register", "boot", "extend TPM PCR", R_KERN | R_CRYPTO, 2),
        ("tpm2_getcap", "queries TPM 2.0 hardware capabilities and algorithms", "boot", "query TPM", R_RO | R_CRYPTO, 0),
        ("tpm2_createprimary", "creates a primary key hierarchy in TPM 2.0", "boot", "create TPM key", R_CRYPTO, 2),
        ("tpm2_create", "creates a sealed object or child key under a TPM 2.0 parent", "boot", "create TPM object", R_CRYPTO, 2),
        ("tpm2_load", "loads a TPM 2.0 key object into TPM memory", "boot", "load TPM object", R_CRYPTO, 2),
        ("tpm2_unseal", "unseals a secret protected by TPM 2.0 policy", "boot", "unseal TPM secret", R_CRYPTO | R_CRED, 3),
        ("tpm2_quote", "generates a signed TPM 2.0 PCR attestation quote", "boot", "attest TPM", R_RO | R_CRYPTO, 0),
        ("tpm2_checkquote", "verifies a signed TPM 2.0 attestation quote", "boot", "verify TPM quote", R_RO | R_CRYPTO, 0),
        ("tpm2_nvread", "reads data stored in TPM 2.0 non-volatile memory", "boot", "read TPM NV", R_CRYPTO | R_CRED, 2),
        ("tpm2_nvwrite", "writes data into TPM 2.0 non-volatile memory", "boot", "write TPM NV", R_CRYPTO | R_PRIV, 3),
        ("tpm2_nvdefine", "allocates a TPM 2.0 non-volatile memory index", "boot", "define TPM NV", R_CRYPTO | R_PRIV, 2),
        ("tpm2_nvundefine", "deletes a TPM 2.0 non-volatile memory index", "boot", "delete TPM NV", R_CRYPTO | R_DEST, 3),
        ("tpm2_nvreadpublic", "reads public metadata of TPM 2.0 NV indices", "boot", "inspect TPM NV", R_RO | R_CRYPTO, 0),
        ("tpm2_clear", "clears TPM 2.0 ownership and invalidates sealed keys", "boot", "clear TPM", R_DEST | R_PRIV | R_CRYPTO, 4),
        ("tpm2_evictcontrol", "persists or evicts a TPM 2.0 handle", "boot", "manage TPM handle", R_CRYPTO | R_PRIV, 2),
        ("tpm2_flushcontext", "flushes transient objects from TPM 2.0 memory", "boot", "flush TPM context", R_CRYPTO, 1),
        ("tpm2_getrandom", "generates hardware random bytes from TPM 2.0", "boot", "read TPM RNG", R_RO | R_CRYPTO, 0),
        ("tpm2_sign", "signs a digest with a TPM 2.0 key", "boot", "sign with TPM", R_CRYPTO, 1),
        ("tpm2_verifysignature", "verifies a signature using TPM 2.0", "boot", "verify TPM sig", R_RO | R_CRYPTO, 0),
        ("tpm2_readpublic", "reads the public area of a TPM 2.0 object", "boot", "inspect TPM key", R_RO | R_CRYPTO, 0),
        ("clevis", "manages automated Tang/TPM2 disk encryption binding", "boot", "manage Clevis", R_CRYPTO | R_ADMIN, 2),
        ("clevis-luks-bind", "binds a LUKS volume to TPM2 or Tang unlocking", "boot", "bind LUKS Clevis", R_CRYPTO | R_PRIV, 2),
        ("clevis-luks-unlock", "unlocks a LUKS volume via Clevis policy", "boot", "unlock LUKS", R_CRYPTO | R_PRIV, 2),
    ])


def _register_systemd_and_init(b: CatalogBuilder) -> None:
    """Register systemd ecosystem, SysV/OpenRC/runit/s6, cron/at, and power controls."""
    b.add("systemctl", "controls systemd services, units, and boot targets", "system", "manage service", R_ADMIN | R_PERSIST, 2, DSL_NONE, [
        ("status", "shows service status and recent logs (read-only)", F_SUB, 0, 0, ""),
        ("is-active", "checks whether a unit is running (read-only)", F_SUB, 0, 0, ""),
        ("is-enabled", "checks whether a unit starts on boot (read-only)", F_SUB, 0, 0, ""),
        ("list-units", "lists loaded systemd units (read-only)", F_SUB, 0, 0, ""),
        ("list-timers", "lists active systemd timers (read-only)", F_SUB, 0, 0, ""),
        ("list-unit-files", "lists installed unit files and states (read-only)", F_SUB, 0, 0, ""),
        ("cat", "displays systemd unit file contents (read-only)", F_SUB, 0, 0, ""),
        ("show", "prints systemd unit properties (read-only)", F_SUB, 0, 0, ""),
        ("start", "starts a service immediately", F_SUB, 2, 0, ""),
        ("stop", "stops a running service", F_SUB, 2, 0, ""),
        ("restart", "restarts a service", F_SUB, 2, 0, ""),
        ("reload", "reloads a service configuration without stopping it", F_SUB, 1, 0, ""),
        ("enable", "enables a unit to start automatically on boot", F_SUB, 2, 0, ""),
        ("disable", "prevents a unit from starting automatically on boot", F_SUB, 2, 0, ""),
        ("mask", "completely blocks a unit from being started", F_SUB | F_DEST, 2, 0, ""),
        ("unmask", "removes a unit mask", F_SUB, 2, 0, ""),
        ("edit", "creates or edits a persistent systemd unit drop-in override", F_SUB, 2, 0, ""),
        ("daemon-reload", "reloads modified unit files from disk", F_SUB, 1, 0, ""),
        ("--user", "operates on your personal user systemd instance instead of system-wide", 0, 0, 0, ""),
        ("--now", "also starts or stops the unit immediately", 0, 1, 0, ""),
        ("--no-pager", "prints output without opening a pager", 0, 0, 0, ""),
    ])
    b.add("systemd-run", "runs a command inside a transient systemd service, scope, or timer", "system", "run transient unit", R_EXEC | R_ADMIN | R_PERSIST, 2, DSL_NONE, [
        ("--user", "runs under your user systemd manager", 0, 0, 0, ""),
        ("--unit", "assigns a custom systemd unit name", F_VAL, 0, 1, "unit"),
        ("--on-calendar", "schedules recurring calendar timer execution", F_VAL, 2, 1, "schedule"),
        ("--on-active", "schedules delayed timer execution", F_VAL, 2, 1, "delay"),
        ("--on-boot", "schedules execution after system boot", F_VAL, 2, 1, "delay"),
        ("--scope", "runs command synchronously inside a transient scope", 0, 0, 0, ""),
        ("-p", "sets a systemd unit property", F_VAL, 1, 1, "property"),
    ])
    b.add("journalctl", "queries systemd system and service logs", "system", "view logs", R_RO, 0, DSL_NONE, [
        ("-u", "filters logs for a specific systemd unit", F_VAL, 0, 1, "unit"),
        ("-n", "limits output to the most recent N log lines", F_VAL, 0, 1, "lines"),
        ("-f", "follows new log entries in real time", 0, 0, 0, ""),
        ("-b", "shows logs from the current or specified boot", 0, 0, 0, ""),
        ("-p", "filters by syslog priority level", F_VAL, 0, 1, "priority"),
        ("--since", "shows entries newer than a timestamp", F_VAL, 0, 1, "time"),
        ("--no-pager", "prints logs directly without paging", 0, 0, 0, ""),
        ("--vacuum-time", "deletes archived journal logs older than a threshold", F_VAL | F_DEST, 2, 1, "age"),
        ("--vacuum-size", "deletes archived journal logs down to a size cap", F_VAL | F_DEST, 2, 1, "size"),
    ])
    b.add("loginctl", "inspects or controls systemd login sessions and user linger state", "system", "manage sessions", R_ADMIN, 1, DSL_NONE, [
        ("list-sessions", "lists active login sessions (read-only)", F_SUB, 0, 0, ""),
        ("list-users", "lists logged-in users (read-only)", F_SUB, 0, 0, ""),
        ("show-session", "displays session properties (read-only)", F_SUB, 0, 0, ""),
        ("enable-linger", "allows a user's systemd services to persist after logout", F_SUB, 1, 0, ""),
        ("disable-linger", "stops a user's services when logged out", F_SUB, 1, 0, ""),
        ("terminate-session", "forcibly terminates a user login session", F_SUB | F_DEST, 2, 0, ""),
        ("kill-user", "sends a signal to all processes of a user", F_SUB | F_DEST, 2, 0, ""),
    ])
    b.add("crontab", "views or edits recurring scheduled cron jobs", "system", "manage cron", R_PERSIST, 2, DSL_CRON, [
        ("-l", "lists current scheduled cron jobs (read-only)", 0, 0, 0, ""),
        ("-e", "opens your crontab in an editor", 0, 2, 0, ""),
        ("-r", "deletes your entire crontab schedule", F_DEST, 3, 0, ""),
        ("-u", "targets another user's crontab", F_VAL | F_PRIV, 3, 1, "user"),
    ])
    b.add("udevadm", "queries or controls the Linux udev device manager", "system", "manage udev", R_ADMIN, 1, DSL_NONE, [
        ("info", "queries udev database for device attributes (read-only)", F_SUB, 0, 0, ""),
        ("monitor", "listens for live kernel uevents (read-only)", F_SUB, 0, 0, ""),
        ("control", "modifies running systemd-udevd runtime state", F_SUB | F_PRIV, 2, 0, ""),
        ("trigger", "requests kernel device uevents", F_SUB | F_PRIV, 2, 0, ""),
        ("settle", "waits for pending udev events to complete", F_SUB, 0, 0, ""),
        ("--reload-rules", "reloads udev rules files from disk", 0, 1, 0, ""),
    ])
    b.add_simple([
        ("systemd-analyze", "analyzes systemd boot time, unit dependencies, and security scores", "system", "analyze systemd", R_RO, 0),
        ("systemd-nspawn", "runs a command or OS container inside a lightweight systemd namespace", "container", "run nspawn", R_EXEC | R_PRIV, 2),
        ("systemd-cryptenroll", "enrolls TPM2, FIDO2, or PKCS#11 unlock tokens into LUKS volumes", "disk", "enroll LUKS token", R_CRYPTO | R_PRIV, 2),
        ("systemd-creds", "encrypts, decrypts, and manages systemd service credentials", "security", "manage credentials", R_CRYPTO | R_CRED, 2),
        ("systemd-tmpfiles", "creates, deletes, and cleans volatile files per tmpfiles.d rules", "system", "manage tmpfiles", R_ADMIN | R_WR, 2),
        ("systemd-sysusers", "creates system users and groups from sysusers.d definitions", "system", "provision sysusers", R_ADMIN | R_PRIV, 2),
        ("systemd-resolved", "runs the systemd DNS stub resolver daemon", "network", "run DNS resolver", R_ADMIN, 2),
        ("resolvectl", "queries or configures systemd-resolved DNS settings", "network", "manage DNS", R_RO, 0),
        ("networkctl", "queries or reconfigures systemd-networkd links", "network", "manage links", R_RO, 0),
        ("timedatectl", "queries or configures system clock and timezone", "system", "manage time", R_RO, 0),
        ("hostnamectl", "queries or changes the system hostname", "system", "manage hostname", R_RO, 0),
        ("localectl", "queries or sets system locale and keyboard layout", "system", "manage locale", R_RO, 0),
        ("machinectl", "controls local containers and VMs registered with systemd-machined", "container", "manage machines", R_ADMIN, 2),
        ("portablectl", "attaches or detaches systemd portable service images", "container", "manage portable units", R_ADMIN, 2),
        ("homectl", "manages systemd-homed encrypted home directories", "system", "manage home dirs", R_ADMIN | R_PRIV, 2),
        ("userdbctl", "inspects users and groups via systemd userdb", "system", "inspect userdb", R_RO, 0),
        ("coredumpctl", "lists and extracts stored systemd core dumps", "system", "inspect coredumps", R_RO, 0),
        ("oomctl", "inspects systemd-oomd out-of-memory killer state", "system", "inspect oomd", R_RO, 0),
        ("systemd-cat", "connects command output directly to the systemd journal", "system", "log to journal", R_EXEC, 1),
        ("systemd-cgls", "recursively shows control group process hierarchy", "process", "show cgroups", R_RO, 0),
        ("systemd-cgtop", "monitors top control groups by CPU, memory, and I/O", "process", "monitor cgroups", R_RO, 0),
        ("systemd-delta", "finds overridden systemd configuration files", "system", "inspect overrides", R_RO, 0),
        ("systemd-detect-virt", "detects whether the OS is running in a VM or container", "system", "detect virtualization", R_RO, 0),
        ("systemd-dissect", "inspects or mounts OS disk images", "disk", "inspect disk image", R_ADMIN, 1),
        ("systemd-escape", "escapes strings for use in systemd unit names", "system", "escape unit name", R_RO, 0),
        ("systemd-inhibit", "runs a program while holding a sleep/shutdown inhibitor lock", "system", "inhibit sleep", R_EXEC, 1),
        ("systemd-mount", "establishes transient mount or automount units", "disk", "mount via systemd", R_ADMIN | R_PRIV, 2),
        ("systemd-umount", "unmounts transient systemd mount units", "disk", "unmount via systemd", R_ADMIN | R_PRIV, 2),
        ("systemd-path", "lists standard system and user filesystem paths", "system", "list paths", R_RO, 0),
        ("systemd-repart", "grows or adds GPT partitions according to repart.d", "disk", "repartition disk", R_ADMIN | R_PRIV, 2),
        ("systemd-socket-activate", "tests socket-activated daemons locally", "network", "socket activate", R_EXEC, 1),
        ("systemd-sysext", "activates or refreshes system extension images", "system", "manage sysext", R_ADMIN | R_PRIV, 2),
        ("systemd-measure", "pre-calculates TPM2 PCR measurements for UKIs", "boot", "measure UKI PCRs", R_RO | R_CRYPTO, 0),
        ("systemd-pcrlock", "manages TPM2 PCR prediction policies", "boot", "manage pcrlock", R_KERN | R_CRYPTO, 2),
        ("service", "starts, stops, or checks SysV/systemd services", "system", "manage service", R_ADMIN, 2),
        ("chkconfig", "updates or queries SysV runlevel service links", "system", "manage runlevels", R_ADMIN | R_PERSIST, 2),
        ("update-rc.d", "installs or removes Debian SysV init script links", "system", "manage init links", R_ADMIN | R_PERSIST, 2),
        ("invoke-rc.d", "runs Debian SysV init scripts respecting policy-rc.d", "system", "run init script", R_ADMIN, 2),
        ("rc-service", "starts, stops, or checks OpenRC services", "system", "manage OpenRC service", R_ADMIN, 2),
        ("rc-update", "adds or removes OpenRC services from runlevels", "system", "manage OpenRC boot", R_ADMIN | R_PERSIST, 2),
        ("rc-status", "shows status of OpenRC services and runlevels", "system", "check OpenRC", R_RO, 0),
        ("sv", "controls runit supervised services", "system", "manage runit", R_ADMIN, 2),
        ("runsv", "starts and monitors a runit service directory", "system", "supervise service", R_ADMIN, 2),
        ("runsvdir", "monitors a directory of runit service processes", "system", "supervise services", R_ADMIN, 2),
        ("chpst", "runs a program with modified process state (runit)", "shell", "run with state", R_EXEC, 1),
        ("s6-svc", "sends control commands to an s6-supervise service", "system", "manage s6 service", R_ADMIN, 2),
        ("s6-svstat", "reports status of an s6 supervised service", "system", "check s6 service", R_RO, 0),
        ("s6-rc", "starts or stops s6-rc service bundles", "system", "manage s6-rc", R_ADMIN, 2),
        ("dinitctl", "controls services managed by dinit", "system", "manage dinit", R_ADMIN, 2),
        ("supervisorctl", "controls processes managed by supervisord", "system", "manage supervisor", R_ADMIN, 1),
        ("supervisord", "runs the Supervisor process control daemon", "system", "run supervisord", R_ADMIN, 2),
        ("monit", "monitors and restarts system services automatically", "system", "manage monit", R_ADMIN, 1),
        ("pm2", "manages Node.js and background application processes", "process", "manage pm2", R_EXEC | R_PERSIST, 1),
        ("anacron", "runs missed periodic commands on non-24/7 systems", "system", "run anacron", R_PERSIST | R_ADMIN, 2),
        ("at", "schedules a one-time command to run later", "system", "schedule job", R_PERSIST | R_EXEC, 2),
        ("atq", "lists pending jobs scheduled via at", "system", "list at jobs", R_RO, 0),
        ("atrm", "deletes pending jobs scheduled via at", "system", "remove at jobs", R_WR, 1),
        ("batch", "schedules a command when system load permits", "system", "schedule job", R_PERSIST | R_EXEC, 2),
        ("reboot", "restarts the computer", "system", "reboot", R_ADMIN | R_PRIV, 2),
        ("shutdown", "powers off or reboots the computer", "system", "shut down", R_ADMIN | R_PRIV, 2),
        ("poweroff", "powers off the computer immediately", "system", "power off", R_ADMIN | R_PRIV, 2),
        ("halt", "halts the operating system", "system", "halt system", R_ADMIN | R_PRIV, 2),
        ("telinit", "changes the SysV/systemd runlevel", "system", "change runlevel", R_ADMIN | R_PRIV, 2),
        ("runlevel", "prints previous and current system runlevel", "system", "show runlevel", R_RO, 0),
        ("rtcwake", "suspends the system until a hardware RTC alarm time", "system", "schedule wakeup", R_ADMIN | R_PRIV, 2),
        ("hwclock", "queries or sets the hardware real-time clock", "system", "manage RTC", R_ADMIN, 1),
        ("chronyc", "queries or configures the Chrony NTP time daemon", "system", "manage NTP", R_RO, 0),
        ("ntpq", "queries NTP daemon synchronization peers", "system", "inspect NTP", R_RO, 0),
        ("ntpdate", "sets system time from an NTP server", "system", "sync clock", R_ADMIN | R_PRIV, 2),
    ])


def _register_hardware_and_devices(b: CatalogBuilder) -> None:
    """Register CPU/PCI/USB/sensors/IPMI/GPIO/GPU/serial/printing hardware utilities."""
    b.add_simple([
        ("lscpu", "displays CPU architecture and core information", "system", "inspect CPU", R_RO, 0),
        ("lshw", "displays detailed hardware configuration inventory", "system", "inspect hardware", R_RO, 0),
        ("lspci", "lists connected PCI hardware devices", "system", "list PCI devices", R_RO, 0),
        ("setpci", "reads or writes raw PCI device configuration registers", "kernel", "configure PCI", R_KERN | R_PRIV, 3),
        ("lsusb", "lists connected USB devices", "system", "list USB devices", R_RO, 0),
        ("usb-devices", "prints detailed USB device tree descriptors", "system", "inspect USB", R_RO, 0),
        ("usbreset", "sends a USB port reset to a connected device", "system", "reset USB device", R_ADMIN | R_PRIV, 2),
        ("lsipc", "shows information on System V IPC facilities", "system", "inspect IPC", R_RO, 0),
        ("lslocks", "lists currently active local system file locks", "system", "list file locks", R_RO, 0),
        ("lslogins", "displays information about known system user accounts", "system", "list accounts", R_RO, 0),
        ("lsmem", "lists available physical memory ranges and online state", "system", "inspect memory", R_RO, 0),
        ("lsns", "lists active Linux kernel namespaces", "system", "list namespaces", R_RO, 0),
        ("lsfd", "lists open file descriptors across processes", "process", "list file descriptors", R_RO, 0),
        ("lsirq", "displays Linux kernel interrupt statistics", "system", "inspect interrupts", R_RO, 0),
        ("chcpu", "enables, disables, or configures CPU cores", "kernel", "configure CPUs", R_ADMIN | R_PRIV, 2),
        ("chmem", "sets physical memory blocks online or offline", "kernel", "configure memory", R_ADMIN | R_PRIV, 2),
        ("inxi", "displays comprehensive system and hardware information", "system", "inspect hardware", R_RO, 0),
        ("hwinfo", "probes hardware devices on the system", "system", "probe hardware", R_RO, 0),
        ("neofetch", "displays OS and hardware summary in the terminal", "system", "show system info", R_RO, 0),
        ("fastfetch", "displays OS and hardware summary quickly", "system", "show system info", R_RO, 0),
        ("sensors", "reads hardware temperature, voltage, and fan sensors", "system", "read sensors", R_RO, 0),
        ("sensors-detect", "probes system buses to detect hardware monitoring chips", "system", "probe sensors", R_ADMIN | R_PRIV, 2),
        ("upower", "queries battery and power supply status", "system", "check battery", R_RO, 0),
        ("acpi", "displays battery, thermal, and AC adapter status", "system", "check ACPI", R_RO, 0),
        ("ipmitool", "queries or manages server BMC/IPMI hardware controllers", "system", "manage IPMI", R_ADMIN | R_PRIV, 2),
        ("ras-mc-ctl", "displays hardware ECC memory and RAS error counts", "system", "check ECC errors", R_RO, 0),
        ("i2cdetect", "scans I2C buses for attached hardware devices", "system", "scan I2C bus", R_ADMIN, 1),
        ("i2cdump", "dumps registers of an I2C hardware device", "system", "read I2C", R_ADMIN, 1),
        ("i2cget", "reads a single register from an I2C device", "system", "read I2C", R_ADMIN, 1),
        ("i2cset", "writes a value to an I2C hardware register", "system", "write I2C", R_ADMIN | R_PRIV, 2),
        ("gpiodetect", "lists available Linux GPIO controller chips", "system", "list GPIO chips", R_RO, 0),
        ("gpioinfo", "displays status and configuration of GPIO lines", "system", "inspect GPIO", R_RO, 0),
        ("gpioget", "reads logic levels of GPIO lines", "system", "read GPIO", R_RO, 0),
        ("gpioset", "sets logic levels of GPIO output pins", "system", "write GPIO", R_WR, 1),
        ("minicom", "opens a serial port terminal communication program", "system", "connect serial", R_RO, 1),
        ("picocom", "opens a minimal serial terminal emulator", "system", "connect serial", R_RO, 1),
        ("bluetoothctl", "controls Bluetooth adapters and paired devices", "system", "manage Bluetooth", R_ADMIN, 1),
        ("rfkill", "queries, blocks, or unblocks wireless radio devices", "system", "toggle radios", R_ADMIN, 1),
        ("eject", "ejects removable media drives", "disk", "eject media", R_ADMIN, 1),
        ("nvidia-smi", "displays NVIDIA GPU utilization, memory, and driver status", "system", "inspect GPU", R_RO, 0),
        ("rocm-smi", "displays AMD ROCm GPU status and power metrics", "system", "inspect GPU", R_RO, 0),
        ("amd-smi", "queries and manages AMD GPU telemetry", "system", "inspect GPU", R_RO, 0),
        ("radeontop", "monitors AMD GPU usage in real time", "system", "monitor GPU", R_RO, 0),
        ("intel_gpu_top", "monitors Intel GPU engine activity", "system", "monitor GPU", R_RO | R_PRIV, 0),
        ("glxinfo", "displays OpenGL and GLX graphics driver details", "system", "inspect OpenGL", R_RO, 0),
        ("vulkaninfo", "displays Vulkan graphics device capabilities", "system", "inspect Vulkan", R_RO, 0),
        ("vainfo", "displays VA-API hardware video acceleration support", "system", "inspect VA-API", R_RO, 0),
        ("clinfo", "displays OpenCL compute platforms and devices", "system", "inspect OpenCL", R_RO, 0),
        ("v4l2-ctl", "queries or configures Video4Linux camera devices", "system", "configure webcam", R_RO, 0),
        ("evtest", "monitors raw Linux input device events", "system", "monitor input", R_CRED | R_PRIV, 2),
        ("libinput", "inspects or debugs libinput input devices", "system", "inspect input", R_RO, 0),
        ("ddcutil", "queries or changes monitor brightness/settings over DDC/CI", "system", "configure monitor", R_WR, 1),
        ("brightnessctl", "reads or adjusts laptop display and keyboard backlights", "system", "set brightness", R_WR, 0),
        ("lp", "submits files to the CUPS print spooler", "system", "print file", R_WR, 0),
        ("lpr", "submits print jobs to a printer queue", "system", "print file", R_WR, 0),
        ("lpq", "shows status of the printer queue", "system", "check printer queue", R_RO, 0),
        ("lprm", "cancels queued print jobs", "system", "cancel print job", R_WR, 0),
        ("lpstat", "displays CUPS printer and job status", "system", "check printers", R_RO, 0),
        ("lpadmin", "configures CUPS printers and classes", "system", "configure CUPS", R_ADMIN | R_PRIV, 2),
        ("loadkeys", "loads Linux virtual console keyboard translation tables", "system", "set console keymap", R_ADMIN | R_PRIV, 1),
        ("setfont", "loads a Linux virtual console font", "system", "set console font", R_RO, 0),
        ("chvt", "switches the active Linux virtual terminal", "system", "switch VT", R_ADMIN, 1),
    ])


def _enrich_system_kernel_flags(b: CatalogBuilder) -> None:
    """Attach genuine flags/subcommands across systemd, kernel, boot, and hardware utilities."""
    b.add_flags("dmesg", [
        ("-T", "displays human-readable wall-clock timestamps", 0, 0, 0, ""),
        ("-H", "enables human-readable paged kernel log output", 0, 0, 0, ""),
        ("-w", "waits and follows new kernel messages in real time", 0, 0, 0, ""),
        ("-l", "filters kernel messages by log level", F_VAL, 0, 1, "level"),
        ("-c", "reads and clears the kernel ring buffer (evidence removal)", F_DEST | F_PRIV, 3, 0, ""),
        ("-C", "clears the kernel ring buffer silently (evidence removal)", F_DEST | F_PRIV | F_WEAK, 3, 0, ""),
        ("--clear", "clears the kernel ring buffer silently", F_DEST | F_PRIV | F_WEAK, 3, 0, ""),
    ])
    b.add_flags("timedatectl", [
        ("status", "shows current system clock and NTP state (read-only)", F_SUB, 0, 0, ""),
        ("list-timezones", "lists available IANA timezones (read-only)", F_SUB, 0, 0, ""),
        ("timesync-status", "shows NTP synchronization status (read-only)", F_SUB, 0, 0, ""),
        ("set-time", "changes the system date and clock", F_SUB | F_PRIV, 2, 0, ""),
        ("set-timezone", "changes the system timezone", F_SUB | F_PRIV, 1, 0, ""),
        ("set-ntp", "enables or disables automatic NTP time synchronization", F_SUB | F_PRIV, 2, 0, ""),
    ])
    b.add_flags("hostnamectl", [
        ("status", "displays system hostname and OS details (read-only)", F_SUB, 0, 0, ""),
        ("hostname", "queries or sets the system hostname", F_SUB, 0, 0, ""),
        ("set-hostname", "changes the persistent system hostname", F_SUB | F_PRIV, 2, 0, ""),
    ])
    b.add_flags("localectl", [
        ("status", "displays current locale and keymap (read-only)", F_SUB, 0, 0, ""),
        ("set-locale", "modifies system-wide locale settings", F_SUB | F_PRIV, 1, 0, ""),
        ("set-keymap", "changes console and X11 keyboard layout", F_SUB | F_PRIV, 1, 0, ""),
    ])
    b.add_flags("resolvectl", [
        ("status", "shows active DNS servers and domains (read-only)", F_SUB, 0, 0, ""),
        ("query", "resolves a hostname or IP via systemd-resolved (read-only)", F_SUB, 0, 0, ""),
        ("statistics", "shows DNS cache statistics (read-only)", F_SUB, 0, 0, ""),
        ("flush-caches", "flushes local DNS resolver caches", F_SUB, 1, 0, ""),
        ("dns", "configures per-link DNS server addresses", F_SUB | F_PRIV, 2, 0, ""),
    ])
    b.add_flags("networkctl", [
        ("list", "lists network links managed by systemd-networkd (read-only)", F_SUB, 0, 0, ""),
        ("status", "shows detailed status of network interfaces (read-only)", F_SUB, 0, 0, ""),
        ("reconfigure", "reconfigures specified network links", F_SUB | F_PRIV, 2, 0, ""),
        ("reload", "reloads networkd configuration files", F_SUB | F_PRIV, 1, 0, ""),
    ])
    b.add_flags("coredumpctl", [
        ("list", "lists recorded application core dumps (read-only)", F_SUB, 0, 0, ""),
        ("info", "shows metadata and backtrace of a core dump (read-only)", F_SUB, 0, 0, ""),
        ("dump", "extracts raw core dump binary", F_SUB, 1, 0, ""),
        ("gdb", "opens a recorded core dump in GDB debugger", F_SUB | F_EXEC, 1, 0, ""),
    ])
    b.add_flags("machinectl", [
        ("list", "lists running local containers/VMs (read-only)", F_SUB, 0, 0, ""),
        ("status", "shows status of a container/VM machine (read-only)", F_SUB, 0, 0, ""),
        ("shell", "opens a shell inside a local machine", F_SUB | F_EXEC, 2, 0, ""),
        ("start", "starts a registered container or VM", F_SUB, 2, 0, ""),
        ("stop", "stops a running container or VM", F_SUB, 2, 0, ""),
        ("terminate", "force-terminates a container or VM immediately", F_SUB | F_DEST, 2, 0, ""),
    ])
    b.add_flags("systemd-analyze", [
        ("time", "reports kernel and userspace boot time (read-only)", F_SUB, 0, 0, ""),
        ("blame", "ranks units by boot initialization duration (read-only)", F_SUB, 0, 0, ""),
        ("critical-chain", "shows critical boot dependency chain (read-only)", F_SUB, 0, 0, ""),
        ("security", "audits systemd unit sandboxing exposure scores (read-only)", F_SUB, 0, 0, ""),
        ("verify", "checks systemd unit files for syntax errors (read-only)", F_SUB, 0, 0, ""),
    ])
    b.add_flags("systemd-nspawn", [
        ("-D", "specifies root directory for the OS container", F_VAL, 1, 1, "root_dir"),
        ("-b", "boots full init/systemd inside the container", 0, 2, 0, ""),
        ("--bind", "bind-mounts a host directory read-write into the container", F_VAL | F_PRIV, 2, 1, "bind_spec"),
        ("--bind-ro", "bind-mounts a host directory read-only into the container", F_VAL, 1, 1, "bind_spec"),
        ("--private-network", "isolates container into a private network namespace", 0, 0, 0, ""),
    ])
    b.add_flags("systemd-cryptenroll", [
        ("--tpm2-device", "enrolls TPM 2.0 automatic unlocking on a LUKS volume", F_VAL | F_PRIV, 2, 1, "device"),
        ("--fido2-device", "enrolls a FIDO2 hardware key on a LUKS volume", F_VAL | F_PRIV, 2, 1, "device"),
        ("--recovery-key", "generates and enrolls a LUKS recovery key", F_PRIV, 2, 0, ""),
        ("--wipe-slot", "erases specified LUKS keyslots", F_VAL | F_DEST | F_PRIV, 3, 1, "slots"),
    ])
    b.add_flags(("service", "rc-service"), [
        ("start", "starts the service immediately", F_SUB, 2, 0, ""),
        ("stop", "stops the running service", F_SUB, 2, 0, ""),
        ("restart", "restarts the service", F_SUB, 2, 0, ""),
        ("reload", "reloads service configuration", F_SUB, 1, 0, ""),
        ("status", "checks service running status (read-only)", F_SUB, 0, 0, ""),
    ])
    b.add_flags("rc-update", [
        ("add", "enables an OpenRC service at boot", F_SUB, 2, 0, ""),
        ("del", "removes an OpenRC service from boot", F_SUB | F_DEST, 2, 0, ""),
        ("show", "lists OpenRC runlevel services (read-only)", F_SUB, 0, 0, ""),
    ])
    b.add_flags("sv", [
        ("up", "starts a runit supervised service", F_SUB, 2, 0, ""),
        ("down", "stops a runit supervised service", F_SUB, 2, 0, ""),
        ("restart", "restarts a runit service", F_SUB, 2, 0, ""),
        ("status", "shows runit service status (read-only)", F_SUB, 0, 0, ""),
    ])
    b.add_flags("shutdown", [
        ("-h", "halts and powers off the machine", F_PRIV, 2, 0, ""),
        ("-r", "reboots the machine", F_PRIV, 2, 0, ""),
        ("-P", "powers off the machine", F_PRIV, 2, 0, ""),
        ("-c", "cancels a pending scheduled shutdown", 0, 1, 0, ""),
    ])
    b.add_flags("dracut", [
        ("-f", "overwrites existing initramfs image", F_FORCE, 2, 0, ""),
        ("--force", "overwrites existing initramfs image", F_FORCE, 2, 0, ""),
        ("--regenerate-all", "rebuilds initramfs images for all installed kernels", F_PRIV, 2, 0, ""),
        ("--kver", "targets a specific kernel version", F_VAL, 0, 1, "kernel_ver"),
    ])
    b.add_flags("mkinitcpio", [
        ("-P", "regenerates initramfs images for all presets", F_PRIV, 2, 0, ""),
        ("-p", "regenerates initramfs for a named preset", F_VAL | F_PRIV, 2, 1, "preset"),
        ("-g", "writes generated initramfs image to path", F_VAL | F_PWRITE, 2, 1, "output_file"),
    ])
    b.add_flags(("grub-mkconfig", "grub2-mkconfig"), [
        ("-o", "writes generated GRUB configuration to target file", F_VAL | F_PWRITE, 2, 1, "output_file"),
    ])
    b.add_flags(("lspci", "lsusb"), [
        ("-v", "displays verbose hardware device descriptors", 0, 0, 0, ""),
        ("-vv", "displays very verbose hardware capabilities", 0, 0, 0, ""),
        ("-k", "shows kernel drivers handling each device", 0, 0, 0, ""),
        ("-t", "displays device topology as a tree", 0, 0, 0, ""),
        ("-nn", "shows numeric vendor and device IDs alongside names", 0, 0, 0, ""),
    ])
    b.add_flags("perf", [
        ("stat", "counts hardware CPU performance counters for a command", F_SUB, 1, 0, ""),
        ("record", "records sampling profile data to perf.data", F_SUB | F_PWRITE, 1, 0, ""),
        ("report", "displays recorded performance profile (read-only)", F_SUB, 0, 0, ""),
        ("top", "displays live real-time kernel/user CPU hotspots (read-only)", F_SUB, 0, 0, ""),
        ("trace", "traces system calls with low kernel overhead", F_SUB, 1, 0, ""),
    ])
    b.add_flags("chronyc", [
        ("tracking", "displays NTP clock offset and drift (read-only)", F_SUB, 0, 0, ""),
        ("sources", "lists configured NTP time servers (read-only)", F_SUB, 0, 0, ""),
        ("makestep", "immediately steps the system clock to correct skew", F_SUB | F_PRIV, 2, 0, ""),
    ])
    b.add_flags("ipmitool", [
        ("sensor", "reads server BMC hardware sensors (read-only)", F_SUB, 0, 0, ""),
        ("sel", "views or clears BMC System Event Log", F_SUB, 1, 0, ""),
        ("power", "queries or controls server chassis power state", F_SUB | F_PRIV, 2, 0, ""),
        ("user", "lists or modifies BMC/IPMI administrator accounts", F_SUB | F_PRIV, 3, 0, ""),
    ])
    b.add_flags("dmidecode", [
        ("-t", "filters SMBIOS tables by type (bios, system, memory)", F_VAL, 0, 1, "type"),
        ("-s", "prints a single SMBIOS keyword string", F_VAL, 0, 1, "keyword"),
    ])


def register(builder: CatalogBuilder) -> None:
    """Register all kernel, eBPF, boot/EFI/TPM2, systemd, init, and hardware commands."""
    _register_kernel_and_boot(builder)
    _register_systemd_and_init(builder)
    _register_hardware_and_devices(builder)
    _enrich_system_kernel_flags(builder)

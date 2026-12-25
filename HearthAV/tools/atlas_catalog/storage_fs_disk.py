# SPDX-License-Identifier: GPL-2.0-only
"""Linux storage, partitioning, formatting, LVM, RAID, LUKS, filesystems, and backup tools."""

from __future__ import annotations

from atlas_catalog.constants import (
    CatalogBuilder,
    DSL_NONE,
    DSL_TRANSFER,
    F_CREATE,
    F_DEST,
    F_DRY,
    F_FORCE,
    F_PREAD,
    F_PRIV,
    F_PWRITE,
    F_REC,
    F_SUB,
    F_VAL,
    R_ADMIN,
    R_ARCH,
    R_CRED,
    R_CRYPTO,
    R_DEST,
    R_NFETCH,
    R_NSEND,
    R_PRIV,
    R_RO,
    R_WR,
)


def _register_partition_format_wipe(b: CatalogBuilder) -> None:
    """Register partitioning, formatting, raw-block, and secure wiping utilities."""
    b.add("dd", "copies and converts raw byte blocks between files or block devices", "disk", "copy raw blocks", R_WR | R_DEST, 2, DSL_TRANSFER, [
        ("status=progress", "shows live transfer progress", 0, 0, 0, ""),
        ("conv=fsync", "flushes data physically to disk before finishing", 0, 0, 0, ""),
        ("conv=swab", "swaps every pair of input bytes", 0, 0, 0, ""),
        ("oflag=direct", "uses direct I/O bypassing page cache", 0, 0, 0, ""),
    ])
    b.add("shred", "repeatedly overwrites files to make recovery impossible", "filesystem", "securely wipe", R_DEST | R_WR, 3, DSL_NONE, [
        ("-u", "deletes the file after overwriting it", F_DEST, 3, 0, ""),
        ("-z", "adds a final overwrite with zeros to hide shredding", 0, 0, 0, ""),
        ("-f", "forces write permission changes if needed", F_FORCE, 2, 0, ""),
        ("-n", "sets number of overwrite passes", F_VAL, 0, 1, "passes"),
    ])
    b.add("wipefs", "wipes filesystem and partition-table signatures from a disk", "disk", "wipe disk signatures", R_DEST | R_PRIV, 4, DSL_NONE, [
        ("-a", "erases all recognized filesystem and partition signatures", F_DEST | F_FORCE, 4, 0, ""),
        ("--all", "erases all recognized filesystem and partition signatures", F_DEST | F_FORCE, 4, 0, ""),
        ("-f", "forces erasure even on mounted filesystems", F_FORCE | F_DEST, 4, 0, ""),
        ("-n", "dry-run without actually writing to disk", F_DRY, 0, 0, ""),
    ])
    b.add("blkdiscard", "discards all data sectors on an SSD/NVMe block device", "disk", "discard disk sectors", R_DEST | R_PRIV, 4, DSL_NONE, [
        ("-f", "forces sector discard disabling safety checks", F_FORCE | F_DEST, 4, 0, ""),
        ("-s", "requests hardware secure erase of discarded blocks", F_DEST, 4, 0, ""),
        ("-z", "zeroes blocks instead of issuing TRIM discard", F_DEST, 4, 0, ""),
    ])
    b.add("parted", "creates, resizes, or deletes disk partition tables", "disk", "partition disk", R_DEST | R_PRIV, 2, DSL_NONE, [
        ("-l", "lists partition layout on all block devices (read-only)", 0, 0, 0, ""),
        ("--list", "lists partition layout on all block devices (read-only)", 0, 0, 0, ""),
        ("-s", "runs non-interactively in script mode without prompts", F_FORCE, 1, 0, ""),
        ("--script", "runs non-interactively in script mode", F_FORCE, 1, 0, ""),
        ("print", "displays the current partition table (read-only)", F_SUB, 0, 0, ""),
        ("mklabel", "writes a brand new partition table erasing existing layout", F_SUB | F_DEST, 3, 0, ""),
        ("mktable", "writes a brand new partition table erasing existing layout", F_SUB | F_DEST, 3, 0, ""),
        ("mkpart", "creates a new disk partition", F_SUB | F_CREATE, 2, 0, ""),
        ("rm", "deletes a partition from the disk table", F_SUB | F_DEST, 3, 0, ""),
        ("resizepart", "resizes an existing partition boundary", F_SUB, 2, 0, ""),
    ])
    b.add("fdisk", "views or edits MBR/GPT disk partition tables", "disk", "partition disk", R_DEST | R_PRIV, 2, DSL_NONE, [
        ("-l", "lists partition tables for block devices (read-only)", 0, 0, 0, ""),
        ("--list", "lists partition tables for block devices (read-only)", 0, 0, 0, ""),
        ("-w", "controls wiping of existing filesystem signatures", F_VAL | F_DEST, 2, 1, "mode"),
    ])
    b.add("sfdisk", "scripts or dumps Linux disk partition tables", "disk", "partition disk", R_DEST | R_PRIV, 2, DSL_NONE, [
        ("-l", "lists partitions of a device (read-only)", 0, 0, 0, ""),
        ("-d", "dumps partition table in scriptable text format (read-only)", 0, 0, 0, ""),
        ("--delete", "deletes partitions from a block device", F_DEST, 3, 0, ""),
        ("--force", "forces partition table writes ignoring warnings", F_FORCE | F_DEST, 3, 0, ""),
    ])
    b.add("sgdisk", "edits GPT partition tables non-interactively", "disk", "partition GPT disk", R_DEST | R_PRIV, 2, DSL_NONE, [
        ("-p", "prints the GPT partition table (read-only)", 0, 0, 0, ""),
        ("-Z", "zaps (destroys) both GPT and MBR partition structures", F_DEST | F_FORCE, 4, 0, ""),
        ("--zap-all", "destroys both GPT and MBR partition structures", F_DEST | F_FORCE, 4, 0, ""),
        ("-o", "clears all partitions and creates a fresh empty GPT", F_DEST, 3, 0, ""),
        ("-n", "creates a new GPT partition", F_VAL | F_CREATE, 2, 1, "partspec"),
        ("-d", "deletes a GPT partition number", F_VAL | F_DEST, 3, 1, "partnum"),
    ])
    mkfs_flags = [
        ("-F", "forces filesystem creation even if device appears in use", F_FORCE | F_DEST, 4, 0, ""),
        ("-f", "forces overwriting an existing filesystem", F_FORCE | F_DEST, 4, 0, ""),
        ("-L", "sets the filesystem volume label", F_VAL, 0, 1, "label"),
        ("-t", "specifies the filesystem type to format", F_VAL, 0, 1, "fstype"),
    ]
    for fs_cmd, fs_desc in (
        ("mkfs", "formats a block device with a new filesystem (erases all data)"),
        ("mkfs.ext2", "formats a device as ext2 (erases all existing data)"),
        ("mkfs.ext3", "formats a device as ext3 (erases all existing data)"),
        ("mkfs.ext4", "formats a device as ext4 (erases all existing data)"),
        ("mkfs.xfs", "formats a device as XFS (erases all existing data)"),
        ("mkfs.btrfs", "formats a device as Btrfs (erases all existing data)"),
        ("mkfs.vfat", "formats a device as FAT/VFAT (erases all existing data)"),
        ("mkfs.fat", "formats a device as FAT (erases all existing data)"),
        ("mkfs.msdos", "formats a device as MS-DOS FAT (erases all existing data)"),
        ("mkfs.exfat", "formats a device as exFAT (erases all existing data)"),
        ("mkfs.ntfs", "formats a device as NTFS (erases all existing data)"),
        ("mkfs.f2fs", "formats a device as F2FS flash filesystem (erases all data)"),
        ("mkfs.jfs", "formats a device as JFS (erases all existing data)"),
        ("mkfs.minix", "formats a device as Minix filesystem (erases all data)"),
        ("mkfs.udf", "formats a device as UDF (erases all existing data)"),
        ("mke2fs", "formats a device with an ext2/ext3/ext4 filesystem"),
        ("mkdosfs", "formats a device as MS-DOS FAT filesystem"),
        ("mkntfs", "formats a device as an NTFS filesystem"),
        ("mkexfatfs", "formats a device as an exFAT filesystem"),
    ):
        b.add(fs_cmd, fs_desc, "disk", "format disk", R_DEST | R_PRIV, 4, DSL_NONE, mkfs_flags)
    b.add_simple([
        ("cfdisk", "opens interactive curses disk partition editor", "disk", "partition disk", R_DEST | R_PRIV, 2),
        ("gdisk", "opens interactive GPT disk partition editor", "disk", "partition GPT disk", R_DEST | R_PRIV, 2),
        ("cgdisk", "opens interactive curses GPT partition editor", "disk", "partition GPT disk", R_DEST | R_PRIV, 2),
        ("partprobe", "notifies the Linux kernel of partition table changes", "disk", "reload partitions", R_ADMIN | R_PRIV, 2),
        ("partx", "adds, removes, or lists kernel partition table entries", "disk", "manage partitions", R_ADMIN | R_PRIV, 2),
        ("kpartx", "creates device-mapper maps for partitions inside disk images", "disk", "map partitions", R_ADMIN | R_PRIV, 2),
        ("blockdev", "invokes low-level block device ioctl commands", "disk", "configure blockdev", R_ADMIN | R_PRIV, 2),
        ("mkswap", "initializes a Linux swap area on a device or file", "disk", "format swap", R_DEST | R_PRIV, 3),
        ("swaplabel", "prints or changes UUID/label of a swap area", "disk", "label swap", R_ADMIN, 1),
        ("swapon", "enables block devices or files for swap paging", "disk", "enable swap", R_ADMIN | R_PRIV, 2),
        ("swapoff", "disables swap devices or files", "disk", "disable swap", R_ADMIN | R_PRIV, 2),
        ("ddrescue", "recovers data from failing disks using GNU ddrescue", "disk", "rescue disk", R_WR | R_PRIV, 2),
        ("dcfldd", "copies raw blocks with on-the-fly forensic hashing", "disk", "copy raw blocks", R_WR | R_DEST, 2),
        ("dc3dd", "performs forensic disk imaging with hashing and verification", "disk", "image disk", R_WR | R_DEST, 2),
        ("srm", "securely overwrites and deletes files", "filesystem", "securely wipe", R_DEST | R_WR, 3),
        ("scrub", "overwrites files or block devices with DoD/NNSA wipe patterns", "disk", "securely wipe", R_DEST | R_PRIV, 4),
        ("nwipe", "securely erases entire physical storage drives", "disk", "wipe disk", R_DEST | R_PRIV, 4),
        ("badblocks", "scans a storage device for bad sectors (destructive with -w)", "disk", "test disk sectors", R_RO | R_PRIV, 2),
    ])


def _register_mounts_fs_lvm_raid_crypto(b: CatalogBuilder) -> None:
    """Register mounts, FUSE, fsck/xfs/btrfs/zfs, LVM, RAID, LUKS, and backup tools."""
    b.add("mount", "attaches a filesystem or bind mount to the directory tree", "disk", "mount filesystem", R_ADMIN | R_PRIV, 2, DSL_NONE, [
        ("--bind", "bind-mounts a directory onto another path in the tree", F_PRIV, 2, 0, ""),
        ("--rbind", "recursively bind-mounts a directory tree onto another path", F_PRIV | F_REC, 2, 0, ""),
        ("-o", "sets mount options (e.g. ro, rw, remount, bind, loop)", F_VAL, 1, 1, "options"),
        ("-t", "specifies the filesystem type", F_VAL, 0, 1, "fstype"),
        ("-r", "mounts the filesystem read-only", 0, 0, 0, ""),
        ("-a", "mounts all filesystems listed in /etc/fstab", F_PRIV, 2, 0, ""),
    ])
    b.add("umount", "detaches a mounted filesystem from the directory tree", "disk", "unmount filesystem", R_ADMIN | R_PRIV, 2, DSL_NONE, [
        ("-l", "performs a lazy unmount detaching immediately", F_FORCE, 2, 0, ""),
        ("-f", "forces unmount on unreachable filesystems", F_FORCE, 2, 0, ""),
        ("-R", "recursively unmounts child mounts", F_REC, 2, 0, ""),
    ])
    b.add("findmnt", "lists currently mounted filesystems and mount points", "disk", "list mounts", R_RO, 0, DSL_NONE, [
        ("--real", "lists only real hardware-backed filesystems (read-only)", 0, 0, 0, ""),
        ("-t", "filters mounts by filesystem type", F_VAL, 0, 1, "fstype"),
        ("-o", "selects output columns", F_VAL, 0, 1, "columns"),
        ("-J", "formats mount tree as JSON", 0, 0, 0, ""),
    ])
    b.add("losetup", "attaches, detaches, or queries Linux loop block devices", "disk", "manage loop devices", R_ADMIN | R_PRIV, 2, DSL_NONE, [
        ("-f", "finds the first unused loop device", 0, 1, 0, ""),
        ("-P", "scans partition table on the attached loop device", 0, 1, 0, ""),
        ("-fP", "attaches a disk image to the next free loop device and scans partitions", 0, 2, 0, ""),
        ("-l", "lists active loop devices (read-only)", 0, 0, 0, ""),
        ("-a", "shows status of all loop devices (read-only)", 0, 0, 0, ""),
        ("-d", "detaches a specified loop device", F_VAL, 1, 1, "loop_dev"),
        ("-D", "detaches all unused loop devices", 0, 1, 0, ""),
    ])
    b.add("cryptsetup", "manages LUKS/dm-crypt disk encryption volumes", "disk", "manage disk encryption", R_CRYPTO | R_PRIV, 2, DSL_NONE, [
        ("status", "displays mapping status of an encrypted volume (read-only)", F_SUB, 0, 0, ""),
        ("isLuks", "checks whether a device holds a LUKS header (read-only)", F_SUB, 0, 0, ""),
        ("luksDump", "prints LUKS header metadata and keyslots (read-only)", F_SUB, 0, 0, ""),
        ("open", "unlocks and maps an encrypted volume", F_SUB | F_PRIV, 2, 0, ""),
        ("luksOpen", "unlocks and maps a LUKS volume", F_SUB | F_PRIV, 2, 0, ""),
        ("close", "closes and locks an active dm-crypt mapping", F_SUB | F_PRIV, 2, 0, ""),
        ("luksClose", "closes an active LUKS mapping", F_SUB | F_PRIV, 2, 0, ""),
        ("luksFormat", "formats a device as LUKS (destroys all existing data on partition)", F_SUB | F_DEST | F_PRIV, 4, 0, ""),
        ("erase", "erases all LUKS keyslots rendering volume permanently unreadable", F_SUB | F_DEST | F_PRIV, 4, 0, ""),
        ("luksErase", "erases all LUKS keyslots rendering volume permanently unreadable", F_SUB | F_DEST | F_PRIV, 4, 0, ""),
        ("luksKillSlot", "destroys a specific LUKS encryption keyslot", F_SUB | F_DEST | F_PRIV, 3, 0, ""),
        ("luksAddKey", "adds a new passphrase or keyfile to a LUKS volume", F_SUB | F_PRIV, 2, 0, ""),
        ("reencrypt", "re-encrypts a LUKS block device in place", F_SUB | F_DEST | F_PRIV, 3, 0, ""),
        ("--batch-mode", "disables interactive confirmation prompts", F_FORCE, 1, 0, ""),
        ("-q", "suppresses confirmation prompts", F_FORCE, 1, 0, ""),
    ])
    b.add("mdadm", "creates, monitors, or modifies Linux software RAID arrays", "disk", "manage RAID", R_ADMIN | R_PRIV, 2, DSL_NONE, [
        ("--detail", "displays detailed status of a RAID array (read-only)", 0, 0, 0, ""),
        ("-D", "displays detailed status of a RAID array (read-only)", 0, 0, 0, ""),
        ("--examine", "inspects RAID superblock on a component device (read-only)", 0, 0, 0, ""),
        ("-E", "inspects RAID superblock on a component device (read-only)", 0, 0, 0, ""),
        ("--query", "queries general RAID device info (read-only)", 0, 0, 0, ""),
        ("--stop", "stops and deactivates a running RAID array", F_DEST | F_PRIV, 3, 0, ""),
        ("-S", "stops and deactivates a running RAID array", F_DEST | F_PRIV, 3, 0, ""),
        ("--zero-superblock", "erases the RAID superblock metadata from a disk", F_DEST | F_PRIV, 4, 0, ""),
        ("--create", "creates a new RAID array across devices", F_CREATE | F_DEST | F_PRIV, 3, 0, ""),
        ("--fail", "marks a member device as faulty in the array", F_DEST | F_PRIV, 3, 0, ""),
        ("--remove", "removes a faulty or detached member device from the array", F_DEST | F_PRIV, 3, 0, ""),
        ("--assemble", "reassembles an existing RAID array", F_PRIV, 2, 0, ""),
    ])
    for lvm_dest, lvm_desc in (
        ("lvremove", "deletes LVM logical volumes and all stored data"),
        ("vgremove", "deletes LVM volume groups"),
        ("pvremove", "wipes LVM physical volume labels from block devices"),
    ):
        b.add(lvm_dest, lvm_desc, "disk", "delete LVM volume", R_DEST | R_PRIV, 3, DSL_NONE, [
            ("-f", "forces removal without confirmation prompts", F_FORCE | F_DEST, 3, 0, ""),
            ("--force", "forces removal without confirmation prompts", F_FORCE | F_DEST, 3, 0, ""),
            ("-y", "answers yes to all prompts automatically", F_FORCE, 2, 0, ""),
        ])
    b.add("btrfs", "manages Btrfs filesystems, subvolumes, and snapshots", "disk", "manage Btrfs", R_ADMIN, 2, DSL_NONE, [
        ("subvolume", "creates, lists, or deletes Btrfs subvolumes and snapshots", F_SUB, 1, 0, ""),
        ("filesystem", "inspects usage or defragments Btrfs filesystems", F_SUB, 0, 0, ""),
        ("scrub", "verifies data and metadata checksums on Btrfs", F_SUB, 1, 0, ""),
        ("balance", "rebalances Btrfs block groups across devices", F_SUB, 2, 0, ""),
        ("device", "adds, removes, or checks stats on Btrfs backing devices", F_SUB, 2, 0, ""),
        ("delete", "deletes a Btrfs subvolume or snapshot", F_SUB | F_DEST, 3, 0, ""),
    ])
    b.add("zfs", "manages ZFS datasets, snapshots, replication, and properties", "disk", "manage ZFS", R_ADMIN, 2, DSL_NONE, [
        ("list", "lists ZFS datasets and snapshots (read-only)", F_SUB, 0, 0, ""),
        ("get", "reads ZFS dataset properties (read-only)", F_SUB, 0, 0, ""),
        ("snapshot", "creates a point-in-time ZFS snapshot", F_SUB | F_CREATE, 1, 0, ""),
        ("create", "creates a new ZFS filesystem or volume", F_SUB | F_CREATE, 2, 0, ""),
        ("destroy", "permanently destroys a ZFS dataset or snapshot", F_SUB | F_DEST, 4, 0, ""),
        ("rollback", "rolls a ZFS dataset back to an earlier snapshot", F_SUB | F_DEST, 3, 0, ""),
        ("send", "streams a ZFS snapshot representation to stdout", F_SUB, 1, 0, ""),
        ("receive", "restores a ZFS snapshot stream into a dataset", F_SUB, 2, 0, ""),
    ])
    b.add("zpool", "manages ZFS storage pools and vdevs", "disk", "manage ZFS pool", R_ADMIN | R_PRIV, 2, DSL_NONE, [
        ("status", "displays ZFS pool health and device errors (read-only)", F_SUB, 0, 0, ""),
        ("list", "lists ZFS pools and capacity (read-only)", F_SUB, 0, 0, ""),
        ("iostat", "reports ZFS pool I/O statistics (read-only)", F_SUB, 0, 0, ""),
        ("scrub", "verifies checksums across all pool data", F_SUB, 1, 0, ""),
        ("create", "creates a new ZFS storage pool across disks", F_SUB | F_CREATE | F_DEST, 3, 0, ""),
        ("destroy", "destroys a ZFS storage pool and all contained datasets", F_SUB | F_DEST, 4, 0, ""),
        ("export", "unmounts and exports a ZFS pool", F_SUB, 2, 0, ""),
        ("import", "imports an available ZFS pool", F_SUB, 2, 0, ""),
    ])
    b.add("rclone", "syncs, copies, or mounts files across cloud object storage", "network", "sync cloud storage", R_NFETCH | R_NSEND | R_WR, 2, DSL_NONE, [
        ("ls", "lists objects in a remote cloud path (read-only)", F_SUB, 0, 0, ""),
        ("lsd", "lists directories in a remote path (read-only)", F_SUB, 0, 0, ""),
        ("copy", "copies files between local disk and cloud storage", F_SUB, 2, 0, ""),
        ("sync", "mirrors source to destination deleting extraneous files", F_SUB | F_DEST, 2, 0, ""),
        ("move", "moves files between local disk and cloud storage", F_SUB | F_DEST, 2, 0, ""),
        ("purge", "permanently deletes a remote path and all contents", F_SUB | F_DEST, 3, 0, ""),
        ("mount", "mounts cloud storage as a local FUSE filesystem", F_SUB, 1, 0, ""),
        ("--dry-run", "simulates transfer without modifying files", F_DRY, 0, 0, ""),
    ])
    b.add_simple([
        ("lsblk", "lists storage block devices and partitions", "disk", "list block devices", R_RO, 0),
        ("blkid", "prints block device UUIDs and filesystem types", "disk", "inspect block IDs", R_RO, 0),
        ("mountpoint", "checks whether a directory is an active mount point", "disk", "check mountpoint", R_RO, 0),
        ("udisksctl", "mounts, unmounts, or inspects removable disks via UDisks2", "disk", "manage disks", R_ADMIN, 1),
        ("pmount", "mounts removable devices as a regular user", "disk", "mount removable", R_WR, 1),
        ("pumount", "unmounts removable devices mounted with pmount", "disk", "unmount removable", R_WR, 1),
        ("fusermount", "unmounts user-space FUSE filesystems", "disk", "unmount FUSE", R_WR, 1),
        ("fusermount3", "unmounts FUSE3 filesystems", "disk", "unmount FUSE", R_WR, 1),
        ("sshfs", "mounts a remote directory locally over SFTP/SSH via FUSE", "network", "mount via SSHFS", R_NFETCH | R_NSEND, 1),
        ("s3fs", "mounts an S3 bucket as a local FUSE filesystem", "cloud", "mount S3", R_NFETCH | R_NSEND, 2),
        ("bindfs", "mounts a directory elsewhere with altered permissions via FUSE", "disk", "bind-mount FUSE", R_WR, 1),
        ("gocryptfs", "mounts or initializes an encrypted FUSE overlay directory", "crypto", "mount gocryptfs", R_CRYPTO | R_WR, 1),
        ("encfs", "mounts an encrypted virtual FUSE directory", "crypto", "mount EncFS", R_CRYPTO | R_WR, 1),
        ("cryfs", "mounts a cloud-friendly encrypted FUSE directory", "crypto", "mount CryFS", R_CRYPTO | R_WR, 1),
        ("fuse-overlayfs", "mounts an overlay filesystem in unprivileged user namespaces", "container", "mount overlayfs", R_WR, 1),
        ("mount.nfs", "mounts a remote NFS share", "network", "mount NFS", R_ADMIN | R_NFETCH, 2),
        ("mount.cifs", "mounts a remote SMB/CIFS network share", "network", "mount SMB", R_ADMIN | R_NFETCH, 2),
        ("fsck", "checks and repairs Linux filesystems", "disk", "check filesystem", R_ADMIN | R_PRIV, 2),
        ("fsck.ext2", "checks and repairs ext2 filesystems", "disk", "check ext2", R_ADMIN | R_PRIV, 2),
        ("fsck.ext3", "checks and repairs ext3 filesystems", "disk", "check ext3", R_ADMIN | R_PRIV, 2),
        ("fsck.ext4", "checks and repairs ext4 filesystems", "disk", "check ext4", R_ADMIN | R_PRIV, 2),
        ("fsck.xfs", "checks XFS filesystem status", "disk", "check XFS", R_RO, 0),
        ("fsck.vfat", "checks and repairs FAT/VFAT filesystems", "disk", "check FAT", R_ADMIN | R_PRIV, 2),
        ("fsck.exfat", "checks and repairs exFAT filesystems", "disk", "check exFAT", R_ADMIN | R_PRIV, 2),
        ("fsck.btrfs", "checks Btrfs filesystem status", "disk", "check Btrfs", R_RO, 0),
        ("fsck.f2fs", "checks and repairs F2FS filesystems", "disk", "check F2FS", R_ADMIN | R_PRIV, 2),
        ("e2fsck", "checks and repairs ext2/ext3/ext4 filesystems", "disk", "check ext4", R_ADMIN | R_PRIV, 2),
        ("tune2fs", "adjusts tunable ext2/ext3/ext4 filesystem parameters", "disk", "tune ext4", R_ADMIN | R_PRIV, 2),
        ("resize2fs", "grows or shrinks an ext2/ext3/ext4 filesystem", "disk", "resize ext4", R_ADMIN | R_PRIV, 2),
        ("debugfs", "opens interactive low-level ext2/ext3/ext4 filesystem debugger", "disk", "debug ext4", R_ADMIN | R_PRIV, 3),
        ("dumpe2fs", "prints ext2/ext3/ext4 superblock and block-group metadata", "disk", "inspect ext4", R_RO | R_PRIV, 0),
        ("e2label", "displays or changes the volume label on an ext2/3/4 partition", "disk", "label ext4", R_ADMIN, 1),
        ("e2image", "saves critical ext2/3/4 filesystem metadata to an image file", "disk", "image ext4 metadata", R_WR | R_PRIV, 1),
        ("e4defrag", "defragments files on an online ext4 filesystem", "disk", "defrag ext4", R_ADMIN, 1),
        ("fsfreeze", "suspends or resumes write access to a mounted filesystem", "disk", "freeze filesystem", R_ADMIN | R_PRIV, 2),
        ("fstrim", "discards unused SSD blocks on a mounted filesystem", "disk", "trim SSD", R_ADMIN | R_PRIV, 1),
        ("xfs_repair", "repairs a corrupt XFS filesystem", "disk", "repair XFS", R_ADMIN | R_PRIV, 2),
        ("xfs_admin", "changes parameters of an XFS filesystem", "disk", "administer XFS", R_ADMIN | R_PRIV, 2),
        ("xfs_growfs", "expands a mounted XFS filesystem", "disk", "grow XFS", R_ADMIN | R_PRIV, 2),
        ("xfs_info", "displays geometry information for an XFS filesystem", "disk", "inspect XFS", R_RO, 0),
        ("xfs_db", "debugs or inspects raw XFS filesystem structures", "disk", "debug XFS", R_ADMIN | R_PRIV, 3),
        ("xfs_dump", "backs up an XFS filesystem incrementally", "disk", "backup XFS", R_WR, 1),
        ("xfs_restore", "restores files from an xfs_dump archive", "disk", "restore XFS", R_WR, 2),
        ("xfs_quota", "manages disk quotas on XFS filesystems", "disk", "manage XFS quota", R_ADMIN, 1),
        ("xfs_scrub", "checks and verifies online XFS filesystem metadata", "disk", "scrub XFS", R_ADMIN, 1),
        ("btrfsck", "checks or repairs an unmounted Btrfs filesystem", "disk", "check Btrfs", R_ADMIN | R_PRIV, 2),
        ("btrfs-convert", "converts an ext2/3/4 filesystem in-place to Btrfs", "disk", "convert to Btrfs", R_DEST | R_PRIV, 3),
        ("btrfstune", "tunes parameters on an unmounted Btrfs filesystem", "disk", "tune Btrfs", R_ADMIN | R_PRIV, 2),
        ("zdb", "inspects low-level ZFS pool and dataset metadata", "disk", "inspect ZFS", R_RO | R_PRIV, 0),
        ("ntfsfix", "repairs common NTFS inconsistencies and schedules chkdsk", "disk", "fix NTFS", R_ADMIN | R_PRIV, 2),
        ("ntfsresize", "resizes an NTFS filesystem without data loss", "disk", "resize NTFS", R_ADMIN | R_PRIV, 2),
        ("ntfsclone", "clones or images an NTFS partition efficiently", "disk", "clone NTFS", R_WR | R_PRIV, 2),
        ("ntfs-3g", "mounts NTFS partitions with read-write FUSE support", "disk", "mount NTFS", R_ADMIN, 1),
        ("dosfsck", "checks and repairs FAT filesystems", "disk", "check FAT", R_ADMIN | R_PRIV, 2),
        ("fatlabel", "reads or sets FAT filesystem volume labels", "disk", "label FAT", R_ADMIN, 1),
        ("lvm", "invokes Linux Logical Volume Manager subcommands", "disk", "manage LVM", R_ADMIN | R_PRIV, 2),
        ("pvs", "displays concise information about LVM physical volumes", "disk", "list LVM PVs", R_RO | R_PRIV, 0),
        ("pvdisplay", "displays detailed attributes of LVM physical volumes", "disk", "inspect LVM PVs", R_RO | R_PRIV, 0),
        ("pvscan", "scans block devices for LVM physical volumes", "disk", "scan LVM PVs", R_RO | R_PRIV, 0),
        ("pvcreate", "initializes a disk or partition for use by LVM", "disk", "create LVM PV", R_DEST | R_PRIV, 3),
        ("pvresize", "resizes an LVM physical volume", "disk", "resize LVM PV", R_ADMIN | R_PRIV, 2),
        ("pvmove", "migrates LVM extents between physical volumes", "disk", "move LVM extents", R_ADMIN | R_PRIV, 2),
        ("vgs", "displays concise information about LVM volume groups", "disk", "list LVM VGs", R_RO | R_PRIV, 0),
        ("vgdisplay", "displays detailed attributes of LVM volume groups", "disk", "inspect LVM VGs", R_RO | R_PRIV, 0),
        ("vgscan", "scans all disks for LVM volume groups", "disk", "scan LVM VGs", R_RO | R_PRIV, 0),
        ("vgcreate", "creates a new LVM volume group", "disk", "create LVM VG", R_ADMIN | R_PRIV, 2),
        ("vgextend", "adds physical volumes to an LVM volume group", "disk", "extend LVM VG", R_ADMIN | R_PRIV, 2),
        ("vgreduce", "removes unused physical volumes from an LVM volume group", "disk", "reduce LVM VG", R_ADMIN | R_PRIV, 2),
        ("vgchange", "activates or deactivates LVM volume groups", "disk", "change LVM VG", R_ADMIN | R_PRIV, 2),
        ("lvs", "displays concise information about LVM logical volumes", "disk", "list LVM LVs", R_RO | R_PRIV, 0),
        ("lvdisplay", "displays detailed attributes of LVM logical volumes", "disk", "inspect LVM LVs", R_RO | R_PRIV, 0),
        ("lvscan", "scans all disks for LVM logical volumes", "disk", "scan LVM LVs", R_RO | R_PRIV, 0),
        ("lvcreate", "creates a new LVM logical volume or snapshot", "disk", "create LVM LV", R_ADMIN | R_PRIV, 2),
        ("lvextend", "increases the size of an LVM logical volume", "disk", "extend LVM LV", R_ADMIN | R_PRIV, 2),
        ("lvreduce", "shrinks an LVM logical volume (risk of data truncation)", "disk", "shrink LVM LV", R_DEST | R_PRIV, 3),
        ("lvresize", "resizes an LVM logical volume", "disk", "resize LVM LV", R_ADMIN | R_PRIV, 2),
        ("lvchange", "changes attributes or activation state of an LVM logical volume", "disk", "change LVM LV", R_ADMIN | R_PRIV, 2),
        ("lvconvert", "converts LVM logical volume layout (mirror, RAID, thin)", "disk", "convert LVM LV", R_ADMIN | R_PRIV, 2),
        ("dmsetup", "manages low-level Linux device-mapper targets and tables", "disk", "manage device-mapper", R_ADMIN | R_PRIV, 2),
        ("multipath", "configures and inspects multipathed SAN storage paths", "disk", "manage multipath", R_ADMIN | R_PRIV, 2),
        ("iscsiadm", "discovers and manages open-iSCSI storage sessions", "disk", "manage iSCSI", R_ADMIN | R_PRIV, 2),
        ("targetcli", "configures Linux LIO iSCSI/Fibre-Channel storage targets", "disk", "manage storage target", R_ADMIN | R_PRIV, 2),
        ("nvme", "inspects, formats, or updates NVMe SSD drives (nvme-cli)", "disk", "manage NVMe", R_ADMIN | R_PRIV, 2),
        ("veritysetup", "configures dm-verity block-level cryptographic integrity", "disk", "manage dm-verity", R_CRYPTO | R_PRIV, 2),
        ("integritysetup", "configures dm-integrity authenticated block storage", "disk", "manage dm-integrity", R_CRYPTO | R_PRIV, 2),
        ("fscrypt", "manages Linux native kernel ext4/f2fs directory encryption", "crypto", "manage fscrypt", R_CRYPTO | R_WR, 2),
        ("ecryptfs-mount-private", "mounts an eCryptfs encrypted private home directory", "crypto", "mount eCryptfs", R_CRYPTO, 1),
        ("ecryptfs-umount-private", "unmounts an eCryptfs encrypted private directory", "crypto", "unmount eCryptfs", R_CRYPTO, 1),
        ("hdparm", "queries or sets SATA/IDE hard drive hardware parameters", "disk", "configure drive", R_ADMIN | R_PRIV, 2),
        ("sdparm", "queries or sets SCSI/SAS disk mode page parameters", "disk", "configure SCSI drive", R_ADMIN | R_PRIV, 2),
        ("smartctl", "queries S.M.A.R.T. health and self-test status of disks", "disk", "check disk health", R_RO | R_PRIV, 0),
        ("lsscsi", "lists SCSI and SATA storage devices and hosts", "disk", "list SCSI devices", R_RO, 0),
        ("fio", "runs flexible disk and storage I/O benchmarks", "disk", "benchmark disk", R_WR, 1),
        ("ioping", "measures real-time disk I/O latency", "disk", "measure disk latency", R_RO, 0),
        ("blktrace", "traces Linux block layer I/O kernel events", "disk", "trace block I/O", R_RO | R_PRIV, 1),
        ("exportfs", "maintains the kernel table of exported NFS filesystems", "network", "manage NFS exports", R_ADMIN | R_PRIV, 2),
        ("showmount", "queries mount information from an NFS server", "network", "inspect NFS", R_RO, 0),
        ("nfsstat", "displays NFS client and server RPC statistics", "network", "check NFS stats", R_RO, 0),
        ("rpcinfo", "reports registered RPC network services", "network", "inspect RPC", R_RO, 0),
        ("smbclient", "connects to and transfers files over SMB/CIFS shares", "network", "access SMB share", R_NFETCH | R_NSEND, 1),
        ("smbstatus", "reports active Samba SMB connections and locks", "network", "inspect Samba", R_RO, 0),
        ("smbpasswd", "changes a user's Samba SMB password", "security", "change SMB password", R_PRIV | R_CRED, 3),
        ("testparm", "validates Samba smb.conf configuration syntax", "system", "check Samba config", R_RO, 0),
        ("borg", "creates and restores deduplicated encrypted BorgBackup archives", "archive", "run BorgBackup", R_ARCH | R_CRYPTO | R_WR, 1),
        ("borgmatic", "automates BorgBackup schedules and retention policies", "archive", "run borgmatic", R_ARCH | R_WR, 1),
        ("restic", "creates and verifies deduplicated encrypted Restic backups", "archive", "run Restic", R_ARCH | R_CRYPTO | R_WR, 1),
        ("kopia", "manages encrypted deduplicated Kopia backup snapshots", "archive", "run Kopia", R_ARCH | R_CRYPTO | R_WR, 1),
        ("duplicity", "creates encrypted incremental remote backups", "archive", "run Duplicity", R_ARCH | R_CRYPTO | R_NSEND, 1),
        ("rdiff-backup", "creates reverse-delta local or remote backups", "archive", "run rdiff-backup", R_ARCH | R_WR, 1),
        ("rsnapshot", "creates hard-linked rsync filesystem snapshots", "archive", "run rsnapshot", R_ARCH | R_WR, 1),
        ("timeshift", "creates and restores Linux system snapshots (rsync/Btrfs)", "disk", "manage Timeshift", R_ADMIN | R_PRIV, 2),
        ("snapper", "creates and manages Btrfs/LVM system snapshots", "disk", "manage Snapper", R_ADMIN | R_PRIV, 2),
        ("btrbk", "automates Btrfs snapshots and incremental backups", "disk", "run btrbk", R_ADMIN | R_WR, 1),
        ("partclone", "clones and restores used blocks of a filesystem partition", "disk", "clone partition", R_WR | R_PRIV, 2),
    ])


def _enrich_storage_flags(b: CatalogBuilder) -> None:
    """Attach genuine flags/subcommands across block inspection, LVM, NVMe, SMART, and backup tools."""
    b.add_flags("lsblk", [
        ("-o", "selects block device output columns", F_VAL, 0, 1, "columns"),
        ("-f", "displays filesystem types, labels, and UUIDs", 0, 0, 0, ""),
        ("-a", "displays all devices including empty loop devices", 0, 0, 0, ""),
        ("-J", "formats output as JSON", 0, 0, 0, ""),
        ("-p", "prints full /dev device paths", 0, 0, 0, ""),
        ("-d", "hides partition slaves and shows whole disks only", 0, 0, 0, ""),
    ])
    b.add_flags("blkid", [
        ("-o", "sets output formatting style", F_VAL, 0, 1, "format"),
        ("-s", "shows only a specific tag (UUID, TYPE, LABEL)", F_VAL, 0, 1, "tag"),
        ("-t", "finds devices matching a NAME=value token", F_VAL, 0, 1, "token"),
    ])
    b.add_flags(("fsck", "e2fsck"), [
        ("-n", "checks filesystem read-only without modifying anything", F_DRY, 0, 0, ""),
        ("-p", "automatically repairs safe filesystem inconsistencies", F_PRIV, 2, 0, ""),
        ("-y", "answers yes to all repair prompts automatically", F_FORCE | F_PRIV, 2, 0, ""),
        ("-f", "forces check even if filesystem looks clean", F_FORCE, 1, 0, ""),
    ])
    b.add_flags("tune2fs", [
        ("-l", "lists ext2/3/4 superblock metadata (read-only)", 0, 0, 0, ""),
        ("-L", "changes filesystem volume label", F_VAL | F_PRIV, 2, 1, "label"),
        ("-U", "changes filesystem UUID", F_VAL | F_PRIV, 2, 1, "uuid"),
        ("-m", "sets percentage of root-reserved blocks", F_VAL | F_PRIV, 2, 1, "pct"),
    ])
    b.add_flags("nvme", [
        ("list", "lists detected NVMe namespaces and drives (read-only)", F_SUB, 0, 0, ""),
        ("smart-log", "displays NVMe drive S.M.A.R.T. health log (read-only)", F_SUB, 0, 0, ""),
        ("id-ctrl", "prints NVMe controller capabilities (read-only)", F_SUB, 0, 0, ""),
        ("format", "low-level formats an NVMe namespace (destroys all data!)", F_SUB | F_DEST | F_PRIV, 4, 0, ""),
        ("sanitize", "cryptographically erases or overwrites an entire NVMe drive!", F_SUB | F_DEST | F_PRIV, 4, 0, ""),
    ])
    b.add_flags("smartctl", [
        ("-a", "prints all S.M.A.R.T. attributes and logs (read-only)", 0, 0, 0, ""),
        ("-H", "checks overall drive health assessment (read-only)", 0, 0, 0, ""),
        ("-i", "prints drive identity, serial, and firmware (read-only)", 0, 0, 0, ""),
        ("-t", "starts a drive self-test (short, long, offline)", F_VAL, 1, 1, "test_type"),
    ])
    b.add_flags("hdparm", [
        ("-I", "displays drive identification and security status (read-only)", 0, 0, 0, ""),
        ("-t", "benchmarks buffered disk read throughput (read-only)", 0, 0, 0, ""),
        ("--security-erase", "issues ATA hardware Secure Erase wiping the entire drive!", F_VAL | F_DEST | F_PRIV, 4, 1, "password"),
        ("--security-erase-enhanced", "issues enhanced ATA hardware drive wipe!", F_VAL | F_DEST | F_PRIV, 4, 1, "password"),
    ])
    b.add_flags("dmsetup", [
        ("ls", "lists active device-mapper devices (read-only)", F_SUB, 0, 0, ""),
        ("status", "displays device-mapper target status (read-only)", F_SUB, 0, 0, ""),
        ("table", "displays device-mapper mapping tables (read-only)", F_SUB, 0, 0, ""),
        ("remove", "removes an active device-mapper mapping", F_SUB | F_DEST | F_PRIV, 2, 0, ""),
        ("wipe_table", "replaces a device-mapper table with error targets", F_SUB | F_DEST | F_PRIV, 3, 0, ""),
    ])
    b.add_flags(("lvcreate", "lvextend", "lvresize"), [
        ("-L", "sets absolute or relative logical volume size", F_VAL, 2, 1, "size"),
        ("-l", "sets size in logical extents or percentage", F_VAL, 2, 1, "extents"),
        ("-n", "sets name of the new logical volume", F_VAL, 1, 1, "name"),
        ("-r", "automatically resizes the underlying filesystem", 0, 2, 0, ""),
        ("-s", "creates a snapshot logical volume", F_CREATE, 1, 0, ""),
    ])
    b.add_flags("borg", [
        ("init", "initializes a new encrypted BorgBackup repository", F_SUB | F_CREATE, 1, 0, ""),
        ("create", "creates a new deduplicated backup archive", F_SUB | F_CREATE, 1, 0, ""),
        ("extract", "restores files from a BorgBackup archive", F_SUB, 2, 0, ""),
        ("list", "lists archives or files inside a repository (read-only)", F_SUB, 0, 0, ""),
        ("info", "displays archive deduplication statistics (read-only)", F_SUB, 0, 0, ""),
        ("check", "verifies repository and archive integrity (read-only)", F_SUB, 0, 0, ""),
        ("prune", "prunes old archives according to retention policy", F_SUB | F_DEST, 2, 0, ""),
        ("delete", "permanently deletes archives or an entire repository", F_SUB | F_DEST, 3, 0, ""),
    ])
    b.add_flags("restic", [
        ("init", "initializes a new encrypted Restic backup repository", F_SUB | F_CREATE, 1, 0, ""),
        ("backup", "creates a new encrypted backup snapshot", F_SUB | F_CREATE, 1, 0, ""),
        ("restore", "restores files from a Restic snapshot", F_SUB, 2, 0, ""),
        ("snapshots", "lists stored backup snapshots (read-only)", F_SUB, 0, 0, ""),
        ("check", "verifies repository integrity (read-only)", F_SUB, 0, 0, ""),
        ("forget", "removes snapshots according to retention policy", F_SUB | F_DEST, 2, 0, ""),
        ("prune", "reclaims space from forgotten snapshots", F_SUB | F_DEST, 2, 0, ""),
    ])
    b.add_flags("timeshift", [
        ("--list", "lists existing Timeshift system snapshots (read-only)", 0, 0, 0, ""),
        ("--create", "creates a new Timeshift system snapshot", F_CREATE | F_PRIV, 2, 0, ""),
        ("--restore", "restores the operating system from a snapshot", F_DEST | F_PRIV, 3, 0, ""),
        ("--delete", "deletes a specific Timeshift snapshot", F_DEST | F_PRIV, 2, 0, ""),
        ("--delete-all", "deletes all Timeshift system snapshots", F_DEST | F_PRIV, 3, 0, ""),
    ])
    b.add_flags("snapper", [
        ("list", "lists Btrfs/LVM snapshots (read-only)", F_SUB, 0, 0, ""),
        ("status", "shows changed files between snapshots (read-only)", F_SUB, 0, 0, ""),
        ("diff", "shows content diff between snapshots (read-only)", F_SUB, 0, 0, ""),
        ("create", "creates a new Snapper snapshot", F_SUB | F_CREATE, 1, 0, ""),
        ("delete", "deletes specified Snapper snapshots", F_SUB | F_DEST, 2, 0, ""),
        ("rollback", "rolls the root filesystem back to a prior snapshot", F_SUB | F_DEST | F_PRIV, 3, 0, ""),
    ])
    b.add_flags("smbclient", [
        ("-L", "lists available SMB shares on a remote host (read-only)", F_VAL, 0, 1, "host"),
        ("-U", "supplies SMB username/password credentials", F_VAL, 2, 1, "creds"),
        ("-N", "connects anonymously without a password prompt", 0, 0, 0, ""),
        ("-c", "runs scripted SMB transfer commands non-interactively", F_VAL, 2, 1, "smb_cmds"),
    ])
    b.add_flags("fstrim", [
        ("-a", "trims unused SSD blocks on all mounted filesystems", F_PRIV, 1, 0, ""),
        ("-v", "prints bytes trimmed per filesystem", 0, 0, 0, ""),
    ])


def register(builder: CatalogBuilder) -> None:
    """Register all storage, partitioning, formatting, LVM, RAID, LUKS, and backup commands."""
    _register_partition_format_wipe(builder)
    _register_mounts_fs_lvm_raid_crypto(builder)
    _enrich_storage_flags(builder)

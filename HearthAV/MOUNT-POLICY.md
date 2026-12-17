# Direct execution protection on a dedicated Downloads volume

**Optional administrator setup for the development sources.** A dedicated Linux mount with `noexec` blocks direct launches through that mount, including the first launch in a newly created private directory. The [kernel checks the opened executable](https://github.com/torvalds/linux/blob/master/fs/exec.c#L726-L747) before execution. There is no wait for directory registration, signatures, a desktop session or a verdict from HearthAV. Legitimate programs are blocked too, including approved and restored files. The policy persists when HearthAV is stopped or uninstalled.

Use this option only when the administrator can dedicate a trusted local volume to one account. HearthAV never mounts anything, edits system configuration or chooses a privileged destination from a desktop setting. The [optional fanotify service](SHIELD.md) supports in-home Downloads only and refuses this external path at startup. Keep it disabled in this configuration. Its additional system-change sensor and denial counts are unavailable here.

## What this protects

Linux applies [execution and device flags per mount](https://man7.org/linux/man-pages/man2/mount.2.html). Programs can still read downloaded content. This includes interpreter input, embedded macros and documents opened by vulnerable applications. Files stored elsewhere, copies outside the volume, paths through other mounts, memory-resident code and existing processes fall outside this protection. A link to a file outside the volume does not confer protection on the target. A different browser sandbox or mount namespace can see different flags or save to a different location. Neither the host administrator nor a compromised account is confined by this design.

The [profile check](mountpolicy.py) verifies a fixed path using the calling user's numeric UID. It pins directory components without following symlinks and checks their ownership, mount IDs and flags. It accepts only an ext4 or XFS filesystem root at the exact mountpoint. It rejects child mounts, another visible mount of the same device and bind mounts of subdirectories using [the caller's mount table](https://man7.org/linux/man-pages/man5/proc_pid_mountinfo.5.html). This cannot authenticate a disk, establish that it is physically local, detect aliases outside that namespace or guarantee that the configuration will remain unchanged. The administrator is responsible for the device and its mount lifecycle.

## Provisioning example

These steps illustrate a **new, empty, already provisioned ext4 volume** for the example account `alice`, with UID and primary GID both 1000. Substitute the verified account, numeric IDs and filesystem UUID throughout. Review in a disposable system first. Have a verified backup, console recovery access and a backup of the existing mount table configuration. Use a currently verified build containing this feature. The original 4.0.0 package lacks this profile.

1. As the desktop user, record your previous browser download location and back up `~/.config/user-dirs.dirs`. Close downloading applications and turn off any active automatic actions with `hearthav settings auto_quarantine=false pause_process=false`. Check existing quarantines with `hearthav vault`. No existing content is migrated by these steps.
2. As the administrator, verify `id alice`, the selected storage device and its UUID with `lsblk -f`. Ensure the volume is dedicated, unmounted, free of other data and accessible only to the administrator before mounting. Verify `/` and `/srv` are real root-owned directories without group or other write permissions. Use a trusted local host filesystem for these ancestors. Disable the optional shield if previously enabled with `systemctl disable --now hearthav-shield@alice.service`.
3. In a trusted administrator shell, create the following **new** directories. Stop on any error or pre-existing target. For an existing shared `/srv/hearthav` parent, first verify its ownership and permissions independently and omit the first command. Keep the underlying unmounted account directory empty and inaccessible to the user so it cannot silently accept downloads during an outage.

~~~sh
mkdir -m 0755 /srv/hearthav
mkdir -m 0700 /srv/hearthav/1000
~~~

4. Add one reviewed entry to [`/etc/fstab`](https://man7.org/linux/man-pages/man5/fstab.5.html), replacing the UUID placeholder with the actual unique filesystem UUID. Use a static local mount. Avoid automounts, bind mounts, user-mountable options and `nofail`. This example makes the mount a [required boot dependency](https://man7.org/linux/man-pages/man5/systemd.mount.5.html). A missing device or invalid entry can interrupt boot.

~~~text
UUID=<verified-filesystem-uuid> /srv/hearthav/1000 ext4 rw,noexec,nosuid,nodev 0 2
~~~

5. Check the configuration and mount only this target. Stop on any error. Verify the expected source, exact mountpoint, filesystem and all three restrictive flags in the final output before changing anything on the volume.

~~~sh
findmnt --verify --verbose
systemctl daemon-reload
mount /srv/hearthav/1000
findmnt --mountpoint /srv/hearthav/1000 -o TARGET,SOURCE,FSTYPE,OPTIONS
~~~

6. With the fresh volume mounted, verify that its root belongs to root and contains no unrelated data or inherited access grants. Give the user private access only to the two new siblings. Never change the owner of the mountpoint to the desktop user. Stop on any error.

~~~sh
chmod 0755 /srv/hearthav/1000
mkdir -m 0700 /srv/hearthav/1000/Downloads /srv/hearthav/1000/Quarantine
chown 1000:1000 /srv/hearthav/1000/Downloads /srv/hearthav/1000/Quarantine
~~~

7. As the desktop user, edit [`~/.config/user-dirs.dirs`](https://wiki.freedesktop.org/Software/xdg-user-dirs/) to contain exactly one Downloads entry as shown. Preserve other settings. Use a regular single-link file you own without group or other write access. Use the default XDG configuration location. No shell expansion or symlink redirects are supported.

~~~text
XDG_DOWNLOAD_DIR="/srv/hearthav/1000/Downloads"
~~~

8. As administrator, restart the enrolled monitor with `systemctl restart hearthav-monitor@alice.service`. Reopen the desktop session and applications. As the desktop user, check `xdg-user-dir DOWNLOAD` and `hearthav audit security`. Confirm the monitor is current and the [mount diagnostics](DOWNLOADS-MOUNT.md) show `downloads_policy.state` equal to `ready`, all three flags true and `mountpoint` false. The mounted directory is the **parent** of Downloads. Confirm a harmless document saved by each actual browser lands there and that its sandbox sees the intended restrictions. Recheck after reboot. Avoid testing with unknown programs.

## Quarantine and recovery

The execution restriction is independent of [automatic actions](PROTECTION.md#when-hearthav-can-act). Re-enable them only after checking the new location. Consent is bound to the selected path. An invalid profile cannot authorize a response elsewhere. If a previous opt-in was left on during relocation, investigate the mismatch and follow [settings recovery](PROTECTION.md#if-hearthav-cannot-verify-settings).

The private sibling `Quarantine` permits [atomic, no-overwrite moves on one mount](https://man7.org/linux/man-pages/man2/rename.2.html). HearthAV checks the source and both parent mount IDs, strips execute permissions and keeps the restore proof in the usual home journal. Manual and automated quarantine of these downloads require the verified profile. The monitor can run with a read-only view. The desktop responder needs writable access and adequate free space. Other eligible home files still use the home vault.

Use **Activity → Restore** or `hearthav restore ID` only for a verified false positive. The original folder must exist and the destination must be free. A restore can use the original verified volume after the XDG setting changes. `hearthav vault` and the desktop list can omit items on an unavailable volume. Preserve both the volume and the home journal. Never treat an empty list during an outage as proof that all items have been handled. A same-account program can interfere with stored data or the application.

## Rollback

1. Stop new downloads and disable automatic actions while the original mount and XDG configuration remain valid. Review both vaults. Preserve any items still requiring investigation with their original volume and journal. Do not restore suspect files simply to empty the vault.
2. Restore the previous XDG and browser settings, then restart the enrolled monitor and reopen affected applications. Recheck the current Downloads location. New files outside the protected volume lose this restriction.
3. Close processes using the volume. As the administrator, use `umount /srv/hearthav/1000`. If busy, resolve open references before continuing. Avoid forced or lazy unmounts. After successful unmount remove the single added fstab entry, check `findmnt --verify --verbose` and run `systemctl daemon-reload`. Retain the protected data. Reinstating this same trusted mount and its restrictions is required for later restores.
4. Review `hearthav audit security` and the new response scope before enabling any optional actions or in-home shield. The mount changes and their rollback are independent of HearthAV package removal.

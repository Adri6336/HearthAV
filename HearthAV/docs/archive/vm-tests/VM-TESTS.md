# HearthAV 2.0.1 disposable VM test record

Tested on 16 December 2026 UTC. Both guests ran under hardware-accelerated QEMU/KVM with separate writable disk overlays, a serial console, four virtual CPUs and 5 GiB RAM. No network adapter, shared host directory, host block device or host installer was used. Installation used a regular guest account, a password prompt and the actual sudo, dpkg and systemd binaries. A virtual X11 display with Dunst received desktop notifications.

## Inputs

| Component | Verified value |
| --- | --- |
| Base image | Ubuntu Server 22.04.5 amd64 cloud image, signed checksum verified against the Ubuntu cloud image keyring |
| Image SHA-256 | 2ec8d719db9d0bd2888ab187737716e605a2051c5bbb78c7c9417a3bce4c1ddc |
| Guest kernel | Ubuntu 6.8.0-149-generic HWE with Landlock ABI 4. The base image's 5.15 kernel was replaced before installation. |
| Services | systemd 249.11, ClamAV 1.5.5, daily database 28212, 3,628,210 signatures |
| Final Debian package | hearthav_2.0.1_amd64.deb |
| Package SHA-256 | 763692cb5c4a03cc213072085d878a880f47fc76d2708725b373f1dbfaecd240 |

## First disk, regression and migration

The 2.0.0 installer staged the package correctly, enabled the units and started the scanner. It subsequently exited 1 on the health check. The journal reported guard_check_failed, monitor_check_failed and updates_check_failed. Running the same property query under the dynamic guard UID reproduced a D-Bus disconnect. A locked, non-login service account completed the query under the same address-family and home restrictions.

The patched installer created hearthav-verify from a verified sysusers configuration and upgraded the failed installation successfully. The service account was locked. The monitor had zero effective and bounding capabilities, and NoNewPrivs was 1. Ordinary writes to scanner.py and the integrity manifest were denied. Clean text passed and the benign EICAR test was detected as plain text and inside a ZIP.

After reboot, the guard started at 3.664 seconds and the monitor at 3.849 seconds. The user manager started at 16.397 seconds. A harmless privileged edit to scanner.py at 03:49:30 UTC produced a content failure at 03:49:38. A restart attempt failed the package precheck. At 03:49:42 the desktop received a critical notification with urgency 2 and expiration 0. Restoring the verified file allowed systemd to restart the monitor automatically. The guard journal recorded recovery.

With the graphical session stopped, a change to the desktop launcher's mode from 0644 to 0600 produced a metadata alarm. After restoration, recovery and a second reboot, the desktop reported the earlier protection failure. The incident survived both recovery and a new boot.

Removal returned 0, disabled HearthAV, retained history and left FreshClam active. The original user-only installer from commit a0622b4 then created a v1 fixture. Migration stopped its user service, preserved both configuration backups, redirected the user shortcut, retained a safe decision and counted a repeated observation. The legacy quarantine entry remained isolated. Restore correctly refused the old item because it had no recorded destination binding in the activity log.

The first disk used a 2.0.1 candidate before the startup display fix. The status command had shown a healthy guard while unit checks were still pending. The final build reports pending checks and returns status 2 until checks finish.

## Second disk, final release

The second guest was created from the clean verified base. Before testing, no HearthAV package or guard account existed and the FreshClam unit was disabled. The release package was transferred on a read-only virtual CD. Its SHA-256 matched the value above. The installer validated the guest user's password, created the locked service account with a non-login shell, enabled all three system units, activated the user relay and exited 0. The installed manifest SHA-256 was c7b690d591123986aebc2c9a7abe7eba46bd57373662a197283eb3dcc6f8ad26. Package verification reported no discrepancies.

On reboot the boot ID changed. These timestamps came from the guest journal's monotonic clock.

| Event | Seconds after boot |
| --- | ---: |
| FreshClam started | 3.898 |
| Guard started | 3.913 |
| Monitor started | 4.091 |
| First valid activity checkpoint | 4.198 |
| Desktop account's user manager started | 10.418 |

The console reported pending startup checks with exit 2, then healthy with exit 0. The initial guard state had no incidents. The scanner reported zero watch and scan errors and passed all three ClamAV controls. The guest account could neither append to the scanner nor change the manifest timestamps.

At 03:55:33 UTC the guest administrator appended an inert comment to the installed scanner. At 03:55:44.365 the guard wrote a priority-2 integrity alarm. This time the scanner was still running when the alarm arrived. D-Bus recorded the critical notification at 03:55:47.777 with urgency 2 and no requested timeout. The running GTK window changed its banner independently.

![Guest desktop showing the critical guard banner and notification](../../images/VM-alert.png)

At 03:56:02 a requested service restart failed. The verifier named usr/lib/hearthav/scanner.py and reported a content mismatch. The verified original file was restored and package verification returned 0.

| Evidence | SHA-256 |
| --- | --- |
| Original scanner.py | 0fb994cb71ae9b67a53041c19f57eca8ede40be19ee6571b0fecdf238c2891fc |
| Changed scanner.py, also recorded in the journal | c9d5452213a70358c68cd62d0d0225c6468567866feace8a888388516c5518b3 |

Systemd restarted the scanner automatically at 03:56:32. The guard logged recovery at 03:56:44.523. At 03:56:49 the status command returned 0 and the security API reported a recent heartbeat, zero watch errors, a healthy guard, successful package verification and a valid activity chain. Both test guests were powered off after the trials.

## Limits of this trial

The guest used Ubuntu 22.04.5 with Xvfb and Dunst. The real Pop!_OS desktop, its extensions and any encrypted home setup were outside the test. FreshClam started at boot. Network downloads were deliberately unavailable and the guest used preloaded ClamAV databases. The guard reported three restricted startup paths on this image. Those coverage gaps were separate from the package checks, which could read all required files.

These tests exercised benign samples and controlled file changes. They provide no detection-rate estimate for unknown malware. A privileged attacker controlling the OS, guard, logs and desktop can interfere with reporting. The application signals changes and blocks a new scanner start on verification failure. It does not automatically repair altered code.

The [security review](../../guides/SECURITY.md) describes how to investigate incidents. The accompanying screenshot is from the test account on the final guest.

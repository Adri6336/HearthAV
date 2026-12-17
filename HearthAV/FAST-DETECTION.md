# How quickly can a live warning arrive?

After the monitor has attached its watches, a newly arrived file enters the normal scan queue and a separate early review queue. The early thread checks up to 512 KiB for static indicators while the signature engine may still be loading or scanning another file. Repeated changes to a queued path share one slot. The queue holds 2,048 distinct paths and reports skipped submissions in `early_review_drops` in the monitor status.

For files through 512 KiB, the thread hashes the bytes it just inspected. Through 8 MiB it obtains the full SHA-256. For larger files through 256 MiB with no retained review at that path, it can record one preliminary warning after checking the open file and path still agree. The warning has no digest and any decision applies only to that event. The normal worker still performs the regular checks and can record a separate finding with the full digest. If the path already has a review, early inspection computes the full digest so version-specific approvals still work. Files over 256 MiB retain the existing inspection limits.

When the activity log accepts a review or signature match, a private Linux [eventfd](https://man7.org/linux/man-pages/man2/eventfd.2.html) wakes the monitor. It combines review requests into at most one extra status update every 250 ms. If unavailable, the normal loop checks the pending flag. The guard heartbeat keeps its own schedule. After a 10-second login grace period the desktop relay watches for status replacements with [inotify](https://man7.org/linux/man-pages/man7/inotify.7.html), checks at most twice per second and falls back to a 10-second timer. A wakeup carries no evidence or authority. [Automatic response](PROTECTION.md) still requires opt-in, verified state, a matching signature and independent confirmation.

For an active or degraded [shield](SHIELD.md), the boot monitor also watches the service's runtime directory. A counter publication prompts a fresh [guard check](guard.py) of the fixed status path, ownership, permissions, schema and timestamp. Denials, protected system changes and transitions to degraded coverage can then reach the relay before the next heartbeat. Multiple changes can share a log entry. The monitor reads at most one batch of watch events per 250 ms and keeps the two-second health check, including when the shield is disabled or the watch fails. Only these periodic health checks count toward a stale-status alarm.

## Local experiment

Run `python3 -IB test_fast_detection.py` in this directory. One test holds a simulated signature scan open while an inert 8 MiB + 1 byte sparse file is renamed into a watched directory. It times the real inotify event path, initial rule review, SQLite commit, monitor status publication and relay wake. A simulated healthy guard and stub desktop sender verify that the relay reads the warning. Process observation is disabled for this test.

Across 12 separate runs on the development host, the initial warning committed **34.5–42.1 ms** after the rename began. The relay returned from its wait **500.1–502.7 ms** after the rename began.

A second test replaced a temporary shield status file and supplied simulated guard results for a denial and a coverage gap. Across 12 runs the denial committed **10.7–11.4 ms** after replacement began. The relay woke **500.6–502.6 ms** after replacement began. This excludes the kernel decision, native shield publication and guard validation cost.

Both measurements exclude login, desktop delivery, signature verification and containment. They provide no guarantee of preventing execution. Busy disks, other work in the monitor loop, database contention, queue limits and missed filesystem events can delay or prevent warnings.

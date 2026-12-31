# 0011. Pin the desktop mount before service isolation

- **Status** — Proposed
- **Date** — 2026-12-31
- **Scope** — Optional execution and interpreter input gates, managed guest tests
- **Trigger** — CIRS Tier 3, native code and a service privilege boundary

## Context

AM-38 recorded 12 of 12 capability-bearing units with no-new-privileges
and 10 with strict system protection. Its scalar measures the first count.
Its target requires both. The two remaining services rely on
[mount-specific fanotify marks](https://man7.org/linux/man-pages/man2/fanotify_mark.2.html).
The checked-in execution service at 6041cee6 signalled readiness in a
systemd 255 guest even though the benign Downloads control ran. Enabling
strict protection alone reproduced the same failure for interpreter opens.
A private mount copy can have the expected device, inode and pathname.

## Decision

Use `ProtectSystem=strict` on both units. Have the system manager supply
the original root directory as read-only standard input via
[`StandardInput=file:/`](https://man7.org/linux/man-pages/man5/systemd.exec.5.html).
The relevant setup order is visible in systemd
[249](https://github.com/systemd/systemd/blob/v249/src/core/execute.c#L3629)
and [257](https://github.com/systemd/systemd/blob/v257/src/core/exec-invoke.c#L4186).
Require the explicit `--manager-root` argument to reject mixed unit and
binary versions. Fail startup on an unusable or misdirected descriptor,
an unverified manager mount or missing read-only service isolation.

Resolve only fixed, admin-controlled components relative to that descriptor.
Close standard input during setup. Keep only the path-only ancestor needed
for the periodic check. Use the manager's mount table to reject unsupported
home layouts. Preserve the dedicated restricted-volume checks, the original
permission masks and the one-mount limit. Never mark the entire filesystem.
Keep both services optional. Do not widen capabilities or relax seccomp.

## Consequences

The manager, trusted units, setup code and initial mount topology remain
part of the trust boundary. A directory descriptor can resolve outside
the read-only namespace during setup. After the capability drop, the
existing syscall filters deny opens and restrict metadata checks. No
permission event should be serviced with setup privileges. The small
shared validator belongs to the privileged code budget.

An unreadable PID 1 mount table, incompatible manager or unsupported mount
must leave the gate unavailable. Bind aliases, independent application
namespaces and new submounts are outside the guarantee. Restart after
administrative mount changes. A stopped permission listener releases
pending requests. This is a loss of coverage, never a successful check.

Run the [managed guest checks](../../../DEVELOPMENT.md) from a clean
build. Verify service state separately from allow, deny, mount replacement,
restart and startup refusal. Retain the previous AM-38 misses and compare
the unmodified audit across committed sources.

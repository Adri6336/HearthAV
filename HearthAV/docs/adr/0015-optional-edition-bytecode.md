# 0015. Bound the optional bytecode inventory

- **Status** — Accepted
- **Date** — 2026-12-31
- **Scope** — LSM, AppArmor session and system Python site Debian builds
- **Trigger** — CIRS Tier 3 change to the flat installation inventory

## Context

The CPython 3.10 site edition at `6041cee6` already exceeded the 12 MiB
package limit by 119,132 bytes on amd64. At `71fc4e45` it exceeded the
limit by 120,500 bytes. Stronger XZ settings did not resolve the
overrun (`research/hearthproof_v1/reviews/packaging/PLAN.md` on branch `codex/research-baselines-parser`).
The ordinary and execution-only editions carry no Python import caches.

## Decision

Keep all required sources, native helpers, assets and worker preloads.
For the three version-pinned editions, retain the checked-hash caches of
the scanner and immune imports. Stop generating additional caches for the
shell modules. This separates optional startup work from the installed
source inventory. Keep the existing CPython dependency bounds and the
site extension's 3.10 restriction.

The [guard](../../src/audit_policy/guard.py) still requires the exact
file set. [Packaging](../../packaging/package.py) generates caches
only from the selected sources and authenticates each file separately.
Keep the current compression settings, file and package limits, and
archive validation. Reject unlisted caches, including valid files from
the previous build. Provide no automatic cleanup or broader allowlist.

## Consequences

The worker may spend more time compiling source at startup. It runs
isolated with writes disabled and preloads dependencies before phase 2.
Test this path with the existing startup timeout. Installation checks
must catch a stale cache before authorising a replacement build. Use
the corresponding package and inventory together. Preserve the old
package for recovery if verification fails.

Run the [optional inventory tests](../../tests/confinement/test_lsm_package.py)
and [source harness](../../packaging/check-source.py) with
`--system-gate` on a compatible CPython 3.10 build host. Exercise the
system site policy only in a disposable guest. These checks do not
extend its coverage to other interpreters or installations.

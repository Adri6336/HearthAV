# ADR-0028: Package Headroom Release & Templated Systemd Slice Identity Parity

- **Status:** Accepted
- **Date:** 2027-01-01
- **Scope / Triggers:** CIRS Tier 3 (`HearthAV/packaging/package.py` and `HearthAV/src/audit_policy/self_identity.py` at `28.02%` transitive blast radius; Regime-3 Py↔Rs cgroup identity parity)
- **Related ADRs:** [0002](0002-polyglot-three-regime-parity-and-tcb-freeze.md), [0026](0026-cross-cutting-seams-security-and-parity-audit.md), [0027](0027-hdrap-v1-systemwide-deep-repairing-audit.md)

## Context

Two post-HDRAP-v1 follow-ups remained after merging [ADR-0027](0027-hdrap-v1-systemwide-deep-repairing-audit.md) onto `main` (`93db35f1`):

1. **Debian package size headroom:** Following addition of `voices-daybreak.zip` (`1.15 MiB`) and `hs_atlas.bin` (`0.43 MiB`) after `25b56067`, the compressed `hearthav_4.1.0~rc2~dev6.4.5_amd64.deb` reached `12,168,348` bytes (`96.71%` of `MAX_PACKAGE_BYTES = 12 * 1024**2`, leaving only `414 KiB` headroom), and the tracked `.deb` in `HearthAV/prebuilt/` still held pre-HDRAP-v1 Python sources.
2. **Templated systemd slice parity (`self_identity.py` ↔ `hearthd/src/defenses.rs`):** On systemd hosts, templated system services without an explicit `Slice=` (`hearthav-monitor@.service` and `hearthav-verify@.service`, both invoking `guard.py` in `ExecStartPre`) run under `/system.slice/system-hearthav\x2d<stem>.slice/hearthav-<stem>@<instance>.service`. While `hearthd/src/defenses.rs:is_hearthav_cgroup` accepted both direct `/system.slice/<unit>` and matching `/system.slice/system-hearthav\x2d<stem>.slice/hearthav-<stem>@<instance>.service`, `self_identity.py:_SYSTEM_SLICE_UNIT_RE` accepted `/system.slice/([^/]+)` only and still listed nonexistent names `hearthav-managed.service` / `hearthav-managed-early.service` removed from `defenses.rs` in HDRAP-v1 S2.

## Decisions

1. **Raise `MAX_PACKAGE_BYTES` to `16 MiB` (`16 * 1024**2`, `16,777,216` B)** in [package.py](../../packaging/package.py) (and update the matching assertion in [test_security.py](../../tests/audit_policy/test_security.py)), keeping the independent per-installed-file cap `guard.MAX = 4 * 1024**2` strictly unchanged. Rebuild and commit the tracked `HearthAV/prebuilt/hearthav_4.1.0~rc2~dev6.4.5_amd64.deb` (`12,168,348` B, `~72.5%` budget utilization, **`4.40 MiB` headroom**).
2. **Align `self_identity.py` templated systemd slice matching with `hearthd/src/defenses.rs`:**
   - Extend `_SYSTEM_SLICE_UNIT_RE` to `^/system\.slice/(?:system-hearthav\\x2d([a-z]+)\.slice/)?([^/]+)$`.
   - Enforce `stem is None or unit.startswith(f"hearthav-{stem}@")` inside `_in_verified_hearthav_cgroup`, rejecting cross-stem slice mismatches, non-templated units placed inside templated slices, unescaped hyphens, arbitrary slices, and deeper subpaths.
   - Remove nonexistent `hearthav-managed.service` and `hearthav-managed-early.service` from `_HEARTHAV_SYSTEM_UNIT_RE` and `_HEARTHAV_SYSTEMD_UNIT_RE`.
   - Add `"guard.py"` to `_SYSTEM_UNIT_SCRIPTS["hearthav-monitor@"]` and `_SYSTEM_UNIT_SCRIPTS["hearthav-verify@"]` to match their `ExecStartPre=/usr/bin/python3 -I -B -S /usr/lib/hearthav/guard.py verify` directive.
   - Add `test_templated_system_slice_parity_with_hearthd` in [test_audit_policy_regressions.py](../../tests/audit_policy/test_audit_policy_regressions.py).

## Consequences

- Restores healthy `.deb` release headroom (`4.40 MiB` free under `16 MiB`) without altering per-file integrity limits or SHA-256-pinned sound packs.
- Achieves fail-closed Regime-3 parity between `self_identity.py` and `hearthd/src/defenses.rs` for templated systemd unit slices, while preventing `ExecStartPre` `guard.py` misattribution inside `hearthav-monitor@` and `hearthav-verify@`.
- Keeps `ADR-0027` immutable and remains comfortably within the privileged-kernel TCB LOC freeze (`147,463` LOC cap).

## Verification

- `/usr/bin/python3 -IB HearthAV/packaging/package.py`
- `python3 HearthAV/tools/gen_docs.py && python3 HearthAV/tools/gen_docs.py --check --no-cache`
- `python3 -B -m unittest HearthAV.tests.audit_policy.test_self_identity HearthAV.tests.audit_policy.test_audit_policy_regressions HearthAV.tests.audit_policy.test_security HearthAV.tests.unified_core.test_s2_audit_regressions HearthAV.tests.docs.test_arch_fitness HearthAV.tests.docs.test_doc_generation HearthAV.tests.docs.test_doc_graph HearthAV.tests.docs.test_doc_abi`
- `python3 HearthAV/tools/hearth_contracts.py --check --verify-c`
- `python3 HearthAV/tools/hearthscale.py audit && python3 HearthAV/tools/hearthscale.py rc-compile`
- `python3 HearthAV/tools/hearthaudit.py run --tier S0 --json >/dev/null`

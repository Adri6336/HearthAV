# ADR-0024: Tier C Runtime Detection, Active Response, Installer, UI & Tooling Security Audit

- **Status:** Accepted
- **Date:** 2027-01-01
- **Scope / Triggers:** CIRS Tier 3 (`>= 3` subsystems: `monitoring_response`, `hearth_immune`, `desktop_ux`, `ui_primitives`, `build_release_qa`; `native/immune/hi_core.c`; `hearthav-monitor@.service` & `hearthav-verify@.service`; governance ratchet reductions)
- **Related ADRs:** [0001](0001-hearthscale-12-unit-4-stratum-dag.md), [0002](0002-polyglot-three-regime-parity-and-tcb-freeze.md), [0003](0003-decentralized-manifests-and-abi-contracts.md), [0004](0004-hearthaudit-v1-epistemic-auditing.md), [0022](0022-tier-a-privileged-tcb-security-audit-and-hardening.md), [0023](0023-tier-b-trust-anchor-and-boundary-hardening.md)

## Context

Following the Tier A TCB audit ([ADR-0022](0022-tier-a-privileged-tcb-security-audit-and-hardening.md)), a dedicated zero-trust audit covered **Tier C** of HearthAV across six parallel streams (C1–C6):

- **Area 7 (`monitoring_response`, `hearth_immune`):** `HearthAV/native/immune/hi_core.{c,h}`, `HearthAV/src/immune/`, `HearthAV/src/monitoring/`, `hearthav-monitor@.service`, and `hearthav-verify@.service`.
- **Area 8 (`desktop_ux`, `ui_primitives`, `build_release_qa`):** `install-hearthav.sh`, `HearthAV/packaging/`, `HearthAV/src/setup/`, `HearthAV/src/desktop_ui/`, `HearthAV/contracts/`, `HearthAV/tools/`, and `HearthAV/proofs/`.

No Tier A or Tier B sources (`HearthAV/core/`, `HearthAV/confinement/`, `HearthAV/boot_rescue/`, `HearthAV/src/offline_rescue/`, `HearthAV/src/scanning/`, `HearthAV/src/audit_policy/` except auto-generated `shipping_manifest.json`, or `HearthAV/tools/proof_gate/{Policy.lean,h1.json}`) were modified.

## Decisions & Hardening Summary

### Commit 1 (`e195f943`) — Active Healing, C11 `hi_core.c`, FFI & IPC (Streams C1, C2)
- Enforced user/mount namespace equality, path hygiene, and `stat` dev/ino verification for protected `E_sys` executables in `hi_core.c` (`2507 -> 2481` LOC, rebuilt `HearthAV/prebuilt/libhi_core.so`).
- Expanded `hi_cgroup_is_protected` to cover `user@<uid>.service/session.slice` and core keyring/IPC agents (`gpg-agent`, `ssh-agent`, `gnome-keyring-daemon`, `kwalletd5/6`, `pipewire`, `hearthav-`).
- Kept `tmp_fd` pinned through `fsync`/`renameat` with TOCTOU existence checks in `hi_atomic_replace_file`, bounded `hi_is_esys_pid`/`read_proc_stat`/`scan_all_procs`, hardened `hi_kill_group_antirespawn` PID-reuse checks, and restricted `hi_cgroup_populated` to `CGROUP2_SUPER_MAGIC`.
- Hardened `hi_bindings.py` (`_open_verified_shared_lib` via `/proc/self/fd`, `O_NOFOLLOW`, owner/mode checks allowing Linux UPG `0775` ancestors only when unprivileged, strict `int32`/`uint64` range checks), `hearth_immune_ipc.py` (`iII` `SO_PEERCRED`, bounded cmdline/JSON depth, `AutonomyCircuitBreaker` canary cap, `request_live_undo`, non-blocking timeouts), `hearth_immune_reflex.py` (single bounded M1 scheduler thread, content-addressed ELF vault quota), `hearth_immune_ledger.py` (sidecar checks and hash-chain cross-check for `circuit_breaker_state`), `hearth_immune_ml.py` (`dir_fd`-pinned checkpoints), `hearth_immune_shadow.py` (owner + `HI_COPY_REJECT_HARDLINK`), and `hearth_immune_verify.py` (`expected_dead_starts` PID-reuse awareness and `open_nosymlink` `cgroup.procs` reads).

### Commit 2 (`4c08ef11`) — Live Monitoring, Deception, Mesh & Response (Streams C1, C2, C3)
- Hardened `hearth_mesh_rules.py:read_verified_proc_exe` (namespace + `..` + `samestat`), `hearth_mesh.py:ingest_raw` (timestamp jump clamp, integrity-only `hard_invariant`, `verified_trap=False`, `pid==1`-only `benign_role`), and `hearth_mesh_bridge.py` (`RecursionError` + list/len validation, `abspath`, trusted rule prefixes, same-UID cue PID).
- Closed spoof and race gaps in `deception_attribution.py`, `deception.py`, and `deception_decoys.py` (removed AppImage/interpreter-cmdline exemptions, checked `PATH`/`IFS`/`SHELLOPTS`/`BASHOPTS`, switched Flatpak detection to mountinfo `/.flatpak-info` + `_has_root_bwrap_ancestor`, added `start_ticks` before/after checks and `(pid, start_ticks, kind)` recon keys, `dir_fd`-pinned cold root scans and socket setup without global `os.umask`).
- Hardened `behavior.py` (`lstat`, removed `allow_missing_synthetic and proc_base is None` bypass), `mem_inspector_rules.py` & `mem_inspector.py` (`PRIVACY_EXCLUDED_EXES`, skip self, `memfd` post-open readlink verify, `lstat` rogue `.so`, post-check `starttime`, versioned `python3.X`-only temp build rules), `proc_inspect_rules.py` (linear-time `O(N)` PEM/env/JSON secret redaction with 8 KiB cap and extended secret flags/prefixes), `proc_inspect_vocab.py` (removed basename-only `svc[0]` package attribution, `dir_fd` + `mkstemp`), `proc_inspect.py` (redact inline Python AST text), and `browser.py` (`gaps` accounting on symlink/oversized/malformed `Preferences`).
- Hardened `resume.py` (`geteuid == 0 or getuid != geteuid`, ignore `SIGHUP`), `response.py` (`start_new_session=True`, `headroom() < RESERVE_BYTES`), `vault.py` (`preservation.user()`), `hearthav-monitor@.service` (`ConditionUser=!root`, `DevicePolicy=closed`), and `hearthav-verify@.service` (`ConditionUser=!root`, `DevicePolicy=closed`, `ReadWritePaths=-/srv/hearthav`).

### Commit 3 (`b8d4839b`) — Installer, Setup & `.deb` Validation (Stream C4)
- Rebuilt `setup_deb.py` tar inspection around streaming `_BoundedReader` decompressors for uncompressed/`.gz`/`.xz`/`.bz2` that drain streams to EOF (verifying `.xz` trailers and eliminating zip-bomb bypasses), enforced strict AR digit regex, lowercase control field validation rejecting `Pre-Depends`/`Conflicts`/`Breaks`/`Replaces`/`Provides`, `max_entries`, duplicate path rejection, world-writable rejection, in-loop `_extract_embedded_rescue` size checks with `O_CREAT|O_EXCL|O_NOFOLLOW`, and `dpkg-deb --`.
- Removed unpinned root `install "$HEARTH_DIR/system/..."` / `sysctl -p` blocks from `lib_flows.sh` (`595 -> 557` LOC), returned embedded constants when `geteuid()==0` in `setup_core.py`, used `_read_regular_nofollow` for destination checks, and added the 3 `system/` files to `core_tree_hash` in `lib_cache.sh`.
- Enforced `HEARTH_TRUSTED_RUSTUP_SHA256` when set (`lib_flows.sh`), hardened `lib_uninstall.sh` (`582 -> 581` LOC) against `XDG_CONFIG_HOME` spoofing, removed `owner_auth_token` from the world-readable `0644` seal allowlist (`lib_seal_lease.sh`), added `scrypt$` owner-token support, `/bin/bash -p` + env stripping, and `.pyc`/`.pyo` exclusion (`setup_selfprotect.py`), pinned `dir_fd` unlink in `lib_boot.sh` (`649 -> 648` LOC), rejected `+=` and unquoted shell metacharacters in `setup_bootloader.py`, added `trusted_system_python()` in `setup_platform.py`, and hardened `setup_desktop.py` / `setup_rollback.py` (`--`, explicit `PATH`, `/usr/bin/systemctl`, `_select_priv_cmd()`).

### Commit 4 (`e919eeb4`) — Packaging, Desktop UI & LunaTUI (Stream C5)
- Added 8 missing scripts to `release-sign.py:inventory()`, switched reads to `_read_regular_nofollow`, verified signatures against a private temp copy, and wrote outputs atomically. Passed `--no-cache` to `gen_docs.py --check` in `check-source.py`.
- Added structural embedded `rescue.deb` verification and `_replace_pin_once` in `build-setup.py`; anchored tool paths and emitted `DEBIAN/md5sums` in `build-offline.py`; validated `_staging_parent()` in `build-rescue.py`; used `guard.read_file` and temp-file cleanup in `package.py`.
- Hardened `steam.py` (root guard, `XAUTHORITY` symlink/`:`/`,` rejection, X11 `is_socket()`, `O_NOFOLLOW` `image.id`, `zenity --no-markup --`, `html.escape` for `kdialog`), `installer_tui_session.py` (`iII` `SO_PEERCRED`, ancestor directory validation), `installer_tui_compositor.py` / `installer_tui_luna.py` / `installer_tui.py` (`<= 512x256` dimension clamps, `tcsetattr` suppression), `installer_tui_term.py` (Variation Selectors stripped), and `desktop_processes.py` (`escape_pango_xml=False` for plain labels).

### Commit 5 (`88d3388a`) — Audit Lab, Contracts, Scale & Proofs (Stream C6)
- Closed partial-bundle `global_72_verdict="VERIFIED"` forgery (`audit_lab/stats.py`), `same_process_self_report` boundary downgrade (`audit_lab/schema.py`), top-level verdict mismatch and unvalidated `elder-report --bundle` (`hearthaudit.py`), and partial-entry bypasses + concurrent append races (`audit_lab/ledger.py` with `fcntl.flock` and single-read verify).
- Hardened `audit_lab/meta_audit.py` and `hearthaudit.py:_cmd_meta_audit` (symlinked session dirs and `sessions.veto_pass`), `hearthscale.py` (git `--diff` option injection, fail-closed bad rev, `graph_populated` veto), `hearth_contracts.py` (fail-closed empty BPF hooks, `HOOK(...)`, `timeout=30`, read-only `_verify_live_c_struct_fields` against live C headers), `arch/extract_c_bpf.py` (re-hash on mismatched cache digest), `arch/cached_graph.py` (`shipping_manifest.json` key), `arch/cache_store.py` (string-aware JSON depth check), `arch/extract_py.py` (forbid nested `src/<domain>/sub/*.py`), `arch/extract_rust.py` (comment-stripped `#[cfg(test)]`), `arch/shipping_closure.py` (break on `return`/`raise`), `build_hs_atlas.py` (`mkstemp`), and `hearthproof.py` (`O_NOFOLLOW` toolchain verification).
- Preserved `PC_sub=37.5%`, `max_SCC=1`, `upward=0`, and `LOCK_SHA256` (`Policy.lean`/`h1.json` untouched).

## One-Way Governance Ratchets Lowered

Lowered in [\_governance.json](../subsystems/_governance.json):
- `native/immune/hi_core.c`: `2507 -> 2481`
- `packaging/installer/lib_boot.sh`: `649 -> 648`
- `packaging/installer/lib_flows.sh`: `595 -> 557`
- `packaging/installer/lib_uninstall.sh`: `582 -> 581`
- `hearth_immune_ipc.py:ImmuneControlServer.poll`: `108 -> 96`
- `hearth_immune_ipc.py:is_verified_control_peer`: removed (now satisfies budget `50`)
- `hearth_immune_verify.py:PostHealVerifier.verify`: CogC `113 -> 102`, nesting cap `5` removed (now satisfies budget `5`)
- `hearth_mesh_bridge.py:verify_and_decode_checkpoint`: `68 -> 64`
- `mem_inspector.py:LiveMemoryInspector._inspect_interpreter_ram`: `56 -> 54`
- `mem_inspector.py:LiveMemoryInspector.inspect_pid`: `72 -> 71`
- `setup_selfprotect.py:_main`: `102 -> 88`
- `legacy_py_untested_modules`: removed `setup_deb.py` and `desktop_processes.py` (covered by new Tier C regression suites)

## Verification

- Five deterministic offline regression suites added under `HearthAV/tests/{immune,monitoring,setup,desktop_ui,docs}/test_tier_c_*_regressions.py`.
- All governance gates verified exit `0`: `gen_docs.py --check --no-cache`, `hearth_contracts.py --check --verify-c`, `hearthscale.py audit`, `hearthscale.py rc-compile`, `hearthaudit.py run --tier S0 --json`.
- Pre-existing out-of-scope baseline failures noted honestly and left untouched: `test_notice_delivery.py:232` (Tier B `events.py`), `test_audit_distro_safety.py:387` (Tier A `hearthav-offline.service` caps dropped in ADR-0022), and `test_hearthscale_tools.py:170` (`fast_path_t01_pct` historical shift).

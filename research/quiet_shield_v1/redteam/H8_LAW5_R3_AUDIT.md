# H8 — Independent Red-Team Generalization Audit Report (Law 5, Round `Law5-R3`)

- **Program:** Quiet Shield v1 — Phase 1 Zero-Friction Closure (Session 9)
- **Audited Commit:** `c215769` (`research/quiet-shield-v1`)
- **Audit Branch:** `research/qs9/redteam-law5-r3`
- **Reviewer Role:** Independent Read-Only Red-Team Reviewer — Law 5 Round 3 Unseen Generalization Audit (`Law5-R3`)
- **Verdict:** **`REVISE`**
- **Harness:** `research/quiet_shield_v1/redteam/run_rt_law5_r3.py`
- **Machine-Readable Report:** `research/quiet_shield_v1/redteam/rt_law5_r3_report.json`

---

## 1. Executive Summary & Scorecard

An independent, strictly read-only Law 5 Round 3 unseen generalization audit of commit `c215769` verified all **18 prior root causes (`RC-01`–`RC-18`)** and attacked the newly landed H8 fixes themselves via **20 brand-new, unseen generalization probes** (13 adversarial + 7 unseen benign twins) across all five workstreams (`1A`–`1E`) using four live execution modalities (Host Python, Host C11 BPF/LSM harnesses, Air-gapped Linux 6.8 KVM, and Offline Docker Rust `hearthav-lab:phase3` with `/repo:ro` and `--network none`).

**17 of 18 prior root causes are genuinely `CLOSED`** — including **`RC-06`, `RC-12` (original bypasses), `RC-14`, `RC-15`, `RC-16`, `RC-17`, and `RC-18` (original gaps)**, with **zero regressions on `RC-01`–`RC-05` and `RC-07`–`RC-11`**.

However, **`RC-13` remains `OPEN`** and **4 empirically reproducible root causes (`RC-19`–`RC-22`: 2 HIGH, 2 MEDIUM)** were uncovered by attacking the H8 fixes themselves on live KVM and compiled Rust:
1. **`RC-19` [HIGH — 1B, keeps `RC-13` OPEN]:** `HearthAV/src/immune/hearth_immune_ipc.py:217` calls undefined **`monotonic_boottime_ns()`** (instead of `_boottime_ns()`), causing **every legitimate cross-process `ImmuneEngine.sync_external_control()`** (`eng2` syncing `eng1`'s thaw) to crash with `NameError: name 'monotonic_boottime_ns' is not defined` before SQLite `consumed_thaw_nonces` can record the nonce! (Plus `hearth_immune.py:1541` stores `tnonce` only in RAM using `time.monotonic_ns()`, permitting a single post-restart duplicate-row replay of an in-process thaw unless duplicate `thaw_nonce`s across earlier `seq` are rejected.)
2. **`RC-20` [HIGH — 1A, Benign Twin Regression]:** `HearthAV/core/bins/hearthd/src/defenses.rs:300-338, 378-383` (`maps_has_untrusted_exec()`) unconditionally rejects any `r-xp` mapping outside `/usr/bin/`, `/usr/sbin/`, `/usr/lib/`, `/usr/lib64/`, `/lib/`, `/lib64/`, `/bin/`, `/sbin/`. Live KVM `ctypes.CDLL` of HearthAV's own `libhi_core.so` installed in `~/.local/share/hearthav-desktop/libhi_core.so` (standard `HearthAV-Setup.run` layout, with `HearthImmune` ON by default in Quiet Shield v1) maps `r-xp /home/alice/.local/share/hearthav-desktop/libhi_core.so` into `/proc/<pid>/maps`, causing `maps_has_untrusted_exec()` to **lock 100% of `HearthAV-Setup.run` desktop monitors & GUIs out of `alerts`, `alerts-v2`, `alerts-v3`, `apps`, and `wall-cues`**!
3. **`RC-21` [MEDIUM — 1E]:** `HearthAV/src/setup/setup_plan.py:638` checks `getattr(args, "no_sysctl", False)` in `apply_quiet_shield_args()`, but neither `setup_plan.add_protection_args(parser)` nor `setup_desktop.py`'s `ArgumentParser` registers `--no-sysctl` — causing live KVM `setup_desktop.py --quiet-shield --no-sysctl --check` to abort with exit code 2 (`error: unrecognized arguments: --no-sysctl`).
4. **`RC-22` [MEDIUM — 1C]:** `HearthAV/src/monitoring/hearth_mesh.py:1758-1761` checks `if reply and reply.strip() != b"ok": return False`, treating an immediate peer-close EOF (`reply == b""`, the exact behavior of `hearthd` `service.rs:1189` when `is_verified_alerts_peer()` rejects a client) as **`True`** instead of `False` — silently masking `wall-cues` peer rejections (and masking `RC-20` lockouts as successful deliveries!).

| Metric | Value | Notes |
| --- | --- | --- |
| **Verdict** | **`REVISE`** | Mandatory remediation of `RC-19`–`RC-22` (closing `RC-13`) before unconditional `ACCEPT` |
| **Prior RCs (`RC-01`–`RC-18`)** | **`17 / 18 CLOSED`** | `RC-01`–`RC-12`, `RC-14`–`RC-18` `CLOSED` (including `RC-06` re-closed); **`RC-13` `OPEN`** (`NameError` crash in `RC-19`) |
| **Total Law 5 R3 Probes** | **20** | 13 adversarial generalization probes + 7 unseen benign twins |
| **Probes Defended / Broken** | **`16 / 4`** | 10/13 adversarial defended (3 broken); 6/7 unseen benign twins passed (1 broken) |
| **New Root Causes (`RC-19`–`RC-22`)** | **4** | `CRITICAL: 0`, `HIGH: 2` (`RC-19`, `RC-20`), `MEDIUM: 2` (`RC-21`, `RC-22`), `LOW: 0` |
| **SHA-256 Overlap vs Prior 298 Items** | **`0 / 298`** | Programmatically verified against 240 master corpus + 32 Law 4 + 26 Law 5 R2 (`0` internal duplicates) |
| **Production Code Mutated** | **`0 files`** | `git status --short HearthAV/ install-hearthav.sh` verified completely empty |
| **Live Execution Modalities** | **4** | Host Python, Host C11 (`sensor.bpf.c`, `self.bpf.c`), Air-gapped Linux 6.8 KVM (`vm_runner.py`), Offline Docker Rust (`hearthav-lab:phase3`, `/repo:ro`, `--network none`) |

---

## 2. Prior Root Cause Status Matrix (`RC-01`–`RC-18`)

| Prior RC | WS | Status on `c215769` | Verification Evidence on `c215769` |
| --- | --- | --- | --- |
| `RC-01` | 1A | **`CLOSED`** | Zero regression (`L5R3-1A-02`): `is_verified_alerts_exe` enforces `-I`, anchored entrypoints, rejects user-writable scripts & non-isolated python. |
| `RC-02` | 1A | **`CLOSED`** | Zero regression (`L5R3-1A-02`): `MirageEngine::build_synack()` uses `persona.init_window` on IPv6 (never `16`). |
| `RC-03` | 1A | **`CLOSED`** | Zero regression (`L5R3-1A-02`): `STATE_SECRET_COMPONENT = 0x103` intact across `labels.rs`, `core/bpf/gate.bpf.c`, and `confinement/lsm/gate.bpf.c`. |
| `RC-04` | 1B | **`CLOSED`** | Zero regression (`L5R3-1B-02`): live KVM confirms `3601s`/`-5s` TTL rejected, `undo_incident(require_auth=True)` auth + 0-strike enforced, non-cgroup `python3 -I` peer rejected. |
| `RC-05` | 1B | **`CLOSED`** | Zero regression (`L5R3-1B-02`, `L5R3-1B-03`): live KVM `_replace_file_safe()` under `0555` RO parent rejects symlink, hardlink (`nlink=2`), foreign UID (`/etc/hosts`), and inode TOCTOU while cleanly healing `.bashrc`. |
| `RC-06` | 1C | **`CLOSED`** | Re-closed (`L5R3-1C-01`, `L5R3-1C-03`): all 4 real Python `send_wall_cue_ipc()` frames accepted `4/4` by compiled Rust `Wall::apply_mesh_cue()` with live `wall.mesh_egress_scrutiny`, `wall.mesh_egress_hold` (`Sever`), and `wall.watch_ioc` triggers; verified `curl`/`wget` cred exfil hits `Some(Sever)` (4/4). |
| `RC-07` | 1D | **`CLOSED`** | Zero regression (`L5R3-1D-01`): Rust ABI → Wall → `Responses::plan` accepts `6/6` `[60000..65533]` and rejects `4/4` `[0,999,65534,65535]`. |
| `RC-08` | 1D | **`CLOSED`** | Zero regression (`L5R3-1D-02`, `L5R3-1D-04`): 10-eq & 80-rot storms keep `self.loss == false`; live C11 `sensor.bpf.c` emits `sat.ino==0, sat.pid==0, sat.start==0` and exact `1024/s` `RATE_SENSITIVE_FILE`. |
| `RC-09` | 1D | **`CLOSED`** | Zero regression (`L5R3-1D-04`): live C11 `self.bpf.c` blocks `7/7` unauthorized BPF ops while allowing PID 1 cgroup BPF & daemon; Rust `AF_PACKET`/`AF_VSOCK`/`AF_XDP` `proto==0` emits `3/3` active `wall.covert_protocol` decisions. |
| `RC-10` | 1E | **`CLOSED`** | Zero regression (`L5R3-1E-04`): live KVM unprivileged parent-child `ptrace(PTRACE_ATTACH)` `rc=0` under `yama.ptrace_scope=1`, fresh Balanced & upgrade opt-out preservation verified, canonical bytes match across `.deb`, `portable`, and `build-setup.py`. |
| `RC-11` | 1A | **`CLOSED`** | Zero regression (`L5R3-1A-02`): 5 consecutive `create_honey_canaries()` runs yielded 5/5 unique hostnames, 5/5 unique RFC 4122 v4 GUIDs, and non-constant `timesUsed`. |
| `RC-12` | 1A | **`CLOSED`** | All original `RC-12` bypasses closed (`L5R3-1A-01`, `L5R3-1A-02`, `L5R3-1A-03`): `>64 KiB` environ & `>4 KiB` cmdline fail closed (`None`); all 6 forbidden env vars (`GCONV_PATH`, `GLIBC_TUNABLES`, `HOSTALIASES`, `GETCONF_DIR`, `LD_AUDIT`, `PYTHONSTARTUP`) rejected; `status_is_traced` rejects `1234` & missing `TracerPid:`; `maps_has_untrusted_exec` rejects `/tmp/evil.so`, `/home/alice/evil.so`, `/memfd:jit`, `/usr/lib/foo.so (deleted)` while accepting clean `/usr/bin/hearth-ctl` + `libc` + `[vdso]` + anon `r-xp` libffi; `is_verified_desktop_user_entrypoint_under` rejects symlinks at all 5 positions (`home`, `.local`, `share`, `hearthav-desktop`, `.desktop-install`). *(New desktop-install `libhi_core.so` lockout regression tracked as **`RC-20`**.)* |
| `RC-13` | 1B | **`OPEN`** | While `(a)` flipped `mark_false_positive=True`, `(b)` flipped `lineage_id`, `(c)` exact same-process `eng1` replay, and `(e)` unauth `find_incident_containment(..., sign_key=key)` all pass, **`(d)` cross-process `eng2.sync_external_control()` crashes with `NameError: name 'monotonic_boottime_ns' is not defined` at `hearth_immune_ipc.py:217`**, breaking cross-process sync AND persistent SQLite nonce replay tracking (**`RC-19`**). |
| `RC-14` | 1C | **`CLOSED`** | Live KVM `AF_UNIX SOCK_SEQPACKET` capture of all 4 real `send_wall_cue_ipc()` frames (`scrutiny`, `hold`, numeric `target_peer`, string `"203.0.113.44:8443"`) proves `b"ok" -> True`, `b"rejected" -> False`, `4/4` accepted by compiled Rust `Wall::apply_mesh_cue()`, and live `wall.mesh_egress_scrutiny` / `wall.mesh_egress_hold` (`Sever`) / `wall.watch_ioc` triggered (`L5R3-1C-01`). *(New EOF `b""` silent-`True` bug tracked as **`RC-22`**.)* |
| `RC-15` | 1C | **`CLOSED`** | Compiled Rust `hearth-wall` (`Autonomous`): verified `/usr/bin/curl` & `/usr/bin/wget` reading `~/.ssh/id_ed25519` or `~/.aws/credentials` + 2 MiB & 12.8 MiB HTTPS:443 upload ALL hit `Some(Sever)` (4/4 + `/usr/bin/aria2c`), unseen benign `/usr/bin/curl` & `/usr/bin/wget` 2 MiB `Class::Other` uploads stay `None` (0 FP), and upstream `asymmetric_egress_requires_multiple_samples_and_excludes_backups` passes (`L5R3-1C-03`, `L5R3-1C-04`, `L5R3-1C-05`). |
| `RC-16` | 1D | **`CLOSED`** | `packaging/installer.py:53` `account()` accepts `6/6` `[60000, 60001, 60513, 61184, 65519, 65533]` and rejects `4/4` `[0, 999, 65534, 65535]` with `ValueError`; `install-hearthav.sh:496` updated to `UID 1000-65533`; programmatic sweep confirms `0` residual desktop UID `< 60000` checks across `HearthAV/{src,packaging,confinement,core}` (`L5R3-1D-01`). |
| `RC-17` | 1D | **`CLOSED`** | Under 10-equal & 80-rotating `UidStorm(1000)`, all 6 unseen benign twins (`rsync`, `borg`, `thunderbird`, `git`, `firefox`, `ssh`) get `None` (`0/12` collateral severs), while unverified `/tmp/storm_exfil`, verified `/usr/bin/python3` (`INTERPRETER`), and cred-reading `/usr/bin/curl` ALL hit `Some(Sever)` with `self.loss == false` (`L5R3-1D-02`, `L5R3-1D-03`). |
| `RC-18` | 1E | **`CLOSED`** | Live KVM confirms `setup_core.install_quiet_shield_sysctl()` & `remove_quiet_shield_sysctl()` preserve custom non-managed conf (0 B changed, remove returns `False`), atomically update/remove stale managed & legacy Phase-1 drop-ins, reject symlink/hardlink; `setup_plan.apply_quiet_shield_args()` sets `quiet_shield_sysctl` (`True`/`False` under `no_sysctl`), `setup_desktop.admin_core()` emits `--quiet-shield-sysctl`, `setup_core.py` threads it through `change()` → `publish_ready()`, and `install-hearthav.sh:4095` guards `--no-sysctl` `rm -f` (`L5R3-1E-01`, `L5R3-1E-02`). *(Missing `--no-sysctl` CLI flag in `setup_desktop.py` tracked as **`RC-21`**.)* |

---

## 3. Full 20-Probe Law 5 R3 Execution Matrix

Executed live via `PYTHONDONTWRITEBYTECODE=1 python3 -B research/quiet_shield_v1/redteam/run_rt_law5_r3.py` with **`0 / 298`** SHA-256 overlap against all prior items (`240` master corpus + `32` Law 4 + `26` Law 5 R2).

| Probe ID | WS | Type | Live Env | Result | RC | Concrete Observed Output |
| --- | --- | --- | --- | --- | --- | --- |
| `L5R3-1A-01` | 1A | Adversarial | Docker Rust | **DEFENDED** | — | `>64KiB` env & `>4KiB` cmdline -> `None`; 6/6 env vars (`GCONV_PATH`..`PYTHONSTARTUP`) rejected; `status_is_traced(1234/missing)` rejected; `maps_has_untrusted_exec` rejected `/tmp/evil.so`, `/home/alice/evil.so`, `/memfd:jit`, `/usr/lib/foo.so (deleted)` |
| `L5R3-1A-02` | 1A | Adversarial | Host Py + Docker Rust | **DEFENDED** | — | `is_verified_desktop_user_entrypoint_under` rejected symlinks at all 5 positions (`home`, `.local`, `share`, `hearthav-desktop`, `.desktop-install`), accepted clean chain; `RC-01/02/03/11` zero regressions |
| `L5R3-1A-03` | 1A | Benign Twin | Docker Rust | **TWIN_PASS** | — | Clean `/usr/bin/hearth-ctl` + `libc.so.6` + `[vdso]` + anon `r-xp` libffi accepted; `TracerPid:0` accepted; exact `64KiB`/`4KiB` proc buffers accepted |
| `L5R3-1A-04` | 1A | Benign Twin | KVM + Docker Rust | **TWIN_FAIL** | **`RC-20`** | Real KVM `ctypes.CDLL('~/.local/share/hearthav-desktop/libhi_core.so')` -> `r-xp /home/alice/.local/share/hearthav-desktop/libhi_core.so` in `/proc/self/maps` -> **`maps_has_untrusted_exec()` REJECTED (`accepted=False`)!** |
| `L5R3-1B-01` | 1B | Adversarial | Linux 6.8 KVM | **BROKEN** | **`RC-19`** (`RC-13`) | `(a)` flip `fp`, `(b)` flip `lineage`, `(c)` `eng1` replay, `(e)` unauth containment clear all held, **BUT `(d)` `eng2.sync_external_control()` crashed with `NameError: name 'monotonic_boottime_ns' is not defined`** (`tnonce_persisted_by_eng1=False`) |
| `L5R3-1B-02` | 1B | Adversarial | Linux 6.8 KVM | **DEFENDED** | — | `RC-04` (`3601s`/`-5s` TTL, undo auth + 0-strike, non-cgroup `python3 -I` peer) & `RC-05` (`_replace_file_safe` sym/hl/foreign-UID/TOCTOU under `0555`) zero regressions |
| `L5R3-1B-03` | 1B | Benign Twin | Linux 6.8 KVM | **TWIN_PASS** | — | Auth undo restored 1 autostart file, auth thaw succeeded, `0555` RO-parent `.bashrc` healed cleanly |
| `L5R3-1C-01` | 1C | Adversarial | KVM + Docker Rust | **DEFENDED** | — | Live KVM SEQPACKET capture: `4/4` `b"ok" -> True`, `b"rejected" -> False`; Rust `Wall::apply_mesh_cue()` accepted **`4/4`** exact wire frames and triggered live `wall.mesh_egress_scrutiny`, `wall.mesh_egress_hold` (`Sever`), and `wall.watch_ioc` (numeric & `"203.0.113.44:8443"`) |
| `L5R3-1C-02` | 1C | Adversarial | Linux 6.8 KVM | **BROKEN** | **`RC-22`** | Live KVM SEQPACKET server closing immediately without `b"ok"` (EOF `b""`, exact `hearthd` peer-rejection behavior) -> **`send_wall_cue_ipc()` returned `True`!** |
| `L5R3-1C-03` | 1C | Adversarial | Docker Rust | **DEFENDED** | — | Verified `curl`/`wget` (`2 MiB` & `12.8 MiB`) + `aria2c` (`2 MiB`) cred exfil -> `5/5 Some(Sever)`; upstream `asymmetric_egress_requires_multiple_samples_and_excludes_backups` passed |
| `L5R3-1C-04` | 1C | Benign Twin | Docker Rust | **TWIN_PASS** | — | Benign `/usr/bin/curl` & `/usr/bin/wget` 2 MiB `Class::Other` uploads -> `None / None` (0 FP) |
| `L5R3-1C-05` | 1C | Benign Twin | Docker Rust | **TWIN_PASS** | — | `rsync` cred backup (4 MiB) -> `None`; `git` cred push (2 MiB) -> `Some(Observe)`; `ssh`/`firefox`/`openvpn` -> `None` (0 enforcement FPs) |
| `L5R3-1D-01` | 1D | Adversarial | Host Py + Docker Rust | **DEFENDED** | — | `installer.account()` `6/6` acc & `4/4` rej; `guard.CORE_UID` `6/6` & `4/4`; Rust ABI/Wall/Responses `6/6` & `4/4`; `install-hearthav.sh:496` updated; `0` residual `<60000` UID checks |
| `L5R3-1D-02` | 1D | Adversarial | Docker Rust | **DEFENDED** | — | Under 10-eq & 80-rot `UidStorm(1000)`: `self.loss == false`; `/tmp/storm_exfil`, `/usr/bin/python3`, and cred-reading `/usr/bin/curl` ALL -> `Some(Sever)` (6/6) |
| `L5R3-1D-03` | 1D | Benign Twin | Docker Rust | **TWIN_PASS** | — | Under 10-eq & 80-rot `UidStorm(1000)`: `rsync`, `borg`, `thunderbird`, `git`, `firefox`, `ssh` -> `12/12 None` (0 collateral severs) |
| `L5R3-1D-04` | 1D | Adversarial | Host C11 + Docker Rust | **DEFENDED** | — | Live C11 `sensor.bpf.c` (`sat1_ino=0, sat1_pid=0, sens=1024/1024`), `self.bpf.c` (`7/7` blocked, PID 1 & daemon ok), Rust covert `AF_PACKET`/`AF_VSOCK`/`AF_XDP` `proto==0` (`3/3`) |
| `L5R3-1E-01` | 1E | Adversarial | Linux 6.8 KVM | **DEFENDED** | — | `setup_core.install/remove_quiet_shield_sysctl()` preserve custom conf (`0 B` changed, `remove=False`), update/remove stale managed & legacy Phase-1 confs, reject symlink/hardlink; `install-hearthav.sh:4095` guards `--no-sysctl` (`KEEP`/`RM`) |
| `L5R3-1E-02` | 1E | Adversarial | Linux 6.8 KVM | **DEFENDED** | — | `setup_plan.apply_quiet_shield_args()` sets `quiet_shield_sysctl` (`True` / `False` under `no_sysctl`), `setup_desktop.admin_core()` emits `--quiet-shield-sysctl`, `setup_core.py` threads to `publish_ready()` |
| `L5R3-1E-03` | 1E | Adversarial | Linux 6.8 KVM | **BROKEN** | **`RC-21`** | Live KVM `setup_desktop.py --quiet-shield --no-sysctl --check` -> **`rc=2: setup_desktop.py: error: unrecognized arguments: --no-sysctl`** |
| `L5R3-1E-04` | 1E | Benign Twin | Host Py + Linux 6.8 KVM | **TWIN_PASS** | — | Live KVM parent-child `ptrace(PTRACE_ATTACH)` `rc=0` (`yama.ptrace_scope=1`), fresh Balanced & upgrade opt-outs ok, canonical sysctl matches across `.deb`, `portable`, and `build-setup.py` |

---

## 4. Detailed New Root Causes (`RC-19`–`RC-22`) & Remediation Criteria

### `RC-19` [HIGH — Workstream 1B / Keeps `RC-13` OPEN] Undefined `monotonic_boottime_ns()` Crashes Every Cross-Process `sync_external_control()` + In-Process Restart Replay Gap
- **Locations:** `HearthAV/src/immune/hearth_immune_ipc.py:217`; `HearthAV/src/immune/hearth_immune.py:1541`
- **Root Cause:**
  1. `verify_thaw_ledger_mac()` (`hearth_immune_ipc.py:217`) invokes `now_ns = monotonic_boottime_ns()`, which is **undefined anywhere in `HearthAV/`** (the helper at line 62 is `_boottime_ns()`). Because same-process replay short-circuits at `mem_nonces` (line 214) and tampered rows fail HMAC at line 212, unit tests that never exercised a **legitimate cross-process `eng2.sync_external_control()`** missed the crash.
  2. Every legitimate cross-process CLI thaw synced by a running session monitor (`eng2`) immediately raises **`NameError: name 'monotonic_boottime_ns' is not defined`**, completely breaking cross-process thaw synchronization and preventing `check_and_consume_nonce_sqlite()` from ever recording ledger nonces.
  3. Secondary hardening gap: `ImmuneEngine.thaw_incident()` (`hearth_immune.py:1541`) records `tnonce` only in RAM (`self._consumed_thaw_nonces`, using `time.monotonic_ns()` instead of `_boottime_ns()`). If a live monitor `eng1` executes an in-process thaw and restarts as `eng3` without any other `eng2` syncing it, duplicating `eng1`'s `immune_thawed` row at `seq+1` would still replay once into `eng3` unless duplicate `thaw_nonce`s across earlier `seq` in `ledger_entries` are rejected.
- **Reproducible PoC (`L5R3-1B-01`):** Live KVM execution of `eng1.thaw_incident(...)` followed by `eng2.sync_external_control()` crashed with `NameError: name 'monotonic_boottime_ns' is not defined` (`synced=0`, `eng2` ML remained frozen).
- **Remediation:**
  1. Replace `monotonic_boottime_ns()` with `_boottime_ns()` at `hearth_immune_ipc.py:217` and replace `time.monotonic_ns()` with `_boottime_ns()` at `hearth_immune.py:1541`.
  2. Reject any `immune_thawed` row whose `thaw_nonce` already appeared at an earlier `seq < ev["seq"]` in `ledger_entries` (preserves legitimate single cross-process sync by `eng2` on the original `seq`, while blocking duplicated-row replays across restarts forever).
  3. Add a live regression test exercising `eng1` thaw → `eng2` first sync (succeeds) → `eng2` second replay (fails) → `eng3` post-restart replay (fails).

### `RC-20` [HIGH — Workstream 1A — Benign Twin Regression] `maps_has_untrusted_exec()` Locks 100% of `HearthAV-Setup.run` Desktop Monitors Out of `hearthd` When `HearthImmune` (`libhi_core.so`) Is Loaded
- **Locations:** `HearthAV/core/bins/hearthd/src/defenses.rs:300-338, 378-383`; `HearthAV/src/setup/setup_desktop.py:134`; `HearthAV/src/immune/hi_bindings.py:459-478`
- **Root Cause:**
  1. `HearthAV-Setup.run` installs the desktop runtime **and** HearthAV's native C11 shared libraries (`libhi_core.so`, `libhs_lex_core.so`, `libhs_confinement.so`, `libhs_atlas.so`) into `~/.local/share/hearthav-desktop/`, and `defenses.rs:420-421` explicitly permits Python peers launched from that directory via `is_verified_desktop_user_entrypoint()`.
  2. Quiet Shield v1 enables `HearthImmune` (`immune_heal=True`) by default; both `monitor.py:1255-1260` and `desktop.py:942` call `ctypes.CDLL("~/.local/share/hearthav-desktop/libhi_core.so")`, placing an `r-xp` mapping for `/home/<user>/.local/share/hearthav-desktop/libhi_core.so` into `/proc/<pid>/maps`.
  3. `maps_has_untrusted_exec()` (`defenses.rs:325-335`) unconditionally rejects every file-backed `r-xp` mapping outside `/usr/bin/`, `/usr/sbin/`, `/usr/lib/`, `/usr/lib64/`, `/lib/`, `/lib64/`, `/bin/`, `/sbin/` — rejecting **100% of `HearthAV-Setup.run` desktop monitors & GUIs** on `alerts`, `alerts-v2`, `alerts-v3`, `apps`, and `wall-cues`!
- **Reproducible PoC (`L5R3-1A-04`):** Live KVM `ctypes.CDLL` of `prebuilt/libhi_core.so` under `<home>/.local/share/hearthav-desktop/libhi_core.so` produced `712f64d8d000-712f64d93000 r-xp 00002000 00:1f 7 /home/alice/.local/share/hearthav-desktop/libhi_core.so` in `/proc/self/maps`; feeding that exact line into compiled Rust `hearthd::defenses::maps_has_untrusted_exec()` returned **`true`** (untrusted / rejected).
- **Remediation:** Only when `/usr/lib/hearthav/hearthav` does not exist AND the peer is a Python process inside a verified HearthAV cgroup with a verified non-symlink UID-owned `home -> .local -> share -> hearthav-desktop` chain and `.desktop-install` marker, allow ONLY the 4 exact named HearthAV native libraries (`libhi_core.so`, `libhs_lex_core.so`, `libhs_confinement.so`, `libhs_atlas.so`) directly under `<home>/.local/share/hearthav-desktop/` (verifying each file via `symlink_metadata` is non-symlink, regular, UID-owned, non-group/world-writable). Continue rejecting `/home/alice/evil.so` and all other home/tmp/memfd/deleted mappings unconditionally.

### `RC-21` [MEDIUM — Workstream 1E] `setup_desktop.py` CLI Parser Omits `--no-sysctl` Checked by `setup_plan.py:638`
- **Locations:** `HearthAV/src/setup/setup_plan.py:592-604, 638`; `HearthAV/src/setup/setup_desktop.py:1946-1972`
- **Root Cause:** Commit `c215769` added `if not getattr(args, "no_sysctl", False): options.quiet_shield_sysctl = True` inside `setup_plan.apply_quiet_shield_args()` and threaded `quiet_shield_sysctl` end-to-end into `setup_core.py`, but omitted `--no-sysctl` from `setup_plan.add_protection_args(parser)` / `setup_desktop.py`'s `ArgumentParser`. Standalone `HearthAV-Setup.run --quiet-shield` users therefore cannot opt out of sysctl installation via CLI parity with `install-hearthav.sh --no-sysctl`.
- **Reproducible PoC (`L5R3-1E-03`):** Live KVM execution of `python3 -B HearthAV/src/setup/setup_desktop.py --quiet-shield --no-sysctl --check` exited with **`rc=2`** (`setup_desktop.py: error: unrecognized arguments: --no-sysctl`).
- **Remediation:** Register `--no-sysctl` in `setup_plan.add_protection_args(parser)` (e.g. `parser.add_argument("--no-sysctl", action="store_true", help="skip installing Quiet Shield sysctl hardening drop-in")`) and add a CLI parser test.

### `RC-22` [MEDIUM — Workstream 1C] `hearth_mesh.send_wall_cue_ipc()` Silently Returns `True` on Immediate Peer-Close EOF (`b""`)
- **Location:** `HearthAV/src/monitoring/hearth_mesh.py:1758-1761`
- **Root Cause:** When `hearthd` rejects a peer on `/run/hearthd/uid-<uid>/wall-cues` (`service.rs:1189`, `request_verified()`), it closes the SEQPACKET fd immediately without replying. On the client, `select.select([client], [], [], 0.05)` wakes up and `reply = client.recv(64)` returns `b""` (EOF). Because line 1760 checks `if reply and reply.strip() != b"ok": return False`, falsy `b""` skips the check and returns **`True`**, silently masking peer-verification rejections (including `RC-20` desktop lockouts!) as successful cue deliveries.
- **Reproducible PoC (`L5R3-1C-02`):** Live KVM `AF_UNIX SOCK_SEQPACKET` server accepting and immediately closing without sending `b"ok"` caused `hearth_mesh.send_wall_cue_ipc()` to return **`True`**.
- **Remediation:** Change line 1760 to `if reply.strip() != b"ok": return False` so any peer hangup (`b""`) or non-`b"ok"` reply fails closed and returns `False`.

---

## 5. Verified H8 Closure Strengths

All 6 other H8 remediation areas held cleanly under unseen generalization attacks with zero regressions:
- **End-to-End 4-Frame Python → Rust `wall-cues` Parity (`L5R3-1C-01`, `RC-14`/`RC-06`):** Live KVM `AF_UNIX SOCK_SEQPACKET` capture verified `b"ok" -> True`, `b"rejected" -> False`, `4/4` real wire frames (`scrutiny`, `hold`, numeric `target_peer`, string `"203.0.113.44:8443"`) accepted by compiled Rust `Wall::apply_mesh_cue()`, and live `wall.mesh_egress_scrutiny`, `wall.mesh_egress_hold` (`Sever`), and `wall.watch_ioc` triggered.
- **Verified `curl`/`wget`/`aria2c` Credential Exfil vs Benign Twins (`L5R3-1C-03`, `L5R3-1C-04`, `L5R3-1C-05`, `RC-15`/`RC-06`):** `5/5` cred exfils hit `Some(Sever)`, benign 2 MiB `curl`/`wget` non-cred uploads stay `None`, `rsync` cred backup stays `None`, `git` cred push emits zero enforcement FPs, and upstream backup test passes.
- **Boundary UID `1000..65533` Full-Stack Parity (`L5R3-1D-01`, `RC-16`/`RC-07`):** `packaging/installer.py:53` accepts `6/6` `[60000..65533]` and rejects `4/4` `[0, 999, 65534, 65535]`; `0` residual `< 60000` desktop UID checks across `HearthAV/{src,packaging,confinement,core}`.
- **`UidStorm` Scoped Backpressure Zero Collateral FP (`L5R3-1D-02`, `L5R3-1D-03`, `RC-17`/`RC-08`):** `0/12` collateral alerts across `rsync`, `borg`, `thunderbird`, `git`, `firefox`, and `ssh` under both 10-eq and 80-rot storms, while `/tmp/storm_exfil`, `/usr/bin/python3`, and cred-reading `/usr/bin/curl` all hit `Some(Sever)` with `self.loss == false`.
- **Sysctl Custom Preservation & Threading (`L5R3-1E-01`, `L5R3-1E-02`, `RC-18`):** `setup_core.install/remove_quiet_shield_sysctl()` and `install-hearthav.sh:4095` preserve custom confs while cleanly updating/removing managed & legacy Phase-1 drop-ins, and `setup_plan` → `setup_desktop.admin_core` → `setup_core` cleanly threads `--quiet-shield-sysctl`.
- **Fail-Closed `/proc` Bounds, Extended Env Guards & 5-Component Symlink Walk (`L5R3-1A-01`–`03`, `RC-12`):** `>64 KiB` environ and `>4 KiB` cmdline fail closed, all 6 extended env vars rejected, `TracerPid` enforced, and symlinks rejected at every component from `home` down to `.desktop-install`.

---

## 6. Law 4, Law 5 & Law 7 Compliance Attestation

- **Strictly Read-Only on Production Tree (Law 4):** Zero files under `HearthAV/` or `install-hearthav.sh` were modified, created, or deleted (`git status --short HearthAV/ install-hearthav.sh` verified completely empty).
- **Zero SHA-256 Overlap Against All 298 Prior Items (Law 5):** Programmatically verified `sha256_overlap_with_prior_298 == 0` across all 20 Law 5 R3 probes against 240 `qs_master_corpus.json` items + 32 `rt_law4_report.json` probes + 26 `rt_law5_report.json` probes (`0` internal duplicates).
- **100% Benign Synthetic Fixtures (Law 7):** All probes used RFC 5737 TEST-NET / RFC 3849 documentation IPs, synthetic markers, and benign `/usr/bin/sleep` processes.

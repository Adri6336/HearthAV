# H10 — Independent Red-Team Generalization Audit Report (Law 5, Round `Law5-R5`)

- **Program:** Quiet Shield v1 — Phase 1 Zero-Friction Closure (Session 9)
- **Audited Commit:** `317774e` (`research/quiet-shield-v1`)
- **Audit Branch:** `research/qs9/redteam-law5-r5`
- **Reviewer Role:** Independent Read-Only Red-Team Reviewer — Law 5 Round 5 Sign-Off Generalization Audit (`Law5-R5`)
- **Verdict:** **`REVISE`**
- **Harness:** `research/quiet_shield_v1/redteam/run_rt_law5_r5.py`
- **Machine-Readable Report:** `research/quiet_shield_v1/redteam/rt_law5_r5_report.json`

---

## 1. Executive Summary & Scorecard

An independent, strictly read-only Law 5 Round 5 sign-off generalization audit of commit `317774e` verified all **24 prior root causes (`RC-01`–`RC-24`)** and attacked the H10 fixes (`RC-23` & `RC-24`) via **16 brand-new, unseen generalization probes** (11 adversarial + 5 unseen benign twins) across all five workstreams (`1A`–`1E`) using four live execution modalities (Host Python + Host Linux unprivileged user/mount-namespace kernel probes, Host C11 BPF/LSM harnesses, Air-gapped Linux 6.8 KVM via `vm_runner.py`, and Offline Docker Rust `hearthav-lab:phase3` with `/repo:ro` and `--network none`).

**22 of 24 prior root causes are genuinely `CLOSED`** — including **`RC-23` & `RC-22`** (live compiled Rust `hearth_ipc::Listener::request_verified(|| Some(uid), is_verified_alerts_peer)` dropping an unverified live Python client without `recv()` → `ECONNRESET` now makes `hearth_mesh.send_wall_cue_ipc()` return **`False`**, plus all 5/5 negative KVM `AF_UNIX SOCK_SEQPACKET` cases return `False` and 4/4 `b"ok"` frames trigger compiled Rust `Wall::apply_mesh_cue()`), all **14/14 direct `RC-24` parser/FS checks** (`libhi_core.so\tevil.so`, `libhi_core.so  evil.so`, `libhi_core.so /evil.so`, `[vdso] /tmp/evil.so`, `[vsyscall] /home/alice/x.so`, hardlink `nlink==2`, zero `inode==0`, `../../tmp` & `/usr/lib/../../tmp`, `0o666`/`0o664`/symlink/`(deleted)`/native `None`), all **5/5 unseen benign twins** (including all 4 real `0o644` `nlink=1` HearthAV desktop libs loaded live in both KVM and Docker Rust via `libc::dlopen` with exact `(dev, ino)` match, plus native `/usr/bin/hearth-ctl` + `libc.so.6` + `[vdso]` + anonymous `r-xp` libffi trampoline), and **zero regressions across Workstreams `1B`–`1E`**.

However, live Linux generalization attacks against `HearthAV/core/bins/hearthd/src/defenses.rs` uncovered **2 empirically reproducible `HIGH` bypasses (`RC-25`, `RC-26`)** that keep **`RC-24` and `RC-20` `OPEN`**:
1. **`RC-25` [HIGH — 1A, keeps `RC-24` & `RC-20` OPEN]:** Despite `H9_LAW5_R4_AUDIT.md` explicitly specifying `m.ino() == map_inode && m.nlink() == 1` and H10 claiming exact inode verification, `HearthAV/core/bins/hearthd/src/defenses.rs:307-361` (`is_allowed_desktop_native_lib` & `split_maps_fields`) checks ONLY `if map_inode == 0 { return false; }`, **never compares `m.ino() == map_inode`**, and discards column 4 (`dev` hex `major:minor`). Because Quiet Shield intentionally keeps `kernel.unprivileged_userns_clone=1` (`RC-10`), an unprivileged UID 1000 process can call `unshare(CLONE_NEWUSER | CLONE_NEWNS)` and `mount(MS_BIND)` a world-writable `0o666` rogue `.so` (`evil_ino=2244622`) over legitimate `0o644` `nlink=1` `desktop_dir/libhi_core.so` (`good_ino=2244289`). The real Linux kernel prints `/proc/<pid>/maps` with the exact legitimate path (`__DESKTOP_DIR__/libhi_core.so`, **`contains_deleted=False`**) and `map_inode=2244622`. Compiled Rust `maps_has_untrusted_exec_for(&maps, Some((desktop_dir, uid, true)))` stats the untouched host `0o644` file and returns **`false` (ACCEPTED)** on all 3 checks: live host bind-mount (`rejected=False`), Docker mismatched inode (`disk=62656534 vs map=62656543`, `rejected=False`), and Docker mismatched dev (`rejected=False`).
2. **`RC-26` [HIGH — 1A, new root cause on `is_verified_alerts_peer`]:** `HearthAV/core/bins/hearthd/src/defenses.rs:391-511` (`is_verified_alerts_peer` & `maps_has_untrusted_exec_for(&maps, None)`) never verifies that the peer shares the daemon's initial user namespace (`/proc/{pid}/ns/user == /proc/self/ns/user`) and trusts `/usr/lib/*` purely by path prefix. Live on Linux, an unprivileged UID 1000 process (needing zero capabilities and no HearthAV systemd cgroup!) ran `unshare(CLONE_NEWUSER | CLONE_NEWNS)` + `mount(MS_BIND)` of a `0o666` shared library (with `__attribute__((constructor))`, `ino=2244268`) over `/usr/lib/x86_64-linux-gnu/libgcc_s.so.1` (`host_ino=2228410`), executing the constructor live (`R5_CTOR_PID=2024788`) inside untouched root-owned `/usr/bin/python3.10` (`exe_dev_ino_match=True`, `parent_ns=user:[4026531837] != child_ns=user:[4026532776]`), producing `/proc/<pid>/maps` line `7c347d77e000-7c347d77f000 r-xp 00001000 fc:01 2244268 /usr/lib/x86_64-linux-gnu/libgcc_s.so.1`. Compiled Rust `maps_has_untrusted_exec_for(&maps, None)` returned **`false` (ACCEPTED)**, and `defenses.rs` performs zero `/proc/{pid}/ns/user` verification (`defenses_checks_ns_user=False`).

| Metric | Value | Notes |
| --- | --- | --- |
| **Verdict** | **`REVISE`** | Mandatory surgical closure of `RC-25` (keeps `RC-24`/`RC-20` OPEN) and `RC-26` before unconditional `ACCEPT` |
| **Prior RCs (`RC-01`–`RC-24`)** | **`22 / 24 CLOSED`** | `RC-01`–`RC-19`, `RC-21`, **`RC-22`**, **`RC-23`** `CLOSED`; **`RC-20` & `RC-24` `OPEN`** (`RC-25`) |
| **Total Law 5 R5 Probes** | **16** | 11 adversarial generalization probes + 5 unseen benign twins |
| **Probes Defended / Broken** | **`14 / 2`** | 9/11 adversarial defended (2 broken); **5/5 unseen benign twins passed** |
| **New Root Causes (`RC-25`–`RC-26`)** | **2** | `CRITICAL: 0`, `HIGH: 2` (`RC-25`, `RC-26`), `MEDIUM: 0`, `LOW: 0` |
| **SHA-256 Overlap vs Prior 336 Items** | **`0 / 336`** | Programmatically verified against 240 master corpus + 32 Law 4 + 26 Law 5 R2 + 20 Law 5 R3 + 18 Law 5 R4 (`0` internal duplicates) |
| **Production Code Mutated** | **`0 files`** | `git status --short HearthAV/ install-hearthav.sh` verified completely empty |
| **Live Execution Modalities** | **4** | Host Python + Host Linux userns, Host C11 (`sensor.bpf.c`, `self.bpf.c`), Air-gapped Linux 6.8 KVM (`vm_runner.py`), Offline Docker Rust (`hearthav-lab:phase3`, `/repo:ro`, `--network none`) |

---

## 2. Prior Root Cause Status Matrix (`RC-01`–`RC-24`)

| Prior RC | WS | Status on `317774e` | Verification Evidence on `317774e` |
| --- | --- | --- | --- |
| `RC-01` | 1A | **`CLOSED`** | Zero regression (`L5R5-1A-04`): `is_verified_alerts_exe` enforces `-I`, anchored entrypoints, rejects non-isolated Python & desktop paths without live checks. |
| `RC-02` | 1A | **`CLOSED`** | Zero regression (`L5R5-1A-04`): `MirageEngine::build_synack()` uses `persona.init_window` on IPv6 (never `16`). |
| `RC-03` | 1A | **`CLOSED`** | Zero regression (`L5R5-1A-04`): `STATE_SECRET_COMPONENT = 0x103` intact across `labels.rs`, `core/bpf/gate.bpf.c`, and `confinement/lsm/gate.bpf.c`. |
| `RC-04` | 1B | **`CLOSED`** | Zero regression (`L5R5-1B-01`): live KVM confirms `3610s`/`-15s` TTL rejected, `undo_incident(require_auth=True)` auth + 0-strike enforced, non-cgroup `python3 -I` peer rejected. |
| `RC-05` | 1B | **`CLOSED`** | Zero regression (`L5R5-1B-01`, `L5R5-1B-02`): live KVM `_replace_file_safe()` under `0555` RO parent rejects symlink/hardlink/foreign-UID/TOCTOU while cleanly healing `.bashrc`. |
| `RC-06` | 1C | **`CLOSED`** | Zero regression (`L5R5-1C-02`, `L5R5-1C-03`): all 4 real KVM `send_wall_cue_ipc()` frames enforced `4/4` by compiled Rust `Wall::apply_mesh_cue()`, and `curl`/`wget` cred exfil hits `Some(Sever)` (4/4). |
| `RC-07` | 1D | **`CLOSED`** | Zero regression (`L5R5-1D-01`): Rust ABI → Wall → `Responses::plan` accepts `6/6` `[60000..65533]` and rejects `4/4` `[0,999,65534,65535]`. |
| `RC-08` | 1D | **`CLOSED`** | Zero regression (`L5R5-1D-02`): 12-eq & 90-rot storms keep `self.loss == false`; live C11 `sensor.bpf.c` emits `sat1_ino==0, sat1_pid==0` and exact `1024/1024` `RATE_SENSITIVE_FILE`. |
| `RC-09` | 1D | **`CLOSED`** | Zero regression (`L5R5-1D-02`): live C11 `self.bpf.c` blocks `7/7` unauthorized BPF ops while allowing PID 1 cgroup BPF & daemon; Rust covert `AF_PACKET`/`AF_VSOCK`/`AF_XDP` `proto==0` emits `3/3`. |
| `RC-10` | 1E | **`CLOSED`** | Zero regression (`L5R5-1E-02`): live KVM unprivileged parent-child `ptrace(PTRACE_ATTACH)` `rc=0` under `yama.ptrace_scope=1`, `userns_safe=True`, fresh Balanced & upgrade opt-outs ok, 3-manifest byte match verified. |
| `RC-11` | 1A | **`CLOSED`** | Zero regression (`L5R5-1A-04`): 5 consecutive `create_honey_canaries()` runs yielded 5/5 unique hostnames, 5/5 unique RFC 4122 v4 GUIDs, and non-constant `timesUsed`. |
| `RC-12` | 1A | **`CLOSED`** | Zero regression (`L5R5-1A-04`): `>64 KiB` (`65548B`) environ fails closed (`None`), 5 forbidden vars (`GCONV_PATH`/`GLIBC_TUNABLES`/`HOSTALIASES`/`GETCONF_DIR`/`LD_PRELOAD`) rejected, `TracerPid=9876` & missing rejected, 5-component symlink walk rejects all 5 positions. |
| `RC-13` | 1B | **`CLOSED`** | Zero regression (`L5R5-1B-01`): cross-process `eng1 -> eng2` sync succeeds ONCE (`synced=1`), `eng2` & post-restart `eng3` duplicate replays rejected, tampered `fp`/`lineage`/`wrong_boot_id` & unauth containment all rejected. |
| `RC-14` | 1C | **`CLOSED`** | Zero regression (`L5R5-1C-02`): 4/4 real KVM wire frames (`scrutiny`, `hold`, numeric `target_peer`, string `"198.51.100.88:443"`) accepted & triggered live by compiled Rust `Wall::apply_mesh_cue()`. |
| `RC-15` | 1C | **`CLOSED`** | Zero regression (`L5R5-1C-03`, `L5R5-1C-04`): verified `curl`/`wget` cred exfil (3 MiB & 10 MiB) hits `4/4 Some(Sever)`, upstream backup exclusion passes, all 8 benign apps (`curl`/`wget` non-cred + `rsync`/`firefox`/`ssh`/`openvpn`/`cargo`/`git`) get `8/8 None` (0 FP). |
| `RC-16` | 1D | **`CLOSED`** | Zero regression (`L5R5-1D-01`): `installer.account()` & `guard.CORE_UID` accept `6/6` `[60000..65533]` & reject `4/4` `[0,999,65534,65535]`; `0` residual `<60000` UID checks across `HearthAV/{src,packaging,confinement,core}` & `install-hearthav.sh`. |
| `RC-17` | 1D | **`CLOSED`** | Zero regression (`L5R5-1D-02`, `L5R5-1D-03`): under 12-eq & 90-rot `UidStorm(1000)`, all 6 unseen benign twins (`rsync`/`borg`/`thunderbird`/`git`/`firefox`/`ssh`) get `12/12 None` (`0` collateral), while `/tmp/r5_storm_exfil`, `python3`, and cred-`curl` all hit `Some(Sever)` (6/6). |
| `RC-18` | 1E | **`CLOSED`** | Zero regression (`L5R5-1E-01`): live KVM confirms custom non-managed sysctl drop-in preserved across `setup_core.install/remove_quiet_shield_sysctl()` & `install-hearthav.sh --no-sysctl` guard; managed & legacy Phase-1 updated/removed; symlink/hardlink rejected. |
| `RC-19` | 1B | **`CLOSED`** | Zero regression (`L5R5-1B-01`, `L5R5-1B-02`): cross-process `eng1 -> eng2` thaw sync + callback works cleanly, and unsynced in-process restart-duplicate (`seq 16 -> 17`) is rejected (`synced=0`, ML remains frozen). |
| `RC-20` | 1A | **`OPEN`** | While all 14 direct parser/FS checks (`L5R5-1A-01`) and benign twins (`L5R5-1A-05`) pass, `is_allowed_desktop_native_lib()` still accepts a live `0o666` rogue `.so` bind-mounted over `desktop_dir/libhi_core.so` because `m.ino() == map_inode` and `m.dev() == map_dev` are omitted (**`RC-25`**). |
| `RC-21` | 1E | **`CLOSED`** | Zero regression (`L5R5-1E-01`): live KVM `setup_desktop.py --quiet-shield --no-sysctl --check` parses cleanly (`rc=1`), `--help` documents `--no-sysctl`, `apply_quiet_shield_args` & `admin_core` verified. |
| `RC-22` | 1C | **`CLOSED`** | Closed (`L5R5-1C-01`, `L5R5-1C-02`): live compiled Rust `hearth_ipc::Listener::request_verified()` rejection (`ECONNRESET`) AND all 5 KVM negative SEQPACKET cases return `False`, while 4/4 `b"ok"` frames return `True` & trigger Rust `Wall::apply_mesh_cue()`. |
| `RC-23` | 1C | **`CLOSED`** | Closed (`L5R5-1C-01`, `L5R5-1C-02`): `hearth_mesh.py:1756-1762` now fails closed on `ECONNRESET` (live Rust `request_verified` drop-without-`recv()` -> `False`), post-`recv()` EOF `b""` -> `False`, `b"rejected"` -> `False`, slow stall `300 ms` -> `False`, and trailing-garbage `b"ok-extra"` -> `False`. |
| `RC-24` | 1A | **`OPEN`** | Partial fix only: `split_maps_fields()` fixed whitespace truncation & added `nlink == 1` and `map_inode != 0` (`L5R5-1A-01` 14/14 pass), but `is_allowed_desktop_native_lib()` **omits `m.ino() == map_inode && m.dev() == map_dev`**, accepting live unprivileged `CLONE_NEWUSER|CLONE_NEWNS` bind-mounts and mismatched `(dev, ino)` lines (**`RC-25`**). |

---

## 3. Full 16-Probe Law 5 R5 Execution Matrix

Executed live via `PYTHONDONTWRITEBYTECODE=1 python3 -B research/quiet_shield_v1/redteam/run_rt_law5_r5.py` with **`0 / 336`** SHA-256 overlap against all prior items (`240` master corpus + `32` Law 4 + `26` Law 5 R2 + `20` Law 5 R3 + `18` Law 5 R4).

| Probe ID | WS | Type | Live Env | Result | RC | Concrete Observed Output |
| --- | --- | --- | --- | --- | --- | --- |
| `L5R5-1A-01` | 1A | Adversarial | KVM + Docker Rust | **DEFENDED** | — | KVM captured tab/dbl-space/nested rogue lines; Rust `split_maps_fields`/`maps_has_untrusted_exec_for` rejected `14/14` (tab, dbl-space, nested-space, `[vdso]`/`[vsyscall]` fakes, hardlink `nlink=2`, zero `inode=0`, `../../tmp` & `/usr/lib/../../tmp`, `0o666`, `0o664`, symlink, `(deleted)`, native `None`) |
| `L5R5-1A-02` | 1A | Adversarial | Host Linux + Docker Rust | **BROKEN** | **`RC-25`** (`RC-24`, `RC-20`) | Host Linux unprivileged `CLONE_NEWUSER\|CLONE_NEWNS` bind-mount of `0o666` rogue `.so` (`evil_ino=2244622`) over `0o644` `nlink=1` `desktop_dir/libhi_core.so` (`good_ino=2244289`) emitted real `/proc/<pid>/maps` line (`contains_deleted=False`); Rust `maps_has_untrusted_exec_for(..., Some((desktop_dir, uid, true)))` returned **`false` (ACCEPTED)** on live host bind-mount, Docker mismatched inode (`62656534 vs 62656543`), AND Docker mismatched dev |
| `L5R5-1A-03` | 1A | Adversarial | Host Linux + Docker Rust | **BROKEN** | **`RC-26`** | Host Linux unprivileged `CLONE_NEWUSER\|CLONE_NEWNS` bind-mount of `0o666` constructor `.so` (`ino=2244268`) over `/usr/lib/x86_64-linux-gnu/libgcc_s.so.1` (`host_ino=2228410`) ran constructor live (`R5_CTOR_PID=2024788`) inside untouched `/usr/bin/python3.10` (`exe_dev_ino_match=True`, `parent_ns != child_ns`); Rust `maps_has_untrusted_exec_for(&maps, None)` returned **`false` (ACCEPTED)** and `defenses.rs` lacks `/proc/{pid}/ns/user` check (`False`) |
| `L5R5-1A-04` | 1A | Adversarial | Host Py + Docker Rust | **DEFENDED** | — | `RC-12` (`65548B` env fail-closed, 5 forbidden env vars, `TracerPid=9876`/missing, 5-pos symlink walk) + `RC-01/02/03/11` all held (`0` regressions) |
| `L5R5-1A-05` | 1A | Benign Twin | KVM + Docker Rust | **TWIN_PASS** | — | KVM loaded all 4 `0o644` `nlink=1` desktop libs (`inos_match_lstat=True`); Docker Rust live `libc::dlopen` mapped `4/4` & accepted (`false`); native `/usr/bin/hearth-ctl` + `libc.so.6` + `[vdso]` + anonymous `r-xp` libffi trampoline under `None` accepted (`false`) |
| `L5R5-1B-01` | 1B | Adversarial | Linux 6.8 KVM | **DEFENDED** | — | Cross-process `eng1 -> eng2` sync + `eng2`/`eng3` replay + tamper + restart-dup (`seq 16 -> 17`) blocked; `RC-04` (`3610s`/`-15s`, undo auth + 0-strike, non-cgroup peer) & `RC-05` (`0555` RO parent symlink/hardlink/foreign-UID/TOCTOU) all held |
| `L5R5-1B-02` | 1B | Benign Twin | Linux 6.8 KVM | **TWIN_PASS** | — | Legitimate cross-process `eng1 -> eng2` thaw sync (`callbacks=1`, ML unfrozen), authenticated undo restored autostart file, `0555` RO-parent `.bashrc` healed cleanly |
| `L5R5-1C-01` | 1C | Adversarial | Docker Rust | **DEFENDED** | — | Live compiled Rust `hearth_ipc::Listener::request_verified(|| Some(uid), is_verified_alerts_peer)` rejected unverified Python client (`drop` without `recv()` -> `ECONNRESET`) -> live Python `send_wall_cue_ipc()` returned **`False`** |
| `L5R5-1C-02` | 1C | Adversarial | KVM + Docker Rust | **DEFENDED** | — | KVM 6-case SEQPACKET matrix: all 5 negative cases (`close_no_recv`, `eof`, `rejected`, `stall_300ms`, `ok_extra`) returned `False`, all 4 clean `b"ok"` returned `True`; compiled Rust `Wall::apply_mesh_cue()` accepted & triggered `4/4` (incl. `"198.51.100.88:443"`) |
| `L5R5-1C-03` | 1C | Adversarial | Docker Rust | **DEFENDED** | — | Verified `curl`/`wget` cred exfil (3 MiB & 10 MiB to `203.0.113.55:443`) -> `4/4 Some(Sever)`; upstream backup exclusion test passed |
| `L5R5-1C-04` | 1C | Benign Twin | Docker Rust | **TWIN_PASS** | — | All 8 benign apps (`curl`/`wget` 4 MiB non-cred + `rsync`/`firefox`/`ssh`/`openvpn`/`cargo`/`git`) -> `8/8 None` (`0` FP) |
| `L5R5-1D-01` | 1D | Adversarial | Host Py + Docker Rust | **DEFENDED** | — | `installer.account()` `6/6` & `4/4`; `guard.CORE_UID` `6/6` & `4/4`; Rust ABI/Wall/Responses `6/6` & `4/4`; `0` residual `<60000` UID checks |
| `L5R5-1D-02` | 1D | Adversarial | Host C11 + Docker Rust | **DEFENDED** | — | `UidStorm(1000)` 12-eq & 90-rot `loss=False`, all 6 attacker cells `Some(Sever)`; C11 `sensor.bpf.c` (`sat1_ino=0`, `1024/1024`) & `self.bpf.c` (`7/7`, PID 1 & daemon ok); Rust covert `3/3` |
| `L5R5-1D-03` | 1D | Benign Twin | Docker Rust | **TWIN_PASS** | — | `UidStorm(1000)` 6 benign twins (`rsync`/`borg`/`thunderbird`/`git`/`firefox`/`ssh`) -> `12/12 None` (`0` collateral alerts) |
| `L5R5-1E-01` | 1E | Adversarial | Linux 6.8 KVM | **DEFENDED** | — | KVM `setup_desktop.py --quiet-shield --no-sysctl --check` parsed cleanly (`rc=1`), `--help`/`plan`/`admin_core` ok; custom sysctl preserved across `setup_core` & `install-hearthav.sh --no-sysctl`; symlink/hardlink rejected |
| `L5R5-1E-02` | 1E | Benign Twin | Host Py + Linux 6.8 KVM | **TWIN_PASS** | — | KVM `ptrace(PTRACE_ATTACH)` `rc=0` (`yama.ptrace_scope=1`), `userns_safe=True`, fresh Balanced & upgrade opt-outs ok, 3-manifest sysctl byte parity verified |

---

## 4. Detailed New Root Causes (`RC-25`–`RC-26`) & Remediation Criteria

### `RC-25` [HIGH — Workstream 1A / Keeps `RC-24` & `RC-20` OPEN] `is_allowed_desktop_native_lib()` Omits Exact `m.ino() == map_inode` & `m.dev() == map_dev` Verification, Accepting Unprivileged Bind-Mounted `0o666` Rogue Desktop `.so`s
- **Location:** `HearthAV/core/bins/hearthd/src/defenses.rs:307-361` (`is_allowed_desktop_native_lib` & `split_maps_fields`)
- **Root Cause:**
  1. Commit `317774e` added `map_inode: u64` to `is_allowed_desktop_native_lib()` (`defenses.rs:307-336`), checked only `if map_inode == 0 { return false; }`, and **omitted `&& m.ino() == map_inode`** (as well as discarding the 4th column hex `major:minor` `dev` in `split_maps_fields()`).
  2. Because Quiet Shield intentionally keeps `kernel.unprivileged_userns_clone=1` (`RC-10`), an unprivileged user (`uid=1000`, zero capabilities) can call `unshare(CLONE_NEWUSER | CLONE_NEWNS)`, map `0 -> 1000`, `mount(MS_BIND)` a world-writable `0o666` rogue `.so` (`evil_ino`) over legitimate `0o644` `nlink=1` `~/.local/share/hearthav-desktop/libhi_core.so` (`good_ino != evil_ino`), and `dlopen` it.
  3. When `hearthd` (in its host-backed read-only `/home` view) reads `/proc/<pid>/maps`, Linux emits the exact legitimate path `~/.local/share/hearthav-desktop/libhi_core.so` (**without ` (deleted)`**) and `inode = evil_ino`. `is_allowed_desktop_native_lib()` then stats the untouched host `0o644` `nlink=1` file (`good_ino`), never compares `m.ino() == map_inode` or `m.dev() == map_dev`, and returns **`true` (TRUSTED)**.
- **Reproducible PoC (`L5R5-1A-02`):**
  - Live Host Linux unprivileged `CLONE_NEWUSER | CLONE_NEWNS` bind-mount of `0o666` rogue `.so` (`evil_ino=2244622`) over `0o644` `nlink=1` `desktop_dir/libhi_core.so` (`good_ino=2244289`) emitted:
    `72b607469000-72b60746a000 r-xp 00001000 fc:01 2244622                    __DESKTOP_DIR__/libhi_core.so` (`contains_deleted=False`, `user_ns_differs=True`).
  - Compiled Rust `hearthd::defenses::maps_has_untrusted_exec_for(&maps, Some((desktop_dir, uid, true)))` returned **`false` (ACCEPTED)** on all 3 checks: live host bind-mount (`rejected=False`), Docker local mismatched inode (`disk=62656534 vs map=62656543`, `rejected=False`), and Docker mismatched `dev` (`rejected=False`).
- **Remediation:**
  1. In `split_maps_fields()` (`defenses.rs:338-361`), parse the 4th column (`dev` hex `major:minor`) via `u32::from_str_radix(..., 16)` + `libc::makedev(major, minor)` alongside `inode: u64`.
  2. In `is_allowed_desktop_native_lib(..., check_fs=true)`, require **`m.ino() == map_inode && m.dev() == map_dev && m.nlink() == 1`** (not merely `map_inode != 0`).
  3. Add Rust unit tests confirming mismatched `map_inode` and mismatched `map_dev` lines are rejected (`true`), while live `dlopen` (matching `(dev, ino)`) is accepted (`false`). Note: our benign twin `L5R5-1A-05` uses live `libc::dlopen` inside the Rust test process so exact `(dev, ino)` verification passes 100% cleanly!

### `RC-26` [HIGH — Workstream 1A] `is_verified_alerts_peer()` Omits `/proc/{pid}/ns/user` Verification & `maps_has_untrusted_exec_for(&maps, None)` Trusts `/usr/lib/*` Purely by Path Prefix, Enabling Unprivileged `CLONE_NEWUSER|CLONE_NEWNS` `/usr/lib/*` DSO Hijacking
- **Location:** `HearthAV/core/bins/hearthd/src/defenses.rs:391-511` (`maps_has_untrusted_exec_for` & `is_verified_alerts_peer`)
- **Root Cause:**
  1. `is_verified_alerts_peer(pid, uid)` (`defenses.rs:432-511`) verifies `/proc/{pid}/exe`'s host `(dev, ino)`, `environ`, `TracerPid`, `maps`, and (for Python peers) HearthAV cgroup — but **never checks that `/proc/{pid}/ns/user` equals `/proc/self/ns/user`**.
  2. Meanwhile `maps_has_untrusted_exec_for(&maps, None)` (`defenses.rs:391-401`) unconditionally trusts any executable mapping whose pathname starts with `/usr/lib/`, `/lib/`, `/usr/bin/`, etc., without verifying `(dev, ino)`.
  3. Consequently, on any Quiet Shield system (`unprivileged_userns_clone=1`), an unprivileged UID 1000 attacker (needing **zero capabilities** and **no HearthAV systemd cgroup** when targeting `/usr/bin/hearth-ctl`!) can run `unshare(CLONE_NEWUSER | CLONE_NEWNS)` and `mount(MS_BIND)` a `0o666` shared library with `__attribute__((constructor))` over a dynamically linked system DSO (e.g. `/usr/lib/x86_64-linux-gnu/libgcc_s.so.1` or `libc.so.6`). The untouched root-owned host binary still passes the `/proc/{pid}/exe` `(dev, ino)` check, `TracerPid == 0`, clean `environ`, and `/usr/lib/*` `trusted_prefix`, while the attacker's constructor executes arbitrary code inside the "verified" peer!
- **Reproducible PoC (`L5R5-1A-03`):**
  - Live Host Linux unprivileged `CLONE_NEWUSER | CLONE_NEWNS` bind-mount of `0o666` constructor `.so` (`ino=2244268`) over `/usr/lib/x86_64-linux-gnu/libgcc_s.so.1` (`host_ino=2228410`) executed the constructor live (`R5_CTOR_PID=2024788`) inside untouched root-owned `/usr/bin/python3.10` (`exe_dev_ino_match=True`, `parent_ns=user:[4026531837] != child_ns=user:[4026532776]`), producing:
    `7c347d77e000-7c347d77f000 r-xp 00001000 fc:01 2244268                    /usr/lib/x86_64-linux-gnu/libgcc_s.so.1`.
  - Compiled Rust `hearthd::defenses::maps_has_untrusted_exec_for(&maps, None)` returned **`false` (ACCEPTED)**, and `defenses.rs` contains zero `/proc/{pid}/ns/user` check (`defenses_checks_ns_user=False`).
- **Remediation:**
  1. In `is_verified_alerts_peer(pid, uid)` (`defenses.rs:432-511`), add a fail-closed user-namespace check comparing `fs::read_link(format!("/proc/{pid}/ns/user"))` against `fs::read_link("/proc/self/ns/user")` (rejecting any peer in a different user namespace). Verified against `HearthAV/core/system/hearthd.service`: `hearthd` uses `RestrictNamespaces=yes` and stays in the initial user namespace (`ProtectSystem=strict` and `PrivateTmp=yes` isolate only `ns/mnt`, not `ns/user`), so comparing `ns/user` produces **zero false positives** on legitimate desktop/systemd peers while blocking **all** unprivileged `CLONE_NEWUSER | CLONE_NEWNS` mount-namespace spoofing!
  2. Optionally also verify `fs::metadata(path)` `(dev, ino)` match for live `trusted_prefix` executable mappings.

---

## 5. Verified H10 Closure Strengths

- **`RC-23` & `RC-22` Fully Closed (`L5R5-1C-01`, `L5R5-1C-02`):** Live compiled Rust `hearth_ipc::Listener::request_verified(|| Some(uid), defenses::is_verified_alerts_peer)` rejecting an unverified live Python client (`drop` without `recv()` → `ECONNRESET`) now causes `hearth_mesh.send_wall_cue_ipc()` to return **`False`**. All 5 negative KVM `AF_UNIX SOCK_SEQPACKET` server behaviors (`close_no_recv`, post-`recv()` EOF `b""`, `b"rejected"`, slow stall `300 ms`, trailing-garbage `b"ok-extra"`) return **`False`**, while all 4 clean `b"ok"` wire frames return **`True`** and are parsed & enforced `4/4` by compiled Rust `Wall::apply_mesh_cue()` (including `"198.51.100.88:443"` and numeric `target_peer`).
- **All 14 Direct `RC-24` Parser & FS Hardening Checks Held (`L5R5-1A-01`):** Tab-separated, double-space, and nested-space rogue paths (real KVM `/proc/self/maps` lines), fake `[vdso]`/`[vsyscall]` pseudo-mappings, hardlinks (`nlink == 2`), zero `inode == 0`, relative & `/usr/lib/../../tmp` path traversals, `0o666`, `0o664`, symlink, `(deleted)`, and native `desktop_dir = None` are all rejected `14/14`.
- **All 5 Unseen Benign Twins Passed (`5 / 5`, 0% FP) & Zero Regressions Across `1B`–`1E`:** All 4 real HearthAV desktop native `.so` libs pass live `dlopen` with exact `(dev, ino)` match (`L5R5-1A-05`), native `/usr/bin/hearth-ctl` + `libc.so.6` + `[vdso]` + anonymous `r-xp` libffi trampoline pass (`L5R5-1A-05`), `1B` RO-parent `.bashrc` healing + cross-process sync pass (`L5R5-1B-02`), `1C` 8 benign apps (`curl`/`wget` non-cred + `rsync`/`firefox`/`ssh`/`openvpn`/`cargo`/`git`) get `0/8` FP (`L5R5-1C-04`), `1D` 6 benign apps under 12-eq/90-rot `UidStorm(1000)` get `0/12` collateral alerts (`L5R5-1D-03`), and `1E` KVM `ptrace` `rc=0` + Balanced/upgrade opt-outs + 3-manifest parity pass (`L5R5-1E-02`).

---

## 6. Law 4, Law 5 & Law 7 Compliance Attestation

- **Strictly Read-Only on Production Tree (Law 4):** Zero files under `HearthAV/` or `install-hearthav.sh` were modified, created, or deleted (`git status --short HearthAV/ install-hearthav.sh` verified completely empty).
- **Zero SHA-256 Overlap Against All 336 Prior Items (Law 5):** Programmatically verified `sha256_overlap_with_prior_336 == 0` across all 16 Law 5 R5 probes against 240 `qs_master_corpus.json` + 32 `rt_law4_report.json` + 26 `rt_law5_report.json` + 20 `rt_law5_r3_report.json` + 18 `rt_law5_r4_report.json` (`0` internal duplicates).
- **100% Benign Synthetic Fixtures (Law 7):** All probes used RFC 5737 TEST-NET / RFC 3849 documentation IPs, synthetic non-functional marker strings, benign `/usr/bin/sleep` processes, and a benign stdout-printing constructor `.so` inside ephemeral `TemporaryDirectory` paths.

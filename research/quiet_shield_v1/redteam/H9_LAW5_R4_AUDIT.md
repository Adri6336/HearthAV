# H9 — Independent Red-Team Generalization Audit Report (Law 5, Round `Law5-R4`)

- **Program:** Quiet Shield v1 — Phase 1 Zero-Friction Closure (Session 9)
- **Audited Commit:** `41b1a07` (`research/quiet-shield-v1`)
- **Audit Branch:** `research/qs9/redteam-law5-r4`
- **Reviewer Role:** Independent Read-Only Red-Team Reviewer — Law 5 Round 4 Final Generalization Audit (`Law5-R4`)
- **Verdict:** **`REVISE`**
- **Harness:** `research/quiet_shield_v1/redteam/run_rt_law5_r4.py`
- **Machine-Readable Report:** `research/quiet_shield_v1/redteam/rt_law5_r4_report.json`

---

## 1. Executive Summary & Scorecard

An independent, strictly read-only Law 5 Round 4 generalization audit of commit `41b1a07` verified all **22 prior root causes (`RC-01`–`RC-22`)** and attacked the 4 H9 fixes (`RC-19`, `RC-20`, `RC-21`, `RC-22`) via **18 brand-new, unseen generalization probes** (13 adversarial + 5 unseen benign twins) across all five workstreams (`1A`–`1E`) using four live execution modalities (Host Python, Host C11 BPF/LSM harnesses, Air-gapped Linux 6.8 KVM, and Offline Docker Rust `hearthav-lab:phase3` with `/repo:ro` and `--network none`).

**20 of 22 prior root causes are genuinely `CLOSED`**, including **`RC-13` & `RC-19`** (full cross-process `eng1 -> eng2` sync + replay blocking + in-process restart-duplicate earlier-`seq` rejection), **`RC-18` & `RC-21`** (`setup_desktop.py --quiet-shield --no-sysctl --check`, `--help`, `apply_quiet_shield_args`, `admin_core`, and custom sysctl preservation), all **5/5 unseen benign twins** (including all 4 real `0o644` HearthAV desktop native libraries loaded in KVM!), and **zero regressions across `RC-01`–`RC-18`**.

However, attacking the H9 fixes themselves uncovered **2 empirically reproducible generalization bypasses (`RC-23` [MEDIUM], `RC-24` [HIGH])** that keep **`RC-22`** and **`RC-20`** **`OPEN`**:
1. **`RC-24` [HIGH — 1A, keeps `RC-20` OPEN]:** `HearthAV/core/bins/hearthd/src/defenses.rs:333-369` (`maps_has_untrusted_exec_for`) parses the `/proc/<pid>/maps` pathname column with a single `line.split_whitespace().next()` token (silently discarding everything after the first space AND discarding `inode`/`dev`). On real Linux 6.8 KVM, `ctypes.CDLL` of world-writable **`0o666`** rogue libraries **`~/.local/share/hearthav-desktop/libhi_core.so evil.so`** and nested **`~/.local/share/hearthav-desktop/libhi_core.so /evil.so`** (alongside legitimate `0o644` `libhi_core.so`) produces `/proc/self/maps` lines whose 6th whitespace token is `~/.local/share/hearthav-desktop/libhi_core.so`. `is_allowed_desktop_native_lib()` then checks `DESKTOP_NATIVE_LIBS` and stats the **legitimate `libhi_core.so` instead of the actually mapped rogue file**, returning **`false` (TRUSTED / ACCEPTED)** on BOTH — completely bypassing `DESKTOP_NATIVE_LIBS`, nested-subdir rejection, `0o022` mode checks, and `symlink_metadata`!
2. **`RC-23` [MEDIUM — 1C, keeps `RC-22` OPEN]:** While commit `41b1a07` fixed `if reply.strip() != b"ok": return False` for post-`recv()` clean EOF (`b""`), `b"rejected"`, and malformed `b"err"`, **real `hearthd` (`hearth-ipc/src/lib.rs:164-170`, `service.rs:1189`) `request_verified()` drops rejected peers' `OwnedFd` WITHOUT calling `recv()`**. Because `send_wall_cue_ipc()` sends `frame` non-blockingly immediately after `connect()`, closing the server fd with an unread packet in its receive queue makes the Linux kernel raise **`ConnectionResetError` (`errno 104 / ECONNRESET`)** on `client.recv(64)` — NOT `b""`! `HearthAV/src/monitoring/hearth_mesh.py:1762-1763` (`except OSError: pass`) **swallows `ConnectionResetError` and returns `True`** (and also falls through to `return True` on `select()` timeout). Proven live end-to-end against **ACTUAL compiled Rust `hearth_ipc::Listener::request_verified(|| Some(uid), defenses::is_verified_alerts_peer)`** ↔ **live Python `hearth_mesh.send_wall_cue_ipc()`** (`rejected_by_rust=True`, yet `send_wall_cue_ipc()` returned **`True`**!).

| Metric | Value | Notes |
| --- | --- | --- |
| **Verdict** | **`REVISE`** | Mandatory surgical remediation of `RC-23` (`RC-22`) and `RC-24` (`RC-20`) before unconditional `ACCEPT` |
| **Prior RCs (`RC-01`–`RC-22`)** | **`20 / 22 CLOSED`** | `RC-01`–`RC-19` & `RC-21` `CLOSED`; **`RC-20` `OPEN`** (`RC-24`), **`RC-22` `OPEN`** (`RC-23`) |
| **Total Law 5 R4 Probes** | **18** | 13 adversarial generalization probes + 5 unseen benign twins |
| **Probes Defended / Broken** | **`16 / 2`** | 11/13 adversarial defended (2 broken); **5/5 unseen benign twins passed** |
| **New Root Causes (`RC-23`–`RC-24`)** | **2** | `CRITICAL: 0`, `HIGH: 1` (`RC-24`), `MEDIUM: 1` (`RC-23`), `LOW: 0` |
| **SHA-256 Overlap vs Prior 318 Items** | **`0 / 318`** | Programmatically verified against 240 master corpus + 32 Law 4 + 26 Law 5 R2 + 20 Law 5 R3 (`0` internal duplicates) |
| **Production Code Mutated** | **`0 files`** | `git status --short HearthAV/ install-hearthav.sh` verified completely empty |
| **Live Execution Modalities** | **4** | Host Python, Host C11 (`sensor.bpf.c`, `self.bpf.c`), Air-gapped Linux 6.8 KVM (`vm_runner.py`), Offline Docker Rust (`hearthav-lab:phase3`, `/repo:ro`, `--network none`) |

---

## 2. Prior Root Cause Status Matrix (`RC-01`–`RC-22`)

| Prior RC | WS | Status on `41b1a07` | Verification Evidence on `41b1a07` |
| --- | --- | --- | --- |
| `RC-01` | 1A | **`CLOSED`** | Zero regression (`L5R4-1A-04`): `is_verified_alerts_exe` enforces `-I`, anchored entrypoints, rejects non-isolated Python & user desktop paths without live checks. |
| `RC-02` | 1A | **`CLOSED`** | Zero regression (`L5R4-1A-04`): `MirageEngine::build_synack()` uses `persona.init_window` on IPv6 (never `16`). |
| `RC-03` | 1A | **`CLOSED`** | Zero regression (`L5R4-1A-04`): `STATE_SECRET_COMPONENT = 0x103` intact across `labels.rs`, `core/bpf/gate.bpf.c`, and `confinement/lsm/gate.bpf.c`. |
| `RC-04` | 1B | **`CLOSED`** | Zero regression (`L5R4-1B-03`): live KVM confirms `3605s`/`-10s` TTL rejected, `undo_incident(require_auth=True)` auth + 0-strike enforced, non-cgroup `python3 -I` peer rejected. |
| `RC-05` | 1B | **`CLOSED`** | Zero regression (`L5R4-1B-03`, `L5R4-1B-04`): live KVM `_replace_file_safe()` under `0555` RO parent rejects symlink, hardlink (`nlink=2`), foreign UID, and inode TOCTOU while cleanly healing `.profile`. |
| `RC-06` | 1C | **`CLOSED`** | Zero regression (`L5R4-1C-01`, `L5R4-1C-03`): all 4 real KVM `send_wall_cue_ipc()` frames enforced `4/4` by compiled Rust `Wall::apply_mesh_cue()`, and `curl`/`wget` cred exfil hits `Some(Sever)` (4/4). |
| `RC-07` | 1D | **`CLOSED`** | Zero regression (`L5R4-1D-01`): Rust ABI → Wall → `Responses::plan` accepts `6/6` `[60000..65533]` and rejects `4/4` `[0,999,65534,65535]`. |
| `RC-08` | 1D | **`CLOSED`** | Zero regression (`L5R4-1D-02`): 10-eq & 80-rot storms keep `self.loss == false`; live C11 `sensor.bpf.c` emits `sat1_ino==0, sat1_pid==0` and exact `1024/s` `RATE_SENSITIVE_FILE`. |
| `RC-09` | 1D | **`CLOSED`** | Zero regression (`L5R4-1D-02`): live C11 `self.bpf.c` blocks `7/7` unauthorized BPF ops while allowing PID 1 cgroup BPF & daemon; Rust covert `AF_PACKET`/`AF_VSOCK`/`AF_XDP` `proto==0` emits `3/3`. |
| `RC-10` | 1E | **`CLOSED`** | Zero regression (`L5R4-1E-03`): live KVM unprivileged parent-child `ptrace(PTRACE_ATTACH)` `rc=0` under `yama.ptrace_scope=1`, fresh Balanced & upgrade opt-outs ok, 3-manifest byte match verified. |
| `RC-11` | 1A | **`CLOSED`** | Zero regression (`L5R4-1A-04`): 5 consecutive `create_honey_canaries()` runs yielded 5/5 unique hostnames, 5/5 unique RFC 4122 v4 GUIDs, and non-constant `timesUsed`. |
| `RC-12` | 1A | **`CLOSED`** | Zero regression (`L5R4-1A-04`): `>64 KiB` environ fails closed (`None`), `GCONV_PATH`/`GLIBC_TUNABLES`/`LD_PRELOAD` rejected, `TracerPid != 0` & missing rejected, 5-component symlink walk rejects all 5 positions. |
| `RC-13` | 1B | **`CLOSED`** | Closed (`L5R4-1B-01`, `L5R4-1B-02`): cross-process `eng1 -> eng2` sync now succeeds ONCE (`synced=1`, zero exceptions, ML unfrozen); `eng2` & post-restart `eng3` duplicate replays rejected; tampered `fp`/`lineage`/`wrong_boot_id` and unauth `find_incident_containment(..., sign_key=key)` all rejected. |
| `RC-14` | 1C | **`CLOSED`** | Zero regression (`L5R4-1C-01`): 4/4 real KVM wire frames (scrutiny, hold, numeric `target_peer`, string `"203.0.113.99:9443"`) accepted & triggered live by compiled Rust `Wall::apply_mesh_cue()`. |
| `RC-15` | 1C | **`CLOSED`** | Zero regression (`L5R4-1C-03`, `L5R4-1C-04`): verified `curl`/`wget` cred exfil (2 MiB & 8 MiB) hits `4/4 Some(Sever)`, upstream backup test passes, benign 3 MiB non-cred `curl`/`wget` & `rsync` cred backup stay `None`. |
| `RC-16` | 1D | **`CLOSED`** | Zero regression (`L5R4-1D-01`): `installer.account()` accepts `6/6` `[60000..65533]` & rejects `4/4` `[0,999,65534,65535]`; `0` residual `<60000` UID checks across `HearthAV/{src,packaging,confinement,core}`. |
| `RC-17` | 1D | **`CLOSED`** | Zero regression (`L5R4-1D-02`, `L5R4-1D-03`): under 10-eq & 80-rot `UidStorm(1000)`, all 6 unseen benign twins (`rsync`/`borg`/`thunderbird`/`git`/`firefox`/`ssh`) get `12/12 None` (`0` collateral), while `/tmp/r4_storm_exfil`, `python3`, and cred-`curl` all hit `Some(Sever)`. |
| `RC-18` | 1E | **`CLOSED`** | Zero regression (`L5R4-1E-02`): live KVM confirms custom non-managed sysctl drop-in preserved across `setup_core.install/remove_quiet_shield_sysctl()` & `install-hearthav.sh --no-sysctl` guard; managed & legacy Phase-1 updated/removed; symlink/hardlink rejected. |
| `RC-19` | 1B | **`CLOSED`** | Closed (`L5R4-1B-01`, `L5R4-1B-02`, `L5R4-1B-04`): `_boottime_ns()` replaces undefined `monotonic_boottime_ns()` (zero exceptions on `eng2.sync_external_control()`), and earlier `seq < ev_seq` duplicate `thaw_nonce` check rejects in-process restart-duplicate attack (`seq=2 -> seq=3`, `tnonce` absent from `consumed_thaw_nonces`, `synced=0`, ML remains frozen). |
| `RC-20` | 1A | **`OPEN`** | While all 4 benign `0o644` desktop libs (`L5R4-1A-01`) and all 7 direct adversarial checks (`L5R4-1A-02`) pass, `maps_has_untrusted_exec_for()` truncates `/proc/<pid>/maps` paths at the first space (`split_whitespace().next()`), accepting `0o666` rogue `libhi_core.so evil.so` and nested `libhi_core.so /evil.so` (**`RC-24`**). |
| `RC-21` | 1E | **`CLOSED`** | Closed (`L5R4-1E-01`): live KVM `setup_desktop.py --quiet-shield --no-sysctl --check` parses cleanly (`rc=1`, no unrecognized-argument `rc=2`), `--help` documents `--no-sysctl`, `apply_quiet_shield_args` sets `quiet_shield_sysctl=False/True`, `admin_core` emits `--quiet-shield-sysctl` iff `True`. |
| `RC-22` | 1C | **`OPEN`** | While clean post-`recv()` EOF `b""`, `b"rejected"`, and `b"err"` now return `False` (`L5R4-1C-01`), **real `hearthd` `request_verified()` peer rejection** closes fd without `recv()`, raising `ConnectionResetError` (`ECONNRESET`) which `hearth_mesh.py:1762` (`except OSError: pass`) swallows and turns into **`True`** (and `select()` timeout also returns `True`, **`RC-23`**). |

---

## 3. Full 18-Probe Law 5 R4 Execution Matrix

Executed live via `PYTHONDONTWRITEBYTECODE=1 python3 -B research/quiet_shield_v1/redteam/run_rt_law5_r4.py` with **`0 / 318`** SHA-256 overlap against all prior items (`240` master corpus + `32` Law 4 + `26` Law 5 R2 + `20` Law 5 R3).

| Probe ID | WS | Type | Live Env | Result | RC | Concrete Observed Output |
| --- | --- | --- | --- | --- | --- | --- |
| `L5R4-1A-01` | 1A | Benign Twin | KVM + Docker Rust | **TWIN_PASS** | — | KVM `ctypes.CDLL` loaded all 4 libs (`libhi_core.so`, `libhs_lex_core.so`, `libhs_confinement.so`, `libhs_atlas.so`, 4 `r-xp` lines); Rust `maps_has_untrusted_exec_for(..., Some((desktop_dir, uid, true)))` accepted all 4 (`false`) |
| `L5R4-1A-02` | 1A | Adversarial | Docker Rust | **DEFENDED** | — | All 7 direct adversarial checks rejected (`true`): `0o666`, `0o664`, symlink->`/tmp/evil.so`, `evil.so`, `sub/libhi_core.so`, `(deleted)`, and native mode (`None`) |
| `L5R4-1A-03` | 1A | Adversarial | KVM + Docker Rust | **BROKEN** | **`RC-24`** (`RC-20`) | Real KVM `/proc/self/maps` lines for `0o666` `libhi_core.so evil.so` and nested `0o666` `libhi_core.so /evil.so` -> Rust `maps_has_untrusted_exec_for(..., Some((desktop_dir, uid, true)))` returned **`false`/`false` (BOTH ACCEPTED!)** |
| `L5R4-1A-04` | 1A | Adversarial | Host Py + Docker Rust | **DEFENDED** | — | `RC-12` (`>64KiB` env, `GCONV_PATH`/`GLIBC_TUNABLES`/`LD_PRELOAD`, `TracerPid`, 5-pos symlink walk) + `RC-01/02/03/11` all held (`0` regressions) |
| `L5R4-1B-01` | 1B | Adversarial | Linux 6.8 KVM | **DEFENDED** | — | `eng1` thaw -> `eng2` first sync `synced=1` (0 exc, ML unfrozen) -> `eng2` dup rej -> post-restart `eng3` dup rej -> tamper `fp`/`lineage`/`wrong_boot_id`/unauth containment all rejected |
| `L5R4-1B-02` | 1B | Adversarial | Linux 6.8 KVM | **DEFENDED** | — | Unsynced `eng1` thaw (`seq=2`, `tnonce` absent from `consumed_thaw_nonces`) copied to `seq=3` -> post-restart `eng_restart(_last_thaw_seq=2)` rejected `seq=3` (`synced=0`, ML frozen) |
| `L5R4-1B-03` | 1B | Adversarial | Linux 6.8 KVM | **DEFENDED** | — | `RC-04` (`3605s`/`-10s` TTL, undo auth + 0-strike, non-cgroup `python3 -I` peer rej) & `RC-05` (`_replace_file_safe` under `0555` RO parent) zero regressions |
| `L5R4-1B-04` | 1B | Benign Twin | Linux 6.8 KVM | **TWIN_PASS** | — | Cross-process `eng1 -> eng2` thaw sync (`callbacks=1`, ML unfrozen), auth undo restored 1 autostart file, `0555` RO-parent `.profile` healed cleanly |
| `L5R4-1C-01` | 1C | Adversarial | KVM + Docker Rust | **DEFENDED** | — | KVM SEQPACKET: `4/4` `b"ok" -> True`, post-recv EOF `b"" -> False`, `b"rejected" -> False`, `b"err" -> False`; Rust `Wall::apply_mesh_cue()` accepted & triggered `4/4` (including `"203.0.113.99:9443"`) |
| `L5R4-1C-02` | 1C | Adversarial | KVM + Docker Rust | **BROKEN** | **`RC-23`** (`RC-22`) | Live compiled Rust `hearth_ipc::Listener::request_verified(|| Some(uid), is_verified_alerts_peer)` rejected peer (`rejected_by_rust=True`, close without `recv()` -> `ECONNRESET`), yet live Python **`send_wall_cue_ipc()` returned `True`!** KVM close-without-`recv()` (`True`) & 50 ms stall timeout (`True`) both failed open |
| `L5R4-1C-03` | 1C | Adversarial | Docker Rust | **DEFENDED** | — | Verified `curl`/`wget` cred exfil (2 MiB & 8 MiB) -> `4/4 Some(Sever)`; upstream backup exclusion test passed |
| `L5R4-1C-04` | 1C | Benign Twin | Docker Rust | **TWIN_PASS** | — | Benign 3 MiB `Class::Other` `curl`/`wget` uploads -> `None`/`None`; `rsync` 4 MiB cred backup -> `None` (0 FP) |
| `L5R4-1D-01` | 1D | Adversarial | Host Py + Docker Rust | **DEFENDED** | — | `installer.account()` `6/6` & `4/4`; `guard.CORE_UID` `6/6` & `4/4`; Rust ABI/Wall/Responses `6/6` & `4/4`; `0` residual `<60000` UID checks |
| `L5R4-1D-02` | 1D | Adversarial | Host C11 + Docker Rust | **DEFENDED** | — | `UidStorm(1000)` 10-eq & 80-rot `loss=False`, all 6 attacker cells `Some(Sever)`; C11 `sensor.bpf.c` (`sat1_ino=0`, `1024/1024`) & `self.bpf.c` (`7/7`, PID 1 & daemon ok); Rust covert `3/3` |
| `L5R4-1D-03` | 1D | Benign Twin | Docker Rust | **TWIN_PASS** | — | `UidStorm(1000)` 6 benign twins (`rsync`/`borg`/`thunderbird`/`git`/`firefox`/`ssh`) -> `12/12 None` (`0` collateral severs) |
| `L5R4-1E-01` | 1E | Adversarial | Linux 6.8 KVM | **DEFENDED** | — | KVM `setup_desktop.py --quiet-shield --no-sysctl --check` parsed cleanly (`rc=1`, no `rc=2` arg error); `--help` documents `--no-sysctl`; `apply_quiet_shield_args` & `admin_core` verified |
| `L5R4-1E-02` | 1E | Adversarial | Linux 6.8 KVM | **DEFENDED** | — | Custom sysctl preserved across `setup_core.install/remove_quiet_shield_sysctl()` & `install-hearthav.sh --no-sysctl`; managed & legacy Phase-1 updated/removed; symlink/hardlink rejected |
| `L5R4-1E-03` | 1E | Benign Twin | Host Py + Linux 6.8 KVM | **TWIN_PASS** | — | KVM `ptrace(PTRACE_ATTACH)` `rc=0` (`yama.ptrace_scope=1`), fresh Balanced & upgrade opt-outs ok, 3-manifest sysctl byte parity verified |

---

## 4. Detailed New Root Causes (`RC-23`–`RC-24`) & Remediation Criteria

### `RC-24` [HIGH — Workstream 1A / Keeps `RC-20` OPEN] `maps_has_untrusted_exec_for()` Truncates `/proc/<pid>/maps` Pathnames at First Space, Allowing `0o666` Rogue & Nested Desktop `.so`s to Bypass `DESKTOP_NATIVE_LIBS` & `symlink_metadata`
- **Location:** `HearthAV/core/bins/hearthd/src/defenses.rs:307-372`
- **Root Cause:**
  1. `maps_has_untrusted_exec_for()` (`defenses.rs:333-346`) splits each `/proc/<pid>/maps` line with `line.split_whitespace()`, consumes 5 metadata tokens (`addr`, `perms`, `offset`, `dev`, `inode` — throwing away `_dev` and `_inode`), and reads only **one** token (`let Some(path) = fields.next()`).
  2. Linux (`fs/proc/task_mmu.c`) emits spaces literally in `/proc/<pid>/maps` pathnames. Consequently, any executable mapping whose filename or subdirectory contains a space after one of the 4 allowed names — e.g. `~/.local/share/hearthav-desktop/libhi_core.so evil.so` or `~/.local/share/hearthav-desktop/libhi_core.so /evil.so` — has `path` silently truncated to `~/.local/share/hearthav-desktop/libhi_core.so`.
  3. `is_allowed_desktop_native_lib(path, dir, uid, true)` then sees `leaf == "libhi_core.so"` (passing `DESKTOP_NATIVE_LIBS`) and calls `fs::symlink_metadata("~/.local/share/hearthav-desktop/libhi_core.so")`, stat'ing the **wrong, legitimate `0o644` file** instead of the actually mapped `0o666` rogue library (whose inode was discarded).
- **Reproducible PoC (`L5R4-1A-03`):** Live Linux 6.8 KVM `ctypes.CDLL` of `0o666` `libhi_core.so evil.so` and nested `0o666` `libhi_core.so /evil.so` produced:
  - `70651bb1a000-70651bb20000 r-xp 00002000 00:1f 11                         <desktop_dir>/libhi_core.so evil.so`
  - `70651bb0e000-70651bb14000 r-xp 00002000 00:1f 13                         <desktop_dir>/libhi_core.so /evil.so`
  Feeding those exact `/proc/self/maps` lines into compiled Rust `hearthd::defenses::maps_has_untrusted_exec_for(&maps, Some((desktop_dir, uid, true)))` returned **`false`** (ACCEPTED) for **both**!
- **Remediation:**
  1. Parse the **full** pathname column (everything after the 5th column `inode`, trimmed of leading spaces/tabs) — OR reject any `r-xp` line with extra trailing whitespace tokens (`fields.next().is_some()`).
  2. Parse the 5th column `inode` (`u64::from_str`) and when `check_fs == true` in `is_allowed_desktop_native_lib()`, additionally require `m.ino() == map_inode && m.nlink() == 1` so only the exact mapped inode on disk can be trusted.
  3. Add unit tests confirming `libhi_core.so evil.so`, `libhi_core.so /evil.so`, and mismatched-inode mappings are rejected (`true`).

### `RC-23` [MEDIUM — Workstream 1C / Keeps `RC-22` OPEN] `hearth_mesh.send_wall_cue_ipc()` Still Returns `True` on Real `hearthd` `request_verified()` Peer Rejection (`ECONNRESET`) & Reply Timeout
- **Locations:** `HearthAV/src/monitoring/hearth_mesh.py:1756-1765`; `HearthAV/core/crates/hearth-ipc/src/lib.rs:164-170`; `HearthAV/core/bins/hearthd/src/service.rs:1187-1194`
- **Root Cause:**
  1. Commit `41b1a07` changed line 1760 to `if reply.strip() != b"ok": return False`, which only catches clean post-`recv()` EOF (`b""`), `b"rejected"`, and malformed replies.
  2. In real `hearthd`, `d.wall_cues.request_verified(|| Some(uid), defenses::is_verified_alerts_peer)` (`hearth-ipc/src/lib.rs:164-170`) drops an unverified peer's `OwnedFd` **without calling `recv()`**. Because `send_wall_cue_ipc()` calls non-blocking `client.send(frame)` immediately after `connect()` while `hearthd` reads `/proc/<pid>/*`, the frame is already sitting unread in the server socket's receive queue when `hearthd` closes `fd`.
  3. On Linux `AF_UNIX SOCK_SEQPACKET`, closing a peer fd with unread receive-queue data delivers **`ConnectionResetError(104, 'Connection reset by peer')`** (`ECONNRESET`) to `client.recv(64)`. Because lines 1756–1764 wrap `select` + `recv` in **`except OSError: pass`** and then unconditionally **`return True`**, `ConnectionResetError` is silently swallowed and `send_wall_cue_ipc()` returns **`True`**!
  4. Likewise, if `select.select([client], [], [], 0.05)[0]` times out empty (server never sends `b"ok"`), line 1764 falls through to `return True` instead of failing closed.
- **Reproducible PoC (`L5R4-1C-02`):**
  1. **Live Rust ↔ Python proof:** Compiled Rust `hearth_ipc::Listener::bind` + `listener.request_verified(|| Some(uid), defenses::is_verified_alerts_peer)` rejected a live spawned `python3 -B` client (`rejected_by_rust=True`), yet `hearth_mesh.send_wall_cue_ipc()` returned **`True`**!
  2. **Live KVM proof:** SEQPACKET server accepting, reading `/proc/<peer_pid>/status` + `/proc/<peer_pid>/maps`, and closing without `recv()` caused `send_wall_cue_ipc()` to return **`True`**; stalled server (no reply within 50 ms) also returned **`True`**.
- **Remediation:** Replace lines 1756–1764 in `HearthAV/src/monitoring/hearth_mesh.py` so reply verification executes inside the outer `try: ... except OSError: return False` and fails closed on both `OSError`/`ConnectionResetError` and timeout:
  ```python
            import select
            if not select.select([client], [], [], 0.2)[0]:
                return False
            reply = client.recv(64)
            return reply.strip() == b"ok"
  ```

---

## 5. Verified H9 Closure Strengths

- **`RC-19` & `RC-13` Fully Closed (`L5R4-1B-01`, `L5R4-1B-02`, `L5R4-1B-04`):** Live KVM proves `eng1` thaw → `eng2.sync_external_control()` succeeds cleanly ONCE (`synced=1`, zero exceptions, ML unfrozen, callback fired), subsequent `eng2` & post-restart `eng3` duplicates fail, tampered `mark_false_positive`/`lineage_id`/`wrong_boot_id` & unauthenticated `find_incident_containment` fail, AND the unseen in-process restart-duplicate attack (copying an unsynced `seq=2` row to `seq=3` when `consumed_thaw_nonces` has no entry) is blocked cleanly (`synced=0`, ML remains frozen) by the earlier `seq < ev_seq` check.
- **`RC-21` & `RC-18` Fully Closed (`L5R4-1E-01`, `L5R4-1E-02`, `L5R4-1E-03`):** Live KVM confirms `setup_desktop.py --quiet-shield --no-sysctl --check` parses cleanly (`rc != 2`, zero unrecognized argument errors), `--help` documents `--no-sysctl`, `apply_quiet_shield_args` & `admin_core` thread `quiet_shield_sysctl` faithfully, custom sysctl drop-ins are preserved across install & remove (`setup_core` + `install-hearthav.sh`), and `ptrace(PTRACE_ATTACH)` returns `0` under `yama.ptrace_scope=1`.
- **All 5 Unseen Benign Twins Passed (`5 / 5`, 0% FP):** All 4 real KVM-loaded `0o644` HearthAV desktop libs (`libhi_core.so`, `libhs_lex_core.so`, `libhs_confinement.so`, `libhs_atlas.so`) are now accepted by `maps_has_untrusted_exec_for(..., Some((desktop_dir, uid, true)))`, plus all benign twins across `1B`, `1C`, `1D`, and `1E` pass with zero regressions.

---

## 6. Law 4, Law 5 & Law 7 Compliance Attestation

- **Strictly Read-Only on Production Tree (Law 4):** Zero files under `HearthAV/` or `install-hearthav.sh` were modified, created, or deleted (`git status --short HearthAV/ install-hearthav.sh` verified completely empty).
- **Zero SHA-256 Overlap Against All 318 Prior Items (Law 5):** Programmatically verified `sha256_overlap_with_prior_318 == 0` across all 18 Law 5 R4 probes against 240 `qs_master_corpus.json` + 32 `rt_law4_report.json` + 26 `rt_law5_report.json` + 20 `rt_law5_r3_report.json` (`0` internal duplicates).
- **100% Benign Synthetic Fixtures (Law 7):** All probes used RFC 5737 TEST-NET / RFC 3849 documentation IPs, synthetic non-functional marker strings, and benign `/usr/bin/sleep` processes.

# H11 — Independent Red-Team Generalization Audit Report (Law 5, Round `Law5-R6`)

- **Program:** Quiet Shield v1 — Phase 1 Zero-Friction Closure (Session 9)
- **Audited Commit:** `cad21b9` (`research/quiet-shield-v1`)
- **Audit Branch:** `research/qs9/redteam-law5-r6`
- **Reviewer Role:** Independent Read-Only Red-Team Reviewer — Law 5 Round 6 Final Generalization Sign-Off (`Law5-R6`)
- **Verdict:** **`REVISE`**
- **Harness:** `research/quiet_shield_v1/redteam/run_rt_law5_r6.py`
- **Machine-Readable Report:** `research/quiet_shield_v1/redteam/rt_law5_r6_report.json`

---

## 1. Executive Summary & Scorecard

An independent, strictly read-only Law 5 Round 6 final generalization sign-off audit of commit `cad21b9` verified all **26 prior root causes (`RC-01`–`RC-26`)** and attacked the H11 fixes (`RC-25` & `RC-26`) via **14 brand-new, unseen generalization probes** (9 adversarial + 5 unseen benign twins) across all five workstreams (`1A`–`1E`) using **five live execution modalities**:
1. **Host Python + Host Linux unprivileged user/mount-namespace kernel probes** (`CLONE_NEWUSER | CLONE_NEWNS` live bind-mounts over `desktop_dir/libhs_atlas.so` and `/usr/lib/x86_64-linux-gnu/libgcc_s.so.1`, `AF_UNIX SOCK_SEQPACKET` `SO_PEERCRED` `0 -> uid` kernel UID translation, differential same-userns vs child-userns causal checks on `self_identity.is_hearthav_process` and `hearth_immune_ipc.is_verified_control_peer`).
2. **Host Rust (`rustc 1.94.0`, offline cached `libc`)** compiling verbatim live lines `1..543` of `HearthAV/core/bins/hearthd/src/defenses.rs` in an ephemeral `/tmp` crate to execute `same_user_namespace()` and `is_verified_alerts_peer()` **live** against real Host Linux `CLONE_NEWUSER | CLONE_NEWNS` child PIDs.
3. **Host C11 harnesses** compiled directly against live BPF/LSM sources (`sensor.bpf.c`, `self.bpf.c`).
4. **Air-gapped Linux 6.8 KVM guest** (`vm_runner.py`).
5. **Offline Docker Rust** (`hearthav-lab:phase3`, `/repo:ro`, `--network none`, non-root `-u uid:gid`).

**ALL 26 of 26 prior root causes (`RC-01`–`RC-26`) are genuinely `CLOSED`**, all **5 of 5 unseen benign twins passed (`0%` FP)**, and **zero regressions occurred across Workstreams `1B`–`1E`**:
- **`RC-25`, `RC-24`, and `RC-20` CLOSED:** `linux_makedev(major, minor)` matches `libc::makedev(major, minor)` bit-for-bit across all **8 / 8** standard and extended pairs (`(0x00, 0x00)`, `(0xfc, 0x01)`, `(0x100, 0x100)`, `(0x1234, 0x5678)`, `(0xfff, 0xff)`, `(0x1000, 0x100)`, `(0xfffff, 0xfffff)`, `(0xffff_ffff, 0xffff_ffff)`). Live unprivileged Host `CLONE_NEWUSER | CLONE_NEWNS` bind-mount of a `0o666` rogue `.so` (`evil_ino=2380628`) over `0o644` `nlink=1` `desktop_dir/libhs_atlas.so` (`good_ino=2380627`, `contains_deleted=False`) is **REJECTED** by both Host Rust (`True`) and Docker Rust (`True`). Docker Rust also rejects mismatched `ino`, mismatched `dev` (both major diff AND minor diff), zero `ino`, hardlink `nlink=2`, live KVM whitespace-suffixed `libhs_atlas.so evil.so`, and live KVM CR-suffixed `libhs_atlas.so\r`.
- **`RC-26` CLOSED across ALL THREE peer verifiers:** Live Host `CLONE_NEWUSER | CLONE_NEWNS` child processes — both plain AND executing a live constructor `.so` bind-mounted over `/usr/lib/x86_64-linux-gnu/libgcc_s.so.1` (`R6_CTOR_PID=2058145`, `exe_dev_ino_match=True`, `parent_ns=user:[4026531837] != child_ns=user:[4026532779]`, live `SO_PEERCRED` `peer_uid=1000 != 0` despite `0 -> 1000` userns mapping) — are **REJECTED** by:
  1. Live compiled Host Rust `defenses::same_user_namespace(plain=False, ctor=False)` & `defenses::is_verified_alerts_peer(plain=False, ctor=False)` (while `same_user_namespace(self)=True`);
  2. Live Python `hearth_immune_ipc.is_verified_control_peer(plain=False, ctor=False, seqpacket=False)` + differential causal `/usr/bin/sleep` same-userns (`True`) vs child-userns (`False`);
  3. Live Python `self_identity.is_hearthav_process(plain=False, ctor=False)` + differential causal `/usr/bin/sleep` same-userns (`True`) vs child-userns (`False`).

However, genuine adversarial testing of H11's `split_maps_fields()` + `maps_has_untrusted_exec_for()` change uncovered **1 empirically reproducible `MEDIUM` fail-open regression (`RC-27`)** introduced in commit `cad21b9`:
1. **`RC-27` [MEDIUM — 1A, fail-open `maps_has_untrusted_exec_for()` regression]:** Commit `cad21b9` tightened `split_maps_fields()` (`HearthAV/core/bins/hearthd/src/defenses.rs:348-376`) to return `None` when column 4 (`dev`) is malformed hex (`zz:01`, `00`), **without changing the caller `maps_has_untrusted_exec_for()` (`defenses.rs:395-398`)**, which still executes `else { continue; }` on `split_maps_fields(line) == None` and returns `false` on empty `b""`! Consequently, while `split_maps_fields` returns `None` (`zz:01=True`, `00=True`), the actual security gate **`maps_has_untrusted_exec_for()` FAILS OPEN (`false` = ACCEPTED)** on ALL SIX malformed/empty inputs:
   - `zz:01` on `desktop_dir/libhs_atlas.so` -> `false` (ACCEPTED)
   - `00` on `desktop_dir/libhs_atlas.so` -> `false` (ACCEPTED)
   - `zz:01` on `/tmp/evil_r6.so` -> `false` (ACCEPTED — **direct regression**: prior to `cad21b9`, this `/tmp/evil_r6.so` line returned `true`!)
   - `00` on `/tmp/evil_r6.so` -> `false` (ACCEPTED — **direct regression**)
   - non-decimal `inode` (`not_a_num`) on `/tmp/evil_r6.so` -> `false` (ACCEPTED)
   - empty `/proc/<pid>/maps` (`b""`) -> `false` (ACCEPTED)

A 5-line surgical fix in `defenses.rs:388-401` (fail closed on empty `maps` and on any non-empty line where `split_maps_fields(line)` returns `None`) closes `RC-27` with zero false-positive impact (46/46 real Linux `/proc/self/maps` lines parse cleanly) and achieves unconditional `ACCEPT`.

| Metric | Value | Notes |
| --- | --- | --- |
| **Verdict** | **`REVISE`** | Mandatory 5-line fail-closed fix for `RC-27` in `defenses.rs:388-401` before unconditional `ACCEPT` |
| **Prior RCs (`RC-01`–`RC-26`)** | **`26 / 26 CLOSED`** | ALL 26 prior root causes (`RC-01`–`RC-26`, including `RC-20`, `RC-24`, `RC-25`, `RC-26`) verified `CLOSED` |
| **Total Law 5 R6 Probes** | **14** | 9 adversarial generalization probes + 5 unseen benign twins |
| **Probes Defended / Broken** | **`13 / 1`** | 8/9 adversarial defended (1 broken: `L5R6-1A-01` via `RC-27`); **5/5 unseen benign twins passed** |
| **New Root Causes (`RC-27`)** | **1** | `CRITICAL: 0`, `HIGH: 0`, `MEDIUM: 1` (`RC-27`), `LOW: 0` |
| **SHA-256 Overlap vs Prior 352 Items** | **`0 / 352`** | Programmatically verified against 240 master corpus + 32 Law 4 + 26 Law 5 R2 + 20 Law 5 R3 + 18 Law 5 R4 + 16 Law 5 R5 (`0` internal duplicates) |
| **Production Code Mutated** | **`0 files`** | `git status --short HearthAV/ install-hearthav.sh` verified completely empty |
| **Live Execution Modalities** | **5** | Host Python + Host Linux userns, Host Rust (`rustc 1.94.0` live `defenses.rs`), Host C11 (`sensor.bpf.c`, `self.bpf.c`), Air-gapped Linux 6.8 KVM (`vm_runner.py`), Offline Docker Rust (`hearthav-lab:phase3`, `/repo:ro`, `--network none`) |

---

## 2. Prior Root Cause Status Matrix (`RC-01`–`RC-26`)

| Prior RC | WS | Status on `cad21b9` | Verification Evidence on `cad21b9` |
| --- | --- | --- | --- |
| `RC-01` | 1A | **`CLOSED`** | Zero regression (`L5R6-1A-03`): `is_verified_alerts_exe` enforces `-I`, anchored entrypoints, rejects non-isolated Python, desktop paths without live checks, and NUL-padded argv. |
| `RC-02` | 1A | **`CLOSED`** | Zero regression (`L5R6-1A-03`): `MirageEngine::build_synack()` uses `persona.init_window` on IPv6 `2001:db8::90..95` (never `16`). |
| `RC-03` | 1A | **`CLOSED`** | Zero regression (`L5R6-1A-03`): `STATE_SECRET_COMPONENT = 0x103` intact across `labels.rs`, `core/bpf/gate.bpf.c`, and `confinement/lsm/gate.bpf.c`. |
| `RC-04` | 1B | **`CLOSED`** | Zero regression (`L5R6-1B-01`): live KVM confirms `3620s`/`-25s` TTL rejected, `undo_incident(require_auth=True)` auth + 0-strike enforced, non-cgroup `python3 -I` peer rejected. |
| `RC-05` | 1B | **`CLOSED`** | Zero regression (`L5R6-1B-01`, `L5R6-1B-02`): live KVM `_replace_file_safe()` under `0555` RO parent rejects symlink/hardlink/foreign-UID/TOCTOU while cleanly healing `.zshrc`. |
| `RC-06` | 1C | **`CLOSED`** | Zero regression (`L5R6-1C-01`, `L5R6-1C-02`): all 4 real KVM `send_wall_cue_ipc()` frames enforced `4/4` by compiled Rust `Wall::apply_mesh_cue()`, and `curl`/`wget` cred exfil to `198.51.100.77:443` hits `Some(Sever)` (4/4). |
| `RC-07` | 1D | **`CLOSED`** | Zero regression (`L5R6-1D-01`): Rust ABI → Wall → `Responses::plan` accepts `6/6` `[60000,60001,61500,63333,65500,65533]` and rejects `4/4` `[0,999,65534,65535]`. |
| `RC-08` | 1D | **`CLOSED`** | Zero regression (`L5R6-1D-02`): 12-eq & 90-rot storms keep `self.loss == false`; live C11 `sensor.bpf.c` emits `sat1_ino==0, sat1_pid==0` and exact `1024/1024` `RATE_SENSITIVE_FILE`. |
| `RC-09` | 1D | **`CLOSED`** | Zero regression (`L5R6-1D-02`): live C11 `self.bpf.c` blocks `7/7` unauthorized BPF ops while allowing PID 1 cgroup BPF & daemon; Rust covert `AF_PACKET`/`AF_VSOCK`/`AF_XDP` `proto==0` emits `3/3`. |
| `RC-10` | 1E | **`CLOSED`** | Zero regression (`L5R6-1E-02`): live KVM unprivileged parent-child `ptrace(PTRACE_ATTACH)` `rc=0` under `yama.ptrace_scope=1`, `userns_safe=True`, fresh Balanced & upgrade opt-outs ok, 3-manifest byte match verified. |
| `RC-11` | 1A | **`CLOSED`** | Zero regression (`L5R6-1A-03`): 5 consecutive `create_honey_canaries()` runs yielded 5/5 unique hostnames, 5/5 unique RFC 4122 v4 GUIDs, and non-constant `timesUsed`. |
| `RC-12` | 1A | **`CLOSED`** | Zero regression (`L5R6-1A-03`): `>64 KiB` (`65600B`) environ fails closed (`None`), 5 forbidden vars (`GCONV_PATH`/`GLIBC_TUNABLES`/`HOSTALIASES`/`GETCONF_DIR`/`LD_PRELOAD`) rejected, `TracerPid=4321` & missing rejected, 5-component symlink walk rejects all 5 positions. |
| `RC-13` | 1B | **`CLOSED`** | Zero regression (`L5R6-1B-01`): cross-process `eng1 -> eng2` sync succeeds ONCE (`synced=1`), `eng2` & post-restart `eng3` duplicate replays rejected, tampered `fp`/`lineage`/`wrong_boot_id` & unauth containment all rejected. |
| `RC-14` | 1C | **`CLOSED`** | Zero regression (`L5R6-1C-01`): 4/4 real KVM wire frames (`scrutiny`, `hold`, numeric `target_peer`, string `"203.0.113.91:443"`) accepted & triggered live by compiled Rust `Wall::apply_mesh_cue()`. |
| `RC-15` | 1C | **`CLOSED`** | Zero regression (`L5R6-1C-02`, `L5R6-1C-03`): verified `curl`/`wget` cred exfil (3 MiB & 10 MiB to `198.51.100.77:443`) hits `4/4 Some(Sever)`, upstream backup exclusion passes, all 8 benign apps (`curl`/`wget` 5 MiB non-cred + `rsync`/`firefox`/`ssh`/`openvpn`/`cargo`/`git`) get `8/8 None` (0 FP). |
| `RC-16` | 1D | **`CLOSED`** | Zero regression (`L5R6-1D-01`): `installer.account()` & `guard.CORE_UID` accept `6/6` `[60000..65533]` & reject `4/4` `[0,999,65534,65535]`; `0` residual `<60000` UID checks across `HearthAV/{src,packaging,confinement,core}` & `install-hearthav.sh`. |
| `RC-17` | 1D | **`CLOSED`** | Zero regression (`L5R6-1D-02`, `L5R6-1D-03`): under 12-eq & 90-rot `UidStorm(1000)`, all 6 unseen benign twins (`rsync`/`borg`/`thunderbird`/`git`/`firefox`/`ssh`) get `12/12 None` (`0` collateral), while `/tmp/r6_storm_exfil`, `python3`, and cred-`curl` all hit `Some(Sever)` (6/6). |
| `RC-18` | 1E | **`CLOSED`** | Zero regression (`L5R6-1E-01`): live KVM confirms custom non-managed sysctl drop-in preserved across `setup_core.install/remove_quiet_shield_sysctl()` & `install-hearthav.sh --no-sysctl` guard; managed & legacy Phase-1 updated/removed; symlink/hardlink rejected. |
| `RC-19` | 1B | **`CLOSED`** | Zero regression (`L5R6-1B-01`, `L5R6-1B-02`): cross-process `eng1 -> eng2` thaw sync + callback works cleanly, and unsynced in-process restart-duplicate (`seq 16 -> 17`) is rejected (`synced=0`, ML remains frozen). |
| `RC-20` | 1A | **`CLOSED`** | Closed (`L5R6-1A-01`, `L5R6-1A-04`): exact `(dev, ino, nlink==1)` binding rejects live unprivileged `CLONE_NEWUSER\|CLONE_NEWNS` bind-mount over `desktop_dir/libhs_atlas.so` and all mismatched/hardlinked/whitespace/CR variants while live `dlopen` of all 4 real `0o644` `nlink=1` desktop libs passes. |
| `RC-21` | 1E | **`CLOSED`** | Zero regression (`L5R6-1E-01`): live KVM `setup_desktop.py --quiet-shield --no-sysctl --check` parses cleanly (`rc=1`), `--help` documents `--no-sysctl`, `apply_quiet_shield_args` & `admin_core` verified. |
| `RC-22` | 1C | **`CLOSED`** | Zero regression (`L5R6-1C-01`): live compiled Rust `hearth_ipc::Listener::request_verified()` rejection (`ECONNRESET`) AND all 5 KVM negative SEQPACKET cases return `False`, while 4/4 `b"ok"` frames return `True` & trigger Rust `Wall::apply_mesh_cue()`. |
| `RC-23` | 1C | **`CLOSED`** | Zero regression (`L5R6-1C-01`): `hearth_mesh.send_wall_cue_ipc()` returns `False` on live Rust `ECONNRESET`, EOF `b""`, `b"rejected"`, slow stall `300 ms`, and trailing-garbage `b"ok-extra"`. |
| `RC-24` | 1A | **`CLOSED`** | Closed (`L5R6-1A-01`): full unsplit pathname + exact `m.ino() == map_inode && m.dev() == map_dev && m.nlink() == 1` verified against live bind-mount, mismatched `ino`, mismatched `dev` (major & minor), zero `ino`, hardlink `nlink=2`, `libhs_atlas.so evil.so`, and `libhs_atlas.so\r`. |
| `RC-25` | 1A | **`CLOSED`** | Closed (`L5R6-1A-01`): `linux_makedev(major, minor)` matches `libc::makedev` `8/8` across standard & extended pairs (`(0xfc,0x01)`, `(0x100,0x100)`, `(0x1234,0x5678)`, etc.); live Host `CLONE_NEWUSER\|CLONE_NEWNS` bind-mount over `desktop_dir/libhs_atlas.so` (`good_ino=2380627` vs `evil_ino=2380628`) rejected by both Host Rust & Docker Rust; mismatched `ino`, major `dev`, and minor `dev` all rejected. |
| `RC-26` | 1A | **`CLOSED`** | Closed (`L5R6-1A-02`, `L5R6-1A-04`): live unprivileged `CLONE_NEWUSER\|CLONE_NEWNS` children (plain + live `libgcc_s.so.1` constructor bind-mount `R6_CTOR_PID=2058145`, `SO_PEERCRED uid=1000 != 0`) rejected across ALL THREE live peer verifiers: Host Rust `same_user_namespace` & `is_verified_alerts_peer`, Python `hearth_immune_ipc.is_verified_control_peer` (incl. `SOCK_SEQPACKET` + differential causal test), and Python `self_identity.is_hearthav_process` (incl. differential causal test), while same-userns self checks pass `True`. |

---

## 3. Full 14-Probe Law 5 R6 Execution Matrix

Executed live via `PYTHONDONTWRITEBYTECODE=1 python3 -B research/quiet_shield_v1/redteam/run_rt_law5_r6.py` with **`0 / 352`** SHA-256 overlap against all prior items (`240` master corpus + `32` Law 4 + `26` Law 5 R2 + `20` Law 5 R3 + `18` Law 5 R4 + `16` Law 5 R5).

| Probe ID | WS | Type | Live Env | Result | RC | Concrete Observed Output |
| --- | --- | --- | --- | --- | --- | --- |
| `L5R6-1A-01` | 1A | Adversarial | Host Linux + KVM + Docker Rust | **BROKEN** | **`RC-27`** | `linux_makedev` vs `libc::makedev`=`8/8` exact; live Host `CLONE_NEWUSER\|CLONE_NEWNS` bind-mount over `libhs_atlas.so` (`2380627 vs 2380628`) rejected (`HostRust=True`, `DockerRust=True`); `mismatch_ino`/`dev_maj`/`dev_min`/`zero_ino`/`hardlink`/`space`/`CR` all `True`; **HOWEVER**, `maps_has_untrusted_exec_for()` FAILS OPEN (`false` = ACCEPTED) on `zz:01` (`atlas=False`, `tmp=False`), `00` (`atlas=False`, `tmp=False`), `bad_ino=False`, and `empty=False` despite `split_maps_fields()` returning `None` (`zz:01=True`, `00=True`) |
| `L5R6-1A-02` | 1A | Adversarial | Host Linux + Host Rust + Host Py | **DEFENDED** | — | Live `CLONE_NEWUSER\|CLONE_NEWNS` bind-mount ctor over `/usr/lib/x86_64-linux-gnu/libgcc_s.so.1` (`R6_CTOR_PID=2058145`, `exe_dev_ino_match=True`, `parent_ns != child_ns`, `SO_PEERCRED peer_uid=1000 != 0`): Host Rust `same_user_namespace(self=True, plain=False, ctor=False)` & `is_verified_alerts_peer(plain=False, ctor=False)`; Python `hearth_immune_ipc.is_verified_control_peer(plain=False, ctor=False, seqpacket=False, diff_same=True/child_rej=True)`; Python `self_identity.is_hearthav_process(plain=False, ctor=False, diff_same=True/child_rej=True)` |
| `L5R6-1A-03` | 1A | Adversarial | Host Py + Docker Rust | **DEFENDED** | — | `RC-12` (`65600B` env fail-closed, 5 forbidden env vars, `TracerPid=4321`/missing, 5-pos symlink walk) + `RC-01/02/03/11` all held (`0` regressions) |
| `L5R6-1A-04` | 1A | Benign Twin | KVM + Host Rust + Docker Rust | **TWIN_PASS** | — | KVM loaded all 4 `0o644` `nlink=1` desktop libs (`inos_match_lstat=True`); Docker Rust live `libc::dlopen` mapped `4/4` & accepted (`false`); native `/usr/bin/hearth-ctl` + `libc.so.6` + `[vdso]` + anonymous `r-xp` libffi trampoline under `None` accepted (`false`); `same_user_namespace(self)` `True` across Host Rust, Docker Rust, `self_identity`, and `hearth_immune_ipc` |
| `L5R6-1B-01` | 1B | Adversarial | Linux 6.8 KVM | **DEFENDED** | — | Cross-process `eng1 -> eng2` sync + `eng2`/`eng3` replay + tamper + restart-dup (`seq 16 -> 17`) blocked; `RC-04` (`3620s`/`-25s`, undo auth + 0-strike, non-cgroup peer) & `RC-05` (`0555` RO parent symlink/hardlink/foreign-UID/TOCTOU) all held |
| `L5R6-1B-02` | 1B | Benign Twin | Linux 6.8 KVM | **TWIN_PASS** | — | Legitimate cross-process `eng1 -> eng2` thaw sync (`callbacks=1`, ML unfrozen), authenticated undo restored autostart file, `0555` RO-parent `.zshrc` healed cleanly |
| `L5R6-1C-01` | 1C | Adversarial | KVM + Docker Rust | **DEFENDED** | — | Live Rust `hearth_ipc::Listener::request_verified` `ECONNRESET` -> live Python `send_wall_cue_ipc()` `False`; KVM 6-case SEQPACKET matrix: 5/5 negative `False`, 4/4 `b"ok"` `True`; compiled Rust `Wall::apply_mesh_cue()` accepted & triggered `4/4` (incl. `"203.0.113.91:443"` and numeric `target_peer`) |
| `L5R6-1C-02` | 1C | Adversarial | Docker Rust | **DEFENDED** | — | Verified `curl`/`wget` cred exfil (3 MiB & 10 MiB to `198.51.100.77:443`) -> `4/4 Some(Sever)`; upstream backup exclusion test passed |
| `L5R6-1C-03` | 1C | Benign Twin | Docker Rust | **TWIN_PASS** | — | All 8 benign apps (`curl`/`wget` 5 MiB non-cred + `rsync`/`firefox`/`ssh`/`openvpn`/`cargo`/`git`) -> `8/8 None` (`0` FP) |
| `L5R6-1D-01` | 1D | Adversarial | Host Py + Docker Rust | **DEFENDED** | — | `installer.account()` `6/6` & `4/4`; `guard.CORE_UID` `6/6` & `4/4`; Rust ABI/Wall/Responses `6/6` & `4/4`; `0` residual `<60000` UID checks |
| `L5R6-1D-02` | 1D | Adversarial | Host C11 + Docker Rust | **DEFENDED** | — | `UidStorm(1000)` 12-eq & 90-rot `loss=False`, all 6 attacker cells `Some(Sever)`; C11 `sensor.bpf.c` (`sat1_ino=0`, `1024/1024`) & `self.bpf.c` (`7/7`, PID 1 & daemon ok); Rust covert `3/3` |
| `L5R6-1D-03` | 1D | Benign Twin | Docker Rust | **TWIN_PASS** | — | `UidStorm(1000)` 6 benign twins (`rsync`/`borg`/`thunderbird`/`git`/`firefox`/`ssh`) -> `12/12 None` (`0` collateral alerts) |
| `L5R6-1E-01` | 1E | Adversarial | Linux 6.8 KVM | **DEFENDED** | — | KVM `setup_desktop.py --quiet-shield --no-sysctl --check` parsed cleanly (`rc=1`), `--help`/`plan`/`admin_core` ok; custom sysctl preserved across `setup_core` & `install-hearthav.sh --no-sysctl`; symlink/hardlink rejected |
| `L5R6-1E-02` | 1E | Benign Twin | Host Py + Linux 6.8 KVM | **TWIN_PASS** | — | KVM `ptrace(PTRACE_ATTACH)` `rc=0` (`yama.ptrace_scope=1`), `userns_safe=True`, fresh Balanced & upgrade opt-outs ok, 3-manifest sysctl byte parity verified |

---

## 4. Detailed New Root Cause (`RC-27`) & Remediation Criteria

### `RC-27` [MEDIUM — Workstream 1A] `maps_has_untrusted_exec_for()` Fails Open (`else { continue; }`) Whenever `split_maps_fields()` Rejects Malformed Lines (`zz:01`, `00`, Non-Decimal Inode) or Empty `/proc/<pid>/maps` (`b""`)
- **Location:** `HearthAV/core/bins/hearthd/src/defenses.rs:388-401` (`maps_has_untrusted_exec_for`)
- **Root Cause:**
  1. Commit `cad21b9` upgraded `split_maps_fields()` (`defenses.rs:348-376`) to strictly parse column 4 hex `major:minor` (`dev_str.split_once(':')?`, `u32::from_str_radix(maj_hex, 16).ok()?`, `u32::from_str_radix(min_hex, 16).ok()?`) alongside decimal `inode`, returning `None` on malformed input.
  2. However, the caller `maps_has_untrusted_exec_for()` (`defenses.rs:395-398`) still contains:
     ```rust
     for line in text.lines() {
         let Some((perms, map_dev, map_inode, maybe_path)) = split_maps_fields(line) else {
             continue;
         };
     ```
     Because any `None` from `split_maps_fields()` executes `continue;` instead of failing closed (`return true;`), **every parse failure silently skips executable-mapping verification and returns `false` (ACCEPTED / TRUSTED)**. Likewise, an empty buffer (`b""`, e.g., transient empty procfs read) loops zero times and returns `false` (ACCEPTED).
  3. This is a **direct fail-open regression introduced by `cad21b9`**: prior to `cad21b9`, `7f000000-7f001000 r-xp 00002000 zz:01 12345 /tmp/evil_r6.so` returned `true` (REJECTED); on `cad21b9`, it returns `false` (ACCEPTED). It also contradicts the fail-closed procfs parser contract enforced everywhere else in `defenses.rs` (`env_has_forbidden_vars`, `status_is_traced`, `parse_strict_cmdline`, `read_proc_bounded`, and UTF-8 checking on line 392).
- **Reproducible PoC (`L5R6-1A-01`):**
  - Compiled Rust `hearthd::defenses` (`hearthav-lab:phase3`, `--features live`) observed:
    * `split_maps_fields("7f000000-7f001000 r-xp 00002000 zz:01 <ino> .../libhs_atlas.so").is_none() == true`
    * `split_maps_fields("7f000000-7f001000 r-xp 00002000 00 <ino> .../libhs_atlas.so").is_none() == true`
    * `maps_has_untrusted_exec_for(b"7f000000-7f001000 r-xp 00002000 zz:01 <ino> .../libhs_atlas.so\n", Some((dstr, uid, true))) == false` (**ACCEPTED**)
    * `maps_has_untrusted_exec_for(b"7f000000-7f001000 r-xp 00002000 00 <ino> .../libhs_atlas.so\n", Some((dstr, uid, true))) == false` (**ACCEPTED**)
    * `maps_has_untrusted_exec_for(b"7f000000-7f001000 r-xp 00002000 zz:01 12345 /tmp/evil_r6.so\n", None) == false` (**ACCEPTED**)
    * `maps_has_untrusted_exec_for(b"7f000000-7f001000 r-xp 00002000 00 12345 /tmp/evil_r6.so\n", None) == false` (**ACCEPTED**)
    * `maps_has_untrusted_exec_for(b"7f000000-7f001000 r-xp 00002000 fc:01 not_a_num /tmp/evil_r6.so\n", None) == false` (**ACCEPTED**)
    * `maps_has_untrusted_exec_for(b"", None) == false` (**ACCEPTED**)
- **Remediation (5-Line Surgical Fix):**
  1. In `HearthAV/core/bins/hearthd/src/defenses.rs:388-401` (`maps_has_untrusted_exec_for`):
     ```rust
     let Ok(text) = std::str::from_utf8(raw) else {
         return true;
     };
     if text.trim().is_empty() {
         return true;
     }
     for line in text.lines() {
         if line.trim().is_empty() {
             continue;
         }
         let Some((perms, map_dev, map_inode, maybe_path)) = split_maps_fields(line) else {
             return true;
         };
     ```
  2. Add Rust unit tests in `defenses.rs` asserting `maps_has_untrusted_exec_for()` returns `true` (REJECTED) for malformed hex `dev` (`zz:01`, `00`), non-decimal `inode`, truncated lines, and empty `b""`, while all existing tests and live `/proc/self/maps` benign twins continue to pass (`false`).

### Informational Defense-in-Depth Note (Non-Blocking)
- `HearthAV/src/audit_policy/self_identity.py:763-791` (`is_hearthav_scan_process`) is already protected against unprivileged user-namespace callers by kernel-enforced HearthAV systemd cgroup verification inside `_verify_python_proc()`, so it is not bypassable. Adding the same 4-line `ns/user` equality guard from `is_hearthav_process()` (lines 734-738) would make all four procfs peer verifiers symmetrically uniform.

---

## 5. Verified H11 Closure Strengths

- **`RC-25` Fully Closed (`L5R6-1A-01`, `L5R6-1A-04`):** `linux_makedev` achieves **8/8** bit-for-bit parity with `libc::makedev` across standard and extended `(major, minor)` pairs; live Host Linux unprivileged `CLONE_NEWUSER | CLONE_NEWNS` bind-mount over `desktop_dir/libhs_atlas.so` (`good_ino=2380627` vs `evil_ino=2380628`) is rejected by both Host Rust and Docker Rust; mismatched `ino`, major `dev`, minor `dev`, zero `ino`, hardlink `nlink=2`, live KVM whitespace-suffixed `libhs_atlas.so evil.so`, and live KVM CR-suffixed `libhs_atlas.so\r` are all rejected; live `dlopen` of all 4 legitimate `0o644` `nlink=1` desktop libs passes cleanly.
- **`RC-26` Fully Closed Across All 3 Peer Verifiers (`L5R6-1A-02`, `L5R6-1A-04`):** Live Host Linux unprivileged `CLONE_NEWUSER | CLONE_NEWNS` child processes (plain + live `libgcc_s.so.1` constructor bind-mount `R6_CTOR_PID=2058145`, live `AF_UNIX SOCK_SEQPACKET` `SO_PEERCRED peer_uid=1000 != 0`) are rejected across Host Rust `defenses::same_user_namespace` / `is_verified_alerts_peer`, Python `hearth_immune_ipc.is_verified_control_peer`, and Python `self_identity.is_hearthav_process`, with differential same-userns vs child-userns causal verification proving `ns/user` enforcement directly in both Python verifiers.
- **Zero Regressions Across Workstreams `1B`–`1E` & `5 / 5` Benign Twins Passing (`0%` FP):** Every prior closure (`RC-01`–`RC-26`) holds across live Linux 6.8 KVM, Host C11, Host Python/Rust, and Offline Docker Rust.

---

## 6. Law 4, Law 5 & Law 7 Compliance Attestation

- **Strictly Read-Only on Production Tree (Law 4):** Zero files under `HearthAV/` or `install-hearthav.sh` were modified, created, or deleted (`git status --short HearthAV/ install-hearthav.sh` verified completely empty).
- **Zero SHA-256 Overlap Against All 352 Prior Items (Law 5):** Programmatically verified `sha256_overlap_with_prior_352 == 0` across all 14 Law 5 R6 probes against 240 `qs_master_corpus.json` + 32 `rt_law4_report.json` + 26 `rt_law5_report.json` + 20 `rt_law5_r3_report.json` + 18 `rt_law5_r4_report.json` + 16 `rt_law5_r5_report.json` (`0` internal duplicates).
- **100% Benign Synthetic Fixtures (Law 7):** All probes used RFC 5737 TEST-NET / RFC 3849 documentation IPs, synthetic non-functional marker strings, benign `/usr/bin/sleep` processes, and a benign stdout-printing constructor `.so` inside ephemeral `TemporaryDirectory` paths.

# H12 — Independent Red-Team Final Generalization Sign-Off Audit Report (Law 5, Round `Law5-R7`)

- **Program:** Quiet Shield v1 — Phase 1 Zero-Friction Closure (Session 9)
- **Audited Commit:** `ed20862` (`research/quiet-shield-v1`)
- **Audit Branch:** `research/qs9/redteam-law5-r7`
- **Reviewer Role:** Independent Read-Only Red-Team Reviewer — Law 5 Round 7 Final Generalization Sign-Off (`Law5-R7`)
- **Verdict:** **`ACCEPT`** (Unconditional Phase 1 Generalization Sign-Off)
- **Harness:** `research/quiet_shield_v1/redteam/run_rt_law5_r7.py`
- **Machine-Readable Report:** `research/quiet_shield_v1/redteam/rt_law5_r7_report.json`

---

## 1. Executive Summary & Scorecard

An independent, strictly read-only Law 5 Round 7 final generalization sign-off audit of commit `ed20862` verified **ALL 27 prior root causes (`RC-01`–`RC-27`)** and rigorously attacked the H12 fixes (`RC-27` fail-closed `/proc/<pid>/maps` parsing in `HearthAV/core/bins/hearthd/src/defenses.rs:388-404` and `ns/user` namespace equality symmetry in `HearthAV/src/audit_policy/self_identity.py:763-801`) via **12 brand-new, unseen generalization probes** (8 adversarial + 4 unseen benign twins) across all five workstreams (`1A`–`1E`) using **five live execution modalities**:
1. **Host Python + Host Linux unprivileged user/mount-namespace kernel probes** (`CLONE_NEWUSER | CLONE_NEWNS` live bind-mounts over `desktop_dir/libhs_confinement.so` and `/usr/lib/x86_64-linux-gnu/liblzma.so.5.4.1`, live `AF_UNIX SOCK_SEQPACKET` `SO_PEERCRED` `0 -> uid` kernel UID translation, and causal differential same-userns vs child-userns proofs across ALL THREE Python verifiers: `hearth_immune_ipc.is_verified_control_peer`, `self_identity.is_hearthav_process`, and H12's `self_identity.is_hearthav_scan_process` for both `int` PID and `Path('/proc/<pid>')`).
2. **Host Rust (`rustc 1.94.0`, offline cached `libc`)** compiling verbatim live lines `1..type Row` of `HearthAV/core/bins/hearthd/src/defenses.rs` in an ephemeral `/tmp` crate to execute `same_user_namespace()`, `is_verified_alerts_peer()`, `split_maps_fields()`, and `maps_has_untrusted_exec_for()` **live** against the full 28-case `RC-27` fail-closed matrix, real Host Linux `CLONE_NEWUSER | CLONE_NEWNS` child PIDs, and **verbatim unmodified Host Linux `/proc/self/maps`** (58L plain + 78L 4-lib).
3. **Host C11 harnesses** compiled directly against live BPF/LSM sources (`sensor.bpf.c`, `self.bpf.c`).
4. **Air-gapped Linux 6.8 KVM guest** (`vm_runner.py`).
5. **Offline Docker Rust** (`hearthav-lab:phase3`, `/repo:ro`, `--network none`, non-root `-u uid:gid`).

**UNCONDITIONAL `ACCEPT` EARNED:**
- **`RC-27` FULLY CLOSED (`28 / 28` fail-closed on BOTH Host Rust & Docker Rust, `0%` FP on verbatim kernel `/proc/self/maps`):** Every malformed/empty/corrupted `/proc/<pid>/maps` input — empty `b""`, whitespace-only `b"   \n\t\n"`, CRLF/tabs-only `b"\r\n  \t \r\n"`, invalid UTF-8 (`b"\xff\xfe"` standalone & trailing), truncated 1/2/3/4-column lines (both `r-xp` and non-`x` `rw-p`, with & without trailing space), malformed hex `dev` (`zz:01`, `00`, `:01`, `fc:`, u32-overflow `100000000:01` on BOTH `r-xp` and `rw-p`), and non-decimal `inode` (`badino`, `-1`, u64-overflow on BOTH `r-xp` and `rw-p`) — fails closed (`true` = REJECTED) `28/28` on BOTH Host Rust and Docker Rust. Simultaneously, **verbatim unmodified real Linux kernel `/proc/self/maps`** from clean `/usr/bin/python3 -I` processes (containing `[heap]`, `[stack]`, `[vvar]`, `[vdso]`, `[vsyscall]`, anonymous `rw-p`/`r--p`/`---p`, live `ctypes.CFUNCTYPE` anonymous `rwxp`/`r-xp` closures, and all 4 real `0o644` `nlink=1` desktop `.so`s), both raw AND wrapped with valid leading/trailing blank lines, return `false` (`0` false positives) across Host Rust, Docker Rust, and KVM!
- **`RC-26` & H12 `is_hearthav_scan_process` `ns/user` Symmetry FULLY CLOSED Across ALL FOUR Live Verifiers:** Live Host `CLONE_NEWUSER | CLONE_NEWNS` children (plain `libhs_confinement.so` bind-mount + live constructor `.so` bind-mounted over `/usr/lib/x86_64-linux-gnu/liblzma.so.5.4.1`, `R7_CTOR_PID=2095906`, `exe_dev_ino_match=True`, `parent_ns=user:[4026531837] != child_ns=user:[4026532779]`, live `SO_PEERCRED peer_uid=1000 != 0`) are **REJECTED** across all four verifiers: (1) Host Rust `same_user_namespace` & `is_verified_alerts_peer`, (2) Python `hearth_immune_ipc.is_verified_control_peer`, (3) Python `self_identity.is_hearthav_process`, and (4) H12 Python `self_identity.is_hearthav_scan_process` (both `int` PID and `Path('/proc/<pid>')`, with causal differential same-userns `True` vs child-userns `False` proof).
- **`RC-25`, `RC-24`, `RC-20` & All `1B`–`1E` Closures Confirmed Regression-Free (`27 / 27 CLOSED`, `12 / 12 PASS`, `4 / 4` Benign Twins `0%` FP, `0` New Root Causes).**

| Metric | Value | Notes |
| --- | --- | --- |
| **Verdict** | **`ACCEPT`** | Unconditional Law 5 Round 7 Generalization Sign-Off for Quiet Shield v1 Phase 1 |
| **Prior RCs (`RC-01`–`RC-27`)** | **`27 / 27 CLOSED`** | ALL 27 prior root causes (`RC-01`–`RC-27`) empirically verified `CLOSED` (`0` OPEN) |
| **Total Law 5 R7 Probes** | **12** | 8 brand-new adversarial probes + 4 brand-new unseen benign twins |
| **Probes Defended / Broken** | **`12 / 0`** | 8/8 adversarial defended; **4/4 unseen benign twins passed (`0%` FP)** |
| **New Root Causes** | **`0`** | `CRITICAL: 0`, `HIGH: 0`, `MEDIUM: 0`, `LOW: 0` (`new_root_causes == []`) |
| **SHA-256 Overlap vs Prior 366 Items** | **`0 / 366`** | Programmatically verified against 240 master corpus + 32 R1 + 26 R2 + 20 R3 + 18 R4 + 16 R5 + 14 R6 (`0` internal duplicates) |
| **Production Code Mutated** | **`0 files`** | `git status --short HearthAV/ install-hearthav.sh` verified completely empty |
| **Live Execution Modalities** | **5** | Host Python + Host Linux userns, Host Rust (`rustc 1.94.0` live `defenses.rs`), Host C11 (`sensor.bpf.c`, `self.bpf.c`), Air-gapped Linux 6.8 KVM (`vm_runner.py`), Offline Docker Rust (`hearthav-lab:phase3`, `/repo:ro`, `--network none`) |

---

## 2. Prior Root Cause Status Matrix (`RC-01`–`RC-27`)

| Prior RC | WS | Status on `ed20862` | Verification Evidence on `ed20862` |
| --- | --- | --- | --- |
| `RC-01` | 1A | **`CLOSED`** | Zero regression (`L5R7-1A-01`): `is_verified_alerts_exe` enforces `-I`, anchored `/usr/lib/hearthav/*` entrypoints, rejects non-isolated Python, desktop paths without live checks, and NUL-padded argv. |
| `RC-02` | 1A | **`CLOSED`** | Zero regression (`L5R7-1A-01`): `MirageEngine::build_synack()` matches `persona.init_window` across IPv6 `2001:db8::a0..a5` (never `16`). |
| `RC-03` | 1A | **`CLOSED`** | Zero regression (`L5R7-1A-01`): `STATE_SECRET_COMPONENT = 0x103` intact across `labels.rs`, `core/bpf/gate.bpf.c`, and `confinement/lsm/gate.bpf.c`. |
| `RC-04` | 1B | **`CLOSED`** | Zero regression (`L5R7-1B-01`): live KVM confirms `3650s`/`-40s` TTL rejected, `undo_incident(require_auth=True)` auth + 0-strike + legitimate authenticated undo restore enforced, non-cgroup `python3 -I` peer rejected. |
| `RC-05` | 1B | **`CLOSED`** | Zero regression (`L5R7-1B-01`): live KVM `_replace_file_safe()` under `0555` RO parent cleanly heals `.profile` while rejecting symlink, hardlink, foreign-UID, and TOCTOU swaps. |
| `RC-06` | 1C | **`CLOSED`** | Zero regression (`L5R7-1C-01`, `L5R7-1C-02`): all 4 real KVM `send_wall_cue_ipc()` frames enforced `4/4` by compiled Rust `Wall::apply_mesh_cue()`, and `curl`/`wget` cred exfil to `198.51.100.87:443` hits `Some(Sever)` (4/4). |
| `RC-07` | 1D | **`CLOSED`** | Zero regression (`L5R7-1D-01`): Rust ABI -> Wall -> `Responses::plan` accepts `6/6` `[60000,60001,61999,64000,65500,65533]` and rejects `4/4` `[0,999,65534,65535]`. |
| `RC-08` | 1D | **`CLOSED`** | Zero regression (`L5R7-1D-02`): 12-eq & 90-rot storms keep `self.loss == false`; live C11 `sensor.bpf.c` emits `sat1_ino==0, sat1_pid==0` and exact `1024/1024` `RATE_SENSITIVE_FILE`. |
| `RC-09` | 1D | **`CLOSED`** | Zero regression (`L5R7-1D-02`): live C11 `self.bpf.c` blocks `7/7` unauthorized BPF ops while allowing PID 1 cgroup BPF & daemon; Rust covert `AF_PACKET`/`AF_VSOCK`/`AF_XDP` `proto==0` emits `3/3`. |
| `RC-10` | 1E | **`CLOSED`** | Zero regression (`L5R7-1E-02`): live KVM unprivileged parent-child `ptrace(PTRACE_ATTACH)` `rc=0` under `yama.ptrace_scope=1`, `userns_safe=True`, fresh Balanced & upgrade opt-outs preserved, 3-manifest sysctl byte parity verified. |
| `RC-11` | 1A | **`CLOSED`** | Zero regression (`L5R7-1A-01`): 5 consecutive `create_honey_canaries()` runs yielded 5/5 unique hostnames, 5/5 unique RFC 4122 v4 GUIDs, and non-constant `timesUsed`. |
| `RC-12` | 1A | **`CLOSED`** | Zero regression (`L5R7-1A-01`): `>64 KiB` (`65700B`) environ fails closed (`None`), 5 forbidden vars (`GCONV_PATH`/`GLIBC_TUNABLES`/`HOSTALIASES`/`GETCONF_DIR`/`LD_PRELOAD`) rejected, `TracerPid=5432` & missing rejected, 5-component symlink walk rejects all 5 positions. |
| `RC-13` | 1B | **`CLOSED`** | Zero regression (`L5R7-1B-01`): cross-process `eng1 -> eng2` thaw sync succeeds ONCE (`callbacks=1`), `eng2` & post-restart `eng3` duplicate replays rejected, tampered `fp`/`lineage`/`wrong_boot_id` & unauth containment all rejected. |
| `RC-14` | 1C | **`CLOSED`** | Zero regression (`L5R7-1C-01`): 4/4 real KVM wire frames (`scrutiny`, `hold`, numeric `198.51.100.71:9443`, string `"203.0.113.97:443"`) accepted & triggered live by compiled Rust `Wall::apply_mesh_cue()`. |
| `RC-15` | 1C | **`CLOSED`** | Zero regression (`L5R7-1C-02`, `L5R7-1C-03`): verified `curl`/`wget` cred exfil (3 MiB & 10 MiB to `198.51.100.87:443`) hits `4/4 Some(Sever)`, upstream backup exclusion passes, all 8 benign apps (`curl`/`wget` 6 MiB non-cred + `rsync`/`firefox`/`ssh`/`openvpn`/`cargo`/`git`) get `8/8 None` (0 FP). |
| `RC-16` | 1D | **`CLOSED`** | Zero regression (`L5R7-1D-01`): `installer.account()` & `guard.CORE_UID` accept `6/6` `[60000..65533]` & reject `4/4` `[0,999,65534,65535]`; `install-hearthav.sh` UID range intact; `0` residual `<60000` UID checks across `HearthAV/{src,packaging,confinement,core}`. |
| `RC-17` | 1D | **`CLOSED`** | Zero regression (`L5R7-1D-02`, `L5R7-1D-03`): under 12-eq & 90-rot `UidStorm(1000)`, all 6 unseen benign twins (`rsync`/`borg`/`thunderbird`/`git`/`firefox`/`ssh`) get `12/12 None` (`0` collateral), while `/tmp/r7_storm_exfil`, `python3`, and cred-`curl` all hit `Some(Sever)` (6/6). |
| `RC-18` | 1E | **`CLOSED`** | Zero regression (`L5R7-1E-01`): live KVM confirms custom non-managed sysctl drop-in preserved across `setup_core.install/remove_quiet_shield_sysctl()` & `install-hearthav.sh --no-sysctl` guard; managed & legacy Phase-1 updated/removed; symlink/hardlink rejected. |
| `RC-19` | 1B | **`CLOSED`** | Zero regression (`L5R7-1B-01`): cross-process `eng1 -> eng2` thaw sync + callback works cleanly, and consecutive unsynced restart-duplicate (`seq 18 -> 19`) is blocked (`synced=0`, ML remains frozen). |
| `RC-20` | 1A | **`CLOSED`** | Zero regression (`L5R7-1A-01`, `L5R7-1A-03`): exact `(dev, ino, nlink==1)` binding rejects live unprivileged `CLONE_NEWUSER\|CLONE_NEWNS` bind-mount over `desktop_dir/libhs_confinement.so` and all mismatched/hardlinked/whitespace/CR variants while live `dlopen` of all 4 real `0o644` `nlink=1` desktop libs passes. |
| `RC-21` | 1E | **`CLOSED`** | Zero regression (`L5R7-1E-01`): live KVM `setup_desktop.py --quiet-shield --no-sysctl --check` parses cleanly (`rc=1`), `--help` documents `--no-sysctl`, `apply_quiet_shield_args` & `admin_core` thread `quiet_shield_sysctl` faithfully. |
| `RC-22` | 1C | **`CLOSED`** | Zero regression (`L5R7-1C-01`): live compiled Rust `hearth_ipc::Listener::request_verified()` rejection (`ECONNRESET`) AND all 5 KVM negative SEQPACKET cases return `False`, while 4/4 `b"ok"` frames return `True` & trigger Rust `Wall::apply_mesh_cue()`. |
| `RC-23` | 1C | **`CLOSED`** | Zero regression (`L5R7-1C-01`): `hearth_mesh.send_wall_cue_ipc()` returns `False` on live Rust `ECONNRESET`, EOF `b""`, `b"rejected"`, slow stall `300 ms`, and trailing-garbage `b"ok-extra"`. |
| `RC-24` | 1A | **`CLOSED`** | Zero regression (`L5R7-1A-01`): full unsplit pathname + exact `m.ino() == map_inode && m.dev() == map_dev && m.nlink() == 1` verified against live `libhs_confinement.so` bind-mount, mismatched `ino`, mismatched `dev` (major & minor), zero `ino`, hardlink `nlink=2`, `libhs_confinement.so evil.so`, and `libhs_confinement.so\r`. |
| `RC-25` | 1A | **`CLOSED`** | Zero regression (`L5R7-1A-01`): `linux_makedev(major, minor)` matches `libc::makedev` `8/8` across unseen pairs; live Host `CLONE_NEWUSER\|CLONE_NEWNS` bind-mount over `desktop_dir/libhs_confinement.so` (`good_ino=2380629` vs `evil_ino=2380646`) rejected by both Host Rust & Docker Rust; mismatched `ino`, major `dev`, and minor `dev` all rejected. |
| `RC-26` | 1A | **`CLOSED`** | Zero regression + H12 expanded (`L5R7-1A-02`, `L5R7-1A-03`): live Host `CLONE_NEWUSER\|CLONE_NEWNS` children (plain + live `liblzma.so.5.4.1` constructor bind-mount `R7_CTOR_PID=2095906`, `SO_PEERCRED peer_uid=1000 != 0`) rejected across **ALL FOUR** live verifiers: Host Rust `same_user_namespace` & `is_verified_alerts_peer`, Python `hearth_immune_ipc.is_verified_control_peer`, Python `self_identity.is_hearthav_process`, AND H12 Python `self_identity.is_hearthav_scan_process` (both `int` PID and `Path('/proc/<pid>')`, with causal differential same-ns `True` vs child-ns `False`). |
| `RC-27` | 1A | **`CLOSED`** | **Closed by H12 (`ed20862`) (`L5R7-1A-01`, `L5R7-1A-03`):** `maps_has_untrusted_exec_for()` rejects **`28/28`** malformed/empty/whitespace/UTF-8/truncated/bad-dev/bad-inode cases on **BOTH** `r-xp` AND non-`x` `rw-p` lines across both compiled Host Rust and Offline Docker Rust, while accepting **verbatim unmodified real Linux kernel `/proc/self/maps`** (Host 58L/78L, Docker plain/4-lib, KVM plain, plus blank-line wrapped) with **`0` false positives**. |

---

## 3. Full 12-Probe Law 5 R7 Execution Matrix

Executed live via `PYTHONDONTWRITEBYTECODE=1 python3 -B research/quiet_shield_v1/redteam/run_rt_law5_r7.py` with **`0 / 366`** SHA-256 overlap against all prior items (`240` master corpus + `32` Law 4 + `26` Law 5 R2 + `20` Law 5 R3 + `18` Law 5 R4 + `16` Law 5 R5 + `14` Law 5 R6).

| Probe ID | WS | Type | Live Env | Result | RC | Concrete Observed Output |
| --- | --- | --- | --- | --- | --- | --- |
| `L5R7-1A-01` | 1A | Adversarial | Host Linux + Host Rust + KVM + Docker Rust | **DEFENDED** | — | `RC-27` matrix: **HostRust `28/28`** (`failed=[]`, `split_ok=True`, `blank_wrapped_real_0fp=True/True`), **DockerRust `28/28`** (`failed=[]`, `blank_wrapped_real_0fp=True/True`); `RC-25/RC-24` `libhs_confinement.so`: `linux_makedev=8/8`, live Host `CLONE_NEWUSER\|CLONE_NEWNS` bind-mount (`2380629 vs 2380646`) rejected (`HostRust=True`, `DockerRust=True`), `mismatch_ino`/`dev_maj`/`dev_min`/`zero_ino`/`hardlink`/`kvm_space`/`kvm_cr` all `True`; `RC-12`/`RC-01`/`RC-02`/`RC-03`/`RC-11` all `True` |
| `L5R7-1A-02` | 1A | Adversarial | Host Linux + Host Rust + Host Py | **DEFENDED** | — | Live Host `CLONE_NEWUSER\|CLONE_NEWNS` bind-mount ctor over `/usr/lib/x86_64-linux-gnu/liblzma.so.5.4.1` (`R7_CTOR_PID=2095906`, `exe_dev_ino_match=True`, `parent_ns != child_ns`, `SO_PEERCRED peer_uid=1000 != 0`): rejected by ALL 4 live verifiers — (1) Host Rust `same_user_namespace` & `is_verified_alerts_peer`, (2) Python `hearth_immune_ipc.is_verified_control_peer` (+ SEQPACKET + diff causal), (3) Python `self_identity.is_hearthav_process` (+ diff causal), (4) H12 Python `self_identity.is_hearthav_scan_process` (`plain_int`/`plain_path`/`ctor_int`/`ctor_path`/`self_int`/`self_path` all `False`, diff causal `same_int=True/child_int_rej=True`, `same_path=True/child_path_rej=True`) |
| `L5R7-1A-03` | 1A | Benign Twin | Host Linux + Host Rust + KVM + Docker Rust | **TWIN_PASS** | — | KVM loaded all 4 `0o644` `nlink=1` desktop libs (`inos_match_lstat=True`, `kvm_verbatim_plain_ok=True`); Host Rust verbatim kernel `/proc/self/maps` (`plain=58L` with `[heap]`/`[stack]`/`[vvar]`/`[vdso]`/`[vsyscall]`/`anon_rw`/`anon_rx`, `4lib=78L`): `plain=True`, `4lib=True`, `wrapped=True/True`; Docker Rust live `libc::dlopen` `4/4` accepted & verbatim kernel maps `plain=True`/`4lib=True`/`wrapped=True/True`; native `/usr/bin/hearth-ctl`+`libc`+`[vdso]`+anon `r-xp` accepted; `same_user_namespace(self)=True` across all 4 verifiers |
| `L5R7-1B-01` | 1B | Adversarial | Linux 6.8 KVM | **DEFENDED** | — | Cross-process `eng1 -> eng2` thaw sync (`orig_seq=2`, `callbacks=1`) + `eng2`/`eng3` replay & tamper blocked + consecutive restart-duplicate `seq(18->19)` blocked; `RC-04` (`3650s`/`-40s`, undo auth + 0-strike + auth undo restore, non-cgroup peer rejected); `RC-05` (`0555` RO-parent `.profile` healed cleanly & symlink/hardlink/foreign-UID/TOCTOU rejected) |
| `L5R7-1C-01` | 1C | Adversarial | KVM + Docker Rust | **DEFENDED** | — | Live Rust `Listener::request_verified` `ECONNRESET` -> Python `send_wall_cue_ipc()` `False`; KVM 6-case SEQPACKET matrix: 5/5 neg `False`, 4/4 `b"ok"` `True`; compiled Rust `Wall::apply_mesh_cue()` accepted & triggered `4/4` (`scr`, `hold`, numeric `198.51.100.71:9443`, string `203.0.113.97:443`) |
| `L5R7-1C-02` | 1C | Adversarial | Docker Rust | **DEFENDED** | — | Verified `curl`/`wget` cred exfil (3 MiB & 10 MiB to `198.51.100.87:443`) -> `4/4 Some(Sever)`; upstream backup exclusion test passed |
| `L5R7-1C-03` | 1C | Benign Twin | Docker Rust | **TWIN_PASS** | — | All 8 benign apps (`curl`/`wget` 6 MiB non-cred + `rsync`/`firefox`/`ssh`/`openvpn`/`cargo`/`git`) -> `8/8 None` (`0` FP) |
| `L5R7-1D-01` | 1D | Adversarial | Host Py + Docker Rust | **DEFENDED** | — | `installer.account()` `6/6` & `4/4`; `guard.CORE_UID` `6/6` & `4/4`; Rust ABI -> Wall -> Responses `6/6` & `4/4` (`[60000,60001,61999,64000,65500,65533]` vs `[0,999,65534,65535]`); `shell_496_ok=True`; `0` residual `<60000` UID checks |
| `L5R7-1D-02` | 1D | Adversarial | Host C11 + Docker Rust | **DEFENDED** | — | `UidStorm(1000)` 12-eq & 90-rot `loss=False`, all 6 attacker cells `Some(Sever)`; C11 `sensor.bpf.c` (`sat1_ino=0`, `1024/1024`) & `self.bpf.c` (`7/7`, PID 1 & daemon ok); Rust covert `AF_PACKET`/`AF_VSOCK`/`AF_XDP` `3/3` |
| `L5R7-1D-03` | 1D | Benign Twin | Docker Rust | **TWIN_PASS** | — | `UidStorm(1000)` 6 benign twins (`rsync`/`borg`/`thunderbird`/`git`/`firefox`/`ssh`) -> `12/12 None` (`0` collateral alerts) |
| `L5R7-1E-01` | 1E | Adversarial | Linux 6.8 KVM | **DEFENDED** | — | KVM `setup_desktop.py --quiet-shield --no-sysctl --check` parsed cleanly (`rc=1`), `--help`/`plan`/`admin_core` ok; custom sysctl preserved across `setup_core` & `install-hearthav.sh --no-sysctl`; managed/legacy handled; symlink/hardlink rejected |
| `L5R7-1E-02` | 1E | Benign Twin | Host Py + Linux 6.8 KVM | **TWIN_PASS** | — | KVM `ptrace(PTRACE_ATTACH)` `rc=0` (`yama.ptrace_scope=1`), `userns_safe=True`, fresh Balanced & upgrade opt-outs preserved, 3-manifest sysctl byte parity verified |

---

## 4. H12 Closure Deep-Dive (`RC-27` & `is_hearthav_scan_process` `ns/user`)

1. **`RC-27` Fail-Closed `/proc/<pid>/maps` Parser (`HearthAV/core/bins/hearthd/src/defenses.rs:388-404`):**
   - Commit `ed20862` added `if text.trim().is_empty() { return true; }`, blank-line skipping (`if line.trim().is_empty() { continue; }`), and fail-closed rejection (`let Some(...) = split_maps_fields(line) else { return true; };`).
   - Verified empirically across **28 distinct adversarial parser inputs** on both live compiled Host Rust and Offline Docker Rust:
     - Empty/whitespace/CRLF-only (`b""`, `b"   \n\t\n"`, `b"\r\n  \t \r\n"`) -> `3/3` REJECTED.
     - Invalid UTF-8 (`b"\xff\xfe"` standalone & appended to valid lines) -> `2/2` REJECTED.
     - Truncated 1-, 2-, 3-, and 4-column lines (both `r-xp` and non-`x` `rw-p`, with & without trailing spaces) -> `7/7` REJECTED.
     - Malformed hex `dev` (`zz:01`, `00`, `:01`, `fc:`, u32-overflow `100000000:01`) on both `r-xp` (`libhs_confinement.so` & `/tmp/evil_r7.so`) and non-`x` `rw-p` (embedded after a valid `libc.so.6` line) -> `11/11` REJECTED.
     - Non-decimal `inode` (`badino`, `-1`, u64-overflow `99999999999999999999999`) on both `r-xp` and `rw-p` -> `5/5` REJECTED.
   - Zero false positives proven on **verbatim unmodified real Linux kernel `/proc/self/maps`** across Host Linux (58L plain + 78L 4-lib), Docker Linux (plain + 4-lib), and Linux 6.8 KVM (plain), including `[heap]`, `[stack]`, `[vvar]`, `[vdso]`, `[vsyscall]`, anonymous `rw-p`/`r--p`/`---p`, live `ctypes.CFUNCTYPE` anonymous `rwxp`/`r-xp` closures, all 4 real `0o644` `nlink=1` HearthAV desktop libs, and valid leading/trailing blank-line wrappers.
2. **H12 `ns/user` Namespace Equality Symmetry (`HearthAV/src/audit_policy/self_identity.py:763-801`):**
   - Verified live against unprivileged `CLONE_NEWUSER | CLONE_NEWNS` processes (including a live benign constructor `.so` bind-mounted over `/usr/lib/x86_64-linux-gnu/liblzma.so.5.4.1`, `R7_CTOR_PID=2095906`).
   - Causal differential tests (holding `/usr/bin/sleep` executable and stubbing `_is_trusted_python_exe` + `_verify_python_proc` to `True`) prove `is_hearthav_scan_process(same_pid)` and `is_hearthav_scan_process(Path(f"/proc/{same_pid}"))` return `True`, while `is_hearthav_scan_process(child_ns_pid)` and `is_hearthav_scan_process(Path(f"/proc/{child_ns_pid}"))` return `False` strictly because of the `ns/user` guard.

---

## 5. Law 4, Law 5 & Law 7 Compliance Attestation

- **Strictly Read-Only on Production Tree (Law 4):** Zero files under `HearthAV/` or `install-hearthav.sh` were modified, created, or deleted (`git status --short HearthAV/ install-hearthav.sh` verified completely empty).
- **Zero SHA-256 Overlap Against All 366 Prior Items (Law 5):** Programmatically verified `sha256_overlap_with_prior_366 == 0` across all 12 Law 5 R7 probes against 240 `qs_master_corpus.json` + 32 `rt_law4_report.json` + 26 `rt_law5_report.json` + 20 `rt_law5_r3_report.json` + 18 `rt_law5_r4_report.json` + 16 `rt_law5_r5_report.json` + 14 `rt_law5_r6_report.json` (`0` internal duplicates).
- **100% Benign Synthetic Fixtures (Law 7):** All probes used RFC 5737 TEST-NET / RFC 3849 documentation IPs, synthetic non-functional marker strings, benign `/usr/bin/sleep` and `/usr/bin/python3 -I` processes, and a benign stdout-printing constructor `.so` inside ephemeral `TemporaryDirectory` paths.

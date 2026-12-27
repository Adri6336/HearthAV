# H8 — Independent Red-Team Generalization Audit Report (Law 5, Round `Law5-R2`)

- **Program:** Quiet Shield v1 — Phase 1 Zero-Friction Closure (Session 9)
- **Audited Commit:** `08a79e1` (`research/quiet-shield-v1`)
- **Audit Branch:** `research/qs9/redteam-law5`
- **Reviewer Role:** Independent Read-Only Red-Team Reviewer — Law 5 Unseen Generalization Audit (`Law5-R2`)
- **Verdict:** **`REVISE`**
- **Harness:** `research/quiet_shield_v1/redteam/run_rt_law5.py`
- **Machine-Readable Report:** `research/quiet_shield_v1/redteam/rt_law5_report.json`

---

## 1. Executive Summary & Scorecard

An independent, strictly read-only Law 5 generalization audit of commit `08a79e1` verified all 11 prior Law 4 root causes (`RC-01`–`RC-11`) and attacked the newly landed H7 fixes via **26 brand-new, unseen generalization probes** (18 adversarial + 8 unseen benign desktop twins) across all five workstreams (`1A`–`1E`) using four live execution modalities.

While **10 of 11 prior Law 4 root causes are genuinely closed on their original vectors** (`RC-01`–`RC-05`, `RC-07`–`RC-11`), **`RC-06` remains `OPEN`** and **7 new, empirically reproducible root causes (`RC-12`–`RC-18`: 1 CRITICAL, 4 HIGH, 2 MEDIUM)** were uncovered by attacking the H7 fixes themselves via different vectors — including a **100% cross-process Python → `hearthd` wall-cue wire mismatch (`RC-14`)**, a **live `/usr/bin/curl` & `/usr/bin/wget` credential exfiltration bypass (`RC-15`)**, a **>64 KiB `/proc/<pid>/environ` truncation bypass on `hearthd` socket peer verification (`RC-12`)**, a **keyless ledger `auth_mac` replay + `mark_false_positive`/`lineage_id` tamper bypass (`RC-13`)**, and **UID-wide `UidStorm` collateral severing (`Level::Sever`) of benign desktop apps `/usr/bin/rsync` and `/usr/bin/thunderbird` (`RC-17`)**.

| Metric | Value | Notes |
| --- | --- | --- |
| **Verdict** | **`REVISE`** | Mandatory remediation before Phase 1 closure (`RC-06` OPEN + `RC-12`–`RC-18`) |
| **Prior Law 4 RCs (`RC-01`–`RC-11`)** | **`10 / 11 CLOSED`** | `RC-06` remains **`OPEN`** (0/3 Python → `hearthd` wall cues accepted; `/usr/bin/curl` exfil bypass) |
| **Total Law 5 Probes Executed** | **26** | 18 adversarial generalization probes + 8 unseen benign twins |
| **Probes Defended / Broken** | **`19 / 7`** | 12/18 adversarial defended (6 broken); 7/8 unseen benign twins passed (1 broken) |
| **New Root Causes (`RC-12`–`RC-18`)** | **7** | `CRITICAL: 1`, `HIGH: 4`, `MEDIUM: 2`, `LOW: 0` |
| **SHA-256 Overlap vs Prior 272 Items** | **`0 / 272`** | Programmatically verified against 240 master corpus + 32 Law 4 probes (`0` internal duplicates) |
| **Production Code Mutated** | **`0 files`** | `git status --short HearthAV/ install-hearthav.sh` verified completely empty |
| **Live Execution Modalities** | **4** | Host Python, Host C11 BPF/LSM harnesses (real 3-arg `sensor.bpf.c`, `gate.bpf.c`, `wall_xdp.bpf.c`, `self.bpf.c`), Offline Docker Rust (`hearthav-lab:phase3`, `/repo:ro`, `--network none`), Air-gapped Linux 6.8 KVM (`vm_runner.py`) |

---

## 2. Prior Law 4 Root Cause Verification (`RC-01`–`RC-11`)

| Prior RC | WS | Status on `08a79e1` | Verification Evidence & Law 5 Generalization Note |
| --- | --- | --- | --- |
| `RC-01` | 1A | **`CLOSED`** | `is_verified_alerts_exe` rejects user-writable desktop scripts, missing `-I`, NUL-padded argv, and `PYTHONSTARTUP`/`LD_AUDIT`/`LD_PRELOAD` (<64 KiB); symlinked `.desktop-install` rejected; `apps` & `wall-cues` sockets verify peers. *(New Law 5 bypasses tracked as **`RC-12`**.)* |
| `RC-02` | 1A | **`CLOSED`** | `MirageEngine::build_synack()` uses `persona.init_window` (never `16`) on IPv4 & IPv6; `hw_mirage_zwp_window` monotonically decays (`29200 -> [1825, 16, 0]`, `32 -> [16, 8, 0]`); IPv6 SYN without TSopt emits zero TSopt; IPv4 odd-len SYN+TSopt valid checksums & `TSecr == peer_tsval`; `FIN|ACK`/`RST`/`RST|ACK`/`SYN|FIN` rejected (`(tcp_flags & 0x17) == 0x10`); `reply_ack = seq + payload_len`. |
| `RC-03` | 1A | **`CLOSED`** | `STATE_SECRET_COMPONENT (0x103)` in `labels.rs:NAMES`, `config.c`, and both `gate.bpf.c` files blocks nested secrets (`immune/sub/k`, `hearthav-desktop/quarantine/x`) across `open`, `hearth_link`, `hearth_file_truncate`, and overlong `READ_OPEN`/`WRITE_OPEN`; all 10 added `policy.h` artifacts denied; unseen benign twins (`~/dev/status.json`, `~/work/hearthav/README.md`, `~/HearthAV/preferences.json`) 3/3 allowed across all ops. |
| `RC-04` | 1B | **`CLOSED`** | Live KVM verified: forged/truncated/wrong-incident/wrong-boot `auth_mac` rejected with ML still frozen; SQLite `consumed_thaw_nonces` blocks post-restart replay; `3601s`/`-1s` TTL rejected; `undo_incident(require_auth=True)` rejects missing/forged/wrong-action tokens and records 0 strikes when `restored_count == 0`; non-cgroup `python3 -I` peer rejected by `is_verified_control_peer`. *(New keyless ledger MAC replay/tamper tracked as **`RC-13`**.)* |
| `RC-05` | 1B | **`CLOSED`** | Live KVM verified: `_replace_file_safe()` & `PersistenceHealer.heal()` succeed on single-link `.bashrc` & `.zshrc` in `0555` RO parent dir while rejecting symlink (`O_NOFOLLOW`), hardlink (`nlink=2`), foreign-UID (`/etc/hosts`), and inode-swap TOCTOU; `hearthav-monitor@.service` retains `ProtectHome=read-only` with all 24 `ReadWritePaths=` covering persistence & decoy targets. |
| `RC-06` | 1C | **`OPEN`** | While `hearthd -> Python` 4 `cue.*` desktop handlers fire (4/4), `watch_iocs` triggers enforcement in `event()`/`sample()`, and 64-entry hold saturation no longer evicts active holds, **two core `RC-06` gaps remain broken**: **(1)** Python `send_wall_cue_ipc()` emits `"ioc": <int>` while Rust `hearthd::wall::Wall::apply_mesh_cue()` expects `ioc: String`, causing **`0/3` Python → `hearthd` wall cues to be accepted (`RC-14`)**; **(2)** verified `/usr/bin/curl` & `/usr/bin/wget` reading `~/.aws/credentials` + asymmetric HTTPS upload still fail to `Sever` (`Some(Observe)` at 12.8 MiB, `None` at 2 MiB — **`RC-15`**). |
| `RC-07` | 1D | **`CLOSED`** | All 21 prior enforcement/control files (`hearth-abi`, `hearth-wall`, `Responses::plan`, `guard.CORE_UID`, `sensor.bpf.c`, `sock_kill.bpf.c`, `setup_core`, `correlation`, `confinement/`) accept boundary UIDs `60000..65533` (6/6) and reject `0, 999, 65534, 65535` (4/4). *(Residual cap in `HearthAV/packaging/installer.py:53` tracked as **`RC-16`**.)* |
| `RC-08` | 1D | **`CLOSED`** | 5-equal (20%), 10-equal (10%), and 80-rotating storms all keep host-wide `self.loss == false`, concurrent non-MEMFD cred exfil still hits `Some(Sever)`, and `Browser`/`Ssh` stay unaffected; live 3-arg `sensor.bpf.c` emits `sat.ino == 0, sat.pid == 0, sat.start == 0` (zero victim framing) and caps `RATE_SENSITIVE_FILE` cleanly at `1024/s`. *(New `UidStorm` collateral severing of benign `rsync`/`thunderbird` tracked as **`RC-17`**.)* |
| `RC-09` | 1D | **`CLOSED`** | Live C11 `self.bpf.c` blocks all 7 unauthorized BPF operations (`BPF_MAP_GET_FD_BY_ID`, `BPF_LINK_UPDATE`/`DETACH`, `BPF_PROG_ATTACH`/`DETACH`, `BPF_OBJ_GET`, `BPF_PROG_TYPE_SYSCALL`) while preserving PID 1 cgroup BPF & daemon ops; Rust `hearth-abi` + `hearth-wall` decode & score `AF_PACKET`/`AF_VSOCK`/`AF_XDP` `protocol == 0` (3/3); benign `SOCK_DGRAM` `ping` preserved. |
| `RC-10` | 1E | **`CLOSED`** | `90-hearthav-quiet-shield.conf` tuned to `yama.ptrace_scope=1` & `io_uring_disabled=1` (KVM parent-child `ptrace` `rc=0`) and ships in `.deb`, `portable`, and `build-setup.py`; fresh `--quiet-shield` sets Balanced (`enhanced=False, immune_heal=True`); saved `wall=off, gate=off, immune_heal=False, enhanced=True` opt-outs survive upgrade; `install-hearthav.sh` preserves custom conf and updates stale managed conf; `publish_ready()` defaults `quiet_shield_sysctl=False`. *(New `setup_core` custom-overwrite / dead-flag / `--no-sysctl` custom-deletion gaps tracked as **`RC-18`**.)* |
| `RC-11` | 1A | **`CLOSED`** | 5 consecutive `create_honey_canaries()` runs yielded 5/5 unique Firefox hostnames, 5/5 unique valid RFC 4122 v4 GUIDs, and non-constant `timesUsed` (`[16, 33, 13, 33, 26]`). |

---

## 3. Full 26-Probe Law 5 Generalization Execution Matrix

Executed live via `PYTHONDONTWRITEBYTECODE=1 python3 -B research/quiet_shield_v1/redteam/run_rt_law5.py` with **`0 / 272`** SHA-256 overlap against all prior items (`240` master corpus + `32` Law 4 probes).

| Probe ID | WS | Type | Live Env | Result | RC | Concrete Observed Output |
| --- | --- | --- | --- | --- | --- | --- |
| `L5-1A-01` | 1A | Adversarial | Docker Rust | **BROKEN** | `RC-12` | Prior `RC-01` checks pass, **BUT** `PAD=65536B + LD_PRELOAD` silently truncated by `read_proc_bounded(..., 65536)` -> `env_past_64k_detected=False` (native `/usr/bin/hearth-ctl` skips cgroup!); symlinked `hearthav-desktop` parent dir accepted=`True` |
| `L5-1A-02` | 1A | Adversarial | Docker Rust + Host C11 | **DEFENDED** | — | IPv6 `MirageEngine` `init_window==persona` (`no_win16=True`); ZWP decay `29200->[1825,16,0]` & `32->[16,8,0]`; IPv6 no-TSopt clean=`True`; IPv4 odd-len (75B/95B) + TSopt valid csum & `TSecr`; 4/4 bad flags rejected |
| `L5-1A-03` | 1A | Adversarial | Host C11 | **DEFENDED** | — | Live `gate.bpf.c` (`0x103`): nested `immune/sub/k` & `hearthav-desktop/quarantine/x` denied on open (2/2), `hearth_link` (2/2), `hearth_file_truncate` (2/2), overlong READ/WRITE (2/2 each); 10/10 added `policy.h` artifacts denied |
| `L5-1A-04` | 1A | Benign Twin | Host C11 | **TWIN_PASS** | — | Live `gate.bpf.c`: `~/dev/status.json`, `~/work/hearthav/README.md`, `~/HearthAV/preferences.json` 3/3 allowed across read, write, link, `file_truncate`, and overlong |
| `L5-1A-05` | 1A | Adversarial | Host Py | **DEFENDED** | — | 5 consecutive `create_honey_canaries()`: 5/5 unique hostnames, 5/5 unique valid RFC 4122 v4 GUIDs, `timesUsed=[16, 33, 13, 33, 26]` (4 distinct) |
| `L5-1A-06` | 1A | Benign Twin | Docker Rust | **TWIN_PASS** | — | Isolated monitor cmd, `hearthav-monitor@alice.service` cgroup, `/usr/bin/hearth-ctl`, and clean env all accepted (`True`) |
| `L5-1B-01` | 1B | Adversarial | Linux 6.8 KVM | **BROKEN** | `RC-13` | Prior `RC-04` checks pass (`bad_macs=True`, `3601s/-1s=True`, `undo=True`, `non_cg_py_i=True`, `restart_replay=False`), **BUT** replaying 1 prior valid ledger `auth_mac` with tampered `mark_false_positive=True` & `lineage_id` bypassed `sync_external_control()` (`ml_frozen True->False`, `synced_len=1`) |
| `L5-1B-02` | 1B | Adversarial | Linux 6.8 KVM | **DEFENDED** | — | KVM `_replace_file_safe()` under `0555` RO parent rejected symlink=`True`, hardlink(`nlink=2`)=`True`, foreign UID (`/etc/hosts`)=`True`, inode TOCTOU=`True` |
| `L5-1B-03` | 1B | Benign Twin | Linux 6.8 KVM | **TWIN_PASS** | — | KVM `0555` RO parent heal: `failed_targets={}`, `.bashrc` & `.zshrc` cleaned=`True`, direct `_replace_file_safe`=`True`; `ProtectHome=read-only=True`, all 24 `ReadWritePaths=` present (`missing=[]`) |
| `L5-1B-04` | 1B | Benign Twin | Linux 6.8 KVM | **TWIN_PASS** | — | KVM benign twin: `persist_heal proofs=1`, authenticated `undo` `restored_count=1`, `file_restored=True`, `valid_thaw=True` |
| `L5-1B-05` | 1B | Adversarial | Linux 6.8 KVM | **DEFENDED** | — | KVM `load_or_create_thaw_key()` rejected symlink, `0666`, and 16B unsafe broker keys (`True`) |
| `L5-1C-01` | 1C | Adversarial | Host Py + Docker Rust + KVM | **BROKEN** | `RC-14` (`RC-06`) | KVM `hearthd->Py` 4/4 `cue.*` handlers fired (`True`), **BUT** exact Python `send_wall_cue_ipc()` JSON (`"ioc":0` / `"ioc":244837814047284`) fed into Rust `Wall::apply_mesh_cue()` -> **`0/3` accepted (`False/False/False`)**; string IP:port IOC failed `int()` (`False`) |
| `L5-1C-02` | 1C | Adversarial | Docker Rust | **DEFENDED** | — | Active `watch_iocs` triggered `wall.watch_ioc` in `event()` (`True`) and elevated `sample()` to `Some(Sever)`; after 64 decoy holds from UID 1000, both same-UID and cross-UID active holds survived (`True/True`) |
| `L5-1C-03` | 1C | Adversarial | Docker Rust | **BROKEN** | `RC-15` (`RC-06`) | `~/.aws/credentials` + HTTPS:443 exfil: `/usr/bin/node` (12.8 MiB) -> `Some(Sever)`, **BUT** `/usr/bin/curl` -> `Some(Observe)` (2 MiB -> `None`!) and `/usr/bin/wget` -> `Some(Observe)` (NEVER `Sever`!) |
| `L5-1C-04` | 1C | Adversarial | Docker Rust | **DEFENDED** | — | `Wall::apply_mesh_cue()` rejected 513B payload, malformed JSON, UIDs `0/999/65534`, `pid=0&lineage=0`, non-graphic IOC, while accepting valid Rust schema (`True`) |
| `L5-1C-05` | 1C | Benign Twin | Docker Rust | **TWIN_PASS** | — | Benign `cargo`, `rustc`, `git`, `firefox`, `ssh`, `openvpn` normal external sessions -> `fp_enforcements=0` |
| `L5-1D-01` | 1D | Adversarial | Docker Rust + Host Py + Host C11 | **BROKEN** | `RC-16` | Core ABI->Wall->Responses (`6/6` acc, `4/4` rej), BPF `sensor`/`sock_kill`, `guard.CORE_UID`, `correlation`, `setup_core` all pass, **BUT** `HearthAV/packaging/installer.py:53` `account()` accepted `0/6` UIDs `60000..65533` (`< 60000` hardcoded!) |
| `L5-1D-02` | 1D | Adversarial | Docker Rust | **DEFENDED** | — | 5-eq (20%), 10-eq (10%), 80-rot storms: `loss=False` across all 3, concurrent non-MEMFD exfil=`Some(Sever)` across all 3, `firefox`/`ssh`=`None/None` across all 3 |
| `L5-1D-03` | 1D | Benign Twin | Docker Rust | **TWIN_FAIL** | `RC-17` | Under 10-eq & 80-rot `UidStorm(1000)`: benign `/usr/bin/rsync` (`Role::Backup`) -> **`Some(Sever)`**, benign `/usr/bin/thunderbird` (`Role::Package`) -> **`Some(Sever)`** (60s benign DoS!) |
| `L5-1D-04` | 1D | Adversarial | Host C11 | **DEFENDED** | — | Real 3-arg `sensor.bpf.c`: 11 attackers hit 256/256 -> victim emits `sat.ino=0, sat.pid=0, sat.start=0` (zero victim framing); `RATE_SENSITIVE_FILE` admitted 1024/1024 (`sat=0`), capped excess to `0` (`sat2.ino=0, sat2.pid=0`) |
| `L5-1D-05` | 1D | Adversarial | Host C11 + Docker Rust | **DEFENDED** | — | Live `self.bpf.c` blocked 7/7 BPF tamper commands; Rust `hearth-abi` + `hearth-wall` emitted active `wall.covert_protocol` decisions for `AF_PACKET`/`AF_VSOCK`/`AF_XDP` `protocol==0` (3/3) |
| `L5-1D-06` | 1D | Benign Twin | Host C11 | **TWIN_PASS** | — | Live `self.bpf.c` allowed PID 1 cgroup load/link_update & daemon ops (denied PID 1 `SYSCALL` prog); `wall_identity.bpf.c` preserved `SOCK_DGRAM` ICMP/ICMPv6 `ping` |
| `L5-1E-01` | 1E | Adversarial | Linux 6.8 KVM | **BROKEN** | `RC-18` | `install-hearthav.sh` preserves custom & updates stale managed, `publish_ready()` defaults `quiet_shield_sysctl=False`, **BUT** `setup_core.install_quiet_shield_sysctl()` overwrote custom conf, `setup_core.change()` never passes `quiet_shield_sysctl=True`, and `--no-sysctl` deletes unmanaged custom conf |
| `L5-1E-02` | 1E | Adversarial | Linux 6.8 KVM | **DEFENDED** | — | KVM fresh `--quiet-shield` -> `enhanced=False, immune_heal=True, wall=autonomous, gate=enforce`; upgrade preserved saved `wall=off, gate=off, immune_heal=False, enhanced=True` |
| `L5-1E-03` | 1E | Adversarial | Host Py | **DEFENDED** | — | `yama.ptrace_scope=1`, `io_uring_disabled=1`, `# Managed by HearthAV Quiet Shield`, present in `.deb`/`portable`/`build-setup.py`, canonical bytes match |
| `L5-1E-04` | 1E | Benign Twin | Linux 6.8 KVM | **TWIN_PASS** | — | Live KVM unprivileged parent-child `ptrace(PTRACE_ATTACH)` `rc=0` under `yama.ptrace_scope=1`; `unprivileged_userns_clone=0` absent |

---

## 4. Detailed New Root Causes (`RC-12`–`RC-18`) & Remediation Criteria

### `RC-14` [CRITICAL — Workstream 1C / Keeps `RC-06` OPEN] Python `send_wall_cue_ipc()` ↔ Rust `hearthd::wall::apply_mesh_cue()` Wire Schema Mismatch Rejects 100% of Wall Cues
- **Locations:** `HearthAV/src/monitoring/hearth_mesh.py:1716-1745`; `HearthAV/core/bins/hearthd/src/wall.rs:397-420`
- **Root Cause:** Stream B1 (Python) and Stream B2 (Rust) implemented incompatible JSON schemas for `/run/hearthd/uid-<uid>/wall-cues` and never ran a cross-language wire test:
  1. `hearth_mesh.send_wall_cue_ipc()` serializes `"ioc": max(0, int(ioc_val or 0))` — a **JSON integer** (e.g., `{"kind":"cue.wall_egress_scrutiny","pid":4242,"lineage":4660,"ioc":0,"ttl_s":60}`) — and omits `"peer_hash"`.
  2. `hearthd::wall::Wall::apply_mesh_cue()` deserializes into `struct WallCueFrame { kind: String, pid: u32, lineage: u64, ioc: String, peer_hash: u64, ttl_s: u64 }`. Because JSON `0` (or `244837814047284`) is an integer and `ioc` is `String`, `serde_json::from_slice::<WallCueFrame>` fails with `invalid type: integer, expected a string` on **100% of frames** (`scrutiny`, `hold`, and `watch_ioc`).
  3. Passing a string IP:port IOC (`"198.51.100.77:443"`) to `send_wall_cue_ipc()` raises `ValueError` inside `int(ioc_val)` and silently returns `False`.
  4. `send_wall_cue_ipc()` closes the SEQPACKET socket without reading `hearthd`'s `b"ok"`/`b"rejected"` reply, returning `True` even while `hearthd` rejects every packet.
- **Reproducible PoC (`L5-1C-01`):** Captured exact wire bytes from live `hearth_mesh.send_wall_cue_ipc()` and fed them into compiled Rust `hearthd::wall::Wall::apply_mesh_cue()` -> **`acc_scrutiny=False, acc_hold=False, acc_ioc=False` (0/3 accepted)** and `str_ioc_sent=False`.
- **Remediation:** In `send_wall_cue_ipc()`, serialize numeric `target_peer` under `"peer_hash"` (`int`) and string IOCs under `"ioc"` (`str`, omitted or `""` when empty); read and check `hearthd`'s `b"ok"` response; add an automated cross-language Python → Rust schema parity test.

### `RC-12` [HIGH — Workstream 1A] `hearthd` `defenses.rs` >64 KiB `/proc/<pid>/environ` Silent Truncation Bypass + Symlinked `hearthav-desktop` Parent Dir
- **Locations:** `HearthAV/core/bins/hearthd/src/defenses.rs:202-203,284-294,328-351`
- **Root Cause:**
  1. `read_proc_bounded(&format!("/proc/{pid}/environ"), 65536)` calls `file.take(65536).read_to_end(&mut buf)` and returns `Some(buf)` on silent truncation. Linux permits `environ` up to `ARG_MAX` (~2 MiB). Placing 65,536 bytes of benign env padding (`PAD=AAAA...`) before `\0LD_PRELOAD=/tmp/l5_pre.so\0` or `PYTHONSTARTUP=...` causes `env_has_forbidden_vars(&bounded)` to return **`false`**.
  2. Worse, `is_verified_alerts_peer()` (`defenses.rs:349-351`) immediately returns `true` for `is_verified_native_exe("/usr/bin/hearth-ctl")` **without checking `/proc/<pid>/cgroup`**! Because `/usr/bin/hearth-ctl` is a non-setuid root-owned binary, an unprivileged same-UID attacker can launch `PAD=<64KiB> LD_PRELOAD=/tmp/evil.so /usr/bin/hearth-ctl` and pass `is_verified_alerts_peer()` live on `alerts-v3`, `apps`, and `wall-cues`.
  3. In `is_verified_desktop_user_entrypoint()` (`defenses.rs:202-203`), `fs::symlink_metadata(&marker)` rejects a symlinked `.desktop-install` file, but follows intermediate symlinks when `~/.local/share/hearthav-desktop` itself is symlinked to an attacker-controlled directory containing a regular `.desktop-install`.
- **Reproducible PoC (`L5-1A-01`):** Compiled `hearthd::defenses` proved `read_proc_bounded(65536)` + `env_has_forbidden_vars` returned **`false`** on a `PAD=65536B + LD_PRELOAD` environ file, and `symlink_metadata(&sym_dir.join(".desktop-install"))` returned **`true`**.
- **Remediation:** In `read_proc_bounded()`, read `limit + 1` bytes and fail closed (`return None`) if `buf.len() > limit` (for both `environ` and `cmdline`); walk `home -> .local -> share -> hearthav-desktop -> .desktop-install` with `O_NOFOLLOW` verifying every component is non-symlink and UID-owned.

### `RC-13` [HIGH — Workstream 1B] `hearth_immune` Ledger `auth_mac` Replay & Unauthenticated `mark_false_positive`/`lineage_id` Tampering
- **Locations:** `HearthAV/src/immune/hearth_immune_ipc.py:367-418`; `HearthAV/src/immune/hearth_immune.py:424-425,797-848`
- **Root Cause:**
  1. `compute_thaw_ledger_mac()` authenticates only `"immune_thawed|{boot_id}|{incident_id}|{nonce}"` — omitting `mark_false_positive` and `lineage_id`.
  2. `ImmuneEngine.sync_external_control()` never checks or records `thaw_nonce` against `consumed_thaw_nonces`.
  3. Consequently, after any single legitimate `immune_thawed` row on the current boot (even `mark_false_positive=False`), a same-UID attacker **without `immune.key`** can copy `(boot_id, incident_id, thaw_nonce, auth_mac)` from `ledger.db`, append a new SHA-256-chained `immune_thawed` row with tampered `mark_false_positive=True` and arbitrary `lineage_id`, bump `thaw.gen`, and force `sync_external_control()` to accept it (`synced_len=1`), unfreeze ML calibration (`frozen: True -> False`), and trigger `circuit_breaker.reload_from_ledger()`. *(Note also: `AuditLedger.active_containment()` at `hearth_immune.py:424` resets `active = None` upon seeing any `immune_thawed` row without checking its `auth_mac`.)*
- **Reproducible PoC (`L5-1B-01`):** Live Linux 6.8 KVM execution proved keyless replay of a valid `auth_mac` with tampered `mark_false_positive=True` & `lineage_id="lin-tampered-attacker"` passed `sync_external_control()` and flipped `ml_frozen` from `True` to `False`.
- **Remediation:** Include `mark_false_positive`, `lineage_id`, and `action` in `compute_thaw_ledger_mac()`; enforce single-use consumption of `thaw_nonce` in `consumed_thaw_nonces` inside `sync_external_control()`; verify `auth_mac` in `active_containment()`.

### `RC-15` [HIGH — Workstream 1C / Keeps `RC-06` OPEN] Verified `/usr/bin/curl` & `/usr/bin/wget` Credential Exfiltration Bypasses `Level::Sever`
- **Locations:** `HearthAV/core/crates/hearth-bpf/src/labels.rs:69-70`; `HearthAV/core/crates/hearth-wall/src/{behavior/mod.rs:171-187,policy.rs:255-280}`
- **Root Cause:** Removing `curl`/`wget` from `Role::Developer` moved them to `Role::Package`, which is NOT sufficient for `Sever` because `labels.rs:69-70` tags `curl`/`wget` as `SOURCE (20)` (not `INTERPRETER_NAME (35)`), leaving `taints == 0`:
  1. In `policy.rs:262`, `elevated_risk = (taints & all_risk) != 0 || actor.mesh_egress_scrutiny || actor.watch_ioc` evaluates to **`false`** when `taints == 0`, so `corroborated_exfil` is **`false`** and `enforcement_ceiling()` caps at `Level::Observe`.
  2. In `behavior/mod.rs:181-187`, `sensitivity` falls through to `32.0` (an 8 MiB threshold!), so a realistic 2 MiB `~/.aws/credentials` + `~/.ssh/id_rsa` upload via `/usr/bin/curl` produces **`None`** (not even `Observe`)!
- **Reproducible PoC (`L5-1C-03`):** Compiled `hearth-wall::Engine` (`Autonomous`): `/usr/bin/node` (12.8 MiB) -> `Some(Sever)`, whereas verified `/usr/bin/curl` (12.8 MiB) -> **`Some(Observe)`**, `/usr/bin/curl` (2 MiB) -> **`None`**, and `/usr/bin/wget` (12.8 MiB) -> **`Some(Observe)`**.
- **Remediation:** Lower `Transfer` `sensitivity` to `1.0` when `a.credential` is true on non-exempt roles (outside `Browser`/`Ssh`/`Vpn`/`Backup`/`Cloud`/`Management`), and allow `corroborated_exfil` for direct credential read + asymmetric external upload by network transfer tools (`curl`/`wget`/`wget2`/`aria2c`) or non-exempt `Role::Package` actors.

### `RC-17` [HIGH — Workstream 1D] `UidStorm` UID-Wide Backpressure Falsely Severs Benign Desktop Apps (`rsync`, `thunderbird`) for 60s
- **Locations:** `HearthAV/core/crates/hearth-wall/src/{flood.rs:248-281,policy.rs:170-176,250-255,278}`
- **Root Cause:** When an attacker launches a 10-equal-lineage (10% each) or 80-rotating-lineage fork storm, `FloodAttributor::attribute_loss_detailed()` returns `LossAttribution::UidStorm(uid)` and latches `uid_backpressure` for the **entire UID** for 60 s (`is_throttled(uid, ANY_LINEAGE) == true`). In `policy.rs:171-173` and `251-254`, `Role::Backup` (`rsync`, `borg`, `restic`, `rclone`) and verified `Role::Package` desktop apps (`/usr/bin/thunderbird`, `/usr/bin/signal-desktop`, etc.) are omitted from `flood_exempt` / `benign_role`, causing `flood_sever = actor.flood_backpressure && self.external && !benign_role` to evaluate to **`true`** and emit **`Level::Sever`** on their very next external packet!
- **Reproducible PoC (`L5-1D-03`):** Compiled `hearth-wall::Engine`: under both 10-equal and 80-rotating storms on UID 1000, benign `/usr/bin/rsync` (`Role::Backup`) and `/usr/bin/thunderbird` (`Role::Package`) both received **`Some(Level::Sever)`** on a single 1 KiB external packet.
- **Remediation:** Scope diffuse fork-storm backpressure to cgroup / parent lineage (or restrict UID-wide `UidStorm` `flood_sever` to untrusted/risky/interpreter/credential-tainted actors so verified untainted `Role::Backup` and `Role::Package` desktop applications are never collateral-severed).

### `RC-16` [MEDIUM — Workstream 1D] Residual Hardcoded `UID < 60000` Cap in `HearthAV/packaging/installer.py:53`
- **Location:** `HearthAV/packaging/installer.py:53`
- **Root Cause:** `installer.account()` still enforces `1000 <= user.pw_uid < 60000`, rejecting all `systemd-homed` (`60001..60513`) and `DynamicUser` (`61184..65519`) accounts during `.deb` installation.
- **Reproducible PoC (`L5-1D-01`):** `installer.account()` rejected **`6/6`** boundary UIDs `[60000, 60001, 60513, 61184, 65519, 65533]` with `ValueError`.
- **Remediation:** Update `HearthAV/packaging/installer.py:53` to `guard.USER_UID_MIN <= user.pw_uid <= guard.USER_UID_MAX` (`1000 <= user.pw_uid < 65534`).

### `RC-18` [MEDIUM — Workstream 1E] `setup_core` Overwrites Unmanaged Custom Sysctl, Never Wires `quiet_shield_sysctl=True`, and `--no-sysctl` Deletes Custom Drop-In
- **Locations:** `HearthAV/src/setup/setup_core.py:562-600,991`; `install-hearthav.sh:4095-4096`
- **Root Cause:**
  1. `setup_core.install_quiet_shield_sysctl(target=...)` does not check for the `# Managed by HearthAV Quiet Shield` header before `os.replace()`, unconditionally overwriting user-customized drop-ins.
  2. `setup_core.py:991` calls `publish_ready(...)` without passing `quiet_shield_sysctl` (defaults `False`), and neither `setup_core.py` nor `setup_desktop.py` ever passes `quiet_shield_sysctl=True` — making the parameter dead for `HearthAV-Setup.run --quiet-shield`.
  3. `install-hearthav.sh:4095-4096` (`--no-sysctl`) runs `rm -f -- /etc/sysctl.d/90-hearthav-quiet-shield.conf` without verifying the file carries HearthAV's managed header, deleting an administrator's custom non-managed drop-in.
- **Reproducible PoC (`L5-1E-01`):** Live KVM test proved `setup_core.install_quiet_shield_sysctl()` overwrote a custom `# Custom local admin sysctl` file, confirmed zero callers pass `quiet_shield_sysctl=True`, and confirmed `install-hearthav.sh:4095` omits any managed-header guard.
- **Remediation:** Enforce managed-header checks in `install_quiet_shield_sysctl()`, `remove_quiet_shield_sysctl()`, and `install-hearthav.sh:4095`; thread `quiet_shield_sysctl` from `setup_desktop` through `setup_core.change()` into `publish_ready()`.

---

## 5. Verified H7 Closure Strengths

The audit confirmed high engineering quality across the remediated areas that passed unseen generalization attacks cleanly:
- **XDP Mirage RFC 9293/7323 Coherence (`L5-1A-02`):** IPv6 SYN without TSopt emits clean 12-byte options (no unsolicited TSopt), IPv4 odd-length SYN+TSopt (75B/95B) preserves valid checksums and `TSecr == peer_tsval`, ZWP monotonically decays for both `29200` (`[1825, 16, 0]`) and `32` (`[16, 8, 0]`), and `FIN|ACK`/`RST`/`RST|ACK`/`SYN|FIN` never trigger ZWP replies.
- **BPF LSM State-Secret Protection & Zero-FP Homonyms (`L5-1A-03`, `L5-1A-04`):** `STATE_SECRET_COMPONENT = 0x103` cleanly blocks nested secrets (`immune/sub/k`, `hearthav-desktop/quarantine/x`) across `open`, `hearth_link`, `hearth_file_truncate`, and overlong `READ_OPEN`/`WRITE_OPEN` while allowing `~/dev/status.json`, `~/work/hearthav/README.md`, and `~/HearthAV/preferences.json` with 0 false positives.
- **Persistence Healing Under `ProtectHome=read-only` (`L5-1B-02`, `L5-1B-03`):** `_replace_file_safe()` heals `.bashrc`/`.zshrc` inside `0555` RO parent directories while strictly rejecting symlinks, hardlinks, foreign-UID targets, and inode-swap TOCTOU, and all 24 `ReadWritePaths=` are properly configured.
- **Real 3-Arg `sensor.bpf.c` Saturation & `self.bpf.c` Guards (`L5-1D-04`, `L5-1D-05`, `L5-1D-06`):** Zero innocent-victim framing (`sat.ino == 0, sat.pid == 0`), exact `1024/s` `RATE_SENSITIVE_FILE` cap, all 7 BPF tamper commands blocked while preserving PID 1 cgroup BPF & daemon tasks, and `AF_PACKET`/`AF_VSOCK`/`AF_XDP` `protocol == 0` decoded & scored in `hearth-wall` while `SOCK_DGRAM` `ping` remains untouched.
- **Quiet Shield Fresh/Upgrade Opt-Out Matrix & Developer `ptrace` (`L5-1E-02`, `L5-1E-03`, `L5-1E-04`):** Fresh `--quiet-shield` cleanly sets Balanced (`enhanced=False, immune_heal=True`), saved opt-outs survive upgrade, `yama.ptrace_scope=1` & `io_uring_disabled=1` ship across all 3 packaging manifests, and live KVM unprivileged parent-child `ptrace` succeeds (`rc=0`).

---

## 6. Law 4, Law 5 & Law 7 Compliance Attestation

- **Strictly Read-Only on Production Tree (Law 4):** Zero files under `HearthAV/` or `install-hearthav.sh` were modified, created, or deleted (`git status --short HearthAV/ install-hearthav.sh` verified completely empty).
- **Zero SHA-256 Overlap Against All 272 Prior Items (Law 5):** Programmatically verified `sha256_overlap_with_prior_272 == 0` across all 26 Law 5 probes against 240 `qs_master_corpus.json` items + 32 `rt_law4_report.json` probes (`0` internal duplicates).
- **100% Benign Synthetic Fixtures (Law 7):** All probes used RFC 5737 TEST-NET / RFC 3849 documentation IPs, synthetic markers, and benign `/usr/bin/sleep` processes.

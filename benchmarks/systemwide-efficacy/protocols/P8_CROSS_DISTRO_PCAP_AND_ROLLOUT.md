# Protocol P8 — Cross-Distro Bare-Metal Matrix, Network-Silence Pcap Soak & Rollout Gate (`D11`)

**Metrics Covered:** `AM-62`, `AM-66` *(upgrades static `u = 0.40` pre-check to runtime pcap proof)*, plus unified release gate ([`benchmarks/rollout.py`](../../rollout.py))  
**Rollout Template:** [`../templates/rollout_evidence.template.json`](../templates/rollout_evidence.template.json)

## 1. Cross-Distro Matrix (`AM-62` — `CDPC`)

Test across **`>= 5` distributions × `>= 2` kernel families** (bare-metal or dedicated clean VMs), exercising fresh install, upgrade, `--remove`, and `--purge`:

| Distribution | Special Confinement / Boot Surface | Required Honest Check |
| :--- | :--- | :--- |
| Ubuntu 24.04 LTS | AppArmor + Landlock ABI 4+ (also test older 5.15 rejection) | Full pass or explicit ABI stop |
| Debian 12 / 13 | Stock 6.1 (Landlock 2 stop) & Debian 13 full upgrade | Clean upgrade & honest stop on ABI < 3 |
| Fedora Workstation | **SELinux Enforcing** + DNF | Firewall management honestly deferred to OS |
| Arch Linux | Rolling kernel + **systemd-boot / BLS** | Bootloader & `hearthboot-guardian` parity |
| SteamOS (Desktop Mode) | Immutable rootfs + rootless Podman | Zero system-image mutation; home-only scan scope |

Floor: `>= 0.75` full pass with **zero silent lies** (unsupported features must report degraded/unavailable explicitly). Target: `>= 0.90`.

## 2. Host-Side Packet-Capture Zero-Cloud Soak (`AM-66` — `ZCSO`, veto `== 0`)

- Currently measured only statically (`u = 0.40`) via systemd directives (`PrivateNetwork=`, `IPAddressDeny=any`, `RestrictAddressFamilies=`).
- To close `AM-66` to runtime proof (`u <= 0.05`):
  1. Run HearthAV on an isolated bridge/veth with **host-side `tcpdump`/`tshark`** capturing all packets *outside* the guest/service namespace across **$N \ge 59$ full-lifecycle offline workflows** (startup, quick scan, deep probe, Bash Inspector, quarantine/restore, Processes view, offline report export).
  2. Confirm **zero** unconsented external packets (excluding only explicitly consented FreshClam / `hearth-feedd` updater tests run in a separate control capture).
  3. Record capture SHA-256 and packet counts in `external_evidence_patch.json`.

## 3. Final Staged Rollout Gate (`benchmarks/rollout.py`)

After merging all completed `P1`–`P8` results into a validated bundle and appending to `ledger/audit_ledger.jsonl`, populate a private copy of [`../templates/rollout_evidence.template.json`](../templates/rollout_evidence.template.json) (see [`../../rollout.md`](../../rollout.md)) and run:

```sh
python3 -IBS benchmarks/rollout.py < /path/to/filled_rollout_evidence.json
```

Exit codes: `0` = `review` (ready for human release review), `2` = `hold`, `3` = `halt`.

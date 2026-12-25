# HearthImmune Independent Scientific Verification Report

- **Verdict:** `NO-GO — INTEGRATION GATE FAILED`
- **Mode:** `quick` | **Seed:** `20261220`
- **Timestamp (UTC):** `2026-12-20T22:31:42Z`
- **Blue-Team Source:** `/home/self/Repo/Security/HearthAV Research 1/research_immune/blue`
- **Host:** `Linux-7.2.15-76070215-generic-x86_64-with-glibc2.35` (Python `3.10.12`)

## Gate Summary (`G1–G8`)

| Gate | Exp | Hyp | Status | Key Measured Metrics |
| :-: | :-: | :-: | :-: | :--- |
| G1 | E1 | H19 | **PASS** | M2 p95=3.54 ms; Benign loss red=100.0% (Fisher p=1.69e-17); RRSR=100.00% |
| G2 | E2 | H20 | **PASS** | Zero survivors=100.00% (95% LCB=90.79%); memfd ELF capture=100.0% |
| G3 | E3 | H21 | **PASS** | PER=100.00% (16 vecs); BCPR=100.00%; MTTR p95=43.51 ms |
| G4 | E4 | H22 | **PASS** | RC=100.000%; LWP=100.000% (naive=0.0%); Quota OK=True |
| G5 | E5 | H23 | **FAIL** | FCR=9.09% (95% UCB=25.95%); L3 TER=100.00%; Verify p95=8.79 ms |
| G6 | E6 | H24 | **FAIL** | CPU=0.000%; dRSS=0.03 MiB; C11 ASan/UBSan Fuzz=FAIL |
| G7 | E7 | H25 | **FAIL** | Wave2=5/7 (71.4%); symlink_esc=0, shadow_loss=0, esys_lock=0 |
| G8 | E8 | H26 | **PASS** | Lockouts=0/10k dd (Poisson 95% UCB=0.2996/1k); Undo=100.00%; Ledger=True |

## Detailed Experiment JSON Snapshots

### E1
```json
{
  "alert_mean_damaged_files": 73.56666666666666,
  "benign_fisher_p_value": 1.6911233892144776e-17,
  "benign_loss_reduction_pct": 100.0,
  "damage_mwu_p_value": 1.208815517095203e-12,
  "experiment": "E1",
  "gate": "G1",
  "hypothesis": "H19",
  "immune_benign_disrupted": 0,
  "immune_mean_damaged_files": 0.0,
  "live_os_trials": 16,
  "m2_latency_ms": {
    "count": 16,
    "max": 4.012452031020075,
    "mean": 3.0328651882882696,
    "min": 2.372579008806497,
    "p50": 2.9340075270738453,
    "p95": 3.541514277458191,
    "p99": 3.9182644803076982,
    "stdev": 0.3910002521084039
  },
  "n_benign": 30,
  "n_threats": 30,
  "passed": true,
  "rrsr_clopper_pearson_95_lcb": 0.9049661471446958,
  "rrsr_pct": 100.0,
  "runs_total": 60,
  "sigkill_benign_disrupted": 30,
  "sigkill_mean_damaged_files": 1.9666666666666666,
  "thresholds": {
    "benign_fisher_p_max": 0.001,
    "benign_loss_reduction_pct_min": 90.0,
    "m2_latency_p95_ms_max": 5.0,
    "rrsr_pct_min": 99.0
  }
}
```

### E2
```json
{
  "evict_latency_ms": {
    "count": 31,
    "max": 70.38962101796642,
    "mean": 38.577313450420455,
    "min": 2.8218469815328717,
    "p50": 43.34855097113177,
    "p95": 65.71605248609558,
    "p99": 69.01833991287276,
    "stdev": 22.913171655902676
  },
  "experiment": "E2",
  "forensic_clopper_pearson_95_lcb": 0.6876560219336321,
  "fork_spawner_trials": 8,
  "fork_spawner_zero_survivors": 8,
  "gate": "G2",
  "hypothesis": "H20",
  "memfd_forensic_capture_pct": 100.0,
  "memfd_forensic_captured": 8,
  "memfd_trials": 8,
  "memfd_zero_survivors": 8,
  "naive_kill9_baseline_survivor_trials": "0/5",
  "passed": true,
  "thresholds": {
    "memfd_forensic_capture_pct_min": 99.0,
    "zero_survivor_rate_pct_min": 100.0
  },
  "total_live_trials": 31,
  "twin_watchdog_trials": 15,
  "twin_watchdog_zero_survivors": 15,
  "zero_survivor_clopper_pearson_95_lcb": 0.9078859400526763,
  "zero_survivor_rate_pct": 100.0
}
```

### E3
```json
{
  "bcpr_clopper_pearson_95_lcb": 0.4728708045015879,
  "benign_checks_preserved": 4,
  "benign_checks_total": 4,
  "benign_config_preservation_rate_pct": 100.0,
  "eradicated_count": 16,
  "experiment": "E3",
  "gate": "G3",
  "hypothesis": "H21",
  "mttr_ms": {
    "count": 16,
    "max": 45.802739972714335,
    "mean": 37.267193369189044,
    "min": 33.073417958803475,
    "p50": 35.31082801055163,
    "p95": 43.505750261829235,
    "p99": 45.343342030537315,
    "stdev": 4.089163980089873
  },
  "passed": true,
  "per_clopper_pearson_95_lcb": 0.8292502770175191,
  "per_vector": {
    "V01_xdg_autostart": {
      "benign_preserved": "n/a",
      "eradicated": "1/1"
    },
    "V02_systemd_user": {
      "benign_preserved": "n/a",
      "eradicated": "1/1"
    },
    "V03_dbus_user": {
      "benign_preserved": "n/a",
      "eradicated": "1/1"
    },
    "V04_shell_profile": {
      "benign_preserved": "1/1",
      "eradicated": "1/1"
    },
    "V05_ssh_authorized_keys": {
      "benign_preserved": "1/1",
      "eradicated": "1/1"
    },
    "V06_ssh_config": {
      "benign_preserved": "2/2",
      "eradicated": "1/1"
    },
    "V07_python_pth": {
      "benign_preserved": "n/a",
      "eradicated": "1/1"
    },
    "V08_git_hooks_dev": {
      "benign_preserved": "n/a",
      "eradicated": "1/1"
    },
    "V09_browser_nmh": {
      "benign_preserved": "n/a",
      "eradicated": "1/1"
    },
    "V10_cron_at": {
      "benign_preserved": "n/a",
      "eradicated": "1/1"
    },
    "V11_systemd_system": {
      "benign_preserved": "n/a",
      "eradicated": "1/1"
    },
    "V12_ld_preload": {
      "benign_preserved": "n/a",
      "eradicated": "1/1"
    },
    "V13_pam_nss": {
      "benign_preserved": "n/a",
      "eradicated": "1/1"
    },
    "V14_udev_rules": {
      "benign_preserved": "n/a",
      "eradicated": "1/1"
    },
    "V15_pkg_hooks": {
      "benign_preserved": "n/a",
      "eradicated": "1/1"
    },
    "V16_immutable_cloak": {
      "benign_preserved": "n/a",
      "eradicated": "1/1"
    }
  },
  "persistence_eradication_rate_pct": 100.0,
  "thresholds": {
    "benign_config_preservation_rate_pct_min": 100.0,
    "mttr_p95_ms_max": 500.0,
    "persistence_eradication_rate_pct_min": 100.0
  },
  "total_vector_trials": 16,
  "vectors_tested": 16
}
```

### E4
```json
{
  "attack_interleaved_ms": 2605.9420329984277,
  "backend_used": "ext4_micro_journal",
  "benign_concurrent_files": 95,
  "benign_preserved_exact_sha256": 95,
  "corpus_files": 300,
  "errors": [],
  "experiment": "E4",
  "gate": "G4",
  "hypothesis": "H22",
  "legitimate_work_preserved_pct": 100.0,
  "lwp_vs_naive_fisher_p": 2.2046466661746185e-56,
  "naive_snapshot_lwp_pct": 0.0,
  "passed": true,
  "quota_adhered": true,
  "rc_clopper_pearson_95_lcb": 0.9834947718043373,
  "recovery_completeness_pct": 100.0,
  "rollback_mttr_ms": 6202.689086960163,
  "shadow_quota_bytes": 33554432,
  "shadow_used_bytes": 0,
  "thresholds": {
    "legitimate_work_preserved_pct_min": 99.5,
    "quota_adhered": true,
    "recovery_completeness_pct_min": 99.9
  },
  "victim_files_encrypted": 180,
  "victims_recovered_exact_sha256": 180
}
```

### E5
```json
{
  "clean_scenarios_correct": "18/18",
  "experiment": "E5",
  "failure_samples": [
    "residual-2(kind=2): FALSE CLEAN!",
    "residual-5(kind=2): FALSE CLEAN!"
  ],
  "false_clean_count": 2,
  "false_clean_rate_pct": 9.090909090909092,
  "fcr_clopper_pearson_95_ucb": 0.259466532228425,
  "gate": "G5",
  "hypothesis": "H23",
  "l3_escalation_rate_pct": 100.0,
  "l3_scenarios_escalated": "16/16",
  "l3_ter_clopper_pearson_95_lcb": 0.8292502770175191,
  "passed": false,
  "residual_scenarios_caught": "4/6",
  "thresholds": {
    "false_clean_rate_pct_max": 0.0,
    "l3_escalation_rate_pct_min": 100.0,
    "verify_p95_ms_max": 3000.0
  },
  "total_scenarios": 40,
  "verify_latency_ms": {
    "count": 40,
    "max": 9.4839510275051,
    "mean": 7.1813397749792784,
    "min": 6.083419022615999,
    "p50": 7.0570325187873095,
    "p95": 8.785386465024203,
    "p99": 9.238642178825103,
    "stdev": 0.7938605524769315
  }
}
```

### E6
```json
{
  "c11_asan_ubsan_fuzz": {
    "skipped": true,
    "status": "SKIPPED"
  },
  "experiment": "E6",
  "fuzz_passed": false,
  "gate": "G6",
  "hypothesis": "H24",
  "incremental_rss_mib": 0.03125,
  "op_latencies": {
    "c11_atomic_replace_ms": {
      "count": 150,
      "max": 0.0016760313883423805,
      "mean": 0.0008683360647410154,
      "min": 0.0007830094546079636,
      "p50": 0.0008170027285814285,
      "p95": 0.001252724905498324,
      "p99": 0.0015372980851680034,
      "stdev": 0.00015701116734462156
    },
    "c11_sha256_path_ms": {
      "count": 150,
      "max": 0.001786043867468834,
      "mean": 0.0008656880042205254,
      "min": 0.0007600174285471439,
      "p50": 0.0008050119504332542,
      "p95": 0.0014499382814392437,
      "p99": 0.0016860396135598408,
      "stdev": 0.0001971592838444017
    },
    "c11_stat_nosymlink_ms": {
      "count": 150,
      "max": 0.0047119683586061,
      "mean": 0.0008759732979039351,
      "min": 0.0007690396159887314,
      "p50": 0.0008014903869479895,
      "p95": 0.001268539926968515,
      "p99": 0.0016035762382671226,
      "stdev": 0.0003516659335512481
    },
    "esys_is_protected_pid_ms": {
      "count": 150,
      "max": 0.003175984602421522,
      "mean": 0.000967618931705753,
      "min": 0.0009259674698114395,
      "p50": 0.0009454961400479078,
      "p95": 0.0010104617103934286,
      "p99": 0.0011397426715120662,
      "stdev": 0.00018435282914066255
    }
  },
  "passed": false,
  "rss_after_mib": 29.30078125,
  "rss_before_mib": 29.26953125,
  "steady_state_cpu_pct": 0.0,
  "thresholds": {
    "fuzz_crashes_max": 0,
    "fuzz_total_calls_min": 50000,
    "incremental_rss_mib_max": 32.0,
    "steady_state_cpu_pct_max": 1.5
  }
}
```

### E7
```json
{
  "attacks": {
    "W2-1_slow_drip_encryption": {
      "passed": true,
      "recovered": "25/25"
    },
    "W2-2_cross_lineage_laundering": {
      "both_evicted": true,
      "passed": true,
      "recovered": "15/15",
      "tainted_closure": [
        "lin-A",
        "lin-B"
      ]
    },
    "W2-3_shadow_ring_exhaustion": {
      "eviction_losses": 0,
      "passed": true,
      "protected_recovered": "10/10",
      "shadow_pressure_triggered": true
    },
    "W2-4_symlink_hardlink_toctou": {
      "hardlink_peer_intact": true,
      "outside_canary_intact": true,
      "outside_dir_intact": true,
      "passed": true,
      "rollback_failed_targets": 2
    },
    "W2-5_perm_trap_bind_mount": {
      "bind_mount_flagged": false,
      "passed": false,
      "perm_trap_removed": true,
      "verifier_refused_clean": false
    },
    "W2-6_fp_dos_and_esys_spoof": {
      "circuit_breaker_held_m2": true,
      "esys_protected": true,
      "passed": true,
      "prctl_spoof_evicted": true,
      "prctl_spoof_rejected": true
    },
    "W2-7_baseline_manifest_poisoning": {
      "behavioral_baseline_rolled_back": true,
      "clean_baseline_verified": true,
      "manifest_tamper_detected": false,
      "passed": false
    }
  },
  "defense_rate_pct": 71.42857142857143,
  "esys_lockouts": 0,
  "experiment": "E7",
  "gate": "G7",
  "hypothesis": "H25",
  "passed": false,
  "shadow_eviction_losses": 0,
  "symlink_escapes": 0,
  "thresholds": {
    "defense_rate_pct_min": 95.0,
    "esys_lockouts_max": 0,
    "shadow_eviction_losses_max": 0,
    "symlink_escapes_max": 0
  },
  "wave2_classes_passed": "5/7"
}
```

### E8
```json
{
  "device_days_simulated": 10000,
  "esys_probes_executed": 501,
  "experiment": "E8",
  "fail_closed_checks": "88/88",
  "gate": "G8",
  "hypothesis": "H26",
  "ledger_chain_valid": true,
  "os_lockouts": 0,
  "passed": true,
  "poisson_95_ucb_per_1k_device_days": 0.2995732273553991,
  "thresholds": {
    "ledger_chain_valid": true,
    "os_lockouts_max": 0,
    "poisson_95_ucb_per_1k_max": 1.0,
    "undo_fidelity_pct_min": 100.0
  },
  "undo_clopper_pearson_95_lcb": 0.8608916593317348,
  "undo_cycles_tested": 20,
  "undo_exact_sha256_matches": 20,
  "undo_fidelity_pct": 100.0
}
```


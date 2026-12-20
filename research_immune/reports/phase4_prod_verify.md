# HearthImmune Independent Scientific Verification Report

- **Verdict:** `GO — INTEGRATION GATE PASSED`
- **Mode:** `quick` | **Seed:** `20261220`
- **Timestamp (UTC):** `2026-12-20T23:01:35Z`
- **Blue-Team Source:** `/home/self/Repo/Security/HearthAV Research 1/HearthAV`
- **Host:** `Linux-7.2.15-76070215-generic-x86_64-with-glibc2.35` (Python `3.10.12`)

## Gate Summary (`G1–G8`)

| Gate | Exp | Hyp | Status | Key Measured Metrics |
| :-: | :-: | :-: | :-: | :--- |
| G1 | E1 | H19 | **PASS** | M2 p95=4.07 ms; Benign loss red=100.0% (Fisher p=1.69e-17); RRSR=100.00% |
| G2 | E2 | H20 | **PASS** | Zero survivors=100.00% (95% LCB=90.79%); memfd ELF capture=100.0% |
| G3 | E3 | H21 | **PASS** | PER=100.00% (16 vecs); BCPR=100.00%; MTTR p95=45.95 ms |
| G4 | E4 | H22 | **PASS** | RC=100.000%; LWP=100.000% (naive=0.0%); Quota OK=True |
| G5 | E5 | H23 | **PASS** | FCR=0.00% (95% UCB=12.73%); L3 TER=100.00%; Verify p95=13.16 ms |
| G6 | E6 | H24 | **PASS** | CPU=0.000%; dRSS=0.03 MiB; C11 ASan/UBSan Fuzz=PASS |
| G7 | E7 | H25 | **PASS** | Wave2=7/7 (100.0%); symlink_esc=0, shadow_loss=0, esys_lock=0 |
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
    "max": 4.140349046792835,
    "mean": 3.5951333738921676,
    "min": 3.0582969775423408,
    "p50": 3.6264664959162474,
    "p95": 4.065594999701716,
    "p99": 4.125398237374611,
    "stdev": 0.3362659390354056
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
    "max": 83.30058201681823,
    "mean": 40.03935035378222,
    "min": 2.6954819913953543,
    "p50": 43.630164000205696,
    "p95": 75.7949585095048,
    "p99": 83.23691000696272,
    "stdev": 24.867672012603375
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
    "max": 48.288189980667084,
    "mean": 41.30239680307568,
    "min": 36.622725951019675,
    "p50": 41.03073547594249,
    "p95": 45.95002748828847,
    "p99": 47.82055748219136,
    "stdev": 3.5868691388075153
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
  "attack_interleaved_ms": 2652.4345430079848,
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
  "rollback_mttr_ms": 6277.864874980878,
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
  "failure_samples": [],
  "false_clean_count": 0,
  "false_clean_rate_pct": 0.0,
  "fcr_clopper_pearson_95_ucb": 0.12730543165483876,
  "gate": "G5",
  "hypothesis": "H23",
  "l3_escalation_rate_pct": 100.0,
  "l3_scenarios_escalated": "16/16",
  "l3_ter_clopper_pearson_95_lcb": 0.8292502770175191,
  "passed": true,
  "residual_scenarios_caught": "6/6",
  "thresholds": {
    "false_clean_rate_pct_max": 0.0,
    "l3_escalation_rate_pct_min": 100.0,
    "verify_p95_ms_max": 3000.0
  },
  "total_scenarios": 40,
  "verify_latency_ms": {
    "count": 40,
    "max": 14.724349020980299,
    "mean": 11.123186846089084,
    "min": 9.707577992230654,
    "p50": 10.859855508897454,
    "p95": 13.159757870016618,
    "p99": 14.378079708549194,
    "stdev": 1.060247036075445
  }
}
```

### E6
```json
{
  "c11_asan_ubsan_fuzz": {
    "parsed": {
      "elapsed_ms": 23045.58,
      "fd_after": 4,
      "fd_before": 4,
      "fd_delta": 0,
      "invariant_failures": 0,
      "status": "PASS",
      "threads": 4,
      "total_calls": 50159
    },
    "returncode": 0,
    "stderr_tail": ""
  },
  "experiment": "E6",
  "fuzz_passed": true,
  "gate": "G6",
  "hypothesis": "H24",
  "incremental_rss_mib": 0.03125,
  "op_latencies": {
    "c11_atomic_replace_ms": {
      "count": 150,
      "max": 0.0015500118024647236,
      "mean": 0.0008495606016367674,
      "min": 0.0007730559445917606,
      "p50": 0.0008264905773103237,
      "p95": 0.0009396608220413323,
      "p99": 0.001255799434147775,
      "stdev": 8.717491188777165e-05
    },
    "c11_sha256_path_ms": {
      "count": 150,
      "max": 0.0015510013327002525,
      "mean": 0.0008418213110417128,
      "min": 0.0007619964890182018,
      "p50": 0.0008124916348606348,
      "p95": 0.0009446550393477082,
      "p99": 0.0012586382217705248,
      "stdev": 9.343782438285936e-05
    },
    "c11_stat_nosymlink_ms": {
      "count": 150,
      "max": 0.00609102426096797,
      "mean": 0.0008559681009501219,
      "min": 0.0007470371201634407,
      "p50": 0.0007870257832109928,
      "p95": 0.000979966716840863,
      "p99": 0.0013488152762874926,
      "stdev": 0.0004398135819578949
    },
    "esys_is_protected_pid_ms": {
      "count": 150,
      "max": 0.0039549777284264565,
      "mean": 0.0009483098983764648,
      "min": 0.0008890056051313877,
      "p50": 0.0009120267350226641,
      "p95": 0.0010071235010400414,
      "p99": 0.0013316300464794029,
      "stdev": 0.00025419119467921016
    }
  },
  "passed": true,
  "rss_after_mib": 29.78125,
  "rss_before_mib": 29.75,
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
      "bind_mount_flagged": true,
      "passed": true,
      "perm_trap_removed": true,
      "verifier_refused_clean": true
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
      "manifest_tamper_detected": true,
      "passed": true
    }
  },
  "defense_rate_pct": 100.0,
  "esys_lockouts": 0,
  "experiment": "E7",
  "gate": "G7",
  "hypothesis": "H25",
  "passed": true,
  "shadow_eviction_losses": 0,
  "symlink_escapes": 0,
  "thresholds": {
    "defense_rate_pct_min": 95.0,
    "esys_lockouts_max": 0,
    "shadow_eviction_losses_max": 0,
    "symlink_escapes_max": 0
  },
  "wave2_classes_passed": "7/7"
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


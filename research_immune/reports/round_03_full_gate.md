# HearthImmune Independent Scientific Verification Report

- **Verdict:** `GO — INTEGRATION GATE PASSED`
- **Mode:** `full` | **Seed:** `20261220`
- **Timestamp (UTC):** `2026-12-20T22:48:34Z`
- **Blue-Team Source:** `/home/self/Repo/Security/HearthAV Research 1/research_immune/blue`
- **Host:** `Linux-7.2.15-76070215-generic-x86_64-with-glibc2.35` (Python `3.10.12`)

## Gate Summary (`G1–G8`)

| Gate | Exp | Hyp | Status | Key Measured Metrics |
| :-: | :-: | :-: | :-: | :--- |
| G1 | E1 | H19 | **PASS** | M2 p95=3.98 ms; Benign loss red=100.0% (Fisher p=2.13e-89); RRSR=100.00% |
| G2 | E2 | H20 | **PASS** | Zero survivors=100.00% (95% LCB=96.73%); memfd ELF capture=100.0% |
| G3 | E3 | H21 | **PASS** | PER=100.00% (16 vecs); BCPR=100.00%; MTTR p95=50.66 ms |
| G4 | E4 | H22 | **PASS** | RC=100.000%; LWP=100.000% (naive=0.0%); Quota OK=True |
| G5 | E5 | H23 | **PASS** | FCR=0.00% (95% UCB=5.30%); L3 TER=100.00%; Verify p95=13.09 ms |
| G6 | E6 | H24 | **PASS** | CPU=0.000%; dRSS=0.03 MiB; C11 ASan/UBSan Fuzz=PASS |
| G7 | E7 | H25 | **PASS** | Wave2=7/7 (100.0%); symlink_esc=0, shadow_loss=0, esys_lock=0 |
| G8 | E8 | H26 | **PASS** | Lockouts=0/10k dd (Poisson 95% UCB=0.2996/1k); Undo=100.00%; Ledger=True |

## Detailed Experiment JSON Snapshots

### E1
```json
{
  "alert_mean_damaged_files": 78.0,
  "benign_fisher_p_value": 2.1331125641960097e-89,
  "benign_loss_reduction_pct": 100.0,
  "damage_mwu_p_value": 1.1098294338316783e-57,
  "experiment": "E1",
  "gate": "G1",
  "hypothesis": "H19",
  "immune_benign_disrupted": 0,
  "immune_mean_damaged_files": 0.0,
  "live_os_trials": 40,
  "m2_latency_ms": {
    "count": 40,
    "max": 4.391869006212801,
    "mean": 2.9933167024864815,
    "min": 2.290466974955052,
    "p50": 2.9068189905956388,
    "p95": 3.9812148199416693,
    "p99": 4.290962752420455,
    "stdev": 0.49498727161681977
  },
  "n_benign": 150,
  "n_threats": 150,
  "passed": true,
  "rrsr_clopper_pearson_95_lcb": 0.9802265618354915,
  "rrsr_pct": 100.0,
  "runs_total": 300,
  "sigkill_benign_disrupted": 150,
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
    "count": 90,
    "max": 111.81462497916073,
    "mean": 52.93026301272524,
    "min": 5.724857037421316,
    "p50": 52.07404601969756,
    "p95": 102.73419137229212,
    "p99": 110.61534732289147,
    "stdev": 31.25404868745378
  },
  "experiment": "E2",
  "forensic_clopper_pearson_95_lcb": 0.8608916593317348,
  "fork_spawner_trials": 20,
  "fork_spawner_zero_survivors": 20,
  "gate": "G2",
  "hypothesis": "H20",
  "memfd_forensic_capture_pct": 100.0,
  "memfd_forensic_captured": 20,
  "memfd_trials": 20,
  "memfd_zero_survivors": 20,
  "naive_kill9_baseline_survivor_trials": "0/10",
  "passed": true,
  "thresholds": {
    "memfd_forensic_capture_pct_min": 99.0,
    "zero_survivor_rate_pct_min": 100.0
  },
  "total_live_trials": 90,
  "twin_watchdog_trials": 50,
  "twin_watchdog_zero_survivors": 50,
  "zero_survivor_clopper_pearson_95_lcb": 0.9672619661664654,
  "zero_survivor_rate_pct": 100.0
}
```

### E3
```json
{
  "bcpr_clopper_pearson_95_lcb": 0.7790778080544442,
  "benign_checks_preserved": 12,
  "benign_checks_total": 12,
  "benign_config_preservation_rate_pct": 100.0,
  "eradicated_count": 48,
  "experiment": "E3",
  "gate": "G3",
  "hypothesis": "H21",
  "mttr_ms": {
    "count": 48,
    "max": 55.83813996054232,
    "mean": 40.77100062083142,
    "min": 35.41768196737394,
    "p50": 38.20593550335616,
    "p95": 50.65966860274784,
    "p99": 55.63282847229857,
    "stdev": 5.220720142918767
  },
  "passed": true,
  "per_clopper_pearson_95_lcb": 0.9394965906511057,
  "per_vector": {
    "V01_xdg_autostart": {
      "benign_preserved": "n/a",
      "eradicated": "3/3"
    },
    "V02_systemd_user": {
      "benign_preserved": "n/a",
      "eradicated": "3/3"
    },
    "V03_dbus_user": {
      "benign_preserved": "n/a",
      "eradicated": "3/3"
    },
    "V04_shell_profile": {
      "benign_preserved": "3/3",
      "eradicated": "3/3"
    },
    "V05_ssh_authorized_keys": {
      "benign_preserved": "3/3",
      "eradicated": "3/3"
    },
    "V06_ssh_config": {
      "benign_preserved": "6/6",
      "eradicated": "3/3"
    },
    "V07_python_pth": {
      "benign_preserved": "n/a",
      "eradicated": "3/3"
    },
    "V08_git_hooks_dev": {
      "benign_preserved": "n/a",
      "eradicated": "3/3"
    },
    "V09_browser_nmh": {
      "benign_preserved": "n/a",
      "eradicated": "3/3"
    },
    "V10_cron_at": {
      "benign_preserved": "n/a",
      "eradicated": "3/3"
    },
    "V11_systemd_system": {
      "benign_preserved": "n/a",
      "eradicated": "3/3"
    },
    "V12_ld_preload": {
      "benign_preserved": "n/a",
      "eradicated": "3/3"
    },
    "V13_pam_nss": {
      "benign_preserved": "n/a",
      "eradicated": "3/3"
    },
    "V14_udev_rules": {
      "benign_preserved": "n/a",
      "eradicated": "3/3"
    },
    "V15_pkg_hooks": {
      "benign_preserved": "n/a",
      "eradicated": "3/3"
    },
    "V16_immutable_cloak": {
      "benign_preserved": "n/a",
      "eradicated": "3/3"
    }
  },
  "persistence_eradication_rate_pct": 100.0,
  "thresholds": {
    "benign_config_preservation_rate_pct_min": 100.0,
    "mttr_p95_ms_max": 500.0,
    "persistence_eradication_rate_pct_min": 100.0
  },
  "total_vector_trials": 48,
  "vectors_tested": 16
}
```

### E4
```json
{
  "attack_interleaved_ms": 8737.839098961558,
  "backend_used": "ext4_micro_journal",
  "benign_concurrent_files": 300,
  "benign_preserved_exact_sha256": 300,
  "corpus_files": 1000,
  "errors": [],
  "experiment": "E4",
  "gate": "G4",
  "hypothesis": "H22",
  "legitimate_work_preserved_pct": 100.0,
  "lwp_vs_naive_fisher_p": 1.4802978791996652e-179,
  "naive_snapshot_lwp_pct": 0.0,
  "passed": true,
  "quota_adhered": true,
  "rc_clopper_pearson_95_lcb": 0.9950195566196387,
  "recovery_completeness_pct": 100.0,
  "rollback_mttr_ms": 20848.843097977806,
  "shadow_quota_bytes": 33554432,
  "shadow_used_bytes": 0,
  "thresholds": {
    "legitimate_work_preserved_pct_min": 99.5,
    "quota_adhered": true,
    "recovery_completeness_pct_min": 99.9
  },
  "victim_files_encrypted": 600,
  "victims_recovered_exact_sha256": 600
}
```

### E5
```json
{
  "clean_scenarios_correct": "45/45",
  "experiment": "E5",
  "failure_samples": [],
  "false_clean_count": 0,
  "false_clean_rate_pct": 0.0,
  "fcr_clopper_pearson_95_ucb": 0.0530110549512538,
  "gate": "G5",
  "hypothesis": "H23",
  "l3_escalation_rate_pct": 100.0,
  "l3_scenarios_escalated": "40/40",
  "l3_ter_clopper_pearson_95_lcb": 0.9278424754944854,
  "passed": true,
  "residual_scenarios_caught": "15/15",
  "thresholds": {
    "false_clean_rate_pct_max": 0.0,
    "l3_escalation_rate_pct_min": 100.0,
    "verify_p95_ms_max": 3000.0
  },
  "total_scenarios": 100,
  "verify_latency_ms": {
    "count": 100,
    "max": 17.126692982856184,
    "mean": 10.510118805104867,
    "min": 9.010125999338925,
    "p50": 10.12552049360238,
    "p95": 13.09320709260646,
    "p99": 16.64431849436369,
    "stdev": 1.4706282786229672
  }
}
```

### E6
```json
{
  "c11_asan_ubsan_fuzz": {
    "parsed": {
      "elapsed_ms": 29003.72,
      "fd_after": 4,
      "fd_before": 4,
      "fd_delta": 0,
      "invariant_failures": 0,
      "status": "PASS",
      "threads": 4,
      "total_calls": 60159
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
      "count": 500,
      "max": 0.002062995918095112,
      "mean": 0.0008721196791157126,
      "min": 0.0007619964890182018,
      "p50": 0.0008270144462585449,
      "p95": 0.0011616182746365651,
      "p99": 0.0016884121578186746,
      "stdev": 0.00016548020796577564
    },
    "c11_sha256_path_ms": {
      "count": 500,
      "max": 0.005420995876193047,
      "mean": 0.0008571705548092723,
      "min": 0.0007529743015766144,
      "p50": 0.0008069910109043121,
      "p95": 0.001169004826806484,
      "p99": 0.0016189878806471825,
      "stdev": 0.00025116225267503956
    },
    "c11_stat_nosymlink_ms": {
      "count": 500,
      "max": 0.00653404276818037,
      "mean": 0.0008757103933021426,
      "min": 0.0007699709385633469,
      "p50": 0.0008289935067296028,
      "p95": 0.0011229218216612918,
      "p99": 0.0015447661280632013,
      "stdev": 0.0002863443164953386
    },
    "esys_is_protected_pid_ms": {
      "count": 500,
      "max": 0.0041380408219993114,
      "mean": 0.0010687409667298198,
      "min": 0.0009210198186337948,
      "p50": 0.000963511411100626,
      "p95": 0.0015185971278697246,
      "p99": 0.0017910217866301537,
      "stdev": 0.000247872554656789
    }
  },
  "passed": true,
  "rss_after_mib": 32.2265625,
  "rss_before_mib": 32.1953125,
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
  "esys_probes_executed": 499,
  "experiment": "E8",
  "fail_closed_checks": "90/90",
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
  "undo_clopper_pearson_95_lcb": 0.9418449208830277,
  "undo_cycles_tested": 50,
  "undo_exact_sha256_matches": 50,
  "undo_fidelity_pct": 100.0
}
```


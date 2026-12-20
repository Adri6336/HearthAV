// SPDX-License-Identifier: GPL-2.0-only
use super::*;

#[test]
fn rollout_requires_confirmed_policy_and_strict_requires_retained_managed_coverage() {
    let mut wall = Wall {
        requested: WallMode::Autonomous,
        loaded: true,
        ..Default::default()
    };
    let mut state = Coverage::default();
    assert_eq!(wall.selected(state), WallMode::Shadow);
    state.confirmed = Some(Profile::Shadow);
    assert_eq!(wall.selected(state), WallMode::Shadow);
    state.confirmed = Some(Profile::Balanced);
    assert_eq!(wall.selected(state), WallMode::Autonomous);
    state.pending = true;
    assert_eq!(wall.selected(state), WallMode::Shadow);
    state.pending = false;
    wall.requested = WallMode::Strict;
    for managed in [false, true] {
        for retained in [false, true] {
            state.managed = managed;
            state.retained = retained;
            for p in [
                Profile::Strict,
                Profile::Lockdown,
                Profile::Server,
                Profile::Shadow,
                Profile::Balanced,
            ] {
                state.confirmed = Some(p);
                let expected =
                    if managed && retained && matches!(p, Profile::Strict | Profile::Lockdown) {
                        WallMode::Strict
                    } else {
                        WallMode::Shadow
                    };
                assert_eq!(wall.selected(state), expected);
            }
        }
    }
    state.confirmed = Some(Profile::Strict);
    state.degraded = true;
    assert_eq!(wall.selected(state), WallMode::Shadow);
    state.degraded = false;
    wall.effective = WallMode::Strict;
    wall.lost();
    assert_eq!(wall.selected(state), WallMode::Shadow);
    wall.requested = WallMode::Autonomous;
    assert_eq!(wall.selected(state), WallMode::Shadow);
    wall.loaded = false;
    assert_eq!(wall.selected(state), WallMode::Off);
}

#[test]
fn status_is_account_scoped_and_combined_evidence_cannot_promote_a_card() -> Result<()> {
    let mut wall = Wall {
        requested: WallMode::Shadow,
        effective: WallMode::Shadow,
        loaded: true,
        engine: Some(Engine::default()),
        ..Default::default()
    };
    wall.accounts.entry(1000).or_default().reviews = 123;
    assert_eq!(wall.status_for(1000).get("reviews"), Some(&json!(123)));
    assert_eq!(wall.status_for(1001).get("reviews"), Some(&json!(0)));
    let text = wall.summary(WallStats::default(), 0)?;
    assert!(!text.contains("1000"));
    assert!(!text.contains("123"));
    let card = Card::default();
    assert_eq!(evidence(&card, Hints::default()), record(&card));
    let mut body = evidence(
        &card,
        Hints {
            tls_mismatch: true,
            network_burst: true,
        },
    );
    assert_eq!(
        body.as_object_mut().and_then(|m| m.remove("wall")),
        Some(json!({"tls_mismatch":true,"network_burst":true}))
    );
    assert_eq!(body, record(&card));
    Ok(())
}

#[test]
fn broken_capture_disables_action_but_malformed_packets_do_not() {
    let mut counters = WallStats {
        malformed: 1,
        ..Default::default()
    };
    assert!(complete_samples(counters));
    counters.dropped = 1;
    assert!(!complete_samples(counters));
    counters.dropped = 0;
    counters.rejected = 1;
    assert!(!complete_samples(counters));
}

#[test]
fn no_ambiguous_serial_or_rollout() {
    for invalid in [
        "",
        "0",
        "01",
        "-1",
        " 1",
        "+1",
        "1 ",
        "18446744073709551616",
    ] {
        assert!(serial(invalid).is_err());
    }
    assert_eq!(serial(&u64::MAX.to_string()).ok(), Some(u64::MAX));
    for invalid in ["", "enabled", "strict\n", "autonomous ", "--off"] {
        assert!(parse_mode(invalid).is_err());
    }
    for mode in [
        WallMode::Off,
        WallMode::Shadow,
        WallMode::Autonomous,
        WallMode::Strict,
    ] {
        assert_eq!(parse_mode(name(mode)).ok(), Some(mode));
    }
}

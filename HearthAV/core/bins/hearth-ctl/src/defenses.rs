// SPDX-License-Identifier: GPL-2.0-only
//! Accept only fixed, bounded reports. Never echo peer-provided strings
//! other than the published vocabulary, even on the privileged endpoint.
use super::Result;
use serde_json::Value;
use std::collections::BTreeSet;

pub(super) fn number(input: &str) -> bool {
    input
        .parse::<u64>()
        .is_ok_and(|n| n != 0 && n.to_string() == input)
}

fn fields(v: &Value, keys: &[&str], counters: &[&str]) -> bool {
    v.as_object().is_some_and(|m| {
        m.len() == keys.len() + counters.len()
            && keys.iter().all(|k| m.contains_key(*k))
            && counters
                .iter()
                .all(|k| m.get(*k).is_some_and(Value::is_u64))
    })
}

fn flags(v: &Value) -> bool {
    ["active", "configured", "healthy"]
        .iter()
        .all(|&k| v[k].is_boolean())
        && (v["active"] != true || v["configured"] == true)
}

fn uid(v: &Value) -> bool {
    v["uid"]
        .as_u64()
        .is_some_and(|n| (1000..60000).contains(&n))
}

fn pid(v: &Value) -> bool {
    v["pid"]
        .as_u64()
        .is_some_and(|n| (2..=i32::MAX as u64).contains(&n))
}

fn wall_mode(v: &Value) -> bool {
    matches!(v.as_str(), Some("off" | "shadow" | "autonomous" | "strict"))
}

fn wall_status(v: &Value, after: u64) -> bool {
    if !fields(
        v,
        &[
            "configured",
            "active",
            "healthy",
            "fault",
            "mode",
            "requested",
            "analysis",
            "kernel",
            "restrictions",
            "more",
        ],
        &["installed", "released", "declined"],
    ) || !flags(v)
        || !v["more"].is_boolean()
        || !wall_mode(&v["mode"])
        || !wall_mode(&v["requested"])
        || !matches!(
            v["fault"].as_str(),
            Some("none" | "configuration" | "neighbors" | "hooks" | "telemetry")
        )
        || (v["fault"] == "none") != (v["healthy"] == true)
        || (v["mode"] != "off") != (v["active"] == true)
        || !fields(
            &v["analysis"],
            &[],
            &[
                "events",
                "samples",
                "observed",
                "throttled",
                "severed",
                "frozen",
                "suppressed",
                "evicted",
                "state_evictions",
                "invalid",
                "gaps",
                "malformed",
                "tls",
                "tls_server",
                "tls_profile_changes",
                "ssh_profile_changes",
                "ssh",
                "ssh_kex",
                "quic",
                "dns",
                "unmatched_dns",
                "beacons",
                "fanout",
                "interactive",
                "asymmetric",
            ],
        )
        || !v["kernel"]["xdp_available"].is_boolean()
        || !fields(
            &v["kernel"],
            &["xdp_available"],
            &[
                "sampled",
                "dropped",
                "rejected",
                "denied",
                "throttled",
                "malformed",
                "unattributed",
                "shared",
                "established",
                "retransmits",
                "refused_family",
                "xdp_interfaces",
                "xdp_generic",
                "xdp_skipped",
                "xdp_observed",
                "xdp_anomalies",
                "xdp_dropped",
                "xdp_replies",
                "neighbor_conflicts",
                "active",
            ],
        )
    {
        return false;
    }
    let Some(rows) = v["restrictions"].as_array() else {
        return false;
    };
    let mut cursor = after;
    rows.len() <= 64
        && (v["more"] != true || rows.len() == 64)
        && rows.iter().all(|r| {
            let next = r["cookie"].as_u64().unwrap_or(0);
            let ordered = next > cursor;
            cursor = next;
            ordered
                && fields(r, &["action"], &["uid", "pid", "cookie", "remaining_ms"])
                && uid(r)
                && pid(r)
                && matches!(r["action"].as_str(), Some("deny" | "throttle"))
                && r["remaining_ms"].as_u64().is_some_and(|n| n <= 120_000)
        })
}

// Both reports describe the same service-generation counters. A timeout is
// one missing check, and a complete decision can be a denial or a review.
fn gate_counts(v: &Value) -> bool {
    let (Some(checked), Some(denied), Some(reviews), Some(incomplete), Some(timeouts)) = (
        v["checked"].as_u64(),
        v["denied"].as_u64(),
        v["reviews"].as_u64(),
        v["incomplete"].as_u64(),
        v["timeouts"].as_u64(),
    ) else {
        return false;
    };
    denied <= checked
        && reviews <= checked - denied
        && timeouts <= incomplete
        && (v["healthy"] != true || v["active"] == true)
}

fn gate_status(v: &Value) -> bool {
    let (Some(accounts), Some(recent)) = (v["accounts"].as_array(), v["recent"].as_array()) else {
        return false;
    };
    if !fields(
        v,
        &["configured", "active", "healthy", "accounts", "recent"],
        &[],
    ) || !flags(v)
        || accounts.len() > 64
        || recent.len() > 64
        || (v["active"] == true && accounts.is_empty())
        || (v["active"] != true && (!recent.is_empty() || v["healthy"] == true))
    {
        return false;
    }
    let mut users = BTreeSet::new();
    let mut scopes = 0;
    for a in accounts {
        if !fields(
            a,
            &["configured", "active", "healthy", "mode"],
            &[
                "uid",
                "scopes",
                "checked",
                "denied",
                "reviews",
                "incomplete",
                "timeouts",
                "hits",
                "fast",
                "excluded",
                "demoted",
                "overflows",
            ],
        ) || !flags(a)
            || !uid(a)
            || !gate_counts(a)
            || !users.insert(a["uid"].as_u64())
            || a["configured"] != true
            || a["active"] != v["active"]
            || !matches!(a["mode"].as_str(), Some("shadow" | "enforce"))
            || !a["scopes"].as_u64().is_some_and(|s| (1..=64).contains(&s))
        {
            return false;
        }
        scopes += a["scopes"].as_u64().unwrap_or(0);
    }
    scopes <= 64
        && (v["healthy"] == true)
            == (v["active"] == true && accounts.iter().all(|a| a["healthy"] == true))
        && recent.iter().all(|r| {
            fields(r, &["rule"], &["uid", "pid", "id", "tier"])
                && uid(r)
                && pid(r)
                && users.contains(&r["uid"].as_u64())
                && r["id"] != 0
                && matches!(r["rule"].as_str(), Some("probe" | "dual"))
                && matches!(r["tier"].as_u64(), Some(3 | 4))
        })
}

pub(super) fn validated(cmd: &str, text: &str) -> Result<String> {
    if let Some(expected) = cmd.strip_prefix("wall-rollout ") {
        if text == expected && matches!(text, "shadow" | "autonomous" | "off") {
            return Ok(text.into());
        }
        return Err("HearthWall did not confirm the requested mode".into());
    }
    if cmd.starts_with("wall-unsever ") || cmd.starts_with("gate-reverse ") {
        let expected = if cmd.starts_with("gate-") {
            "queued"
        } else {
            "released"
        };
        return if text == expected {
            Ok(text.into())
        } else {
            Err("defense action unconfirmed".into())
        };
    }
    if text.len() > 32768 {
        return Err("oversized defense report".into());
    }
    let v: Value = serde_json::from_str(text)?;
    let valid = match cmd {
        "wall-crossview" => fields(
            &v,
            &[],
            &["matched", "unmatched", "waiting", "evicted", "gate_reviews"],
        ),
        "wall-neighbors" => fields(
            &v,
            &[],
            &["pins", "covered", "conflicts", "unresolved", "matches"],
        ),
        "gate-status" => gate_status(&v),
        "wall-status" => wall_status(&v, 0),
        _ => cmd
            .strip_prefix("wall-status ")
            .is_some_and(|n| number(n) && wall_status(&v, n.parse().unwrap_or(0))),
    };
    // The daemon uses serde_json::Value's canonical object encoding. Reject
    // ambiguous fields or trailing input before printing a machine report.
    let encoded = serde_json::to_string(&v)?;
    if !valid || text != encoded {
        return Err("invalid defense report".into());
    }
    Ok(encoded)
}

fn description(v: &Value) -> &'static str {
    if v["configured"] == false {
        return "off";
    }
    if v["active"] == false {
        return "unavailable";
    }
    if v["healthy"] == false {
        return "incomplete";
    }
    match v["mode"].as_str() {
        Some("autonomous") => "autonomous",
        Some("strict") => "strict",
        Some("shadow") => "observation only",
        Some("enforce") => "check and block",
        _ => "off",
    }
}

pub(super) fn desktop(buf: &[u8]) -> Result<(String, bool)> {
    if buf.len() > 32768 {
        return Err("oversized status".into());
    }
    let mut data = serde_json::from_slice::<Vec<Value>>(buf)?;
    if data.len() != 12 {
        return Err("unknown defense status format".into());
    }
    let report = data.pop().ok_or("missing defense status")?;
    let (w, g, n) = (&report["wall"], &report["gate"], &report["notices"]);
    let header = &["configured", "active", "healthy", "mode"];
    if !fields(&report, &["wall", "gate", "notices"], &[])
        || !fields(w, header, &["reviews", "throttled", "blocked", "isolated"])
        || !flags(w)
        || !wall_mode(&w["mode"])
        || (w["active"] == true) != (w["mode"] != "off")
        || w["active"] == true && data[1] != "lsm"
        || !fields(
            g,
            header,
            &[
                "scopes",
                "checked",
                "denied",
                "reviews",
                "incomplete",
                "timeouts",
            ],
        )
        || !flags(g)
        || !matches!(g["mode"].as_str(), Some("off" | "shadow" | "enforce"))
        || !gate_counts(g)
        || (g["scopes"] == 0) != (g["mode"] == "off")
        || g["scopes"] != 0 && g["configured"] != true
        || g["active"] == true && (data[1] == "safe" || g["scopes"] == 0)
        || g["scopes"].as_u64().is_none_or(|s| s > 64)
        || !fields(n, &["rows"], &["missed"])
        || n["rows"].as_array().is_none_or(|rows| rows.len() > 256)
    {
        return Err("inconsistent defense status".into());
    }
    // This read-only caller does not display, consume or acknowledge notices.
    let (base, enforced) = super::status_summary(&serde_json::to_vec(&data)?, true)?;
    Ok((
        format!(
            "{base} HearthWall {}. HearthGate {}.",
            description(w),
            description(g)
        ),
        enforced,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn exact_commands_and_reply_vocabulary() -> Result<()> {
        for s in [
            "",
            "+123",
            "0",
            "01",
            "1 ",
            "1\n",
            "-3",
            "18446744073709551616",
        ] {
            assert!(!number(s))
        }
        assert!(number(&u64::MAX.to_string()));
        for (cmd, reply) in [
            ("gate-reverse 1", "queued"),
            ("wall-unsever 12", "released"),
            ("wall-rollout shadow", "shadow"),
        ] {
            assert_eq!(validated(cmd, reply)?, reply);
            assert!(validated(cmd, &format!("{reply} ")).is_err());
            assert!(validated(cmd, "ok").is_err());
        }
        Ok(())
    }

    #[test]
    fn private_fields_and_non_canonical_reports_cannot_be_printed() -> Result<()> {
        let mut status =
            json!({"configured":false,"active":false,"healthy":false,"accounts":[],"recent":[]});
        let packet = status.to_string();
        assert_eq!(validated("gate-status", &packet)?, packet);
        assert!(validated("gate-status", &format!("{packet}\n")).is_err());
        status["paths"] = json!(["/home/alex"]);
        assert!(validated("gate-status", &status.to_string()).is_err());
        let mut pins = json!({"pins":2,"covered":2,"matches":0,"unresolved":2,"conflicts":0});
        assert!(validated("wall-neighbors", &pins.to_string()).is_ok());
        pins["matches"] = json!(-1);
        assert!(validated("wall-neighbors", &pins.to_string()).is_err());
        Ok(())
    }

    #[test]
    fn read_only_status_keeps_legacy_enforcement_requirements() -> Result<()> {
        let mut status = json!([42,"lsm","balanced",false,false,true,[],0,null,false,true,{
            "notices":{"rows":[],"missed":0},
            "gate":{"active":true,"configured":true,"healthy":true,"mode":"enforce","scopes":1,
                    "checked":0,"timeouts":0,"incomplete":0,"denied":0,"reviews":0},
            "wall":{"active":true,"configured":true,"healthy":true,"mode":"shadow",
                    "reviews":0,"throttled":0,"blocked":0,"isolated":0}
        }]);
        let summary = |v: &Value| desktop(v.to_string().as_bytes());
        let (message, enforced) = summary(&status)?;
        assert!(
            enforced
                && message.contains("HearthWall observation only")
                && message.contains("HearthGate check and block")
        );
        status[3] = json!(true);
        assert!(!summary(&status)?.1);
        status[11]["gate"]["timeouts"] = json!(1);
        assert!(summary(&status).is_err());
        // Post-GATE_RECOVERY_WINDOW recovery keeps cumulative historical incomplete > 0
        // with healthy == true (V2-041).
        status[11]["gate"]["incomplete"] = json!(1);
        assert!(summary(&status)?.0.contains("HearthGate check and block"));
        status[11]["gate"]["healthy"] = json!(false);
        assert!(summary(&status)?.0.contains("HearthGate incomplete"));
        status[11]["gate"]["denied"] = json!(u64::MAX);
        assert!(summary(&status).is_err());
        status[11]["gate"]["denied"] = json!(0);
        status[11]["gate"]["mode"] = json!("unexpected");
        assert!(summary(&status).is_err());
        Ok(())
    }

    #[test]
    fn v2_041_post_recovery_gate_status_accepts_historical_incomplete_and_overflows() -> Result<()> {
        // Matches hearthd/src/gate.rs Gate::status() after GATE_RECOVERY_WINDOW expires
        // following transient incomplete scans or overflows.
        let recovered = json!({
            "configured": true,
            "active": true,
            "healthy": true,
            "accounts": [{
                "configured": true,
                "active": true,
                "healthy": true,
                "mode": "enforce",
                "uid": 1000,
                "scopes": 1,
                "checked": 10,
                "denied": 1,
                "reviews": 1,
                "incomplete": 2,
                "timeouts": 1,
                "hits": 3,
                "fast": 8,
                "excluded": 0,
                "demoted": 0,
                "overflows": 1
            }],
            "recent": []
        });
        let text = recovered.to_string();
        assert_eq!(validated("gate-status", &text)?, text);

        // Still reject invalid invariants: timeouts > incomplete or healthy when inactive.
        let mut bad_timeouts = recovered.clone();
        bad_timeouts["accounts"][0]["timeouts"] = json!(3);
        assert!(validated("gate-status", &bad_timeouts.to_string()).is_err());

        let mut bad_inactive = recovered;
        bad_inactive["active"] = json!(false);
        bad_inactive["accounts"][0]["active"] = json!(false);
        assert!(validated("gate-status", &bad_inactive.to_string()).is_err());
        Ok(())
    }
}

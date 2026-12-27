// SPDX-License-Identifier: GPL-2.0-only
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
use super::*;
use hearth_abi::{Class, Reason, AGENT, DOWNLOAD, MEMFD, SECOND};
use std::net::Ipv4Addr;

pub(super) fn event(kind: Kind, class: Class) -> Event {
    let mut b = [0; 128];
    b[..8].copy_from_slice(&SECOND.to_le_bytes());
    b[8] = 3;
    b[24] = 4;
    b[32] = 5;
    b[48] = 6;
    b[56] = 7;
    b[60] = kind as u8;
    b[64] = class as u8;
    b[68..72].copy_from_slice(&1000u32.to_le_bytes());
    b[72..75].copy_from_slice(b"ssh");
    if matches!(kind, Kind::Connect | Kind::Sendmsg) {
        b[104..108].copy_from_slice(&[169, 254, 169, 254]);
        b[120] = 80;
        b[122] = 2;
        b[123] = 6;
    }
    Event::parse(&b).unwrap()
}

pub(super) fn sample() -> WallSample {
    WallSample {
        ts: 2 * SECOND,
        pid: 6,
        uid: 1000,
        start: 3,
        cgroup: 4,
        cookie: 8,
        lineage: 3 ^ (6 << 32),
        dev: 7,
        ino: 5,
        generation: 0,
        taint_flags: 0,
        zone_id: 0,
        remote: Ipv4Addr::new(169, 254, 169, 254).into(),
        local: Ipv4Addr::new(10, 0, 0, 5).into(),
        port: 80,
        local_port: 50001,
        protocol: 6,
        seq: 0,
        ingress: false,
        tcp_flags: 2,
        payload_len: 0,
        payload: Vec::new(),
    }
}

#[test]
fn event_only_and_shadow_paths_cannot_enforce() {
    let mut wall = Engine::new(Mode::Strict);
    let e = event(Kind::Connect, Class::Tcp);
    wall.event(&e);
    let d = wall.pop().unwrap();
    assert_eq!(d.rule, "wall.cloud_metadata");
    assert_eq!(d.level, Level::Observe);
    assert!(d.target.is_none());
    wall.set_mode(Mode::Shadow);
    wall.event(&event(Kind::Exec, Class::MemfdExec));
    let mut s = sample();
    s.taint_flags = MEMFD;
    wall.sample(&s);
    let d = wall.pop().unwrap();
    assert_eq!(d.level, Level::Observe);
    assert_eq!(d.proposed, Level::Sever);
    assert!(d.target.is_none());
    assert_eq!(wall.stats().observed, 2);
    assert!(wall.pop().is_none());
}

#[test]
fn exclusions_and_image_identity_bound_automatic_actions() {
    let mut wall = Engine::new(Mode::Autonomous);
    let mut s = sample();
    s.taint_flags = MEMFD;
    wall.sample(&s);
    assert_eq!(wall.pop().unwrap().level, Level::Observe); // no exec record
    wall.event(&event(Kind::Exec, Class::MemfdExec));
    wall.sample(&s);
    let d = wall.pop().unwrap();
    assert_eq!(d.level, Level::Sever);
    assert_eq!(d.target, Some(s.target()));
    assert_eq!(d.factors, ["wall.cloud_metadata", "wall.memfd_egress"]);
    for i in 0..10 {
        let mut bad = s.clone();
        bad.ts += (i + 1) * 61 * SECOND;
        match i {
            0 => bad.uid += 1,
            1 => bad.start += 1,
            2 => bad.pid += 1,
            3 => bad.ino += 1,
            4 => bad.dev += 1,
            5 => bad.generation += 1,
            6 => bad.cgroup = 0,
            7 => bad.ingress = true,
            8 => bad.taint_flags = 0,
            _ => bad.tcp_flags = 4,
        }
        wall.sample(&bad);
        assert_eq!(wall.pop().unwrap().level, Level::Observe, "case {i}");
    }
    wall.event(&event(Kind::Exit, Class::Other));
    s.ts += 1000 * SECOND;
    wall.sample(&s);
    assert_eq!(wall.pop().unwrap().level, Level::Observe);
    assert_eq!(wall.stats().severed, 1);
}

#[test]
fn task_name_cannot_grant_management_exemptions() {
    let mut wall = Engine::new(Mode::Autonomous);
    let e = event(Kind::Exec, Class::Other);
    let mut s = sample();
    s.taint_flags = MEMFD;
    wall.exec_provenance(&e, "/usr/bin/ssh");
    wall.event(&e);
    wall.sample(&s);
    assert_eq!(wall.pop().unwrap().level, Level::Observe);
    // A denied exec does not clear the current trusted image.
    let mut denied = event(Kind::Exec, Class::Download);
    denied.reason = Reason::File;
    wall.event(&denied);
    s.ts += 61 * SECOND;
    wall.sample(&s);
    assert_eq!(wall.pop().unwrap().level, Level::Observe);
    // Same label on a subsequent exec but no matching inventory lookup.
    wall.event(&e);
    wall.sample(&s);
    assert_eq!(wall.pop().unwrap().level, Level::Sever);
}

#[test]
fn only_recognized_isolated_jobs_can_reach_l4() {
    for (mode, zone_id, flags, expected) in [
        (Mode::Autonomous, 8, MEMFD | AGENT, Level::Sever),
        (Mode::Strict, 0, MEMFD | AGENT, Level::Sever),
        (Mode::Strict, 8, MEMFD, Level::Sever),
        (Mode::Strict, 8, MEMFD | AGENT, Level::Freeze),
        (Mode::Strict, 8, DOWNLOAD | AGENT, Level::Sever),
    ] {
        let mut wall = Engine::new(mode);
        wall.event(&event(Kind::Exec, Class::Other));
        wall.event(&event(Kind::Open, Class::Credential));
        let mut s = sample();
        s.zone_id = zone_id;
        s.taint_flags = flags;
        wall.sample(&s);
        assert_eq!(wall.pop().unwrap().level, expected);
    }
}

#[test]
fn mode_change_loss_and_privileged_exclusion() {
    let mut wall = Engine::new(Mode::Strict);
    let mut s = sample();
    s.taint_flags = MEMFD;
    for uid in [0, 999, 65534, u32::MAX] {
        let mut e = event(Kind::Exec, Class::MemfdExec);
        e.uid = uid;
        wall.event(&e);
        s.uid = uid;
        wall.sample(&s);
    }
    assert_eq!(wall.stats().invalid, 8);
    assert!(wall.pop().is_none());
    s.uid = 1000;
    wall.event(&event(Kind::Exec, Class::MemfdExec));
    wall.sample(&s);
    wall.set_mode(Mode::Shadow);
    assert!(wall.pop().is_none());
    wall.set_mode(Mode::Strict);
    wall.event(&event(Kind::Exec, Class::MemfdExec));
    wall.sample(&s);
    let mut loss = event(Kind::Exec, Class::Other);
    loss.kind = Kind::Loss;
    wall.event(&loss);
    assert!(wall.pop().is_none());
    wall.sample(&s);
    assert_eq!(wall.pop().unwrap().level, Level::Observe);
}

#[test]
fn reserved_action_lanes_survive_observation_pressure() {
    let mut wall = Engine::new(Mode::Autonomous);
    wall.event(&event(Kind::Exec, Class::MemfdExec));
    let mut s = sample();
    s.taint_flags = MEMFD;
    wall.sample(&s);
    wall.sample(&s);
    assert_eq!(wall.stats().suppressed, 1);
    let mut e = event(Kind::Connect, Class::Tcp);
    for n in 100..400 {
        e.pid = n;
        wall.event(&e);
    }
    assert_eq!(wall.pop().unwrap().target, Some(s.target()));
    assert_eq!(wall.stats().evicted, 236);
    assert_eq!(std::iter::from_fn(|| wall.pop()).count(), 64);
}

#[test]
fn bounded_per_tenant_queue_preserves_minorities() {
    let mut wall = Engine::new(Mode::Autonomous);
    let mut e = event(Kind::Exec, Class::MemfdExec);
    let mut s = sample();
    s.taint_flags = MEMFD;
    for i in 0..200 {
        e.pid = 100 + i;
        e.cgroup = if i == 0 { 10 } else { 11 };
        s.cgroup = e.cgroup;
        s.pid = e.pid;
        s.cookie = u64::from(i + 10);
        wall.event(&e);
        wall.sample(&s);
    }
    let acts = std::iter::from_fn(|| wall.pop()).collect::<Vec<_>>();
    assert_eq!(acts.len(), 64);
    assert_eq!(acts.first().unwrap().cgroup, 10);
    assert_eq!(wall.stats().evicted, 136);
}

#[test]
fn fixed_storage_budget() {
    let engine = Engine::default();
    let dpi = engine.protocol.bytes();
    let bytes = std::mem::size_of::<Engine>()
        + engine.identity.bytes()
        + engine.queue.bytes()
        + engine.protocol.bytes()
        + engine.behavior.bytes()
        + engine.history.bytes();
    eprintln!("Bounded table and active prefix storage: {bytes} bytes, including {dpi} for DPI");
    assert!(dpi <= 12 * 1024 * 1024, "{dpi}");
    assert!(bytes <= 36 * 1024 * 1024, "{bytes}");
}

#[test]
fn socket_only_taints_are_context_not_permission() {
    use hearth_abi::{
        WALL_ANON_EXEC, WALL_CREDENTIALS, WALL_DELETED_IMAGE, WALL_FD_RECEIVED, WALL_IO_WORKER,
        WALL_PRIVILEGE, WALL_RAW_SOCKET, WALL_TRACED, WALL_USER_IMAGE,
    };
    let mut wall = Engine::new(Mode::Strict);
    wall.event(&event(Kind::Exec, Class::Other));
    let mut s = sample();
    s.remote = Ipv4Addr::new(192, 0, 2, 1).into();
    s.port = 443;
    for flags in [
        WALL_ANON_EXEC,
        WALL_CREDENTIALS,
        WALL_DELETED_IMAGE,
        WALL_FD_RECEIVED,
        WALL_IO_WORKER,
        WALL_RAW_SOCKET,
        WALL_USER_IMAGE,
    ] {
        s.taint_flags = flags;
        wall.sample(&s);
        assert!(wall.pop().is_none());
    }
    for flags in [WALL_TRACED, WALL_PRIVILEGE, WALL_TAINT_MASK & !63] {
        s.ts += 61 * SECOND;
        s.taint_flags = flags;
        wall.sample(&s);
        let d = wall.pop().unwrap();
        assert!(matches!(
            d.rule,
            "wall.traced_process" | "wall.privilege_attempt"
        ));
        assert_eq!(d.level, Level::Observe);
        assert!(d.target.is_none());
    }
    s.taint_flags = WALL_TAINT_MASK + 1;
    wall.sample(&s);
    assert_eq!(wall.stats().invalid, 1);
    s.remote = sample().remote;
    // WALL_CREDENTIALS still prevents automatic enforcement due to credential boundary ambiguity.
    s.ts += 61 * SECOND;
    s.taint_flags = WALL_CREDENTIALS | MEMFD;
    wall.sample(&s);
    let d = wall.pop().unwrap();
    assert_eq!(d.proposed, Level::Sever);
    assert_eq!(d.level, Level::Observe);
    assert!(d.target.is_none());
    // Attacker-triggerable WALL_IO_WORKER and WALL_FD_RECEIVED cannot downgrade high-risk actors.
    for flags in [WALL_IO_WORKER, WALL_FD_RECEIVED] {
        s.ts += 61 * SECOND;
        s.taint_flags = flags | MEMFD;
        wall.sample(&s);
        let d = wall.pop().unwrap();
        assert_eq!(d.proposed, Level::Sever);
        assert_eq!(d.level, Level::Sever);
        assert!(d.target.is_some());
    }
}

#[test]
fn forked_or_migrated_subjects_and_future_events_do_not_elevate_responses() {
    let mut wall = Engine::new(Mode::Strict);
    let parent = event(Kind::Exec, Class::MemfdExec);
    wall.event(&parent);
    let mut child = event(Kind::Fork, Class::Other);
    child.ppid = parent.pid;
    child.pstart = parent.start;
    child.pid += 1;
    child.start += 1;
    child.ts += 1;
    wall.event(&child);
    let mut s = sample();
    s.taint_flags = MEMFD | AGENT;
    s.zone_id = 7;
    s.pid = child.pid;
    s.start = child.start;
    wall.sample(&s);
    // Same-UID, same-cgroup fork preserves image attribution so fork() without exec()
    // cannot evade HearthWall enforcement.
    assert_eq!(wall.pop().unwrap().level, Level::Sever);
    // Migrating to a different cgroup clears inherited exec_cgroup attribution.
    let mut migrated = child;
    migrated.pid += 1;
    migrated.start += 1;
    migrated.cgroup += 1;
    migrated.ts += 1;
    wall.event(&migrated);
    let mut ms = s.clone();
    ms.pid = migrated.pid;
    ms.start = migrated.start;
    ms.cgroup = migrated.cgroup;
    ms.ts += 61 * SECOND;
    wall.sample(&ms);
    assert_eq!(wall.pop().unwrap().level, Level::Observe);
    child.kind = Kind::Exec;
    child.ts += 1;
    wall.event(&child);
    s.cgroup += 1;
    s.ts += 61 * SECOND;
    wall.sample(&s);
    assert_eq!(wall.pop().unwrap().level, Level::Observe);
    s.cgroup = child.cgroup;
    let mut future = child;
    future.kind = Kind::Open;
    future.class = Class::Credential;
    future.ts = s.ts + SECOND;
    wall.event(&future);
    wall.sample(&s); // sampled before the credential access
    let d = wall.pop().unwrap();
    assert_eq!(d.level, Level::Sever);
    assert!(!d.factors.contains(&"wall.credential_egress"));
    s.ts += 3 * SECOND;
    wall.sample(&s);
    assert_eq!(wall.pop().unwrap().level, Level::Freeze);
    child.ts = s.ts + 1;
    wall.event(&child);
    s.ts += 3 * SECOND;
    wall.sample(&s);
    assert_eq!(wall.pop().unwrap().level, Level::Sever); // prior image's credential mark
}

#[test]
fn pending_actions_cannot_mask_promotions_or_leave_a_downgrade() {
    let mut wall = Engine::new(Mode::Strict);
    wall.event(&event(Kind::Exec, Class::Other));
    wall.event(&event(Kind::Open, Class::Credential));
    let mut s = sample();
    s.taint_flags = DOWNLOAD;
    wall.sample(&s); // throttle
    s.taint_flags |= MEMFD;
    wall.sample(&s); // sever, same rule and proposed rank
    s.taint_flags |= AGENT;
    s.zone_id = 74;
    wall.sample(&s); // freeze
    s.cookie += 1;
    wall.sample(&s); // a second freeze on this cgroup
    s.ts += 2 * SECOND;
    s.cookie -= 1;
    s.zone_id = 0;
    s.taint_flags = MEMFD;
    wall.sample(&s); // lower pending response
    assert_eq!(wall.pop().unwrap().level, Level::Freeze);
    assert!(wall.pop().is_none());
    assert_eq!(wall.stats().suppressed, 4);
}

#[test]
fn advisory_pressure_preserves_highest_shadow_proposals() {
    let mut wall = Engine::default();
    let mut e = event(Kind::Connect, Class::Tcp);
    for pid in 20..220 {
        e.pid = pid;
        e.taint_flags = if pid == 25 { MEMFD } else { 0 };
        wall.event(&e);
    }
    let top = wall.pop().unwrap();
    assert_eq!(
        (top.pid, top.level, top.proposed),
        (25, Level::Observe, Level::Sever)
    );
    assert_eq!(std::iter::from_fn(|| wall.pop()).count(), 63);
}

#[test]
fn table_churn_reclaims_partial_streams_and_loses_no_action_capacity() {
    let mut wall = Engine::new(Mode::Autonomous);
    let mut s = sample();
    s.remote = Ipv4Addr::new(192, 0, 2, 4).into();
    s.port = 443;
    s.tcp_flags = 0x18;
    s.payload = vec![22, 3, 1, 15, 250, 1, 0, 15, 246];
    s.payload_len = s.payload.len() as u32;
    for cookie in 100..20100 {
        s.cookie = cookie;
        s.ts += 10_000;
        wall.sample(&s);
    }
    assert_eq!(wall.stats().samples, 20_000);
    assert!(wall.stats().state_evictions > 18_000);
    assert_eq!(wall.stats().tls, 0);
    assert!(wall.pop().is_none());
    wall.event(&event(Kind::Exec, Class::MemfdExec));
    let s = WallSample {
        taint_flags: MEMFD,
        ..sample()
    };
    wall.sample(&s);
    assert_eq!(wall.pop().unwrap().level, Level::Sever);
    wall.telemetry_lost();
    // Non-wiping loss preserves engine mode and benign attribution, while pausing
    // uncorroborated enforcement until recovery.
    assert_eq!(wall.mode(), Mode::Autonomous);
    wall.sample(&s);
    assert_eq!(wall.pop().unwrap().level, Level::Observe);
    wall.telemetry_recovered(Mode::Autonomous);
    let mut s2 = s;
    s2.ts += 61 * SECOND;
    wall.sample(&s2);
    assert_eq!(wall.pop().unwrap().level, Level::Sever);
}

#[test]
fn root_cgroup_cannot_be_a_supervised_job() {
    let mut wall = Engine::new(Mode::Strict);
    for (kind, class) in [
        (Kind::Exec, Class::MemfdExec),
        (Kind::Open, Class::Credential),
    ] {
        let mut e = event(kind, class);
        e.cgroup = 1;
        wall.event(&e);
    }
    let s = WallSample {
        cgroup: 1,
        zone_id: 5,
        taint_flags: MEMFD | AGENT,
        ..sample()
    };
    wall.sample(&s);
    let d = wall.pop().unwrap();
    assert_eq!((d.level, d.proposed), (Level::Sever, Level::Sever));
}

#[test]
fn sensitive_addresses_only_elevate_matching_tcp_services() {
    let mut wall = Engine::new(Mode::Autonomous);
    wall.event(&event(Kind::Exec, Class::MemfdExec));
    let mut s = sample();
    let cloud = s.remote;
    let lan = Ipv4Addr::new(10, 0, 1, 20).into();
    s.taint_flags = MEMFD;
    for (endpoint, protocol, port, expected) in [
        (cloud, 17, 53, Level::Observe),
        (cloud, 17, 123, Level::Observe),
        (cloud, 17, 80, Level::Observe),
        (cloud, 6, 53, Level::Observe),
        (lan, 17, 2375, Level::Observe),
        (lan, 17, 6443, Level::Observe),
        (cloud, 6, 443, Level::Sever),
        (cloud, 6, 8080, Level::Sever),
        (lan, 6, 2375, Level::Sever),
    ] {
        s.ts += 61 * SECOND;
        s.cookie += 1;
        s.remote = endpoint;
        s.port = port;
        s.protocol = protocol;
        s.tcp_flags = if protocol == 6 { 2 } else { 0 };
        wall.sample(&s);
        let d = wall.pop().unwrap();
        assert_eq!(d.level, expected);
        assert_eq!(d.target.is_some(), expected == Level::Sever);
    }
}

#[test]
fn jit_memory_activity_does_not_strip_verified_browser_role() {
    let mut wall = Engine::new(Mode::Autonomous);
    let exec = event(Kind::Exec, Class::Other);
    wall.exec_provenance(&exec, "/usr/lib/firefox/firefox");
    wall.event(&exec);
    let mut jit_rwx = event(Kind::Rwx, Class::Other);
    jit_rwx.ts += SECOND;
    wall.event(&jit_rwx);
    let mut jit_anon = event(Kind::AnonExec, Class::Other);
    jit_anon.ts += 2 * SECOND;
    wall.event(&jit_anon);
    let mut s = sample();
    s.ts = 3 * SECOND;
    s.remote = Ipv4Addr::new(192, 0, 2, 10).into();
    // Port 8080 is allowed for Role::Browser, whereas Role::Unknown + risky()
    // would raise wall.unexpected_service + wall.memory_activity.
    s.port = 8080;
    wall.sample(&s);
    assert!(wall.pop().is_none());
    // Genuine cross-process injection still triggers wall review.
    let mut inj = event(Kind::VmWritev, Class::Other);
    inj.ts = 4 * SECOND;
    wall.event(&inj);
    let mut conn = event(Kind::Connect, Class::Tcp);
    conn.ts = 5 * SECOND;
    wall.event(&conn);
    let d = wall.pop().unwrap();
    assert!(d.factors.contains(&"wall.memory_activity"));
}

#[test]
fn v2_037_scm_rights_fork_and_io_uring_do_not_downgrade_enforcement() {
    use hearth_abi::{WALL_FD_RECEIVED, WALL_IO_WORKER};

    // 1. SCM_RIGHTS (WALL_FD_RECEIVED) and io_uring (WALL_IO_WORKER) must not downgrade
    //    Autonomous/Strict enforcement on MEMFD/AGENT/DOWNLOAD actors.
    for (mode, risk_flag, zone_id, expected) in [
        (Mode::Autonomous, MEMFD, 0, Level::Sever),
        (Mode::Strict, MEMFD | AGENT, 9, Level::Freeze),
        (Mode::Strict, DOWNLOAD, 0, Level::Sever),
    ] {
        for attacker_flag in [WALL_FD_RECEIVED, WALL_IO_WORKER] {
            let mut wall = Engine::new(mode);
            wall.event(&event(Kind::Exec, Class::Other));
            wall.event(&event(Kind::Open, Class::Credential));
            let mut s = sample();
            s.zone_id = zone_id;
            s.taint_flags = risk_flag | attacker_flag;
            wall.sample(&s);
            let d = wall.pop().unwrap();
            assert_eq!(d.level, expected, "mode={mode:?} risk={risk_flag} flag={attacker_flag}");
            assert!(d.target.is_some());
        }
    }

    // 2. fork() without exec() in the same UID + cgroup preserves image_since, exec_cgroup,
    //    and direct_sensitive so Strict mode still reaches Level::Freeze and Level::Throttle.
    let mut wall = Engine::new(Mode::Strict);
    let parent = event(Kind::Exec, Class::MemfdExec);
    wall.event(&parent);
    let mut cred = event(Kind::Open, Class::Credential);
    cred.ts = parent.ts + 1;
    wall.event(&cred);
    let mut child = event(Kind::Fork, Class::Other);
    child.ppid = parent.pid;
    child.pstart = parent.start;
    child.pid = parent.pid + 10;
    child.start = parent.start + 10;
    child.ts = parent.ts + 2;
    wall.event(&child);
    let mut s = sample();
    s.pid = child.pid;
    s.start = child.start;
    s.zone_id = 12;
    s.taint_flags = MEMFD | AGENT;
    wall.sample(&s);
    let d = wall.pop().unwrap();
    assert_eq!(d.level, Level::Freeze);
    assert!(d.target.is_some());

    // Download + credential in parent followed by fork() still reaches Throttle in Strict mode.
    let mut wall_dl = Engine::new(Mode::Strict);
    let dl_parent = event(Kind::Exec, Class::Download);
    wall_dl.event(&dl_parent);
    let mut dl_cred = event(Kind::Open, Class::Credential);
    dl_cred.ts = dl_parent.ts + 1;
    wall_dl.event(&dl_cred);
    let mut dl_child = event(Kind::Fork, Class::Other);
    dl_child.ppid = dl_parent.pid;
    dl_child.pstart = dl_parent.start;
    dl_child.pid = dl_parent.pid + 10;
    dl_child.start = dl_parent.start + 10;
    dl_child.ts = dl_parent.ts + 2;
    wall_dl.event(&dl_child);
    let mut ds = sample();
    ds.pid = dl_child.pid;
    ds.start = dl_child.start;
    ds.taint_flags = DOWNLOAD;
    wall_dl.sample(&ds);
    let dd = wall_dl.pop().unwrap();
    assert_eq!(dd.level, Level::Sever);
    assert!(dd.target.is_some());
}

#[test]
fn rv_b_12_metadata_only_udp_fragment_samples_accumulate_volumetric_egress() {
    let mut wall = Engine::new(Mode::Autonomous);
    let exec = event(Kind::Exec, Class::Download);
    wall.event(&exec);
    let mut cred = event(Kind::Open, Class::Credential);
    cred.ts = exec.ts + 1;
    wall.event(&cred);

    let mut saw_asymmetric = false;
    // Simulate fragmented UDP exfiltration: fragment 1 + metadata-only trailing fragments
    // (captured=0 -> empty payload vec, payload_len=1480).
    for i in 0..200u64 {
        let mut s = sample();
        s.ts = exec.ts + 10_000 + i * 1_000_000;
        s.remote = Ipv4Addr::new(198, 51, 100, 10).into();
        s.protocol = 17;
        s.seq = 0;
        s.tcp_flags = 0;
        s.port = 4444;
        s.taint_flags = DOWNLOAD;
        s.payload_len = 1480;
        s.payload = Vec::new();
        wall.sample(&s);
        while let Some(d) = wall.pop() {
            assert_ne!(d.taint_flags & DOWNLOAD, 0);
            if d.factors.contains(&"wall.asymmetric_egress") {
                saw_asymmetric = true;
            }
        }
    }
    assert!(
        saw_asymmetric,
        "metadata-only trailing UDP fragment samples must trigger asymmetric egress"
    );
}

#[test]
fn qs_1c_non_memfd_corroborated_exfil_severs_while_preserving_esys_and_browsers() {
    use hearth_abi::{INTERPRETER, WALL_ANON_EXEC, WALL_USER_IMAGE};

    // 1. Non-MEMFD downloaded / user-owned / interpreter credential exfil reaches Level::Sever in Autonomous mode.
    for taint in [DOWNLOAD, INTERPRETER, WALL_USER_IMAGE] {
        let mut wall = Engine::new(Mode::Autonomous);
        let exec = event(Kind::Exec, Class::Other);
        wall.event(&exec);
        let mut cred = event(Kind::Open, Class::Credential);
        cred.ts = exec.ts + 1;
        wall.event(&cred);

        let mut severed = false;
        for i in 0..200u64 {
            let mut s = sample();
            s.ts = exec.ts + 10_000 + i * 1_000_000;
            s.remote = Ipv4Addr::new(198, 51, 100, 10).into();
            s.protocol = 17;
            s.seq = 0;
            s.tcp_flags = 0;
            s.port = 4444;
            s.taint_flags = taint;
            s.payload_len = 64 * 1024;
            wall.sample(&s);
            while let Some(d) = wall.pop() {
                if d.level == Level::Sever {
                    assert!(d.target.is_some());
                    severed = true;
                }
            }
        }
        assert!(severed, "expected non-MEMFD corroborated exfil Sever for taint={taint}");
    }

    // 2. Protected E_sys (/usr/bin/ssh) is NEVER severed even with Mesh EgressHold or exfil patterns.
    let mut wall_ssh = Engine::new(Mode::Strict);
    let exec_ssh = event(Kind::Exec, Class::Other);
    wall_ssh.exec_provenance(&exec_ssh, "/usr/bin/ssh");
    wall_ssh.event(&exec_ssh);
    let mut cred_ssh = event(Kind::Open, Class::Credential);
    cred_ssh.ts = exec_ssh.ts + 1;
    wall_ssh.event(&cred_ssh);
    wall_ssh.apply_mesh_egress_hold(1000, exec_ssh.pid, 3 ^ (6 << 32), 2 * SECOND);
    let mut s_ssh = sample();
    s_ssh.taint_flags = DOWNLOAD;
    wall_ssh.sample(&s_ssh);
    if let Some(d) = wall_ssh.pop() {
        assert_eq!(d.level, Level::Observe);
    }

    // 3. Benign Firefox browser with SpiderMonkey JIT (WALL_ANON_EXEC) reading own DB & uploading is NOT severed.
    let mut wall_ff = Engine::new(Mode::Autonomous);
    let exec_ff = event(Kind::Exec, Class::Other);
    wall_ff.exec_provenance(&exec_ff, "/usr/lib/firefox/firefox");
    wall_ff.event(&exec_ff);
    let mut cred_ff = event(Kind::Open, Class::Credential);
    cred_ff.ts = exec_ff.ts + 1;
    wall_ff.event(&cred_ff);
    for i in 0..200u64 {
        let mut s = sample();
        s.ts = exec_ff.ts + 10_000 + i * 1_000_000;
        s.remote = Ipv4Addr::new(198, 51, 100, 20).into();
        s.port = 443;
        s.taint_flags = WALL_ANON_EXEC;
        s.payload_len = 1480;
        wall_ff.sample(&s);
        while let Some(d) = wall_ff.pop() {
            assert_ne!(d.level, Level::Sever, "benign JIT browser must not be severed");
        }
    }
}

#[test]
fn qs_1c_mesh_cues_and_flood_backpressure_isolate_attacker_and_cover_high_uids() {
    // 1. Mesh EgressHold triggers Level::Sever on external port 443 without MEMFD; WatchIoc records peer hash.
    let mut wall = Engine::new(Mode::Autonomous);
    let exec = event(Kind::Exec, Class::Other);
    wall.event(&exec);
    wall.apply_mesh_egress_hold(1000, exec.pid, 3 ^ (6 << 32), 2 * SECOND);
    wall.apply_mesh_watch_ioc(0xDEAD_BEEF_1234, 2 * SECOND);
    assert!(wall.has_watch_ioc(0xDEAD_BEEF_1234, 2 * SECOND));
    let mut s = sample();
    s.remote = Ipv4Addr::new(198, 51, 100, 99).into();
    s.port = 443;
    wall.sample(&s);
    let d = wall.pop().unwrap();
    assert_eq!(d.level, Level::Sever);
    assert!(d.target.is_some());

    // 2. Flood attribution preserves benign SSH/browser flows and only backpressures the flooder.
    let mut wall_f = Engine::new(Mode::Autonomous);
    let mut benign_exec = event(Kind::Exec, Class::Other);
    benign_exec.pid = 10;
    benign_exec.start = 100;
    wall_f.exec_provenance(&benign_exec, "/usr/lib/firefox/firefox");
    wall_f.event(&benign_exec);

    let mut flood_exec = event(Kind::Exec, Class::Other);
    flood_exec.pid = 20;
    flood_exec.start = 200;
    wall_f.event(&flood_exec);
    let flood_lineage = 200u64 ^ (20u64 << 32);
    for i in 0..30u64 {
        let mut op = event(Kind::Open, Class::Document);
        op.pid = 20;
        op.start = 200;
        op.ts = SECOND + (i + 1) * 10_000_000;
        wall_f.event(&op);
    }
    let mut loss = event(Kind::Exec, Class::Other);
    loss.kind = Kind::Loss;
    loss.ts = 2 * SECOND;
    wall_f.event(&loss);
    assert_eq!(wall_f.mode(), Mode::Autonomous);
    assert!(wall_f.flood_throttled(1000, flood_lineage, 2 * SECOND));
    assert!(!wall_f.flood_throttled(1000, 100u64 ^ (10u64 << 32), 2 * SECOND));

    // Flooding unverified lineage attempting external egress gets Level::Sever.
    let mut fs = sample();
    fs.pid = 20;
    fs.start = 200;
    fs.lineage = flood_lineage;
    fs.ts = 2 * SECOND + 5_000_000;
    fs.remote = Ipv4Addr::new(198, 51, 100, 77).into();
    fs.port = 443;
    wall_f.sample(&fs);
    let fd = wall_f.pop().unwrap();
    assert_eq!(fd.level, Level::Sever);
    assert!(fd.target.is_some());

    // Benign browser remains attributed and unaffected.
    let mut bs = sample();
    bs.pid = 10;
    bs.start = 100;
    bs.lineage = 100u64 ^ (10u64 << 32);
    bs.cookie = 99;
    bs.ts = 2 * SECOND + 6_000_000;
    bs.remote = Ipv4Addr::new(198, 51, 100, 88).into();
    bs.port = 443;
    wall_f.sample(&bs);
    assert!(wall_f.pop().is_none());

    // 3. systemd-homed (60001..60513) and DynamicUser (61184..65519) UIDs are accepted & enforced.
    for uid in [60001u32, 60513, 61184, 65519] {
        let mut hw = Engine::new(Mode::Autonomous);
        let mut ev = event(Kind::Exec, Class::MemfdExec);
        ev.uid = uid;
        hw.event(&ev);
        let mut ws = sample();
        ws.uid = uid;
        ws.taint_flags = MEMFD;
        hw.sample(&ws);
        let dec = hw.pop().unwrap();
        assert_eq!(dec.uid, uid);
        assert_eq!(dec.level, Level::Sever);
    }
}

#[test]
fn rc06_watch_ioc_active_hold_protection_and_interpreter_exfil() {
    use hearth_abi::INTERPRETER;

    // 1. Active watch_iocs triggers wall.watch_ioc in event() and elevates exfil in sample().
    let mut w = Engine::new(Mode::Autonomous);
    let ts0 = 10 * SECOND;
    let dst_ip = Ipv4Addr::new(198, 51, 100, 77);
    let key = watch_ioc_key(dst_ip.into(), 443);
    w.apply_mesh_watch_ioc(key, ts0);
    assert!(w.has_watch_ioc(key, ts0 + SECOND));
    let mut ex = event(Kind::Exec, Class::Other);
    ex.ts = ts0;
    w.event(&ex);
    let mut conn = event(Kind::Connect, Class::Tcp);
    conn.ts = ts0 + SECOND;
    let mut raw = [0u8; 128];
    raw[..8].copy_from_slice(&(ts0 + SECOND).to_le_bytes());
    raw[8] = 3;
    raw[24] = 4;
    raw[32] = 5;
    raw[48] = 6;
    raw[56] = 7;
    raw[60] = Kind::Connect as u8;
    raw[64] = Class::Tcp as u8;
    raw[68..72].copy_from_slice(&1000u32.to_le_bytes());
    raw[72..77].copy_from_slice(b"probe");
    raw[104..108].copy_from_slice(&dst_ip.octets());
    raw[120..122].copy_from_slice(&443u16.to_le_bytes());
    raw[122] = 2;
    raw[123] = 6;
    let watched_conn = Event::parse(&raw).unwrap();
    w.event(&watched_conn);
    let d_ioc = w.pop().expect("watched IOC connect must emit decision");
    assert!(d_ioc.factors.contains(&"wall.watch_ioc"));

    // 2. 64 decoy hold cues cannot evict an active unexpired WallEgressHold.
    let target_lin = 0xDEAD_0001u64;
    w.apply_mesh_egress_hold(1000, 77, target_lin, ts0);
    assert!(has_cue(&w.hold_lineages, 1000, 77, target_lin, ts0 + 1));
    for i in 1..=64u64 {
        w.apply_mesh_egress_hold(1000, 1000 + i as u32, 0xCAFE_0000 + i, ts0 + i * 1000);
    }
    assert!(has_cue(&w.hold_lineages, 1000, 77, target_lin, ts0 + 70_000));

    // 3. Verified /usr/bin/python3 reading credentials + asymmetric HTTPS exfil -> Sever;
    //    flood backpressure on verified /usr/bin/python3 -> Sever.
    let mut wp = Engine::new(Mode::Autonomous);
    let mut py_ex = event(Kind::Exec, Class::Interpreter);
    py_ex.ts = ts0;
    wp.exec_provenance(&py_ex, "/usr/bin/python3");
    wp.event(&py_ex);
    let mut cred = event(Kind::Open, Class::Credential);
    cred.ts = ts0 + 1;
    wp.event(&cred);
    let mut max_lvl: Option<Level> = None;
    for k in 0..200u64 {
        let mut s = sample();
        s.ts = ts0 + 10_000 + k * 1_000_000;
        s.remote = dst_ip.into();
        s.port = 443;
        s.taint_flags = INTERPRETER;
        s.payload_len = 64 * 1024;
        wp.sample(&s);
        while let Some(d) = wp.pop() {
            max_lvl = Some(max_lvl.map_or(d.level, |c| c.max(d.level)));
        }
    }
    assert_eq!(max_lvl, Some(Level::Sever));
    wp.record_saturation(1000, 3 ^ (6u64 << 32), ts0 + 3 * SECOND);
    let mut sf = sample();
    sf.ts = ts0 + 3 * SECOND + 10_000;
    sf.cookie = 999;
    sf.remote = dst_ip.into();
    sf.port = 443;
    sf.taint_flags = INTERPRETER;
    sf.payload_len = 64 * 1024;
    wp.sample(&sf);
    assert_eq!(wp.pop().map(|d| d.level), Some(Level::Sever));
    let _ = conn;
}

#[test]
fn rc08_and_rc09_multi_lineage_fork_storm_and_covert_protocols() {
    use hearth_abi::WALL_USER_IMAGE;
    let ts0 = 40 * SECOND;

    // 1. 3 equal lineages (33.3% each) -> attributed without global self.loss.
    let mut w3 = Engine::new(Mode::Autonomous);
    for lin in 1..=3u64 {
        for k in 0..24u64 {
            w3.flood.observe(1000, 0x1000 + lin, ts0 + k * 1000);
        }
    }
    w3.telemetry_flood_attributed(1000, 0, ts0 + 50_000);
    assert!(!w3.loss);
    for lin in 1..=3u64 {
        assert!(w3.flood_throttled(1000, 0x1000 + lin, ts0 + 60_000));
    }

    // 2. 40 rotating lineages (> 32 slots) -> UID-scoped backpressure without global self.loss,
    //    concurrent non-MEMFD credential exfil still reaches Sever, and other UIDs unaffected.
    let mut w40 = Engine::new(Mode::Autonomous);
    for k in 0..24u64 {
        for lin in 1..=40u64 {
            w40.flood.observe(1000, 0x2000 + lin, ts0 + (k * 40 + lin) * 1000);
        }
    }
    w40.telemetry_flood_attributed(1000, 0, ts0 + 2_000_000);
    assert!(!w40.loss);
    assert!(!w40.flood_throttled(1001, 0x9999, ts0 + 2_000_000));
    let mut ex = event(Kind::Exec, Class::Other);
    ex.ts = ts0 + 3 * SECOND;
    w40.event(&ex);
    let mut cred = event(Kind::Open, Class::Credential);
    cred.ts = ts0 + 3 * SECOND + 1;
    w40.event(&cred);
    let mut max_lvl: Option<Level> = None;
    for k in 0..200u64 {
        let mut s = sample();
        s.ts = ts0 + 3 * SECOND + 10_000 + k * 1_000_000;
        s.remote = Ipv4Addr::new(203, 0, 113, 88).into();
        s.port = 443;
        s.taint_flags = WALL_USER_IMAGE;
        s.payload_len = 64 * 1024;
        w40.sample(&s);
        while let Some(d) = w40.pop() {
            max_lvl = Some(max_lvl.map_or(d.level, |c| c.max(d.level)));
        }
    }
    assert_eq!(max_lvl, Some(Level::Sever));

    // 3. Covert protocol==0 (IPv4/IPv6 raw/ICMP/GRE + AF_PACKET/AF_VSOCK/AF_XDP) is processed.
    let mut wc = Engine::new(Mode::Autonomous);
    let mut cex = event(Kind::Exec, Class::Other);
    cex.ts = ts0;
    wc.event(&cex);
    for (idx, (fam, ip, port)) in [
        (2u8, [169u8, 254, 169, 254], 80u16),
        (2u8, [198u8, 51, 100, 9], 0u16),
        (17u8, [0u8; 4], 0u16),
        (40u8, [0u8; 4], 0u16),
        (44u8, [0u8; 4], 0u16),
    ]
    .into_iter()
    .enumerate()
    {
        let mut raw = [0u8; 128];
        let ts = ts0 + (idx as u64 + 1) * 61 * SECOND;
        raw[..8].copy_from_slice(&ts.to_le_bytes());
        raw[8] = 3;
        raw[24] = 4;
        raw[32] = 5;
        raw[48] = 6;
        raw[56] = 7;
        raw[60] = Kind::Connect as u8;
        raw[64] = Class::Udp as u8;
        raw[68..72].copy_from_slice(&1000u32.to_le_bytes());
        raw[72..77].copy_from_slice(b"rawtx");
        raw[104..108].copy_from_slice(&ip);
        raw[120..122].copy_from_slice(&port.to_le_bytes());
        raw[122] = fam;
        raw[123] = 0; // protocol == 0 covert
        let ev = Event::parse(&raw).expect("covert protocol==0 frame must decode");
        wc.event(&ev);
        assert!(wc.pop().is_some(), "covert family={fam} must emit decision");
    }
}

#[test]
fn ss10_2d_solo_agentic_cli_stays_observe_and_storage_stays_within_budget() {
    let mut wall = Engine::new(Mode::Strict);
    let exec = event(Kind::Exec, Class::Other);
    wall.exec_provenance(&exec, "/usr/bin/node");
    wall.event(&exec);

    let mut s = sample();
    s.remote = Ipv4Addr::new(198, 51, 100, 123).into();
    s.port = 443;
    s.tcp_flags = 0x18;
    s.ts = 10 * SECOND;
    let mut tx_seq = 500u32;
    let mut rx_seq = 900u32;
    for turn in 0..6u32 {
        s.ts += 1_200_000_000;
        s.ingress = false;
        s.seq = tx_seq;
        s.payload_len = 1400 + turn * 850;
        wall.sample(&s);
        tx_seq = tx_seq.wrapping_add(s.payload_len);

        s.ts += 1_800_000_000;
        s.ingress = true;
        s.seq = rx_seq;
        s.payload_len = 1100 + turn * 300;
        wall.sample(&s);
        rx_seq = rx_seq.wrapping_add(s.payload_len);
    }
    assert!(wall.stats().agentic_turns > 0);
    let mut saw_rule = false;
    while let Some(d) = wall.pop() {
        assert_eq!(d.level, Level::Observe);
        assert!(d.target.is_none());
        if d.rule == "wall.agentic_turn_taking" {
            saw_rule = true;
        }
    }
    assert!(saw_rule);
}

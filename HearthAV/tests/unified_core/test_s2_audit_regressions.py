# SPDX-License-Identifier: GPL-2.0-only
"""Offline deterministic regression tests for HDRAP-v1 Stream S2 unified_core_bpf repairs."""
import pathlib
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]


class TestS2UnifiedCoreBpfRegressions(unittest.TestCase):
    def test_watch_ioc_ttl_ns_is_public_for_live_hearthd(self) -> None:
        wall_lib = (REPO / "HearthAV/core/crates/hearth-wall/src/lib.rs").read_text(encoding="utf-8")
        self.assertIn("pub const WATCH_IOC_TTL_NS: u64 = 300 * SECOND;", wall_lib)

    def test_defenses_cgroup_matches_real_systemd_units(self) -> None:
        src = (REPO / "HearthAV/core/bins/hearthd/src/defenses.rs").read_text(encoding="utf-8")
        prod = src.split("#[cfg(test)]", 1)[0]
        # Stale wrong names must be gone.
        self.assertNotIn('"hearthav-managed.service"', prod)
        self.assertNotIn('"hearthav-managed-early.service"', prod)
        # Actual systemd unit names and template prefix must be present.
        for unit in (
            '"hearthav-offline.service"',
            '"hearthav-guard.service"',
            '"hearth-managed.service"',
            '"hearth-managed-early.service"',
            '"hearthav-exec-gate.service"',
            '"hearth-gate.service"',
            '"hearth-recovery.service"',
            '"hearth-feedd.service"',
            '"hearthav-lsm@"',
        ):
            self.assertIn(unit, prod)

    def test_bpf_sendmsg_normalizes_af_unspec_for_ipv4_and_ipv6(self) -> None:
        net_lsm = (REPO / "HearthAV/core/bpf/net_lsm.bpf.c").read_text(encoding="utf-8")
        wall_id = (REPO / "HearthAV/core/bpf/wall_identity.bpf.c").read_text(encoding="utf-8")
        self.assertNotIn("sk->__sk_common.skc_family == 2) h.family = 2;", net_lsm)
        self.assertIn("if (!h.family && kind == SENDMSG) h.family = sk->__sk_common.skc_family;", net_lsm)
        self.assertNotIn("peer.family == 2) head.family = 2;", wall_id)
        self.assertIn("if (!head.family) head.family = peer.family;", wall_id)

    def test_xdp_mirage_uses_atomic_fetch_add_return_value(self) -> None:
        xdp = (REPO / "HearthAV/core/bpf/wall_xdp.bpf.c").read_text(encoding="utf-8")
        self.assertIn("__u32 prev_zwp = __sync_fetch_and_add(&peer->zwp_sent, 1);", xdp)
        self.assertIn("if (prev_zwp < (__u32)peer->zwp_max)", xdp)
        self.assertIn("if (__sync_fetch_and_add(&peer->synack_sent, 1) < (__u32)peer->synack_max)", xdp)
        self.assertNotIn("peer->zwp_sent <= (__u32)peer->zwp_max", xdp)
        self.assertNotIn("peer->synack_sent <= (__u32)peer->synack_max", xdp)

    def test_hearth_wall_cue_matching_prevents_pid_reuse_bleed(self) -> None:
        wall_lib = (REPO / "HearthAV/core/crates/hearth-wall/src/lib.rs").read_text(encoding="utf-8")
        self.assertIn("fn cue_matches(e: &CueEntry, uid: u32, pid: u32, lineage: u64) -> bool", wall_lib)
        self.assertIn("if e.lineage != 0 && lineage != 0 { e.lineage == lineage }", wall_lib)

    def test_mesh_quarantine_and_clock_alignment(self) -> None:
        mesh_orch = (REPO / "HearthAV/core/bins/hearthd/src/mesh_orch.rs").read_text(encoding="utf-8")
        service = (REPO / "HearthAV/core/bins/hearthd/src/service.rs").read_text(encoding="utf-8")
        self.assertIn("if entry.pid == 0 || entry.start_ticks == 0", mesh_orch)
        self.assertNotIn("fn mesh_boottime_ns()", mesh_orch)
        self.assertNotIn("mesh_boottime_ns()", service)


if __name__ == "__main__":
    unittest.main()

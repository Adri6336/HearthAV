// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "../../../confinement/sensor/policy.h"

#define HEARTH_USER_UID_MIN 1000U
#define HEARTH_USER_UID_MAX_EXCL 65534U

enum taints { AGENT_LINEAGE=1, DOWNLOAD_ORIGIN=2, MEMFD_ORIGIN=4, SCRIPT_HOST=8, WATCH=16, ISOLATED=32 };
enum reason { NORMAL, FILE_POLICY, SELF_DEFENSE, ISOLATION, THREAT, ZONE_DENY, STRICT_DENY, SHADOW, BPF_ACTIVITY, UDP_PACKET_DENIED, UDP_PACKET_SHADOW };
/* Non-ABI-breaking alias for rb_priority rate-bucket saturation control frames
 * (kind == LOSS && reason == TELEMETRY_SATURATION). sizeof(struct frame) == 128 unchanged. */
#define TELEMETRY_SATURATION SELF_DEFENSE
struct frame {
    // This prefix is identical to the private sensor/event.h stream.
    __u64 ts, start, pstart, cgroup, ino, dropped;
    __u32 pid, ppid, dev, kind, category, uid;
    char comm[16];
    __u32 generation, agent_zone_id, taint_flags, reserved;
    __u8 ip[16]; // network order, IPv4 occupies the first four bytes
    __u16 port;  // host order
    __u8 family, protocol;
    __u32 reason;
};
_Static_assert(__builtin_offsetof(struct frame, generation) == sizeof(struct event), "v1 prefix");
_Static_assert(sizeof(struct frame) == 128, "v2 wire size");
struct file_key { __u64 ino; __u32 dev, generation; };
struct origin_key { struct file_key inode; __u32 uid, reserved; };
struct process_key { __u64 start; __u32 pid, reserved; };
struct proc_lineage {
    __u32 tgid, ppid;
    __u64 start, pstart, cgroup, root;
    struct file_key exe;
    __u32 uid, zone, flags, reserved;
};
struct hint { __u64 ts, producer; };
struct dns_key { __u32 zone, family; __u8 ip[16]; };
struct sk_policy_cache {
    __u64 epoch, cgroup, bytes_out;
    __u32 zone, reason;
    __u64 last_send_ts;
    __u8 last_peer[16];
    __u16 last_port, last_family;
    __u32 last_tgid, last_cred_epoch;
};
struct v4_key { __u32 bits; __u8 ip[4]; };
struct v6_key { __u32 bits; __u8 ip[16]; };
struct self_cfg { __u32 daemon, mode; __u64 start, until; };
#define OBSERVED_SOCK 4
struct task_taint { __u64 root; __u32 uid, zone, flags, quarantined; };
_Static_assert(sizeof(struct settings)==120, "enrollment ABI");
_Static_assert(sizeof(struct proc_lineage)==72, "lineage ABI");
_Static_assert(sizeof(struct dns_key)==24, "DNS key ABI");
_Static_assert(sizeof(struct task_taint)==24, "task taint ABI");

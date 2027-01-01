// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "hearth_abi.h"

#define MAP(name,kind,k,v,n,f) struct { __uint(type, BPF_MAP_TYPE_##kind); \
    __uint(max_entries,n); __uint(map_flags,f); __type(key,k); __type(value,v); } name SEC(".maps")
#define CONFIG(name,k,v,n) MAP(name,HASH,k,v,n,BPF_F_RDONLY_PROG)
#define STATE(name,v) MAP(name,ARRAY,__u32,v,1,BPF_F_RDONLY_PROG)
#define TRACK(name,k,v,n) MAP(name,LRU_HASH,k,v,n,BPF_F_RDONLY)
#define RING(name,mb) struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, mb * 1024 * 1024); } name SEC(".maps")
CONFIG(enrolled_uids,__u32,struct settings,64);
CONFIG(categories,struct component,__u32,128);
// Enrolled UIDs, unattributed audit losses and a change counter. The latter
// replaces up to 64 idle map reads per iteration without resetting losses.
#define DROP_SEQUENCE ((__u32)-1)
#define HOST_AUDIT_DROPS ((__u32)-2)
MAP(drops,HASH,__u32,__u64,66,BPF_F_NO_PREALLOC);
// Host aggregates for Preview and Strict/Lockdown. No identifiers or
// packet data. Count the decision independently of ring publication.
struct delivery_stats {
    __u64 udp_candidates, udp_matched, socket_denied, packet_denied, queued;
    __u64 preview_socket, preview_packet, preview_queued;
    __u64 udp_nested, udp_expired, udp_changed;
    __u64 udp_store_fail, udp_output, udp_returned, udp_overflow, udp_lost;
};
MAP(delivery,ARRAY,__u32,struct delivery_stats,1,BPF_F_RDONLY);
static __always_inline struct delivery_stats *delivery_counts(void) {
    __u32 zero = 0;
    return bpf_map_lookup_elem(&delivery, &zero);
}
RING(rb_telemetry,8);
RING(rb_priority,2);
/* Battery-aware ringbuf wakeup coalescing state (`16 KiB` / `25 ms`). */
#define RB_WAKE_WATERMARK_BYTES 16384U
#define RB_WAKE_INTERVAL_NS 25000000ULL
struct wake_state { __u64 last_wake_ns; };
_Static_assert(sizeof(struct wake_state) == 8, "wake_state ABI");
MAP(rb_wake_state,PERCPU_ARRAY,__u32,struct wake_state,1,BPF_F_RDONLY);
STATE(rb_battery_mode,__u32);
TRACK(origins,struct origin_key,struct hint,16384);
TRACK(inputs,struct process_key,__u64,8192);
TRACK(proc_lineage_map,struct process_key,struct proc_lineage,65536);
MAP(task_taint_storage,TASK_STORAGE,int,struct task_taint,0,BPF_F_NO_PREALLOC);
CONFIG(honey_inodes,struct anchor,__u32,64);
STATE(honey_active,__u32);
CONFIG(quarantine_cgroup_map,__u64,__u32,4096);
CONFIG(quarantine_lineage_map,__u64,__u32,4096);
STATE(quarantine_active,__u32);
CONFIG(agent_cgroups,__u64,__u32,4096);
STATE(zones_active,__u32);
MAP(zone_dns_allow_map,LRU_HASH,struct dns_key,__u64,32768,BPF_F_RDONLY_PROG);
STATE(global_policy_epoch,__u64);
STATE(active_slot_idx,__u32);
STATE(self_protect_cfg,struct self_cfg);
STATE(btrfs_layout,struct btrfs_layout);
MAP(observed,ARRAY,__u32,__u32,1,BPF_F_RDONLY);
MAP(daemon_start,ARRAY,__u32,__u64,1,BPF_F_RDONLY);

static __noinline __u32 inode_dev_id(struct inode *inode) {
    if (!inode) return 0;
#ifdef __bpf__
    struct super_block *sb = BPF_CORE_READ(inode, i_sb);
    if (!sb) return 0;
    __u32 s_dev = BPF_CORE_READ(sb, s_dev);
    if (BPF_CORE_READ(sb, s_magic) != BTRFS_SUPER_MAGIC)
        return s_dev;
#else
    struct super_block *sb = inode->i_sb;
    if (!sb) return 0;
    __u32 s_dev = sb->s_dev;
    if (sb->s_magic != BTRFS_SUPER_MAGIC)
        return s_dev;
#endif
    __u32 zero = 0;
    const struct btrfs_layout *cfg = bpf_map_lookup_elem(&btrfs_layout, &zero);
    return inode_dev_id_btrfs(inode, cfg, s_dev);
}
MAP(sk_verdict_storage,SK_STORAGE,int,struct sk_policy_cache,0,BPF_F_NO_PREALLOC);
struct send_rate_val {
    __u64 ts;
    __u8 peer[16];
    __u16 port, family;
    __u32 tgid, cred_epoch;
};
TRACK(send_rate_cache,__u64,struct send_rate_val,8192);
// Per-task credential access epoch incremented on OPEN CREDENTIAL so the first
// SENDMSG after credential access or a task switch is never deduplicated (V2-042).
TRACK(task_cred_epoch,struct process_key,__u32,8192);
// Per-task and per-UID 1-second telemetry flood caps for rb_telemetry (V2-042 / RV-B-11 / QS-1D).
struct rate_key { __u64 start; __u32 pid, bucket; };
struct uid_rate_key { __u32 uid, bucket; };
struct rate_bucket { __u64 win_ts; __u32 count, suppressed, notified, pad; };
_Static_assert(sizeof(struct rate_bucket) == 24, "rate bucket cache-line layout");
TRACK(telemetry_rate,struct rate_key,struct rate_bucket,16384);
TRACK(uid_telemetry_rate,struct uid_rate_key,struct rate_bucket,1024);

#define LPM(name,k) struct name { __uint(type, BPF_MAP_TYPE_LPM_TRIE); \
    __uint(map_flags, BPF_F_NO_PREALLOC); __uint(max_entries,250000); \
    __type(key,k); __type(value,__u32); }
#define SLOTS(name,t) struct { __uint(type,BPF_MAP_TYPE_ARRAY_OF_MAPS); \
    __uint(max_entries,2); __type(key,__u32); __array(values,struct t); } name SEC(".maps")
LPM(v4_trie,struct v4_key) v4_initial SEC(".maps");
LPM(v6_trie,struct v6_key) v6_initial SEC(".maps");
SLOTS(blocklist_v4_outer,v4_trie) = {.values={&v4_initial}};
SLOTS(blocklist_v6_outer,v6_trie) = {.values={&v6_initial}};
// First 32 key bits discriminate protocol and destination port. Port 0
// matches all ports. Family 0 holds the mode for this exact revision.
struct outgoing_key { __u32 bits; __u8 family, protocol; __be16 port; __u8 ip[16]; };
_Static_assert(sizeof(struct outgoing_key)==24, "outbound service ABI");
struct outgoing_trie {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(max_entries,1025);
    __type(key,struct outgoing_key);
    __type(value,__u32);
} outgoing_initial SEC(".maps");
SLOTS(outgoing_slots,outgoing_trie) = {.values={&outgoing_initial}};
CONFIG(stub_owners,__u32,__u32,256);
CONFIG(zone_stubs,__u32,__u32,256);
#define ZONE_FLAG_ALLOW_UNIX 1U
#define ZONE_FLAG_ALLOW_LOOPBACK_BIND 2U
CONFIG(zone_flags,__u32,__u32,256);
struct resolver { __u32 zone, family; __be32 original[4]; };
MAP(dns_origins,SK_STORAGE,int,struct resolver,0,BPF_F_NO_PREALLOC);

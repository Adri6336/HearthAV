// SPDX-License-Identifier: GPL-2.0-only
#pragma once
// Private HearthWall data. Everything prefixed hw_ is omitted by the loader
// unless the administrator selected the optional LSM wall plane. Never
// publish these structures through a desktop/privileged-audit ring.
#define HW_CAPTURE 4096
#define HW_DATAGRAM 1536
#define HW_FLOWS 16384
#define HW_RULES 4096
#define HW_XDP_CAPTURE 128
#define HW_XDP_QUARANTINE_MAX 4096
#define HW_XDP_OPEN_PORTS_MAX 2048
#define HW_XDP_MIRAGE_PEERS_MAX 1024
enum hw_mode { HW_OFF, HW_SHADOW, HW_AUTONOMOUS, HW_STRICT };
enum hw_action { HW_THROTTLE=2, HW_DENY=3 };
enum hw_xdp_flag {
    HW_XDP_OUTBOUND_MATCH  = 1U << 0,
    HW_XDP_CONFLICT        = 1U << 1,
    HW_XDP_RH0             = 1U << 2,
    HW_XDP_EXT_OVERFLOW    = 1U << 3,
    HW_XDP_MAPPED_V6       = 1U << 4,
    HW_XDP_TINY_FRAG       = 1U << 5,
    HW_XDP_TCP_OPT_ANOM    = 1U << 6,
    HW_XDP_MIRAGE_TX       = 1U << 7,
    HW_XDP_MIRAGE_ZWP_TX   = 1U << 8,
    HW_XDP_MIRAGE_VERIFIED = 1U << 9,
    HW_XDP_OPEN_PORT       = 1U << 10,
};

// Keep these private observations aligned with hearth_abi::wall. The
// existing V2 event's six taint bits and semantics remain unchanged.
enum hw_taint {
    HW_TRACED=1U<<6, HW_DELETED_IMAGE=1U<<7, HW_USER_IMAGE=1U<<8,
    HW_CREDENTIALS=1U<<9, HW_IO_WORKER=1U<<10, HW_RAW_SOCKET=1U<<11,
    HW_FD_RECEIVED=1U<<12, HW_ANON_EXEC=1U<<13, HW_PRIVILEGE=1U<<14
};
TRACK(hw_taints,struct process_key,__u64,8192);
// Per-socket SCM_RIGHTS receipt markers (keyed by kernel struct sock address).
// Consumed on first hw_socket() use so receiving a socket never poisons future sockets.
TRACK(hw_received_sk,__u64,__u64,4096);

// The owner is fixed at first use, not replaced on every send. Stop
// attribution when the identity changes. Same-lineage sharing (1, e.g. fork)
// retains sample emission; cross-lineage sharing (2) stops sample emission.
struct hw_identity {
    __u64 start, cgroup, lineage;
    struct file_key exe;
    __u32 uid, pid;
    __u64 taint_flags;
    __u64 cookie;
    __u64 shared;
    __u16 frag_port, frag_local_port;
    __u32 frag_pad;
};
struct hw_rule {
    __u64 expires_boot, start;
    __u32 uid, revision;
    __u8 remote[16];
    __u16 port;
    __u8 protocol, family;
    __u32 action;
};
_Static_assert(sizeof(struct hw_rule) == 48, "HearthWall response ABI");
struct hw_header {
    __u64 ts, start, cgroup, cookie, lineage;
    struct file_key exe;
    __u32 uid, pid, taint_flags, zone_id;
    __u8 remote[16], local[16];
    __u16 port, local_port;
    __u8 protocol, ingress, tcp_flags, family;
    __u32 seq, payload_len;
    __u16 captured, version;
    __u32 reserved;
};
_Static_assert(sizeof(struct hw_header) == 128 &&
               __builtin_offsetof(struct hw_header,remote) == 72 &&
               __builtin_offsetof(struct hw_header,seq) == 112 &&
               __builtin_offsetof(struct hw_header,captured) == 120, "HearthWall sample ABI");
struct hw_record { struct hw_header h; __u8 payload[HW_CAPTURE]; };
struct hw_counters {
    __u64 sampled, dropped, denied, throttled, malformed, unattributed;
    __u64 xdp_observed, xdp_anomalies, xdp_dropped;
    __u64 shared, established, retransmits, refused_family;
    __u64 neighbor_conflicts, xdp_replies;
};
// The ingress view has no process identity. A match is supplementary
// telemetry, never authorization. Neither NAT nor cache churn is a denial.
struct hw_tuple {
    __u8 remote[16], local[16];
    __u16 port, local_port;
    __u8 protocol, family;
    __u16 reserved;
};
struct hw_seen { __u64 ts; __u32 revision, reserved; };
TRACK(hw_outgoing,struct hw_tuple,struct hw_seen,8192);
struct hw_addr {
    __u8 family;
    __u8 pad[3];
    __u8 ip[16];
};
struct hw_ban {
    __u64 expires_boot;
    __u32 revision;
    __u32 pad;
};
struct hw_port_key {
    __u16 port;
    __u8 protocol;
    __u8 pad;
};
struct hw_mirage_cfg {
    __u64 key0;
    __u64 key1;
    __u32 revision;
    __u32 enabled;
};
struct hw_mirage_peer {
    __u64 expires_boot;
    __u32 revision;
    __u32 synack_sent;
    __u32 zwp_sent;
    __u16 window;
    __u8 synack_max;
    __u8 zwp_max;
    __u8 persona_id;
    __u8 ttl;
    __u8 pad[6];
};
struct hw_xdp_event {
    __u64 ts;
    __u8 remote[16];
    __u8 local[16];
    __u32 ifindex;
    __u32 tcp_seq;
    __u32 tcp_ack;
    __u32 payload_len;
    __u16 src_port;
    __u16 dst_port;
    __u16 wire_len;
    __u16 captured;
    __u16 xdp_flags;
    __u16 version;
    __u8 protocol;
    __u8 family;
    __u8 tcp_flags;
    __u8 ipv6_ext_headers;
    __u8 payload[HW_XDP_CAPTURE];
};
_Static_assert(sizeof(struct hw_addr) == 20 &&
               sizeof(struct hw_ban) == 16 &&
               sizeof(struct hw_port_key) == 4 &&
               sizeof(struct hw_mirage_cfg) == 24 &&
               sizeof(struct hw_mirage_peer) == 32 &&
               sizeof(struct hw_xdp_event) == 200 &&
               __builtin_offsetof(struct hw_xdp_event, payload) == 72,
               "HearthWall XDP v2 ABI");
struct hw_peer {
    __u64 cookie;
    __u8 remote[16];
    __u16 port;
    __u8 protocol, family;
    __u32 reserved;
};
struct hw_dir {
    __u64 packets, bytes, sampled_at;
    __u32 reserved, kind;
};
struct hw_flow {
    struct hw_dir tx, rx;
    __u64 next_send, owner_start;
    __u32 revision, uid;
};
_Static_assert(sizeof(struct hw_peer) == 32 && sizeof(struct hw_flow) == 88 &&
               __builtin_offsetof(struct hw_flow,owner_start) == 72, "HearthWall flow ABI");
// The bottom two bits are the rollout, upper bits a revision. Old
// restrictions can never reactivate on a subsequent change of rollout.
STATE(hw_config,__u32);
MAP(hw_counters,PERCPU_ARRAY,__u32,struct hw_counters,1,BPF_F_RDONLY);
MAP(hw_identity,SK_STORAGE,int,struct hw_identity,0,BPF_F_NO_PREALLOC);
CONFIG(hw_rules,__u64,struct hw_rule,HW_RULES);
TRACK(hw_flows,struct hw_peer,struct hw_flow,HW_FLOWS);
RING(hw_samples,4);
MAP(hw_wake_state,PERCPU_ARRAY,__u32,struct wake_state,1,BPF_F_RDONLY);
MAP(hw_scratch,PERCPU_ARRAY,__u32,struct hw_record,1,BPF_F_WRONLY);

static __always_inline __u32 hw_revision(void) {
    __u32 key = 0;
    __u32 *cfg = bpf_map_lookup_elem(&hw_config,&key);
    return cfg ? *cfg : 0;
}
static __always_inline struct hw_counters *hw_stats(void) {
    __u32 key = 0;
    return bpf_map_lookup_elem(&hw_counters,&key);
}
#define HW_COUNT(field) do { struct hw_counters *s = hw_stats(); \
    if (s) s->field++; } while (0)

static __always_inline const struct hw_rule *hw_policy(const struct hw_identity *owner,
                                                       __u32 revision, __u64 cookie) {
    if (!cookie || (revision & 3) < HW_AUTONOMOUS) return 0;
    const struct hw_rule *r = bpf_map_lookup_elem(&hw_rules,&cookie);
    if (!r || r->revision != revision || owner->uid != r->uid ||
        owner->start != r->start || r->expires_boot <= bpf_ktime_get_boot_ns()) return 0;
    return r;
}
static __always_inline int hw_target(const struct hw_rule *r, __u8 family, __u8 protocol,
                                     __u16 port, const __u8 ip[16]) {
    if (r->family != family || r->protocol != protocol || r->port != port) return 0;
    __u32 diff = 0;
#pragma unroll
    for (int i = 0; i < 16; i++) diff |= r->remote[i] ^ ip[i];
    return !diff;
}
static __always_inline int hw_target_ip(const struct hw_rule *r, __u8 family, __u8 protocol,
                                        const __u8 ip[16]) {
    if (r->family != family || r->protocol != protocol) return 0;
    __u32 diff = 0;
#pragma unroll
    for (int i = 0; i < 16; i++) diff |= r->remote[i] ^ ip[i];
    return !diff;
}

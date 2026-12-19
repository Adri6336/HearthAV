// SPDX-License-Identifier: GPL-2.0-only
/*
 * HearthWall Pillar B — Production CO-RE BPF-LSM Socket Identity,
 * 15-Bit Monotonic Lineage Taint, Non-IP / io_uring Gate & Self-Defense Blueprint
 * (HearthAV Research Branch 3, Cycle 8 — Pillar G: H14)
 *
 * Extends HearthAV/core/bpf/net_lsm.bpf.c + self.bpf.c + sensor.bpf.c:
 *   1. Exact 128-byte hw_bpf_sock_identity (byte-identical to hw_sock_identity_t)
 *      stored in BPF_MAP_TYPE_SK_STORAGE (hw_sk_identity_map).
 *   2. Full all-UID coverage (including uid == 0 and uid < 1000 system daemons).
 *   3. 15-bit monotonic taint propagation + rolling SipHash-2-4 lineage hashing:
 *        - SEC("lsm/bprm_committed_creds")
 *        - SEC("lsm/task_fix_setuid")
 *        - SEC("lsm/ptrace_access_check")
 *        - SEC("lsm/file_receive")  (AF_UNIX SCM_RIGHTS FD handoff)
 *   4. O(1) continuous generation-epoch SEC("lsm/socket_sendmsg") fast-path
 *      guard + SEC("lsm/socket_connect") + LSM Cross-View 5-tuple export.
 *   5. SEC("lsm/socket_create") non-IP (AF_PACKET/AF_XDP/SOCK_RAW/AF_VSOCK/
 *      AF_BLUETOOTH/NETLINK_NETFILTER) & covert encapsulation gate.
 *   6. SEC("lsm/socket_bind") dual-stack SO_REUSEPORT hijack gate.
 *   7. io_uring async network parity (PF_IO_WORKER + SEC("lsm/uring_sqpoll")).
 *   8. Non-root-exempt SEC("lsm/bpf") default-deny BPF_PROG_LOAD & object guard.
 *
 * Verifier guarantees:
 *   - Every function stack frame <= 512 bytes (verified via -Wframe-larger-than=512).
 *   - Zero unbounded loops; zero recursion; zero dynamic allocation.
 *   - Exact ABI parity with research_firewall/blue/hw_identity_engine.h and
 *     HearthAV/core/bpf/include/core_types.h + hearth_maps.h.
 */

#ifndef HW_BPF_SHIM
#include <linux/bpf.h>
#include <linux/errno.h>
#include <linux/magic.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>
#endif

/* =========================================================================
 * Minimal CO-RE Kernel Struct Projections (Aligned with core_types.h)
 * ========================================================================= */

#if defined(__clang__) && defined(__bpf__)
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to=record)
#endif

#ifndef HW_BPF_CORE_TYPES_DEFINED
#define HW_BPF_CORE_TYPES_DEFINED

struct hw_k_super_block {
    unsigned int s_dev;
    unsigned long s_magic;
};

struct hw_k_inode {
    unsigned long i_ino;
    struct hw_k_super_block *i_sb;
    unsigned short i_mode;
    unsigned int i_nlink;
    struct { unsigned int val; } i_uid;
};

struct hw_k_file {
    struct hw_k_inode *f_inode;
    void *private_data;
    unsigned int f_mode;
    unsigned int f_flags;
};

struct hw_k_linux_binprm {
    struct hw_k_file *file;
};

struct hw_k_cred {
    struct { unsigned int val; } uid;
    struct { unsigned int val; } euid;
};

struct hw_k_mm_struct {
    struct hw_k_file *exe_file;
};

struct hw_k_task_struct {
    unsigned int flags;
    unsigned int ptrace;
    const struct hw_k_cred *real_cred;
    struct hw_k_mm_struct *mm;
    int pid;
    int tgid;
    __u64 start_boottime;
    struct hw_k_task_struct *real_parent;
    struct hw_k_task_struct *group_leader;
};

struct hw_k_kernfs_node {
    __u64 id;
};

struct hw_k_cgroup {
    struct hw_k_kernfs_node *kn;
};

struct hw_k_sock_cgroup_data {
    struct hw_k_cgroup *cgroup;
};

struct hw_k_sock_common {
    unsigned short skc_family;
    unsigned char skc_state;
    unsigned char skc_reuseport;
    __be16 skc_dport;
    __u16 skc_num;
    __be32 skc_daddr;
    __be32 skc_rcv_saddr;
    struct { __u8 bytes[16]; } skc_v6_daddr;
    struct { __u8 bytes[16]; } skc_v6_rcv_saddr;
    __u64 skc_cookie;
};

struct hw_k_sock {
    struct hw_k_sock_common __sk_common;
    struct hw_k_sock_cgroup_data sk_cgrp_data;
    unsigned short sk_protocol;
    struct { unsigned int val; } sk_uid;
};

struct hw_k_socket {
    short type;
    struct hw_k_sock *sk;
};

struct hw_k_msghdr {
    void *msg_name;
    int msg_namelen;
};

#endif /* HW_BPF_CORE_TYPES_DEFINED */

#if defined(__clang__) && defined(__bpf__)
#pragma clang attribute pop
#endif

/* =========================================================================
 * Pillar B Constants (Exact Bitwise Parity with hw_identity_engine.h)
 * ========================================================================= */

#define HW_LSM_SK_MAGIC                0x4857534BU /* 'HWSK' */

/* Provenance tiers (0 = highest trust .. 3 = untrusted) */
#define HW_LSM_PROV_TIER0_DISTRO       0U
#define HW_LSM_PROV_TIER1_LOCAL        1U
#define HW_LSM_PROV_TIER2_USER         2U
#define HW_LSM_PROV_TIER3_UNTRUSTED    3U

/* 15-Bit Monotonic Taint Bitmask (exact parity with hw_identity_engine.h) */
#define HW_LSM_TAINT_MEMFD                 (1U << 0)
#define HW_LSM_TAINT_LD_PRELOAD            (1U << 1)
#define HW_LSM_TAINT_PTRACE                (1U << 2)
#define HW_LSM_TAINT_UNPACKAGED            (1U << 3)
#define HW_LSM_TAINT_DOWNLOADS             (1U << 4)
#define HW_LSM_TAINT_SCM_RIGHTS_UNTRUSTED  (1U << 5)
#define HW_LSM_TAINT_PRIV_ESC              (1U << 6)
#define HW_LSM_TAINT_RAW_SOCK              (1U << 7)
#define HW_LSM_TAINT_IO_URING_NET          (1U << 8)
#define HW_LSM_TAINT_STDIN_IS_SOCK         (1U << 9)
#define HW_LSM_TAINT_DELETED_EXE           (1U << 10)
#define HW_LSM_TAINT_ENV_INJECT            (1U << 11)
#define HW_LSM_TAINT_ANON_EXEC_MMAP        (1U << 12)
#define HW_LSM_TAINT_UNVERIFIED_SCRIPT     (1U << 13)
#define HW_LSM_TAINT_BPF_TAMPER            (1U << 14)
#define HW_LSM_TAINT_ALL_15                ((1U << 15) - 1U)

/* High-severity taints that immediately trigger external sendmsg/connect deny */
#define HW_LSM_TAINT_HARD_DENY_MASK (HW_LSM_TAINT_MEMFD | HW_LSM_TAINT_LD_PRELOAD | \
                                     HW_LSM_TAINT_PTRACE | HW_LSM_TAINT_SCM_RIGHTS_UNTRUSTED | \
                                     HW_LSM_TAINT_PRIV_ESC | HW_LSM_TAINT_RAW_SOCK | \
                                     HW_LSM_TAINT_STDIN_IS_SOCK | HW_LSM_TAINT_DELETED_EXE | \
                                     HW_LSM_TAINT_ANON_EXEC_MMAP | HW_LSM_TAINT_BPF_TAMPER)

/* Verified Tier-0 Daemon Capabilities (exact parity with HW_DCAP_*) */
#define HW_LSM_DCAP_NONE               0U
#define HW_LSM_DCAP_DHCP_PACKET        (1U << 0)
#define HW_LSM_DCAP_NETFILTER_ADMIN    (1U << 1)
#define HW_LSM_DCAP_TUNNEL_ENCAP       (1U << 2)
#define HW_LSM_DCAP_RAW_PING           (1U << 3)
#define HW_LSM_DCAP_VSOCK_HYPERVISOR   (1U << 4)
#define HW_LSM_DCAP_BLUETOOTH          (1U << 5)
#define HW_LSM_DCAP_XDP_ADMIN          (1U << 6)
#define HW_LSM_DCAP_BPF_ADMIN          (1U << 7)
#define HW_LSM_DCAP_SYSTEMD_INIT       (1U << 8)

/* Capability classes (exact parity with hw_cap_class_t) */
#define HW_LSM_CAP_OFFLINE_APP         1U
#define HW_LSM_CAP_LOOPBACK_ONLY       2U
#define HW_LSM_CAP_DEV_TOOL            6U
#define HW_LSM_CAP_SYSTEMD             9U
#define HW_LSM_CAP_HEARTHD             10U

/* Socket state flags (exact parity with HW_SK_FLAG_*) */
#define HW_LSM_SK_FLAG_VALID           (1U << 0)
#define HW_LSM_SK_FLAG_REVOKED         (1U << 1)
#define HW_LSM_SK_FLAG_CONNECTED       (1U << 2)
#define HW_LSM_SK_FLAG_LISTENING       (1U << 3)
#define HW_LSM_SK_FLAG_REUSEPORT       (1U << 4)
#define HW_LSM_SK_FLAG_DST_EXTERNAL    (1U << 5)
#define HW_LSM_SK_FLAG_SENSITIVE_SPLICE (1U << 6)
#define HW_LSM_SK_FLAG_NEEDS_REEVAL    (1U << 7)

/* Linux ABI address family / socket / protocol constants */
#define HW_LSM_AF_UNIX                 1U
#define HW_LSM_AF_INET                 2U
#define HW_LSM_AF_INET6                10U
#define HW_LSM_AF_NETLINK              16U
#define HW_LSM_AF_PACKET               17U
#define HW_LSM_AF_BLUETOOTH            31U
#define HW_LSM_AF_VSOCK                40U
#define HW_LSM_AF_XDP                  44U

#define HW_LSM_SOCK_STREAM             1U
#define HW_LSM_SOCK_DGRAM              2U
#define HW_LSM_SOCK_RAW                3U

#define HW_LSM_IPPROTO_ICMP            1U
#define HW_LSM_IPPROTO_IPIP            4U
#define HW_LSM_IPPROTO_TCP             6U
#define HW_LSM_IPPROTO_UDP             17U
#define HW_LSM_IPPROTO_IPV6            41U
#define HW_LSM_IPPROTO_GRE             47U
#define HW_LSM_IPPROTO_ESP             50U
#define HW_LSM_IPPROTO_ICMPV6          58U

#define HW_LSM_NETLINK_XFRM            6U
#define HW_LSM_NETLINK_NETFILTER       12U

/* Kernel task_struct->flags bit for io_uring worker threads (PF_IO_WORKER) */
#define HW_LSM_PF_IO_WORKER            0x00000010U
/* S_IFSOCK inode mode mask */
#define HW_LSM_S_IFMT                  0170000U
#define HW_LSM_S_IFSOCK                0140000U
#define HW_LSM_PTRACE_MODE_ATTACH      0x02U
#define HW_LSM_SHMEM_MAGIC             0x01021994UL

/* Reason codes (exact parity with hw_id_reason_t in hw_identity_engine.h) */
#define HW_LSM_REASON_OK                         0U
#define HW_LSM_REASON_PID_REUSE_MISMATCH         102U
#define HW_LSM_REASON_OWNER_MISMATCH             103U
#define HW_LSM_REASON_CGROUP_MISMATCH            104U
#define HW_LSM_REASON_SOCKET_REVOKED             105U
#define HW_LSM_REASON_EPOCH_STALE_REVOKED        106U
#define HW_LSM_REASON_OFFLINE_CAP_VIOLATION      107U
#define HW_LSM_REASON_REUSEPORT_HIJACK           109U
#define HW_LSM_REASON_TAINT_MEMFD                200U
#define HW_LSM_REASON_TAINT_PTRACE               202U
#define HW_LSM_REASON_SCM_RIGHTS_UNTRUSTED       205U
#define HW_LSM_REASON_TAINT_PRIV_ESC             206U
#define HW_LSM_REASON_TAINT_DELETED_EXE          209U
#define HW_LSM_REASON_LINEAGE_TAINTED            214U
#define HW_LSM_REASON_NONIP_AF_PACKET_DENIED     300U
#define HW_LSM_REASON_NONIP_AF_XDP_DENIED        301U
#define HW_LSM_REASON_NONIP_SOCK_RAW_DENIED      302U
#define HW_LSM_REASON_NONIP_AF_VSOCK_DENIED      303U
#define HW_LSM_REASON_NONIP_AF_BLUETOOTH_DENIED  304U
#define HW_LSM_REASON_NETLINK_NETFILTER_DENIED   305U
#define HW_LSM_REASON_ENCAP_DENIED               308U
#define HW_LSM_REASON_BPF_PROG_LOAD_DENIED       403U

/* =========================================================================
 * Exact 128-Byte Cryptographic Socket Identity ABI (Matches hw_sock_identity_t)
 * ========================================================================= */

#ifndef HW_BPF_SOCK_IDENTITY_DEFINED
#define HW_BPF_SOCK_IDENTITY_DEFINED
struct hw_bpf_sock_identity {
    /* Bytes 0..31 (32 B): Lookup, Owner & Cgroup */
    __u64 sock_cookie;
    __u64 owner_start_ns;
    __u64 cgroup_id;
    __u32 owner_pid;
    __u32 uid;

    /* Bytes 32..63 (32 B): Binary Provenance & SHA-256 Prefix */
    __u64 ino;
    __u32 dev;
    __u32 taint_bitmask;
    __u8  binary_sha256_prefix[16];

    /* Bytes 64..95 (32 B): Lineage & Continuous Generation Epochs */
    __u64 parent_lineage_hash;
    __u64 interpreter_script_hash;
    __u64 last_checked_epoch;
    __u32 sock_gen_epoch;
    __u32 bound_policy_epoch;

    /* Bytes 96..127 (32 B): Creator Lineage, Protocol, State & Cross-View Magic */
    __u64 creator_lineage_hash;
    __u32 magic;
    __u16 family;
    __u16 sock_type;
    __u16 protocol;
    __u16 dst_port;
    __u16 local_port;
    __u8  provenance_tier;
    __u8  cap_class;
    __u8  resp_level;
    __u8  flags;
    __u8  prov_family_id;
    __u8  io_uring_bound;
    __u32 last_reason;
};
_Static_assert(sizeof(struct hw_bpf_sock_identity) == 128, "128B hw_bpf_sock_identity ABI");
#endif /* HW_BPF_SOCK_IDENTITY_DEFINED */

/* PID-reuse immune task key (exact alignment with HearthAV process_key) */
struct hw_lsm_task_key {
    __u64 start_boottime;
    __u32 tgid;
    __u32 reserved;
};
_Static_assert(sizeof(struct hw_lsm_task_key) == 16, "hw_lsm_task_key ABI");

/* Per-task cryptographic lineage & 15-bit monotonic taint state (96 B) */
struct hw_lsm_task_state {
    __u64 lineage_hash;
    __u64 gen_epoch;
    __u64 cgroup_id;
    __u64 ino;
    __u64 interpreter_script_hash;
    __u32 dev;
    __u32 uid;
    __u32 euid;
    __u32 taint_bitmask;
    __u32 ancestor_taint;
    __u32 daemon_caps;
    __u8  provenance_tier;
    __u8  cap_class;
    __u8  prov_family_id;
    __u8  frozen_inherited;
    __u32 reserved;
    __u8  binary_sha256_prefix[16];
    __u64 reserved2;
};
_Static_assert(sizeof(struct hw_lsm_task_state) == 96, "hw_lsm_task_state ABI");

/* Verified binary provenance inventory key (16 B) & value (32 B) */
struct hw_lsm_bin_key {
    __u64 ino;
    __u32 dev;
    __u32 reserved;
};
_Static_assert(sizeof(struct hw_lsm_bin_key) == 16, "hw_lsm_bin_key ABI");

struct hw_lsm_bin_policy {
    __u8  sha256_prefix[16];
    __u32 daemon_caps;
    __u8  provenance_tier;
    __u8  cap_class;
    __u8  prov_family_id;
    __u8  flags;
    __u64 reserved;
};
_Static_assert(sizeof(struct hw_lsm_bin_policy) == 32, "hw_lsm_bin_policy ABI");

/* Dual-stack canonical port ownership key (8 B) & value (32 B) */
struct hw_lsm_port_key {
    __u16 protocol;
    __u16 port;
    __u32 reserved;
};
_Static_assert(sizeof(struct hw_lsm_port_key) == 8, "hw_lsm_port_key ABI");

struct hw_lsm_port_owner {
    __u64 owner_start_ns;
    __u64 lineage_hash;
    __u32 owner_pid;
    __u32 uid;
    __u8  prov_family_id;
    __u8  reuseport_enabled;
    __u16 reserved;
    __u32 reserved2;
};
_Static_assert(sizeof(struct hw_lsm_port_owner) == 32, "hw_lsm_port_owner ABI");

/* Hearthd authenticated self-defense config (extends self_cfg, 40 B) */
struct hw_lsm_self_cfg {
    __u64 daemon_start_ns;
    __u64 daemon_ino;
    __u64 maint_until_ns;
    __u32 daemon_tgid;
    __u32 daemon_dev;
    __u32 mode;                 /* 0=off/safemode, 1=enforcing (non-root-exempt), 2=maint */
    __u32 reserved;
};
_Static_assert(sizeof(struct hw_lsm_self_cfg) == 40, "hw_lsm_self_cfg ABI");

/* Protected BPF object key (matches self.bpf.c protected_key, 8 B) */
struct hw_lsm_bpf_obj_key {
    __u32 kind;                 /* 1=map, 2=link, 3=prog */
    __u32 id;
};
_Static_assert(sizeof(struct hw_lsm_bpf_obj_key) == 8, "hw_lsm_bpf_obj_key ABI");

/* LSM Cross-View canonical 5-tuple key (40 B) & value (32 B) */
struct hw_lsm_cv_key {
    __u8  src_ip[16];
    __u8  dst_ip[16];
    __u16 sport;
    __u16 dport;
    __u8  family;
    __u8  proto;
    __u16 reserved;
};
_Static_assert(sizeof(struct hw_lsm_cv_key) == 40, "hw_lsm_cv_key ABI");

struct hw_lsm_cv_val {
    __u64 sock_cookie;
    __u64 ops;
    __u64 last_seen_ns;
    __u32 uid;
    __u32 epoch;
};
_Static_assert(sizeof(struct hw_lsm_cv_val) == 32, "hw_lsm_cv_val ABI");

/* Priority security alert record emitted to userspace ringbuf (64 B) */
struct hw_lsm_alert_evt {
    __u64 ts_ns;
    __u64 start_boottime;
    __u64 cgroup_id;
    __u64 lineage_hash;
    __u64 sock_cookie;
    __u32 tgid;
    __u32 uid;
    __u32 taint_mask;
    __u32 reason;
    __u16 family;
    __u16 port;
    __u8  proto;
    __u8  hook_id;
    __u8  io_uring_bound;
    __u8  reserved;
};
_Static_assert(sizeof(struct hw_lsm_alert_evt) == 64, "hw_lsm_alert_evt ABI");

/* =========================================================================
 * eBPF Map Definitions
 * ========================================================================= */

struct {
    __uint(type, BPF_MAP_TYPE_SK_STORAGE);
    __uint(max_entries, 0);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct hw_bpf_sock_identity);
} hw_sk_identity_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct hw_lsm_task_key);
    __type(value, struct hw_lsm_task_state);
} hw_task_lineage_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __type(key, struct hw_lsm_bin_key);
    __type(value, struct hw_lsm_bin_policy);
} hw_bin_provenance_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct hw_lsm_port_key);
    __type(value, struct hw_lsm_port_owner);
} hw_port_owner_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __type(key, __u32);
    __type(value, __u32);
} hw_lsm_policy_epoch_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __type(key, __u32);
    __type(value, struct hw_lsm_self_cfg);
} hw_lsm_self_cfg_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __type(key, __u64);
    __type(value, __u32);
} hw_lsm_quarantine_cg_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __type(key, struct hw_lsm_bpf_obj_key);
    __type(value, __u32);
} hw_lsm_protected_bpf_objs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 32768);
    __type(key, struct hw_lsm_cv_key);
    __type(value, struct hw_lsm_cv_val);
} hw_lsm_crossview_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 2 * 1024 * 1024);
} hw_lsm_priority_rb SEC(".maps");

/* =========================================================================
 * Rolling SipHash-2-4 Lineage Mixing & Helper Routines
 * ========================================================================= */

static __always_inline __u64 hw_lsm_rotl64(__u64 x, __u32 b) {
    return (x << b) | (x >> (64U - b));
}

#define HW_LSM_SIPROUND(v0, v1, v2, v3)            \
    do {                                           \
        (v0) += (v1);                              \
        (v1) = hw_lsm_rotl64((v1), 13U);           \
        (v1) ^= (v0);                              \
        (v0) = hw_lsm_rotl64((v0), 32U);           \
        (v2) += (v3);                              \
        (v3) = hw_lsm_rotl64((v3), 16U);           \
        (v3) ^= (v2);                              \
        (v0) += (v3);                              \
        (v3) = hw_lsm_rotl64((v3), 21U);           \
        (v3) ^= (v0);                              \
        (v2) += (v1);                              \
        (v1) = hw_lsm_rotl64((v1), 17U);           \
        (v1) ^= (v2);                              \
        (v2) = hw_lsm_rotl64((v2), 32U);           \
    } while (0)

static __always_inline __u64 hw_lsm_mix_lineage(__u64 parent_hash, __u64 ino, __u32 dev, __u32 uid) {
    __u64 v0 = 0x48574c534d303031ULL ^ 0x736f6d6570736575ULL;
    __u64 v1 = 0x48574c534d303032ULL ^ 0x646f72616e646f6dULL;
    __u64 v2 = 0x48574c534d303031ULL ^ 0x6c7967656e657261ULL;
    __u64 v3 = 0x48574c534d303032ULL ^ 0x7465646279746573ULL;
    __u64 m0 = parent_hash;
    __u64 m1 = ino;
    __u64 m2 = ((__u64)dev << 32) | (__u64)uid;

    v3 ^= m0; HW_LSM_SIPROUND(v0, v1, v2, v3); HW_LSM_SIPROUND(v0, v1, v2, v3); v0 ^= m0;
    v3 ^= m1; HW_LSM_SIPROUND(v0, v1, v2, v3); HW_LSM_SIPROUND(v0, v1, v2, v3); v0 ^= m1;
    v3 ^= m2; HW_LSM_SIPROUND(v0, v1, v2, v3); HW_LSM_SIPROUND(v0, v1, v2, v3); v0 ^= m2;
    __u64 b = (24ULL << 56);
    v3 ^= b;  HW_LSM_SIPROUND(v0, v1, v2, v3); HW_LSM_SIPROUND(v0, v1, v2, v3); v0 ^= b;
    v2 ^= 0xffULL;
    HW_LSM_SIPROUND(v0, v1, v2, v3); HW_LSM_SIPROUND(v0, v1, v2, v3);
    HW_LSM_SIPROUND(v0, v1, v2, v3); HW_LSM_SIPROUND(v0, v1, v2, v3);
    return v0 ^ v1 ^ v2 ^ v3;
}

/* Compact 24B descriptor so __noinline BPF subprogram uses <= 5 registers (R1..R5) */
struct hw_lsm_alert_ctx {
    __u64 start_ns;
    __u64 cgroup_id;
    __u64 lineage_hash;
    __u64 sock_cookie;
    __u32 tgid;
    __u32 uid;
    __u32 taint_mask;
    __u32 reason;
    __u16 family;
    __u16 port;
    __u8  proto;
    __u8  hook_id;
    __u8  io_uring_bound;
    __u8  reserved;
};

static __noinline void hw_lsm_emit_alert(const struct hw_lsm_alert_ctx *a) {
    struct hw_lsm_alert_evt *ev = bpf_ringbuf_reserve(&hw_lsm_priority_rb, sizeof(*ev), 0);
    if (!ev)
        return;
    ev->ts_ns = bpf_ktime_get_ns();
    ev->start_boottime = a->start_ns;
    ev->cgroup_id = a->cgroup_id;
    ev->lineage_hash = a->lineage_hash;
    ev->sock_cookie = a->sock_cookie;
    ev->tgid = a->tgid;
    ev->uid = a->uid;
    ev->taint_mask = a->taint_mask;
    ev->reason = a->reason;
    ev->family = a->family;
    ev->port = a->port;
    ev->proto = a->proto;
    ev->hook_id = a->hook_id;
    ev->io_uring_bound = a->io_uring_bound;
    ev->reserved = 0;
    bpf_ringbuf_submit(ev, 0);
}

static __always_inline __u32 hw_lsm_get_policy_epoch(void) {
    __u32 zero = 0;
    __u32 *ep = bpf_map_lookup_elem(&hw_lsm_policy_epoch_map, &zero);
    return ep ? *ep : 1U;
}

static __always_inline struct hw_lsm_task_state *
hw_lsm_get_task_state(struct hw_k_task_struct *task, struct hw_lsm_task_key *key_out) {
    struct hw_k_task_struct *leader = BPF_CORE_READ(task, group_leader);
    __u64 start_ns = leader ? BPF_CORE_READ(leader, start_boottime)
                            : BPF_CORE_READ(task, start_boottime);
    __u32 tgid = (__u32)BPF_CORE_READ(task, tgid);
    key_out->start_boottime = start_ns;
    key_out->tgid = tgid;
    key_out->reserved = 0;
    return bpf_map_lookup_elem(&hw_task_lineage_map, key_out);
}

static __always_inline int hw_lsm_is_authenticated_hearthd(struct hw_k_task_struct *task) {
    __u32 zero = 0;
    struct hw_lsm_self_cfg *cfg = bpf_map_lookup_elem(&hw_lsm_self_cfg_map, &zero);
    if (!cfg || !cfg->daemon_start_ns)
        return 0;
    struct hw_k_task_struct *leader = BPF_CORE_READ(task, group_leader);
    __u64 start_ns = leader ? BPF_CORE_READ(leader, start_boottime) : 0;
    __u32 tgid = (__u32)BPF_CORE_READ(task, tgid);
    if (tgid != cfg->daemon_tgid || start_ns != cfg->daemon_start_ns)
        return 0;
    struct hw_k_inode *exe_ino = BPF_CORE_READ(task, mm, exe_file, f_inode);
    if (!exe_ino)
        return 0;
    __u64 ino = (__u64)BPF_CORE_READ(exe_ino, i_ino);
    __u32 dev = BPF_CORE_READ(exe_ino, i_sb, s_dev);
    return ino == cfg->daemon_ino && dev == cfg->daemon_dev;
}

static __always_inline int hw_lsm_is_loopback_v4(const __u8 ip[16]) {
    return ip[0] == 127U;
}

static __always_inline int hw_lsm_is_loopback_v6(const __u8 ip[16]) {
    return ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0 &&
           ip[4] == 0 && ip[5] == 0 && ip[6] == 0 && ip[7] == 0 &&
           ip[8] == 0 && ip[9] == 0 && ip[10] == 0 && ip[11] == 0 &&
           ip[12] == 0 && ip[13] == 0 && ip[14] == 0 && ip[15] == 1;
}

static __always_inline void hw_lsm_normalize_v4mapped(__u16 *family, __u8 ip[16]) {
    if (*family == HW_LSM_AF_INET6 &&
        ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0 &&
        ip[4] == 0 && ip[5] == 0 && ip[6] == 0 && ip[7] == 0 &&
        ip[8] == 0 && ip[9] == 0 && ip[10] == 0xff && ip[11] == 0xff) {
        __builtin_memcpy(ip, ip + 12, 4);
        __builtin_memset(ip + 4, 0, 12);
        *family = HW_LSM_AF_INET;
    }
}

/* =========================================================================
 * Hook 1: SEC("lsm/bprm_committed_creds") — Monotonic Lineage & Taint Exec
 * ========================================================================= */

SEC("lsm/bprm_committed_creds")
void BPF_PROG(hw_lsm_bprm_committed_creds, struct hw_k_linux_binprm *bprm) {
    (void)ctx;
    struct hw_k_task_struct *task = (struct hw_k_task_struct *)bpf_get_current_task_btf();
    if (!task)
        return;

    struct hw_lsm_task_key self_key = {};
    struct hw_lsm_task_state *existing = hw_lsm_get_task_state(task, &self_key);

    struct hw_k_task_struct *parent = BPF_CORE_READ(task, real_parent);
    struct hw_lsm_task_key parent_key = {};
    struct hw_lsm_task_state *pstate = parent ? hw_lsm_get_task_state(parent, &parent_key) : 0;

    struct hw_k_inode *ino_ptr = BPF_CORE_READ(bprm, file, f_inode);
    __u64 ino = ino_ptr ? (__u64)BPF_CORE_READ(ino_ptr, i_ino) : 0;
    __u32 dev = ino_ptr ? BPF_CORE_READ(ino_ptr, i_sb, s_dev) : 0;
    unsigned long magic = ino_ptr ? BPF_CORE_READ(ino_ptr, i_sb, s_magic) : 0;
    __u32 nlink = ino_ptr ? BPF_CORE_READ(ino_ptr, i_nlink) : 1;

    __u64 uid_gid = bpf_get_current_uid_gid();
    __u32 uid = (__u32)uid_gid;
    __u64 cg_id = bpf_get_current_cgroup_id();

    /* Monotonic inheritance: NEVER clear inherited taint or L4 freeze across exec */
    __u32 prev_taint = existing ? (existing->taint_bitmask | existing->ancestor_taint) : 0U;
    __u32 anc_taint = pstate ? (pstate->taint_bitmask | pstate->ancestor_taint) : 0U;
    __u32 combined_anc = (prev_taint | anc_taint) & HW_LSM_TAINT_ALL_15;
    __u8  frozen = (existing && existing->frozen_inherited) ||
                   (pstate && pstate->frozen_inherited) ||
                   (bpf_map_lookup_elem(&hw_lsm_quarantine_cg_map, &cg_id) != 0);

    __u64 prev_lineage = existing ? existing->lineage_hash :
                         (pstate ? pstate->lineage_hash : self_key.start_boottime);
    __u64 new_epoch = existing ? (existing->gen_epoch + 1ULL) : 1ULL;

    struct hw_lsm_bin_key bkey = { .ino = ino, .dev = dev, .reserved = 0 };
    struct hw_lsm_bin_policy *bpol = bpf_map_lookup_elem(&hw_bin_provenance_map, &bkey);

    __u32 self_taint = 0U;
    if (magic == HW_LSM_SHMEM_MAGIC)
        self_taint |= HW_LSM_TAINT_MEMFD;
    if (nlink == 0U)
        self_taint |= HW_LSM_TAINT_DELETED_EXE;
    if (!bpol)
        self_taint |= HW_LSM_TAINT_UNPACKAGED;

    struct hw_lsm_task_state next = {};
    next.lineage_hash = hw_lsm_mix_lineage(prev_lineage, ino, dev, uid);
    next.gen_epoch = new_epoch;
    next.cgroup_id = cg_id;
    next.ino = ino;
    next.dev = dev;
    next.uid = uid;
    next.euid = uid;
    next.taint_bitmask = self_taint & HW_LSM_TAINT_ALL_15;
    next.ancestor_taint = combined_anc;
    next.frozen_inherited = frozen ? 1U : 0U;
    if (bpol) {
        next.daemon_caps = bpol->daemon_caps;
        next.provenance_tier = bpol->provenance_tier;
        next.cap_class = bpol->cap_class;
        next.prov_family_id = bpol->prov_family_id;
        __builtin_memcpy(next.binary_sha256_prefix, bpol->sha256_prefix, 16);
    } else {
        next.provenance_tier = HW_LSM_PROV_TIER3_UNTRUSTED;
    }

    bpf_map_update_elem(&hw_task_lineage_map, &self_key, &next, BPF_ANY);
}

/* =========================================================================
 * Hook 2: SEC("lsm/task_fix_setuid") — Non-Exec Privilege Escalation Taint
 * ========================================================================= */

SEC("lsm/task_fix_setuid")
int BPF_PROG(hw_lsm_task_fix_setuid, struct hw_k_cred *new_cred,
             const struct hw_k_cred *old_cred, int flags, int ret) {
    (void)ctx;
    (void)flags;
    if (ret)
        return ret;

    struct hw_k_task_struct *task = (struct hw_k_task_struct *)bpf_get_current_task_btf();
    if (!task)
        return 0;

    __u32 old_uid = BPF_CORE_READ(old_cred, uid.val);
    __u32 old_euid = BPF_CORE_READ(old_cred, euid.val);
    __u32 new_uid = BPF_CORE_READ(new_cred, uid.val);
    __u32 new_euid = BPF_CORE_READ(new_cred, euid.val);

    struct hw_lsm_task_key tkey = {};
    struct hw_lsm_task_state *ts = hw_lsm_get_task_state(task, &tkey);
    if (!ts)
        return 0;

    /* Detect privilege escalation (lowering UID/EUID toward 0 outside verified exec) */
    if ((new_uid < old_uid || new_euid < old_euid) && new_euid == 0U && old_uid != 0U) {
        ts->taint_bitmask |= HW_LSM_TAINT_PRIV_ESC;
        ts->gen_epoch++;
        struct hw_lsm_alert_ctx actx = {
            .start_ns = tkey.start_boottime, .cgroup_id = ts->cgroup_id,
            .lineage_hash = ts->lineage_hash, .tgid = tkey.tgid, .uid = new_euid,
            .taint_mask = ts->taint_bitmask | ts->ancestor_taint,
            .reason = HW_LSM_REASON_TAINT_PRIV_ESC, .hook_id = 2,
        };
        hw_lsm_emit_alert(&actx);
    }
    ts->uid = new_uid;
    ts->euid = new_euid;
    return 0;
}

/* =========================================================================
 * Hook 3: SEC("lsm/ptrace_access_check") — Daemon Self-Defense + Taint/Epoch
 * ========================================================================= */

SEC("lsm/ptrace_access_check")
int BPF_PROG(hw_lsm_ptrace_access_check, struct hw_k_task_struct *target,
             unsigned int mode, int ret) {
    (void)ctx;
    if (ret || !(mode & HW_LSM_PTRACE_MODE_ATTACH) || !target)
        return ret;

    /* Never allow ptrace attach to authenticated hearthd (even by root) */
    if (hw_lsm_is_authenticated_hearthd(target)) {
        struct hw_lsm_task_key caller_key = {};
        struct hw_k_task_struct *cur = (struct hw_k_task_struct *)bpf_get_current_task_btf();
        if (cur)
            hw_lsm_get_task_state(cur, &caller_key);
        struct hw_lsm_alert_ctx actx = {
            .start_ns = caller_key.start_boottime, .cgroup_id = bpf_get_current_cgroup_id(),
            .tgid = caller_key.tgid, .uid = (__u32)bpf_get_current_uid_gid(),
            .taint_mask = HW_LSM_TAINT_PTRACE, .reason = HW_LSM_REASON_TAINT_PTRACE,
            .hook_id = 3,
        };
        hw_lsm_emit_alert(&actx);
        return -EPERM;
    }

    /* Foreign ptrace attach taints target & bumps gen_epoch for instant sendmsg re-eval */
    struct hw_lsm_task_key tgt_key = {};
    struct hw_lsm_task_state *tgt_st = hw_lsm_get_task_state(target, &tgt_key);
    if (tgt_st) {
        tgt_st->taint_bitmask |= HW_LSM_TAINT_PTRACE;
        tgt_st->gen_epoch++;
        struct hw_lsm_alert_ctx actx = {
            .start_ns = tgt_key.start_boottime, .cgroup_id = tgt_st->cgroup_id,
            .lineage_hash = tgt_st->lineage_hash, .tgid = tgt_key.tgid, .uid = tgt_st->uid,
            .taint_mask = tgt_st->taint_bitmask | tgt_st->ancestor_taint,
            .reason = HW_LSM_REASON_TAINT_PTRACE, .hook_id = 3,
        };
        hw_lsm_emit_alert(&actx);
    }
    return 0;
}

/* =========================================================================
 * Hook 4: SEC("lsm/file_receive") — AF_UNIX SCM_RIGHTS Socket FD Handoff
 * ========================================================================= */

SEC("lsm/file_receive")
int BPF_PROG(hw_lsm_file_receive, struct hw_k_file *file, int ret) {
    (void)ctx;
    if (ret || !file)
        return ret;

    unsigned short imode = BPF_CORE_READ(file, f_inode, i_mode);
    if ((imode & HW_LSM_S_IFMT) != HW_LSM_S_IFSOCK)
        return 0;

    struct hw_k_socket *sock = (struct hw_k_socket *)BPF_CORE_READ(file, private_data);
    struct hw_k_sock *sk = sock ? BPF_CORE_READ(sock, sk) : 0;
    if (!sk)
        return 0;

    struct hw_bpf_sock_identity *sk_id = bpf_sk_storage_get(&hw_sk_identity_map, sk, 0, 0);
    if (!sk_id || sk_id->magic != HW_LSM_SK_MAGIC)
        return 0;

    struct hw_k_task_struct *cur = (struct hw_k_task_struct *)bpf_get_current_task_btf();
    if (!cur)
        return 0;

    struct hw_lsm_task_key rkey = {};
    struct hw_lsm_task_state *recv = hw_lsm_get_task_state(cur, &rkey);
    __u32 recv_uid = (__u32)bpf_get_current_uid_gid();

    /* Smart non-intrusive exemption 1: PID 1 systemd socket activation */
    if (sk_id->owner_pid == 1U && sk_id->cap_class == HW_LSM_CAP_SYSTEMD &&
        recv && !((recv->taint_bitmask | recv->ancestor_taint) & HW_LSM_TAINT_HARD_DENY_MASK)) {
        sk_id->owner_pid = rkey.tgid;
        sk_id->owner_start_ns = rkey.start_boottime;
        sk_id->uid = recv_uid;
        sk_id->cgroup_id = bpf_get_current_cgroup_id();
        sk_id->last_checked_epoch = recv->gen_epoch;
        sk_id->sock_gen_epoch++;
        return 0;
    }

    /* Smart non-intrusive exemption 2: Same verified provenance family (e.g. Firefox sandbox) */
    if (recv && sk_id->prov_family_id != 0U &&
        recv->prov_family_id == sk_id->prov_family_id &&
        recv_uid == sk_id->uid &&
        !((recv->taint_bitmask | recv->ancestor_taint) & HW_LSM_TAINT_HARD_DENY_MASK)) {
        sk_id->owner_pid = rkey.tgid;
        sk_id->owner_start_ns = rkey.start_boottime;
        sk_id->cgroup_id = bpf_get_current_cgroup_id();
        sk_id->last_checked_epoch = recv->gen_epoch;
        sk_id->sock_gen_epoch++;
        return 0;
    }

    /* Untrusted SCM_RIGHTS socket handoff: taint & revoke immediately */
    sk_id->taint_bitmask |= HW_LSM_TAINT_SCM_RIGHTS_UNTRUSTED;
    sk_id->sock_gen_epoch++;
    sk_id->flags |= (HW_LSM_SK_FLAG_REVOKED | HW_LSM_SK_FLAG_NEEDS_REEVAL);
    sk_id->last_reason = HW_LSM_REASON_SCM_RIGHTS_UNTRUSTED;
    if (recv) {
        recv->taint_bitmask |= HW_LSM_TAINT_SCM_RIGHTS_UNTRUSTED;
        recv->gen_epoch++;
    }
    struct hw_lsm_alert_ctx actx = {
        .start_ns = rkey.start_boottime, .cgroup_id = bpf_get_current_cgroup_id(),
        .lineage_hash = recv ? recv->lineage_hash : 0ULL, .sock_cookie = sk_id->sock_cookie,
        .tgid = rkey.tgid, .uid = recv_uid, .taint_mask = sk_id->taint_bitmask,
        .reason = HW_LSM_REASON_SCM_RIGHTS_UNTRUSTED, .family = sk_id->family,
        .port = sk_id->dst_port, .proto = (__u8)sk_id->protocol, .hook_id = 4,
        .io_uring_bound = sk_id->io_uring_bound,
    };
    hw_lsm_emit_alert(&actx);
    return -EPERM;
}

/* =========================================================================
 * Hook 5: SEC("lsm/socket_create") — Non-IP, Encap & io_uring Parity Gate
 * ========================================================================= */

SEC("lsm/socket_create")
int BPF_PROG(hw_lsm_socket_create, int family, int type, int protocol, int kern, int ret) {
    (void)ctx;
    if (ret || kern)
        return ret;

    struct hw_k_task_struct *cur = (struct hw_k_task_struct *)bpf_get_current_task_btf();
    if (!cur)
        return 0;

    struct hw_lsm_task_key tkey = {};
    struct hw_lsm_task_state *ts = hw_lsm_get_task_state(cur, &tkey);
    __u32 uid = (__u32)bpf_get_current_uid_gid();
    __u64 cg_id = bpf_get_current_cgroup_id();
    __u8  is_uring = (BPF_CORE_READ(cur, flags) & HW_LSM_PF_IO_WORKER) ? 1U : 0U;

    /* Authenticated hearthd retains control plane access */
    if (hw_lsm_is_authenticated_hearthd(cur))
        return 0;

    __u32 dcaps = ts ? ts->daemon_caps : HW_LSM_DCAP_NONE;
    __u32 eff_taint = ts ? (ts->taint_bitmask | ts->ancestor_taint) : HW_LSM_TAINT_UNPACKAGED;
    int trusted_clean = ts && (ts->provenance_tier <= HW_LSM_PROV_TIER1_LOCAL) &&
                        !(eff_taint & HW_LSM_TAINT_HARD_DENY_MASK);

    __u32 deny_reason = HW_LSM_REASON_OK;

    if (family == (int)HW_LSM_AF_PACKET) {
        if (!trusted_clean || !(dcaps & HW_LSM_DCAP_DHCP_PACKET))
            deny_reason = HW_LSM_REASON_NONIP_AF_PACKET_DENIED;
    } else if (family == (int)HW_LSM_AF_XDP) {
        if (!trusted_clean || !(dcaps & HW_LSM_DCAP_XDP_ADMIN))
            deny_reason = HW_LSM_REASON_NONIP_AF_XDP_DENIED;
    } else if (family == (int)HW_LSM_AF_VSOCK) {
        if (!trusted_clean || !(dcaps & HW_LSM_DCAP_VSOCK_HYPERVISOR))
            deny_reason = HW_LSM_REASON_NONIP_AF_VSOCK_DENIED;
    } else if (family == (int)HW_LSM_AF_BLUETOOTH) {
        if (!trusted_clean || !(dcaps & HW_LSM_DCAP_BLUETOOTH))
            deny_reason = HW_LSM_REASON_NONIP_AF_BLUETOOTH_DENIED;
    } else if (family == (int)HW_LSM_AF_NETLINK) {
        if (protocol == (int)HW_LSM_NETLINK_NETFILTER || protocol == (int)HW_LSM_NETLINK_XFRM) {
            if (!trusted_clean || !(dcaps & HW_LSM_DCAP_NETFILTER_ADMIN))
                deny_reason = HW_LSM_REASON_NETLINK_NETFILTER_DENIED;
        }
    } else if (type == (int)HW_LSM_SOCK_RAW) {
        int icmp_ping = (protocol == (int)HW_LSM_IPPROTO_ICMP ||
                         protocol == (int)HW_LSM_IPPROTO_ICMPV6) &&
                        trusted_clean && (dcaps & HW_LSM_DCAP_RAW_PING);
        if (!icmp_ping)
            deny_reason = HW_LSM_REASON_NONIP_SOCK_RAW_DENIED;
    }

    /* Covert IP encapsulation gate (IPIP / GRE / SIT / ESP) */
    if (deny_reason == HW_LSM_REASON_OK &&
        (family == (int)HW_LSM_AF_INET || family == (int)HW_LSM_AF_INET6) &&
        (protocol == (int)HW_LSM_IPPROTO_IPIP || protocol == (int)HW_LSM_IPPROTO_IPV6 ||
         protocol == (int)HW_LSM_IPPROTO_GRE || protocol == (int)HW_LSM_IPPROTO_ESP)) {
        if (!trusted_clean || !(dcaps & HW_LSM_DCAP_TUNNEL_ENCAP))
            deny_reason = HW_LSM_REASON_ENCAP_DENIED;
    }

    if (deny_reason != HW_LSM_REASON_OK) {
        if (ts) {
            ts->taint_bitmask |= HW_LSM_TAINT_RAW_SOCK;
            if (is_uring)
                ts->taint_bitmask |= HW_LSM_TAINT_IO_URING_NET;
            ts->gen_epoch++;
        }
        struct hw_lsm_alert_ctx actx = {
            .start_ns = tkey.start_boottime, .cgroup_id = cg_id,
            .lineage_hash = ts ? ts->lineage_hash : 0ULL, .tgid = tkey.tgid, .uid = uid,
            .taint_mask = eff_taint | HW_LSM_TAINT_RAW_SOCK, .reason = deny_reason,
            .family = (__u16)family, .proto = (__u8)protocol, .hook_id = 5,
            .io_uring_bound = is_uring,
        };
        hw_lsm_emit_alert(&actx);
        return -EPERM;
    }
    return 0;
}

/* =========================================================================
 * Hook 6: SEC("lsm/socket_bind") — Dual-Stack SO_REUSEPORT Hijack Gate
 * ========================================================================= */

SEC("lsm/socket_bind")
int BPF_PROG(hw_lsm_socket_bind, struct hw_k_socket *sock, void *address, int addrlen, int ret) {
    (void)ctx;
    if (ret || !sock || !address || addrlen < 4)
        return ret;

    struct hw_k_sock *sk = BPF_CORE_READ(sock, sk);
    if (!sk)
        return 0;

    struct { __u16 family; __be16 port; } hdr = {};
    if (bpf_probe_read_kernel(&hdr, sizeof(hdr), address))
        return 0;
    if (hdr.family != HW_LSM_AF_INET && hdr.family != HW_LSM_AF_INET6)
        return 0;

    __u16 local_port = bpf_ntohs(hdr.port);
    if (local_port == 0U)
        return 0;

    struct hw_k_task_struct *cur = (struct hw_k_task_struct *)bpf_get_current_task_btf();
    if (!cur)
        return 0;

    struct hw_lsm_task_key tkey = {};
    struct hw_lsm_task_state *ts = hw_lsm_get_task_state(cur, &tkey);
    __u32 uid = (__u32)bpf_get_current_uid_gid();
    __u16 proto = BPF_CORE_READ(sk, sk_protocol);
    __u8  reuseport = BPF_CORE_READ(sk, __sk_common.skc_reuseport);
    __u8  is_uring = (BPF_CORE_READ(cur, flags) & HW_LSM_PF_IO_WORKER) ? 1U : 0U;

    /* Canonical dual-stack key: IPv4 and IPv6 share (proto, port) namespace */
    struct hw_lsm_port_key pkey = { .protocol = proto, .port = local_port, .reserved = 0 };
    struct hw_lsm_port_owner *owner = bpf_map_lookup_elem(&hw_port_owner_map, &pkey);

    if (owner && (owner->owner_pid != tkey.tgid || owner->owner_start_ns != tkey.start_boottime)) {
        __u32 eff_taint = ts ? (ts->taint_bitmask | ts->ancestor_taint) : HW_LSM_TAINT_UNPACKAGED;
        int same_verified_family = ts && owner->prov_family_id != 0U &&
                                   ts->prov_family_id == owner->prov_family_id &&
                                   owner->uid == uid &&
                                   !(eff_taint & HW_LSM_TAINT_HARD_DENY_MASK);
        if (!reuseport || !owner->reuseport_enabled || !same_verified_family) {
            struct hw_lsm_alert_ctx actx = {
                .start_ns = tkey.start_boottime, .cgroup_id = bpf_get_current_cgroup_id(),
                .lineage_hash = ts ? ts->lineage_hash : 0ULL,
                .sock_cookie = BPF_CORE_READ(sk, __sk_common.skc_cookie),
                .tgid = tkey.tgid, .uid = uid, .taint_mask = eff_taint,
                .reason = HW_LSM_REASON_REUSEPORT_HIJACK, .family = hdr.family,
                .port = local_port, .proto = (__u8)proto, .hook_id = 6,
                .io_uring_bound = is_uring,
            };
            hw_lsm_emit_alert(&actx);
            return -EPERM;
        }
    } else if (!owner) {
        struct hw_lsm_port_owner next_owner = {
            .owner_start_ns = tkey.start_boottime,
            .lineage_hash = ts ? ts->lineage_hash : 0ULL,
            .owner_pid = tkey.tgid,
            .uid = uid,
            .prov_family_id = ts ? ts->prov_family_id : 0U,
            .reuseport_enabled = reuseport ? 1U : 0U,
            .reserved = 0,
            .reserved2 = 0,
        };
        bpf_map_update_elem(&hw_port_owner_map, &pkey, &next_owner, BPF_ANY);
    }
    return 0;
}

/* =========================================================================
 * Socket Identity Binding & O(1) Continuous Generation-Epoch Guard
 * ========================================================================= */

static __always_inline void hw_lsm_init_sock_identity(struct hw_bpf_sock_identity *sk_id,
                                                      struct hw_k_socket *sock,
                                                      struct hw_k_sock *sk,
                                                      const struct hw_lsm_task_key *tkey,
                                                      const struct hw_lsm_task_state *ts,
                                                      __u32 uid, __u64 cg_id,
                                                      __u32 pol_epoch, __u16 dst_port,
                                                      __u8 is_uring, __u8 external) {
    sk_id->sock_cookie = BPF_CORE_READ(sk, __sk_common.skc_cookie);
    if (!sk_id->sock_cookie)
        sk_id->sock_cookie = ((__u64)tkey->tgid << 32) ^ tkey->start_boottime;
    sk_id->owner_start_ns = tkey->start_boottime;
    sk_id->cgroup_id = cg_id;
    sk_id->owner_pid = tkey->tgid;
    sk_id->uid = uid;
    sk_id->ino = ts ? ts->ino : 0ULL;
    sk_id->dev = ts ? ts->dev : 0U;
    sk_id->taint_bitmask = ts ? ((ts->taint_bitmask | ts->ancestor_taint) & HW_LSM_TAINT_ALL_15)
                              : HW_LSM_TAINT_UNPACKAGED;
    if (ts)
        __builtin_memcpy(sk_id->binary_sha256_prefix, ts->binary_sha256_prefix, 16);
    sk_id->parent_lineage_hash = ts ? ts->lineage_hash : 0ULL;
    sk_id->interpreter_script_hash = ts ? ts->interpreter_script_hash : 0ULL;
    sk_id->last_checked_epoch = ts ? ts->gen_epoch : 0ULL;
    sk_id->sock_gen_epoch = 1U;
    sk_id->bound_policy_epoch = pol_epoch;
    sk_id->creator_lineage_hash = sk_id->parent_lineage_hash;
    sk_id->magic = HW_LSM_SK_MAGIC;
    sk_id->family = BPF_CORE_READ(sk, __sk_common.skc_family);
    sk_id->sock_type = (__u16)BPF_CORE_READ(sock, type);
    sk_id->protocol = BPF_CORE_READ(sk, sk_protocol);
    sk_id->dst_port = dst_port;
    sk_id->local_port = BPF_CORE_READ(sk, __sk_common.skc_num);
    sk_id->provenance_tier = ts ? ts->provenance_tier : HW_LSM_PROV_TIER3_UNTRUSTED;
    sk_id->cap_class = ts ? ts->cap_class : 0U;
    sk_id->resp_level = 0U;
    sk_id->flags = HW_LSM_SK_FLAG_VALID | HW_LSM_SK_FLAG_CONNECTED |
                   (external ? HW_LSM_SK_FLAG_DST_EXTERNAL : 0U);
    sk_id->prov_family_id = ts ? ts->prov_family_id : 0U;
    sk_id->io_uring_bound = is_uring;
    sk_id->last_reason = HW_LSM_REASON_OK;
}

static __always_inline void hw_lsm_record_crossview(struct hw_k_sock *sk,
                                                    __u16 family, const __u8 dst_ip[16],
                                                    __u16 dport, __u64 cookie, __u32 uid,
                                                    __u32 pol_epoch) {
    struct hw_lsm_cv_key cvk = {};
    cvk.family = (__u8)family;
    cvk.proto = (__u8)BPF_CORE_READ(sk, sk_protocol);
    cvk.sport = BPF_CORE_READ(sk, __sk_common.skc_num);
    cvk.dport = dport;
    if (family == HW_LSM_AF_INET) {
        __be32 saddr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
        __builtin_memcpy(cvk.src_ip, &saddr, 4);
        __builtin_memcpy(cvk.dst_ip, dst_ip, 4);
    } else {
        BPF_CORE_READ_INTO(&cvk.src_ip, sk, __sk_common.skc_v6_rcv_saddr);
        __builtin_memcpy(cvk.dst_ip, dst_ip, 16);
    }

    struct hw_lsm_cv_val *cv = bpf_map_lookup_elem(&hw_lsm_crossview_map, &cvk);
    __u64 now_ns = bpf_ktime_get_ns();
    if (cv) {
        __sync_fetch_and_add(&cv->ops, 1);
        cv->last_seen_ns = now_ns;
        cv->epoch = pol_epoch;
    } else {
        struct hw_lsm_cv_val init = {
            .sock_cookie = cookie,
            .ops = 1,
            .last_seen_ns = now_ns,
            .uid = uid,
            .epoch = pol_epoch,
        };
        bpf_map_update_elem(&hw_lsm_crossview_map, &cvk, &init, BPF_ANY);
    }
}

/* Hook 7: SEC("lsm/socket_connect") — Initial 128B Identity Stamp & Policy Check */
SEC("lsm/socket_connect")
int BPF_PROG(hw_lsm_socket_connect, struct hw_k_socket *sock, void *address, int addrlen, int ret) {
    (void)ctx;
    if (ret || !sock || !address || addrlen < 4)
        return ret;

    struct hw_k_sock *sk = BPF_CORE_READ(sock, sk);
    if (!sk)
        return 0;

    struct { __u16 family; __be16 port; } hdr = {};
    if (bpf_probe_read_kernel(&hdr, sizeof(hdr), address))
        return 0;
    if (hdr.family != HW_LSM_AF_INET && hdr.family != HW_LSM_AF_INET6)
        return 0;

    __u8 dst_ip[16] = {};
    if (hdr.family == HW_LSM_AF_INET) {
        if (addrlen < 16 || bpf_probe_read_kernel(dst_ip, 4, (const __u8 *)address + 4))
            return 0;
    } else {
        if (addrlen < 24 || bpf_probe_read_kernel(dst_ip, 16, (const __u8 *)address + 8))
            return 0;
    }
    __u16 norm_family = hdr.family;
    hw_lsm_normalize_v4mapped(&norm_family, dst_ip);
    __u16 dport = bpf_ntohs(hdr.port);
    int is_loopback = (norm_family == HW_LSM_AF_INET) ?
                      hw_lsm_is_loopback_v4(dst_ip) : hw_lsm_is_loopback_v6(dst_ip);

    struct hw_k_task_struct *cur = (struct hw_k_task_struct *)bpf_get_current_task_btf();
    if (!cur)
        return 0;

    struct hw_lsm_task_key tkey = {};
    struct hw_lsm_task_state *ts = hw_lsm_get_task_state(cur, &tkey);
    __u32 uid = (__u32)bpf_get_current_uid_gid();
    __u64 cg_id = bpf_get_current_cgroup_id();
    __u32 pol_epoch = hw_lsm_get_policy_epoch();
    __u8  is_uring = (BPF_CORE_READ(cur, flags) & HW_LSM_PF_IO_WORKER) ? 1U : 0U;

    struct hw_bpf_sock_identity *sk_id = bpf_sk_storage_get(&hw_sk_identity_map, sk, 0,
                                                            BPF_LOCAL_STORAGE_GET_F_CREATE);
    if (sk_id) {
        hw_lsm_init_sock_identity(sk_id, sock, sk, &tkey, ts, uid, cg_id,
                                  pol_epoch, dport, is_uring, is_loopback ? 0U : 1U);
    }

    if (hw_lsm_is_authenticated_hearthd(cur))
        return 0;

    /* Export LSM Cross-View observation for external flows */
    if (!is_loopback) {
        hw_lsm_record_crossview(sk, norm_family, dst_ip, dport,
                                sk_id ? sk_id->sock_cookie : 0ULL, uid, pol_epoch);
    }

    __u32 eff_taint = ts ? (ts->taint_bitmask | ts->ancestor_taint) : 0U;
    int quarantined = (ts && ts->frozen_inherited) ||
                      (bpf_map_lookup_elem(&hw_lsm_quarantine_cg_map, &cg_id) != 0);

    if (!is_loopback && (quarantined || (eff_taint & HW_LSM_TAINT_HARD_DENY_MASK) ||
                         (ts && ts->cap_class == HW_LSM_CAP_OFFLINE_APP))) {
        __u32 reason = quarantined ? HW_LSM_REASON_SOCKET_REVOKED :
                       (ts && ts->cap_class == HW_LSM_CAP_OFFLINE_APP) ?
                           HW_LSM_REASON_OFFLINE_CAP_VIOLATION : HW_LSM_REASON_LINEAGE_TAINTED;
        if (sk_id) {
            sk_id->flags |= HW_LSM_SK_FLAG_REVOKED;
            sk_id->last_reason = reason;
        }
        struct hw_lsm_alert_ctx actx = {
            .start_ns = tkey.start_boottime, .cgroup_id = cg_id,
            .lineage_hash = ts ? ts->lineage_hash : 0ULL,
            .sock_cookie = sk_id ? sk_id->sock_cookie : 0ULL,
            .tgid = tkey.tgid, .uid = uid, .taint_mask = eff_taint, .reason = reason,
            .family = norm_family, .port = dport, .proto = (__u8)BPF_CORE_READ(sk, sk_protocol),
            .hook_id = 7, .io_uring_bound = is_uring,
        };
        hw_lsm_emit_alert(&actx);
        return -EPERM;
    }
    return 0;
}

/* Hook 8: SEC("lsm/socket_sendmsg") — O(1) Continuous Generation-Epoch Guard */
SEC("lsm/socket_sendmsg")
int BPF_PROG(hw_lsm_socket_sendmsg, struct hw_k_socket *sock,
             struct hw_k_msghdr *msg, int size, int ret) {
    (void)ctx;
    (void)size;
    if (ret || !sock)
        return ret;

    struct hw_k_sock *sk = BPF_CORE_READ(sock, sk);
    if (!sk)
        return 0;

    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family != HW_LSM_AF_INET && family != HW_LSM_AF_INET6)
        return 0;

    struct hw_k_task_struct *cur = (struct hw_k_task_struct *)bpf_get_current_task_btf();
    if (!cur)
        return 0;
    if (hw_lsm_is_authenticated_hearthd(cur))
        return 0;

    struct hw_lsm_task_key tkey = {};
    struct hw_lsm_task_state *ts = hw_lsm_get_task_state(cur, &tkey);
    __u32 pol_epoch = hw_lsm_get_policy_epoch();

    struct hw_bpf_sock_identity *sk_id = bpf_sk_storage_get(&hw_sk_identity_map, sk, 0, 0);

    /*
     * O(1) Continuous Generation-Epoch Fast Path:
     * Verify sock magic, unrevoked state, PID-reuse-immune owner_start_ns,
     * task gen_epoch, global policy epoch, and absence of hard-deny taint.
     */
    if (sk_id && ts &&
        sk_id->magic == HW_LSM_SK_MAGIC &&
        !(sk_id->flags & (HW_LSM_SK_FLAG_REVOKED | HW_LSM_SK_FLAG_NEEDS_REEVAL)) &&
        sk_id->owner_pid == tkey.tgid &&
        sk_id->owner_start_ns == tkey.start_boottime &&
        sk_id->last_checked_epoch == ts->gen_epoch &&
        sk_id->bound_policy_epoch == pol_epoch &&
        !ts->frozen_inherited &&
        !((ts->taint_bitmask | ts->ancestor_taint) & HW_LSM_TAINT_HARD_DENY_MASK)) {
        return 0;
    }

    /* Slow path: full re-evaluation (post-connect ptrace/priv-esc/SCM_RIGHTS/freeze/epoch) */
    __u32 uid = (__u32)bpf_get_current_uid_gid();
    __u64 cg_id = bpf_get_current_cgroup_id();
    __u8  is_uring = (BPF_CORE_READ(cur, flags) & HW_LSM_PF_IO_WORKER) ? 1U : 0U;
    __u32 eff_taint = ts ? (ts->taint_bitmask | ts->ancestor_taint) : 0U;

    if (sk_id) {
        if (sk_id->flags & HW_LSM_SK_FLAG_REVOKED) {
            struct hw_lsm_alert_ctx actx = {
                .start_ns = tkey.start_boottime, .cgroup_id = cg_id,
                .lineage_hash = ts ? ts->lineage_hash : 0ULL, .sock_cookie = sk_id->sock_cookie,
                .tgid = tkey.tgid, .uid = uid, .taint_mask = eff_taint | sk_id->taint_bitmask,
                .reason = HW_LSM_REASON_SOCKET_REVOKED, .family = family,
                .port = sk_id->dst_port, .proto = (__u8)sk_id->protocol, .hook_id = 8,
                .io_uring_bound = is_uring,
            };
            hw_lsm_emit_alert(&actx);
            return -EPERM;
        }
        if (sk_id->owner_pid == tkey.tgid && sk_id->owner_start_ns != tkey.start_boottime) {
            sk_id->flags |= HW_LSM_SK_FLAG_REVOKED;
            sk_id->last_reason = HW_LSM_REASON_PID_REUSE_MISMATCH;
            struct hw_lsm_alert_ctx actx = {
                .start_ns = tkey.start_boottime, .cgroup_id = cg_id,
                .lineage_hash = ts ? ts->lineage_hash : 0ULL, .sock_cookie = sk_id->sock_cookie,
                .tgid = tkey.tgid, .uid = uid, .taint_mask = eff_taint,
                .reason = HW_LSM_REASON_PID_REUSE_MISMATCH, .family = family,
                .port = sk_id->dst_port, .proto = (__u8)sk_id->protocol, .hook_id = 8,
                .io_uring_bound = is_uring,
            };
            hw_lsm_emit_alert(&actx);
            return -EPERM;
        }
    }

    /* Check quarantine / frozen lineage / mid-session taint on external flows */
    int external = sk_id ? ((sk_id->flags & HW_LSM_SK_FLAG_DST_EXTERNAL) != 0) : 1;
    if (msg) {
        void *mname = BPF_CORE_READ(msg, msg_name);
        int mlen = BPF_CORE_READ(msg, msg_namelen);
        if (mname && mlen >= 16) {
            struct { __u16 fam; __be16 port; } mh = {};
            if (!bpf_probe_read_kernel(&mh, sizeof(mh), mname)) {
                __u8 dip[16] = {};
                if (mh.fam == HW_LSM_AF_INET && !bpf_probe_read_kernel(dip, 4, (const __u8 *)mname + 4))
                    external = !hw_lsm_is_loopback_v4(dip);
                else if (mh.fam == HW_LSM_AF_INET6 && mlen >= 24 &&
                         !bpf_probe_read_kernel(dip, 16, (const __u8 *)mname + 8))
                    external = !hw_lsm_is_loopback_v6(dip);
            }
        }
    }

    int quarantined = (ts && ts->frozen_inherited) ||
                      (bpf_map_lookup_elem(&hw_lsm_quarantine_cg_map, &cg_id) != 0);
    if (external && (quarantined || (eff_taint & HW_LSM_TAINT_HARD_DENY_MASK))) {
        __u32 reason = quarantined ? HW_LSM_REASON_SOCKET_REVOKED : HW_LSM_REASON_EPOCH_STALE_REVOKED;
        if (sk_id) {
            sk_id->flags |= HW_LSM_SK_FLAG_REVOKED;
            sk_id->taint_bitmask |= eff_taint;
            sk_id->last_reason = reason;
        }
        struct hw_lsm_alert_ctx actx = {
            .start_ns = tkey.start_boottime, .cgroup_id = cg_id,
            .lineage_hash = ts ? ts->lineage_hash : 0ULL,
            .sock_cookie = sk_id ? sk_id->sock_cookie : 0ULL,
            .tgid = tkey.tgid, .uid = uid, .taint_mask = eff_taint, .reason = reason,
            .family = family, .port = sk_id ? sk_id->dst_port : 0U,
            .proto = (__u8)BPF_CORE_READ(sk, sk_protocol), .hook_id = 8,
            .io_uring_bound = is_uring,
        };
        hw_lsm_emit_alert(&actx);
        return -EPERM;
    }

    /* Re-validated cleanly: advance cached epochs */
    if (sk_id && ts) {
        sk_id->last_checked_epoch = ts->gen_epoch;
        sk_id->bound_policy_epoch = pol_epoch;
        sk_id->flags &= ~HW_LSM_SK_FLAG_NEEDS_REEVAL;
        if (is_uring)
            sk_id->io_uring_bound = 1U;
    }
    return 0;
}

/* =========================================================================
 * Hook 9: SEC("lsm/uring_sqpoll") — io_uring Async Worker Parity
 * ========================================================================= */

SEC("lsm/uring_sqpoll")
int BPF_PROG(hw_lsm_uring_sqpoll, int ret) {
    (void)ctx;
    if (ret)
        return ret;
    struct hw_k_task_struct *cur = (struct hw_k_task_struct *)bpf_get_current_task_btf();
    if (!cur)
        return 0;
    struct hw_lsm_task_key tkey = {};
    struct hw_lsm_task_state *ts = hw_lsm_get_task_state(cur, &tkey);
    if (ts && (ts->frozen_inherited ||
               ((ts->taint_bitmask | ts->ancestor_taint) & HW_LSM_TAINT_HARD_DENY_MASK))) {
        ts->taint_bitmask |= HW_LSM_TAINT_IO_URING_NET;
        ts->gen_epoch++;
        struct hw_lsm_alert_ctx actx = {
            .start_ns = tkey.start_boottime, .cgroup_id = ts->cgroup_id,
            .lineage_hash = ts->lineage_hash, .tgid = tkey.tgid, .uid = ts->uid,
            .taint_mask = ts->taint_bitmask | ts->ancestor_taint,
            .reason = HW_LSM_REASON_LINEAGE_TAINTED, .hook_id = 9, .io_uring_bound = 1,
        };
        hw_lsm_emit_alert(&actx);
        return -EPERM;
    }
    return 0;
}

/* =========================================================================
 * Hook 10: SEC("lsm/bpf") — Non-Root-Exempt Default-Deny BPF_PROG_LOAD Guard
 * ========================================================================= */

static __always_inline int hw_lsm_guard_bpf_req(int cmd, union bpf_attr *attr, int ret) {
    __u32 zero = 0;
    struct hw_lsm_self_cfg *cfg = bpf_map_lookup_elem(&hw_lsm_self_cfg_map, &zero);
    if (!cfg || cfg->mode == 0U)
        return ret; /* Safemode / unarmed */
    if (cfg->mode == 2U && bpf_ktime_get_boot_ns() < cfg->maint_until_ns)
        return ret; /* Signed administrator maintenance window */

    struct hw_k_task_struct *cur = (struct hw_k_task_struct *)bpf_get_current_task_btf();
    if (!cur)
        return ret;

    /* ONLY authenticated hearthd (pid, start_boottime, dev, ino) is exempt — NOT arbitrary root! */
    if (hw_lsm_is_authenticated_hearthd(cur))
        return ret;

    struct hw_lsm_task_key tkey = {};
    struct hw_lsm_task_state *ts = hw_lsm_get_task_state(cur, &tkey);
    __u32 uid = (__u32)bpf_get_current_uid_gid();

    /* Default-deny BPF_PROG_LOAD across ALL UIDs including uid == 0 */
    if (cmd == BPF_PROG_LOAD) {
        if (ts) {
            ts->taint_bitmask |= HW_LSM_TAINT_BPF_TAMPER;
            ts->gen_epoch++;
        }
        struct hw_lsm_alert_ctx actx = {
            .start_ns = tkey.start_boottime, .cgroup_id = bpf_get_current_cgroup_id(),
            .lineage_hash = ts ? ts->lineage_hash : 0ULL, .tgid = tkey.tgid, .uid = uid,
            .taint_mask = (ts ? (ts->taint_bitmask | ts->ancestor_taint) : 0U) | HW_LSM_TAINT_BPF_TAMPER,
            .reason = HW_LSM_REASON_BPF_PROG_LOAD_DENIED, .hook_id = 10,
        };
        hw_lsm_emit_alert(&actx);
        return -EPERM;
    }

    if (ret || !attr)
        return ret;

    /* Protect enrolled HearthAV/HearthWall BPF links, programs, and maps against tamper */
    if (cmd == BPF_LINK_GET_FD_BY_ID || cmd == BPF_PROG_GET_FD_BY_ID ||
        cmd == BPF_MAP_GET_FD_BY_ID || cmd == BPF_LINK_DETACH) {
        struct hw_lsm_bpf_obj_key okey = {};
        if (cmd == BPF_MAP_GET_FD_BY_ID) {
            okey.kind = 1U;
            okey.id = BPF_CORE_READ(attr, map_id);
        } else if (cmd == BPF_PROG_GET_FD_BY_ID) {
            okey.kind = 3U;
            okey.id = BPF_CORE_READ(attr, prog_id);
        } else {
            okey.kind = 2U;
            okey.id = BPF_CORE_READ(attr, link_id);
        }
        if (bpf_map_lookup_elem(&hw_lsm_protected_bpf_objs, &okey)) {
            if (ts) {
                ts->taint_bitmask |= HW_LSM_TAINT_BPF_TAMPER;
                ts->gen_epoch++;
            }
            struct hw_lsm_alert_ctx actx = {
                .start_ns = tkey.start_boottime, .cgroup_id = bpf_get_current_cgroup_id(),
                .lineage_hash = ts ? ts->lineage_hash : 0ULL, .tgid = tkey.tgid, .uid = uid,
                .taint_mask = HW_LSM_TAINT_BPF_TAMPER,
                .reason = HW_LSM_REASON_BPF_PROG_LOAD_DENIED, .hook_id = 10,
            };
            hw_lsm_emit_alert(&actx);
            return -EPERM;
        }
    }
    return 0;
}

SEC("lsm/bpf")
int BPF_PROG(hw_lsm_bpf_v4, int cmd, union bpf_attr *attr, unsigned int size,
             _Bool kernel, int ret) {
    (void)ctx;
    (void)size;
    return kernel ? ret : hw_lsm_guard_bpf_req(cmd, attr, ret);
}

SEC("lsm/bpf")
int BPF_PROG(hw_lsm_bpf_v3, int cmd, union bpf_attr *attr, unsigned int size, int ret) {
    (void)ctx;
    (void)size;
    return hw_lsm_guard_bpf_req(cmd, attr, ret);
}

#ifndef HW_BPF_SHIM
char LICENSE[] SEC("license") = "GPL";
#endif

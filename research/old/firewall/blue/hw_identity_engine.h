/*
 * HearthWall Pillar B — Zero-Trust Process-Lineage Cryptographic Socket Identity
 * & Dual-Plane Cross-View Integrity Engine (HearthAV Research Branch 3, Cycle 3: H3 & H4)
 *
 * Design guarantees:
 *   - Exact 128-byte hw_sock_identity_t (_Static_assert verified).
 *   - Fixed-slab O(1) arena <= 12 MiB total; ZERO malloc/free on hot paths.
 *   - Tasks keyed by (pid, start_time_ns): 100% immune to PID-reuse race attacks.
 *   - Sockets keyed by 64-bit unique kernel sock_cookie.
 *   - Full UID coverage including uid == 0 and uid < 1000 system daemons.
 *   - 15-bit monotonic taint propagation with rolling SipHash-2-4 lineage hashing.
 *   - O(1) continuous generation-epoch re-evaluation on every sendmsg/recvmsg/splice (<200ns p99).
 *   - Smart non-intrusive SCM_RIGHTS, SO_REUSEPORT, and loopback-debug exemption (0% breakage).
 *   - Non-IP socket (AF_PACKET/AF_XDP/SOCK_RAW/AF_VSOCK/AF_BLUETOOTH/NETLINK_NETFILTER),
 *     encapsulation (IPIP/GRE/SIT/VXLAN/Geneve), io_uring parity, and Dual-Plane Cross-View.
 */

#ifndef HW_IDENTITY_ENGINE_H
#define HW_IDENTITY_ENGINE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Constants, Magic, Provenance Tiers & 15-Bit Monotonic Taint Mask
 * ========================================================================= */

#define HW_SK_MAGIC 0x4857534BU /* 'HWSK' Cross-View socket identity magic */

/* Provenance tiers (ordered 0 = highest trust .. 3 = untrusted) */
typedef enum hw_prov_tier {
    HW_PROV_TIER0_DISTRO_VERIFIED        = 0, /* Immutable root-owned package-verified binary */
    HW_PROV_TIER1_SYSTEM_LOCAL           = 1, /* Root-owned local system binary (/usr/local) */
    HW_PROV_TIER2_USER_TRUSTED           = 2, /* Trusted user/developer project binary */
    HW_PROV_TIER3_UNPACKAGED_OR_DOWNLOAD = 3, /* Unpackaged, ~/Downloads, /tmp, /dev/shm, memfd */
} hw_prov_tier_t;

/* 15-Bit Monotonic Taint Bitmask (H3) */
#define HW_TAINT_MEMFD                 (1U << 0)  /* Executed from memfd_create / execveat */
#define HW_TAINT_LD_PRELOAD            (1U << 1)  /* LD_PRELOAD / LD_AUDIT injected */
#define HW_TAINT_PTRACE                (1U << 2)  /* Foreign ptrace attach / process_vm_writev */
#define HW_TAINT_UNPACKAGED            (1U << 3)  /* Binary not in verified Tier-0/1/2 inventory */
#define HW_TAINT_DOWNLOADS             (1U << 4)  /* Originated from ~/Downloads, /tmp, /dev/shm */
#define HW_TAINT_SCM_RIGHTS_UNTRUSTED  (1U << 5)  /* Untrusted AF_UNIX SCM_RIGHTS FD handoff */
#define HW_TAINT_PRIV_ESC              (1U << 6)  /* Post-connect / non-exec UID/cap escalation */
#define HW_TAINT_RAW_SOCK              (1U << 7)  /* Unauthorized AF_PACKET/SOCK_RAW/AF_XDP attempt */
#define HW_TAINT_IO_URING_NET          (1U << 8)  /* Network op dispatched via io_uring / io-wq */
#define HW_TAINT_STDIN_IS_SOCK         (1U << 9)  /* stdin/stdout bound to network socket (rev-shell) */
#define HW_TAINT_DELETED_EXE           (1U << 10) /* Deleted on-disk executable (i_nlink == 0) */
#define HW_TAINT_ENV_INJECT            (1U << 11) /* PYTHONPATH/NODE_OPTIONS/BASH_ENV/PERL5OPT/etc. */
#define HW_TAINT_ANON_EXEC_MMAP        (1U << 12) /* Anonymous PROT_EXEC mmap/mprotect shellcode */
#define HW_TAINT_UNVERIFIED_SCRIPT     (1U << 13) /* Interpreter running -c/stdin/tmp/Downloads script */
#define HW_TAINT_BPF_TAMPER            (1U << 14) /* Unauthorized BPF_PROG_LOAD or nftables tamper */
#define HW_TAINT_ALL_15                ((1U << 15) - 1U)

/* Capability classes (Pillar E alignment) */
typedef enum hw_cap_class {
    HW_CAP_CLASS_DEFAULT        = 0,
    HW_CAP_CLASS_OFFLINE_APP    = 1, /* Zero external egress permitted */
    HW_CAP_CLASS_LOOPBACK_ONLY  = 2, /* Loopback only */
    HW_CAP_CLASS_LAN_SERVICE    = 3,
    HW_CAP_CLASS_SYSTEM_UPDATER = 4,
    HW_CAP_CLASS_WEB_BROWSER    = 5,
    HW_CAP_CLASS_DEV_TOOL       = 6,
    HW_CAP_CLASS_VPN_TUNNEL     = 7,
    HW_CAP_CLASS_SYSTEM_DAEMON  = 8,
    HW_CAP_CLASS_SYSTEMD        = 9,
    HW_CAP_CLASS_HEARTHD        = 10,
} hw_cap_class_t;

/* Explicit Tier-0 verified daemon capability flags (H4) */
#define HW_DCAP_NONE              0U
#define HW_DCAP_DHCP_PACKET       (1U << 0) /* dhclient / NetworkManager / systemd-networkd */
#define HW_DCAP_NETFILTER_ADMIN   (1U << 1) /* hearthd / authorized netfilter manager */
#define HW_DCAP_TUNNEL_ENCAP      (1U << 2) /* dockerd / wireguard / tailscaled / charon */
#define HW_DCAP_RAW_PING          (1U << 3) /* /usr/bin/ping ICMP-only without IP_HDRINCL */
#define HW_DCAP_VSOCK_HYPERVISOR  (1U << 4) /* qemu / libvirtd / firecracker / vmtoolsd */
#define HW_DCAP_BLUETOOTH         (1U << 5) /* bluetoothd */
#define HW_DCAP_XDP_ADMIN         (1U << 6) /* hearthd / authorized XDP driver */
#define HW_DCAP_BPF_ADMIN         (1U << 7) /* hearthd pinned eBPF plane */
#define HW_DCAP_SYSTEMD_INIT      (1U << 8) /* PID 1 verified systemd socket activation */

/* Exec event flags passed into hw_id_register_task() / hw_id_on_exec() */
#define HW_EXEC_FLAG_NONE                  0U
#define HW_EXEC_FLAG_MEMFD                 (1U << 0)
#define HW_EXEC_FLAG_DELETED_EXE           (1U << 1)
#define HW_EXEC_FLAG_DOWNLOADS_PATH        (1U << 2)
#define HW_EXEC_FLAG_TMP_OR_SHM_PATH       (1U << 3)
#define HW_EXEC_FLAG_LD_PRELOAD            (1U << 4)
#define HW_EXEC_FLAG_ENV_INJECT            (1U << 5)
#define HW_EXEC_FLAG_INTERPRETER           (1U << 6)
#define HW_EXEC_FLAG_SCRIPT_INLINE_STDIN   (1U << 7)
#define HW_EXEC_FLAG_SCRIPT_UNVERIFIED     (1U << 8)
#define HW_EXEC_FLAG_STDIN_IS_SOCK         (1U << 9)
#define HW_EXEC_FLAG_ANON_EXEC_MMAP        (1U << 10)

/* Socket state flags stored in hw_sock_identity_t.flags */
#define HW_SK_FLAG_VALID            (1U << 0)
#define HW_SK_FLAG_REVOKED          (1U << 1)
#define HW_SK_FLAG_CONNECTED        (1U << 2)
#define HW_SK_FLAG_LISTENING        (1U << 3)
#define HW_SK_FLAG_REUSEPORT        (1U << 4)
#define HW_SK_FLAG_DST_EXTERNAL     (1U << 5)
#define HW_SK_FLAG_SENSITIVE_SPLICE (1U << 6)
#define HW_SK_FLAG_NEEDS_REEVAL     (1U << 7)

/* Socket creation modifier flags for hw_id_check_socket_create() */
#define HW_SOCK_CREATE_NONE          0U
#define HW_SOCK_CREATE_IP_HDRINCL    (1U << 0)
#define HW_SOCK_CREATE_NETLINK_WRITE (1U << 1)
#define HW_SOCK_CREATE_LISTENING     (1U << 2)

/* Linux address family / socket type / protocol constants (portable ABI values) */
#define HW_AF_UNIX       1U
#define HW_AF_INET       2U
#define HW_AF_INET6      10U
#define HW_AF_NETLINK    16U
#define HW_AF_PACKET     17U
#define HW_AF_BLUETOOTH  31U
#define HW_AF_VSOCK      40U
#define HW_AF_XDP        44U

#define HW_SOCK_STREAM    1U
#define HW_SOCK_DGRAM     2U
#define HW_SOCK_RAW       3U
#define HW_SOCK_SEQPACKET 5U

#define HW_IPPROTO_ICMP   1U
#define HW_IPPROTO_IPIP   4U
#define HW_IPPROTO_TCP    6U
#define HW_IPPROTO_UDP    17U
#define HW_IPPROTO_IPV6   41U /* SIT / 6in4 */
#define HW_IPPROTO_GRE    47U
#define HW_IPPROTO_ESP    50U
#define HW_IPPROTO_ICMPV6 58U
#define HW_IPPROTO_RAW    255U

#define HW_NETLINK_ROUTE      0U
#define HW_NETLINK_SOCK_DIAG  4U
#define HW_NETLINK_XFRM       6U
#define HW_NETLINK_AUDIT      9U
#define HW_NETLINK_NETFILTER  12U

/* io_uring network operation types */
typedef enum hw_uring_op {
    HW_URING_OP_SOCKET  = 0,
    HW_URING_OP_CONNECT = 1,
    HW_URING_OP_SENDMSG = 2,
    HW_URING_OP_RECVMSG = 3,
    HW_URING_OP_BIND    = 4,
    HW_URING_OP_SPLICE  = 5,
} hw_uring_op_t;

/* Gated BPF program types for hw_id_check_bpf_load() */
typedef enum hw_bpf_prog_type {
    HW_BPF_PROG_UNSPEC            = 0,
    HW_BPF_PROG_SOCKET_FILTER     = 1,
    HW_BPF_PROG_KPROBE            = 2,
    HW_BPF_PROG_SCHED_CLS         = 3,
    HW_BPF_PROG_SCHED_ACT         = 4,
    HW_BPF_PROG_TRACEPOINT        = 5,
    HW_BPF_PROG_XDP               = 6,
    HW_BPF_PROG_PERF_EVENT        = 7,
    HW_BPF_PROG_CGROUP_SKB        = 8,
    HW_BPF_PROG_CGROUP_SOCK       = 9,
    HW_BPF_PROG_LWT_IN            = 10,
    HW_BPF_PROG_LWT_OUT           = 11,
    HW_BPF_PROG_LWT_XMIT          = 12,
    HW_BPF_PROG_SOCK_OPS          = 13,
    HW_BPF_PROG_SK_SKB            = 14,
    HW_BPF_PROG_CGROUP_DEVICE     = 15,
    HW_BPF_PROG_SK_MSG            = 16,
    HW_BPF_PROG_RAW_TRACEPOINT    = 17,
    HW_BPF_PROG_CGROUP_SOCK_ADDR  = 18,
    HW_BPF_PROG_LWT_SEG6LOCAL     = 19,
    HW_BPF_PROG_SK_REUSEPORT      = 20,
    HW_BPF_PROG_FLOW_DISSECTOR    = 22,
    HW_BPF_PROG_CGROUP_SYSCTL     = 23,
    HW_BPF_PROG_RAW_TP_WRITABLE   = 24,
    HW_BPF_PROG_CGROUP_SOCKOPT    = 25,
    HW_BPF_PROG_TRACING           = 26,
    HW_BPF_PROG_STRUCT_OPS        = 27,
    HW_BPF_PROG_EXT               = 28,
    HW_BPF_PROG_LSM               = 29,
    HW_BPF_PROG_SK_LOOKUP         = 30,
    HW_BPF_PROG_SYSCALL           = 31,
    HW_BPF_PROG_NETFILTER         = 32,
} hw_bpf_prog_type_t;

/* Sensitive splice source classifications */
typedef enum hw_sensitive_fd_kind {
    HW_SENS_FD_NONE           = 0,
    HW_SENS_FD_SHADOW_PASSWD  = 1, /* /etc/shadow, /etc/gshadow */
    HW_SENS_FD_SSH_KEY        = 2, /* ~/.ssh/id_rsa, id_ed25519 */
    HW_SENS_FD_PROC_MEM       = 3, /* /proc/<pid>/mem, /proc/<pid>/environ */
    HW_SENS_FD_CRED_STORE     = 4, /* Browser cookies / keyring / cloud tokens */
    HW_SENS_FD_DOCKER_SOCK    = 5, /* /var/run/docker.sock */
} hw_sensitive_fd_kind_t;

/* =========================================================================
 * Verdicts & Reason Codes
 * ========================================================================= */

typedef enum hw_id_action {
    HW_ID_ACTION_ALLOW          = 0,
    HW_ID_ACTION_DENY           = 1,
    HW_ID_ACTION_SEVER_FLOW     = 2, /* Models bpf_sock_destroy() immediate sever */
    HW_ID_ACTION_ALERT_LOCKDOWN = 3, /* Critical cross-view / rootkit tamper lockdown */
} hw_id_action_t;

typedef enum hw_id_reason {
    HW_ID_REASON_OK                          = 0,
    HW_ID_REASON_LOOPBACK_DEBUG_EXEMPT       = 1,
    HW_ID_REASON_SCM_RIGHTS_ALLOWED_SYSTEMD  = 2,
    HW_ID_REASON_SCM_RIGHTS_ALLOWED_FAMILY   = 3,
    HW_ID_REASON_REUSEPORT_ALLOWED           = 4,

    /* Identity, Ownership & Epoch Failures */
    HW_ID_REASON_UNKNOWN_TASK                = 100,
    HW_ID_REASON_UNKNOWN_SOCKET              = 101,
    HW_ID_REASON_PID_REUSE_MISMATCH          = 102,
    HW_ID_REASON_OWNER_MISMATCH              = 103,
    HW_ID_REASON_CGROUP_MISMATCH             = 104,
    HW_ID_REASON_SOCKET_REVOKED              = 105,
    HW_ID_REASON_EPOCH_STALE_REVOKED         = 106,
    HW_ID_REASON_OFFLINE_CAP_VIOLATION       = 107,
    HW_ID_REASON_PORT_IN_USE                 = 108,
    HW_ID_REASON_REUSEPORT_HIJACK            = 109,
    HW_ID_REASON_SENSITIVE_SPLICE            = 110,
    HW_ID_REASON_TABLE_FULL                  = 111,

    /* 15-Bit Taint & Lineage Denials */
    HW_ID_REASON_TAINT_MEMFD                 = 200,
    HW_ID_REASON_TAINT_LD_PRELOAD            = 201,
    HW_ID_REASON_TAINT_PTRACE                = 202,
    HW_ID_REASON_TAINT_UNPACKAGED            = 203,
    HW_ID_REASON_TAINT_DOWNLOADS             = 204,
    HW_ID_REASON_SCM_RIGHTS_UNTRUSTED        = 205,
    HW_ID_REASON_TAINT_PRIV_ESC              = 206,
    HW_ID_REASON_TAINT_RAW_SOCK              = 207,
    HW_ID_REASON_TAINT_STDIN_IS_SOCK         = 208,
    HW_ID_REASON_TAINT_DELETED_EXE           = 209,
    HW_ID_REASON_TAINT_ENV_INJECT            = 210,
    HW_ID_REASON_TAINT_ANON_EXEC_MMAP        = 211,
    HW_ID_REASON_TAINT_UNVERIFIED_SCRIPT     = 212,
    HW_ID_REASON_TAINT_BPF_TAMPER            = 213,
    HW_ID_REASON_LINEAGE_TAINTED             = 214,
    HW_ID_REASON_PROVENANCE_TIER3_DENIED     = 215,

    /* H4: Non-IP Socket, Encapsulation & Netlink Denials */
    HW_ID_REASON_NONIP_AF_PACKET_DENIED      = 300,
    HW_ID_REASON_NONIP_AF_XDP_DENIED         = 301,
    HW_ID_REASON_NONIP_SOCK_RAW_DENIED       = 302,
    HW_ID_REASON_NONIP_AF_VSOCK_DENIED       = 303,
    HW_ID_REASON_NONIP_AF_BLUETOOTH_DENIED   = 304,
    HW_ID_REASON_NETLINK_NETFILTER_DENIED    = 305,
    HW_ID_REASON_NETLINK_DENIED              = 306,
    HW_ID_REASON_NONIP_OTHER_DENIED          = 307,
    HW_ID_REASON_ENCAP_DENIED                = 308,

    /* H4: Dual-Plane Cross-View & Self-Defense Tamper */
    HW_ID_REASON_CROSSVIEW_GHOST_FLOW        = 400,
    HW_ID_REASON_CROSSVIEW_LSM_UNHOOK        = 401,
    HW_ID_REASON_CROSSVIEW_XDP_DETACH        = 402,
    HW_ID_REASON_BPF_PROG_LOAD_DENIED        = 403,
    HW_ID_REASON_NFT_TABLE_TAMPER            = 404,
} hw_id_reason_t;

/* =========================================================================
 * Exact 128-Byte Cryptographic Socket Identity ABI
 * ========================================================================= */

typedef struct hw_sock_identity {
    /* Bytes 0..31 (32 B): Lookup, Owner & Cgroup */
    uint64_t sock_cookie;              /* Unique 64-bit kernel socket cookie (0 = empty) */
    uint64_t owner_start_ns;           /* Owner task start_time_ns (PID-reuse immunity) */
    uint64_t cgroup_id;                /* Bound cgroup v2 ID */
    uint32_t owner_pid;                /* Owner task PID */
    uint32_t uid;                      /* Owner UID (full coverage incl. uid < 1000) */

    /* Bytes 32..63 (32 B): Binary Provenance & SHA-256 Prefix */
    uint64_t ino;                      /* Executable inode */
    uint32_t dev;                      /* Executable device ID */
    uint32_t taint_bitmask;            /* Snapshot of 15-bit monotonic taint mask */
    uint8_t  binary_sha256_prefix[16]; /* First 128 bits of binary SHA-256 */

    /* Bytes 64..95 (32 B): Lineage & Continuous Generation Epochs */
    uint64_t parent_lineage_hash;      /* Rolling SipHash-2-4 lineage chain */
    uint64_t interpreter_script_hash;  /* Script hash for interpreters (0 if none) */
    uint64_t last_checked_epoch;       /* Task gen_epoch at last verified check */
    uint32_t sock_gen_epoch;           /* Socket-level gen epoch (SCM_RIGHTS/splice/revoke) */
    uint32_t bound_policy_epoch;       /* Global policy epoch at last verification */

    /* Bytes 96..127 (32 B): Creator Lineage, Protocol, State & Cross-View Magic */
    uint64_t creator_lineage_hash;     /* Immutable lineage hash of socket creator */
    uint32_t magic;                    /* HW_SK_MAGIC ('HWSK') for Cross-View */
    uint16_t family;                   /* AF_INET, AF_INET6, AF_PACKET, etc. */
    uint16_t sock_type;                /* SOCK_STREAM, SOCK_DGRAM, SOCK_RAW, etc. */
    uint16_t protocol;                 /* IPPROTO_TCP, IPPROTO_UDP, etc. */
    uint16_t dst_port;                 /* Remote port (host byte order) */
    uint16_t local_port;               /* Bound local port (host byte order) */
    uint8_t  provenance_tier;          /* hw_prov_tier_t (0..3) */
    uint8_t  cap_class;                /* hw_cap_class_t */
    uint8_t  resp_level;               /* L0..L4 enforcement level */
    uint8_t  flags;                    /* HW_SK_FLAG_* */
    uint8_t  prov_family_id;           /* Verified multi-process provenance family ID */
    uint8_t  io_uring_bound;           /* 1 if created/used via io_uring */
    uint32_t last_reason;              /* Last hw_id_reason_t */
} hw_sock_identity_t;

_Static_assert(sizeof(hw_sock_identity_t) == 128, "128B ABI");

/* Task registration / exec metadata descriptor */
typedef struct hw_exec_info {
    uint32_t pid;
    uint32_t uid;
    uint32_t euid;
    uint32_t dev;
    uint64_t start_time_ns;
    uint64_t cgroup_id;
    uint64_t ino;
    uint8_t  binary_sha256_prefix[16];
    uint64_t interpreter_script_hash;
    uint32_t daemon_caps;      /* HW_DCAP_* */
    uint32_t exec_flags;       /* HW_EXEC_FLAG_* */
    uint8_t  provenance_tier;  /* hw_prov_tier_t */
    uint8_t  cap_class;        /* hw_cap_class_t */
    uint8_t  prov_family_id;   /* 0 = none; non-zero = verified family group */
    uint8_t  reserved;
} hw_exec_info_t;

/* Verdict returned by identity & cross-view checks */
typedef struct hw_id_verdict {
    uint8_t  action;            /* hw_id_action_t */
    uint8_t  provenance_tier;   /* Effective provenance tier */
    uint8_t  fast_path;         /* 1 if decided on O(1) epoch fast path */
    uint8_t  reserved;
    uint32_t reason;            /* hw_id_reason_t */
    uint32_t effective_taint;   /* Combined task + ancestor + socket 15-bit taint */
    uint32_t sock_gen_epoch;    /* Socket generation epoch */
    uint64_t task_gen_epoch;    /* Task generation epoch */
    uint64_t lineage_hash;      /* Rolling SipHash-2-4 lineage hash */
} hw_id_verdict_t;

/* Cross-view audit report */
typedef struct hw_id_crossview_report {
    uint8_t  action;              /* hw_id_action_t */
    uint8_t  lsm_unhook_detected; /* 1 if LSM unhook split-view proved */
    uint8_t  xdp_detach_detected; /* 1 if XDP/TC detachment proved */
    uint8_t  reserved;
    uint32_t reason;              /* Primary hw_id_reason_t */
    uint64_t xdp_total_pkts;
    uint64_t xdp_external_flows;
    uint64_t lsm_total_ops;
    uint64_t lsm_external_flows;
    uint64_t ghost_flow_count;
    uint64_t unseen_by_xdp_count;
    uint64_t bpf_tamper_count;
    uint64_t nft_tamper_count;
} hw_id_crossview_report_t;

/* Engine telemetry statistics */
typedef struct hw_id_stats {
    uint64_t tasks_active;
    uint64_t sockets_active;
    uint64_t ports_bound;
    uint64_t sendmsg_total;
    uint64_t sendmsg_fast_path;
    uint64_t sendmsg_slow_path;
    uint64_t flows_severed;
    uint64_t denials_total;
    uint64_t scm_rights_allowed;
    uint64_t scm_rights_severed;
    uint64_t reuseport_allowed;
    uint64_t reuseport_hijacks;
    uint64_t nonip_denials;
    uint64_t encap_denials;
    uint64_t io_uring_ops;
    uint64_t io_uring_denials;
    uint64_t crossview_ghost_flows;
    uint64_t bpf_tamper_denials;
    uint64_t nft_tamper_denials;
    uint64_t slab_bytes;
} hw_id_stats_t;

/* Opaque fixed-slab engine handle (<= 12 MiB) */
typedef struct hw_id_engine hw_id_engine_t;

/* =========================================================================
 * Lifecycle & Introspection
 * ========================================================================= */

hw_id_engine_t *hw_id_engine_create(uint64_t seed_lo, uint64_t seed_hi);
void            hw_id_engine_destroy(hw_id_engine_t *eng);
void            hw_id_engine_stats(const hw_id_engine_t *eng, hw_id_stats_t *out);
size_t          hw_id_engine_slab_bytes(void);
size_t          hw_id_sock_identity_bytes(void);
void            hw_id_bump_policy_epoch(hw_id_engine_t *eng);

/* Pin authenticated hearthd identity for BPF_PROG_LOAD & nftables self-defense */
int hw_id_set_hearthd_identity(hw_id_engine_t *eng,
                               uint32_t pid,
                               uint64_t start_time_ns,
                               uint32_t uid,
                               uint32_t dev,
                               uint64_t ino,
                               const uint8_t sha256_prefix[16]);

/* Inspect a socket's 128-byte cryptographic identity (returns 0 on found, -1 if absent) */
int hw_id_get_sock_identity(const hw_id_engine_t *eng,
                            uint64_t sock_cookie,
                            hw_sock_identity_t *out);

/* Inspect task lineage hash, generation epoch, and effective taint (returns 0 on found) */
int hw_id_get_task_state(const hw_id_engine_t *eng,
                         uint32_t pid,
                         uint64_t start_time_ns,
                         uint64_t *lineage_hash_out,
                         uint64_t *gen_epoch_out,
                         uint32_t *taint_mask_out,
                         uint32_t *ancestor_taint_out);

/* =========================================================================
 * Process Lineage, Fork, Exec & Post-Connect Events (H3)
 * ========================================================================= */

/* Classify interpreter binary, script path/arg, and dangerous env vars into HW_EXEC_FLAG_* */
uint32_t hw_id_classify_interpreter_env(const char *binary_name,
                                        const char *script_arg_or_path,
                                        const char *env_vars_csv);

int hw_id_register_task(hw_id_engine_t *eng, const hw_exec_info_t *info);
int hw_id_on_fork(hw_id_engine_t *eng,
                  uint32_t parent_pid,
                  uint64_t parent_start_ns,
                  uint32_t child_pid,
                  uint64_t child_start_ns);
int hw_id_on_exec(hw_id_engine_t *eng, const hw_exec_info_t *info);
int hw_id_on_exit(hw_id_engine_t *eng, uint32_t pid, uint64_t start_time_ns);

/* Post-connect taint & epoch-bumping events */
int hw_id_on_ptrace(hw_id_engine_t *eng,
                    uint32_t tracer_pid,
                    uint64_t tracer_start_ns,
                    uint32_t target_pid,
                    uint64_t target_start_ns);

int hw_id_on_priv_esc(hw_id_engine_t *eng,
                      uint32_t pid,
                      uint64_t start_time_ns,
                      uint32_t new_uid,
                      uint32_t new_euid,
                      uint8_t via_verified_setuid_exec);

int hw_id_on_anon_exec_mmap(hw_id_engine_t *eng,
                            uint32_t pid,
                            uint64_t start_time_ns);

int hw_id_on_taint_add(hw_id_engine_t *eng,
                       uint32_t pid,
                       uint64_t start_time_ns,
                       uint32_t taint_bits);

int hw_id_on_stdin_is_sock(hw_id_engine_t *eng,
                           uint32_t pid,
                           uint64_t start_time_ns,
                           uint64_t sock_cookie);

hw_id_verdict_t hw_id_on_scm_rights_recv(hw_id_engine_t *eng,
                                         uint32_t sender_pid,
                                         uint64_t sender_start_ns,
                                         uint32_t recv_pid,
                                         uint64_t recv_start_ns,
                                         uint64_t sock_cookie);

hw_id_verdict_t hw_id_on_splice_from_sensitive_fd(hw_id_engine_t *eng,
                                                  uint32_t pid,
                                                  uint64_t start_time_ns,
                                                  uint64_t sock_cookie,
                                                  uint8_t sensitive_kind);

int hw_id_on_socket_close(hw_id_engine_t *eng, uint64_t sock_cookie);

/* =========================================================================
 * Socket Enforcement Hot Path (H3 & H4)
 * ========================================================================= */

hw_id_verdict_t hw_id_check_socket_create(hw_id_engine_t *eng,
                                          uint32_t pid,
                                          uint64_t start_time_ns,
                                          uint64_t sock_cookie,
                                          uint16_t family,
                                          uint16_t sock_type,
                                          uint16_t protocol,
                                          uint32_t create_flags);

hw_id_verdict_t hw_id_check_bind(hw_id_engine_t *eng,
                                 uint32_t pid,
                                 uint64_t start_time_ns,
                                 uint64_t sock_cookie,
                                 uint16_t family,
                                 uint16_t protocol,
                                 uint16_t local_port,
                                 const uint8_t *bind_ip, /* 4B for v4, 16B for v6, NULL=wildcard */
                                 uint8_t is_reuseport);

hw_id_verdict_t hw_id_check_connect(hw_id_engine_t *eng,
                                    uint32_t pid,
                                    uint64_t start_time_ns,
                                    uint64_t cgroup_id,
                                    uint64_t sock_cookie,
                                    const uint8_t *dst_ip, /* 4B for v4, 16B for v6, or NULL */
                                    uint16_t dst_family,
                                    uint16_t dst_port,
                                    uint8_t is_loopback_hint);

/* O(1) Continuous Generation-Epoch Re-Evaluation on EVERY sendmsg/recvmsg/splice */
hw_id_verdict_t hw_id_check_sendmsg(hw_id_engine_t *eng,
                                    uint32_t pid,
                                    uint64_t start_time_ns,
                                    uint64_t cgroup_id,
                                    uint64_t sock_cookie,
                                    uint8_t dst_is_loopback,
                                    uint32_t bytes);

hw_id_verdict_t hw_id_check_recvmsg(hw_id_engine_t *eng,
                                    uint32_t pid,
                                    uint64_t start_time_ns,
                                    uint64_t cgroup_id,
                                    uint64_t sock_cookie,
                                    uint8_t dst_is_loopback,
                                    uint32_t bytes);

hw_id_verdict_t hw_id_check_splice(hw_id_engine_t *eng,
                                   uint32_t pid,
                                   uint64_t start_time_ns,
                                   uint64_t cgroup_id,
                                   uint64_t sock_cookie,
                                   uint8_t dst_is_loopback,
                                   uint32_t bytes);

/* io_uring Async Network Operation Parity */
hw_id_verdict_t hw_id_check_io_uring_net(hw_id_engine_t *eng,
                                         uint32_t pid,
                                         uint64_t start_time_ns,
                                         uint64_t cgroup_id,
                                         uint64_t sock_cookie,
                                         uint8_t op_type,
                                         uint16_t family,
                                         uint16_t sock_type,
                                         uint16_t protocol,
                                         const uint8_t *dst_ip,
                                         uint16_t dst_port,
                                         uint8_t is_loopback,
                                         uint32_t bytes);

/* Covert Encapsulation Gate (IP-in-IP, GRE, SIT/6in4, VXLAN, Geneve, ESP) */
hw_id_verdict_t hw_id_check_encap(hw_id_engine_t *eng,
                                  uint32_t pid,
                                  uint64_t start_time_ns,
                                  uint64_t sock_cookie,
                                  uint16_t ip_proto,
                                  uint16_t udp_dport);

/* =========================================================================
 * Dual-Plane Cross-View & Self-Defense Integrity Checker (H4)
 * ========================================================================= */

hw_id_verdict_t hw_id_xdp_observe_flow(hw_id_engine_t *eng,
                                       uint16_t family,
                                       uint16_t proto,
                                       const uint8_t *src_ip,
                                       const uint8_t *dst_ip,
                                       uint16_t sport,
                                       uint16_t dport,
                                       uint8_t is_loopback,
                                       uint64_t now_ns);

hw_id_verdict_t hw_id_lsm_observe_flow(hw_id_engine_t *eng,
                                       uint16_t family,
                                       uint16_t proto,
                                       const uint8_t *src_ip,
                                       const uint8_t *dst_ip,
                                       uint16_t sport,
                                       uint16_t dport,
                                       uint64_t sock_cookie,
                                       uint8_t is_loopback,
                                       uint64_t now_ns);

hw_id_crossview_report_t hw_id_audit_crossview(hw_id_engine_t *eng, uint64_t now_ns);

void hw_id_reset_crossview(hw_id_engine_t *eng);

hw_id_verdict_t hw_id_check_bpf_load(hw_id_engine_t *eng,
                                     uint32_t pid,
                                     uint64_t start_time_ns,
                                     uint32_t prog_type);

hw_id_verdict_t hw_id_check_nft_table(hw_id_engine_t *eng,
                                      uint32_t pid,
                                      uint64_t start_time_ns,
                                      const char *family_name,
                                      const char *table_name,
                                      int32_t hook_priority,
                                      uint8_t is_bypass_or_flush);

/* =========================================================================
 * Native C11 Hot-Path Microbenchmark & Helpers
 * ========================================================================= */

double hw_id_bench_sendmsg(hw_id_engine_t *eng,
                           uint32_t pid,
                           uint64_t start_time_ns,
                           uint64_t cgroup_id,
                           uint64_t sock_cookie,
                           uint32_t iterations,
                           uint64_t *p50_ns,
                           uint64_t *p95_ns,
                           uint64_t *p99_ns);

uint64_t    hw_id_siphash24(uint64_t k0, uint64_t k1, const uint8_t *data, size_t len);
const char *hw_id_action_name(uint8_t action);
const char *hw_id_reason_name(uint32_t reason);

#ifdef __cplusplus
}
#endif

#endif /* HW_IDENTITY_ENGINE_H */

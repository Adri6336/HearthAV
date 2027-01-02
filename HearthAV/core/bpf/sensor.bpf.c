// SPDX-License-Identifier: GPL-2.0-only
// Derived from ../../sensor/sensor.bpf.c, sharing the dev3 classifiers.
#include "include/daemon_identity.h"

static __always_inline int daemon_task(struct task_struct *t) {
    __u32 key = 0;
    struct self_cfg *cfg = bpf_map_lookup_elem(&self_protect_cfg, &key);
    return cfg && matches_daemon(cfg->daemon, cfg->start, t->tgid, t->group_leader->start_boottime);
}

static __always_inline int is_cgroup_bpf_prog(__u32 prog_type) {
    return prog_type == BPF_PROG_TYPE_CGROUP_SKB ||
           prog_type == BPF_PROG_TYPE_CGROUP_SOCK ||
           prog_type == BPF_PROG_TYPE_CGROUP_DEVICE ||
           prog_type == BPF_PROG_TYPE_CGROUP_SOCK_ADDR ||
           prog_type == BPF_PROG_TYPE_CGROUP_SYSCTL ||
           prog_type == BPF_PROG_TYPE_CGROUP_SOCKOPT;
}

static __always_inline const struct settings *monitored_cfg(void) {
    __u32 uid = bpf_get_current_uid_gid();
    // Cover regular accounts, systemd-homed (60001..60513) and DynamicUser (61184..65519).
    if (uid < HEARTH_USER_UID_MIN || uid >= HEARTH_USER_UID_MAX_EXCL) return 0;
    return bpf_map_lookup_elem(&enrolled_uids, &uid);
}

static __always_inline int monitored(void) {
    return monitored_cfg() != 0;
}

// Low-overhead audit filter for root and system service accounts (UID < 1000).
// Excludes hearthd itself and only admits high-signal APT primitives.
static __always_inline int privileged_audit(void) {
    __u32 uid = bpf_get_current_uid_gid();
    if (uid >= 1000) return 0;
    return !daemon_task(bpf_get_current_task_btf());
}

static __always_inline void process(struct frame *e, __u32 kind,
                                    struct task_struct *task, struct task_struct *parent) {
    e->uid = bpf_get_current_uid_gid();
    e->ts = bpf_ktime_get_ns();
    e->kind = kind;
    e->pid = task->tgid;
    e->start = task->group_leader->start_boottime;
    e->ppid = parent->tgid;
    e->pstart = parent->group_leader->start_boottime;
    e->cgroup = bpf_get_current_cgroup_id();
    bpf_get_current_comm(e->comm, sizeof(e->comm));
}

static __always_inline void current(struct frame *e, __u32 kind) {
    struct task_struct *task = bpf_get_current_task_btf();
    process(e, kind, task, task->real_parent);
}

enum rate_class {
    RATE_SEND = 0,
    RATE_MEM = 1,
    RATE_FILE = 2,
    RATE_SENSITIVE_FILE = 3,
    RATE_CONNECT = 4,
    RATE_SYSCALL = 5,
    RATE_HONEY = 6,
};

__noinline __u32 current_cred_epoch(void) {
    struct task_struct *task = bpf_get_current_task_btf();
    struct process_key key = {
        task->group_leader->start_boottime,
        (__u32)task->tgid,
        (__u32)bpf_get_current_uid_gid(),
    };
    __u32 *ep = bpf_map_lookup_elem(&task_cred_epoch, &key);
    return ep ? *ep : 0;
}

__noinline int bump_cred_epoch(__u64 start, __u32 pid, __u32 uid) {
    struct process_key key = {start, pid, uid};
    __u32 *ep = bpf_map_lookup_elem(&task_cred_epoch, &key);
    if (ep) {
        __sync_fetch_and_add(ep, 1);
    } else {
        __u32 init = 1;
        bpf_map_update_elem(&task_cred_epoch, &key, &init, BPF_ANY);
    }
    return 0;
}

// Emit one bounded TELEMETRY_SATURATION control frame onto rb_priority on the
// first rate-limit suppression in a 1-second window so userspace FloodAttributor
// latches the flooding source without starving rb_telemetry (QS-1D / RC-08).
// When saturation trips on the shared per-UID bucket (`is_uid_bucket != 0`),
// clear `ino`/`dev`/`pid`/`start` so userspace heavy-hitter attribution identifies
// the real flooders instead of framing the next innocent task.
static __noinline void emit_saturation(__u32 uid, __u64 now, int is_uid_bucket) {
    struct frame *sat = bpf_ringbuf_reserve(&rb_priority, sizeof(*sat), 0);
    if (!sat) return;
    __builtin_memset(sat, 0, sizeof(*sat));
    if (is_uid_bucket) {
        sat->ts = now ? now : bpf_ktime_get_ns();
        sat->uid = uid;
        sat->kind = LOSS;
        sat->reason = TELEMETRY_SATURATION;
        bpf_ringbuf_submit(sat, BPF_RB_FORCE_WAKEUP);
        return;
    }
    struct task_struct *task = bpf_get_current_task_btf();
    process(sat, LOSS, task, task->real_parent);
    if (now) sat->ts = now;
    sat->uid = uid;
    sat->reason = TELEMETRY_SATURATION;
    struct process_key key = {sat->start, sat->pid, 0};
    struct proc_lineage *p = bpf_map_lookup_elem(&proc_lineage_map, &key);
    sat->ino = (p && p->uid == uid && p->root) ? p->root : (sat->start ^ ((__u64)sat->pid << 32));
    bpf_ringbuf_submit(sat, BPF_RB_FORCE_WAKEUP);
}

static __always_inline int rate_bucket_allow(void *map, const void *key, __u64 now,
                                             __u32 limit, __u32 uid, int is_uid_bucket) {
    struct rate_bucket *b = bpf_map_lookup_elem(map, key);
    if (b) {
        if (now >= b->win_ts && now - b->win_ts < 1000000000ULL) {
            if (b->count >= limit) {
                __sync_fetch_and_add(&b->suppressed, 1);
                if (!b->notified) {
                    b->notified = 1;
                    emit_saturation(uid, now, is_uid_bucket);
                }
                return 0;
            }
            __sync_fetch_and_add(&b->count, 1);
            return 1;
        }
        b->win_ts = now;
        b->count = 1;
        b->suppressed = 0;
        b->notified = 0;
        return 1;
    }
    struct rate_bucket init = {.win_ts = now, .count = 1, .suppressed = 0, .notified = 0};
    bpf_map_update_elem(map, key, &init, BPF_ANY);
    return 1;
}

// Per-task AND per-UID 1-second burst caps for unprivileged rb_telemetry floods
// (V2-042 / RV-B-11 / QS-1D / RC-08). Sensitive file opens (RATE_SENSITIVE_FILE)
// use a dedicated high-priority per-UID budget (1024/s) independent from ordinary
// RATE_FILE so background noise cannot starve credential telemetry while a 50-task
// fork storm cannot flood rb_telemetry uncapped.
__noinline int telemetry_allow(__u32 bucket, __u32 task_limit) {
    __u32 uid = (__u32)bpf_get_current_uid_gid();
    if (uid < HEARTH_USER_UID_MIN) return 1;
    struct task_struct *task = bpf_get_current_task_btf();
    __u64 now = bpf_ktime_get_ns();
    struct rate_key tkey = {task->group_leader->start_boottime, (__u32)task->tgid, bucket};
    if (!rate_bucket_allow(&telemetry_rate, &tkey, now, task_limit, uid, 0)) return 0;
    __u32 uid_limit = (bucket == RATE_SENSITIVE_FILE)
        ? 1024U
        : (task_limit <= 32U ? 128U : 256U);
    struct uid_rate_key ukey = {uid, bucket};
    return rate_bucket_allow(&uid_telemetry_rate, &ukey, now, uid_limit, uid, 1);
}

// The process cache is advisory. A dedicated cgroup binding is authoritative
// even after LRU eviction. Never inherit a recycled PID or a different UID.
static __always_inline void enrich(struct frame *e) {
    struct task_struct *task = bpf_get_current_task_btf();
    struct task_struct *leader = task ? task->group_leader : 0;
    struct task_taint *tt = leader ? bpf_task_storage_get(&task_taint_storage, leader, 0, 0) : 0;
    if (tt && tt->uid == e->uid) {
        e->taint_flags = tt->flags;
        e->agent_zone_id = tt->zone;
    } else {
        struct process_key key = {e->start, e->pid, 0};
        struct proc_lineage *p = bpf_map_lookup_elem(&proc_lineage_map, &key);
        if (p && p->uid == e->uid) {
            e->taint_flags = p->flags;
            e->agent_zone_id = p->zone;
        }
    }
    __u32 *zone = bpf_map_lookup_elem(&agent_cgroups, &e->cgroup);
    if (zone) e->agent_zone_id = *zone;
    if (e->agent_zone_id) e->taint_flags |= AGENT_LINEAGE;
}

static __always_inline void sync_task_taint(struct task_struct *task,
                                            const struct proc_lineage *next) {
    struct task_struct *leader = task ? task->group_leader : 0;
    if (!leader) return;
    struct task_taint init = {
        .root = next->root, .uid = next->uid, .zone = next->zone,
        .flags = next->flags, .quarantined = 0,
    };
    struct task_taint *tt = bpf_task_storage_get(&task_taint_storage, leader, &init, BPF_LOCAL_STORAGE_GET_F_CREATE);
    if (tt) {
        tt->root = init.root;
        tt->uid = init.uid;
        tt->zone = init.zone;
        tt->flags = init.flags;
        tt->quarantined = 0;
    }
}

static __noinline void lineage(struct frame *e, struct task_struct *task, struct task_struct *parent_task) {
    struct process_key self = {e->start,e->pid,0};
    struct process_key parent = {e->pstart,e->ppid,0};
    struct task_struct *leader = task ? task->group_leader : 0;
    struct task_struct *pleader = parent_task ? parent_task->group_leader : 0;
    struct task_taint *tt = leader ? bpf_task_storage_get(&task_taint_storage, leader, 0, 0) : 0;
    struct task_taint *ptt = pleader ? bpf_task_storage_get(&task_taint_storage, pleader, 0, 0) : 0;
    struct proc_lineage *p = bpf_map_lookup_elem(&proc_lineage_map, &self);
    if (!p) p = bpf_map_lookup_elem(&proc_lineage_map, &parent);
    struct proc_lineage next = {.tgid=e->pid,.ppid=e->ppid,.start=e->start,.pstart=e->pstart,
        .cgroup=e->cgroup,.uid=e->uid,.root=e->start ^ ((__u64)e->pid << 32)};
    if (p && p->uid == e->uid) {
        next.root = p->root;
        next.exe = p->exe;
        next.zone = p->zone;
        next.flags = p->flags;
    }
    if (tt && tt->uid == e->uid) {
        next.root = tt->root;
        next.zone = tt->zone;
        next.flags |= tt->flags;
    } else if (ptt && ptt->uid == e->uid) {
        next.root = ptt->root;
        next.zone = ptt->zone;
        next.flags |= ptt->flags;
    }
    if (e->kind == EXEC) {
        next.exe = (struct file_key){e->ino,e->dev,e->generation};
        next.flags &= ~SCRIPT_HOST;
        if (e->category == DOWNLOAD) next.flags |= DOWNLOAD_ORIGIN;
        if (e->category == MEMFD_EXEC) next.flags |= MEMFD_ORIGIN;
        if (e->category == INTERPRETER) next.flags |= SCRIPT_HOST;
    }
    __u32 *zone = bpf_map_lookup_elem(&agent_cgroups, &e->cgroup);
    if (zone) next.zone = *zone;
    if (next.zone) next.flags |= AGENT_LINEAGE;
    bpf_map_update_elem(&proc_lineage_map,&self,&next,BPF_ANY);
    sync_task_taint(task, &next);
}

static __noinline int emit(struct frame *e) {
    if (e->uid >= 1000) {
        enrich(e);
    }
    // A system UID can never name one of the reserved counters. Host-level
    // program-load and privileged-UID audits account losses to HOST_AUDIT_DROPS.
    __u64 *count = e->uid >= HEARTH_USER_UID_MIN && e->uid < HEARTH_USER_UID_MAX_EXCL ?
        bpf_map_lookup_elem(&drops, &e->uid) : 0;
    if (!count && ((e->kind == MODULE && e->reason == BPF_ACTIVITY) || e->uid < 1000)) {
        __u32 key = HOST_AUDIT_DROPS;
        count = bpf_map_lookup_elem(&drops, &key);
    }
    if (count) e->dropped = *count;
    // Route denials and privileged/root audit events (uid < 1000) to rb_priority
    // so unprivileged rb_telemetry floods can never cause HOST_AUDIT_DROPS (RV-B-11).
    int priority = (e->reason && e->reason != SHADOW) || e->uid < 1000;
    long rc;
    if (priority) {
        rc = bpf_ringbuf_output(&rb_priority, e, sizeof(*e), BPF_RB_FORCE_WAKEUP);
    } else {
        __u64 rb_flags = BPF_RB_FORCE_WAKEUP;
        __u32 zero = 0;
        const __u32 *bat = bpf_map_lookup_elem(&rb_battery_mode, &zero);
        int routine = !e->taint_flags
            && e->category != CREDENTIAL
            && e->category != PERSISTENCE
            && e->category != SENSITIVE_PERSISTENCE
            && e->category != MEMFD_EXEC
            && e->kind != ANON_EXEC
            && e->kind != RWX
            && e->kind != MPROTECT
            && e->kind != IO_URING
            && e->kind != PTRACE
            && e->kind != VM_WRITEV
            && e->kind != USERNS
            && e->kind != MODULE;
        if (bat && *bat && routine) {
            struct wake_state *ws = bpf_map_lookup_elem(&rb_wake_state, &zero);
            __u64 avail = bpf_ringbuf_query(&rb_telemetry, BPF_RB_AVAIL_DATA);
            if (ws && avail < RB_WAKE_WATERMARK_BYTES &&
                e->ts >= ws->last_wake_ns &&
                e->ts - ws->last_wake_ns < RB_WAKE_INTERVAL_NS) {
                rb_flags = BPF_RB_NO_WAKEUP;
            } else if (ws) {
                ws->last_wake_ns = e->ts;
            }
        }
        rc = bpf_ringbuf_output(&rb_telemetry, e, sizeof(*e), rb_flags);
    }
    if (rc && count) {
        __sync_fetch_and_add(count,1);
        // Publish only after the individual count so a racing read either
        // sees the loss or notices a changed sequence on the next pass.
        __u32 marker = DROP_SEQUENCE;
        __u64 *seq = bpf_map_lookup_elem(&drops,&marker);
        if (seq) __sync_fetch_and_add(seq,1);
    }
    if (e->kind == EXIT) {
        struct process_key key = {e->start,e->pid,0};
        bpf_map_delete_elem(&proc_lineage_map,&key);
    }
    return !rc;
}

static __noinline __u32 component_label(const unsigned char *name, __u64 n) {
    struct component key = {};
    if (n >= sizeof(key) || bpf_probe_read_kernel(&key, n, name)) return UNKNOWN;
    __u32 *value = bpf_map_lookup_elem(&categories, &key);
    return value ? *value : UNKNOWN;
}

static __always_inline __u32 label(struct dentry *d) {
    return component_label(d->d_name.name, d->d_name.len);
}

static __noinline int interpreter(struct dentry *d) {
    __u32 tag = label(d);
    if (tag == INTERPRETER_NAME || tag == FISH) return 1;
    struct component name = {};
    __u32 n = d->d_name.len;
    return n < sizeof(name) && !bpf_probe_read_kernel(&name, n, d->d_name.name) &&
           versioned_interpreter(&name);
}

static __always_inline int anchored_id(__u64 ino, __u32 dev, const struct anchor *root) {
    // Combine both differences before branching. Two short-circuit branches
    // per anchor make verification of a 256-component path very expensive.
    return !((ino ^ root->ino) | (dev ^ root->dev));
}

// A bind mount may start midway through a filesystem. At its vfsmount
// root, switch to the covering dentry in the caller's namespace. Use
// explicit CO-RE reads for pointers derived from the enclosing mount.
// This works even if the loader cannot search a private home directory.
static __noinline __u32 mounted_folder(struct vfsmount *vfs, const struct settings *cfg) {
    if (!vfs || !cfg) return OTHER;
    struct mount *m = (void *)vfs - bpf_core_field_offset(struct mount, mnt);
    struct mount *outer = BPF_CORE_READ(m, mnt_parent);
    if (!outer || outer == m) return OTHER;
    struct dentry *top = BPF_CORE_READ(m, mnt_mountpoint);
    struct dentry *parent = BPF_CORE_READ(top, d_parent);
    struct inode *node = BPF_CORE_READ(parent, d_inode);
    if (BPF_CORE_READ(node, i_ino) == cfg->home.ino &&
        inode_dev_id(node) == cfg->home.dev &&
        BPF_CORE_READ(node, i_uid.val) == cfg->uid) {
        __u32 tag = component_label(BPF_CORE_READ(top, d_name.name),
                                    BPF_CORE_READ(top, d_name.len));
        if (tag == DOCS) return DOCUMENT;
        if (tag == INBOX) return DOWNLOAD;
    }
    return OTHER;
}

static __noinline int site_file(struct dentry *leaf) {
    if (label(leaf->d_parent) != PYTHON_SITE) return 0;
    if (label(leaf) == PYTHON_HOOK) return 1;
    __u32 n = leaf->d_name.len;
    char suffix[4];
    return n >= 4 && n <= 255 &&
           !bpf_probe_read_kernel(suffix, 4, leaf->d_name.name + n - 4) &&
           suffix[0] == '.' && suffix[1] == 'p' && suffix[2] == 't' && suffix[3] == 'h';
}

static __always_inline __u32 label_core(struct dentry *d) {
    return component_label(BPF_CORE_READ(d, d_name.name), BPF_CORE_READ(d, d_name.len));
}

enum walk_hit {
    WALK_NONE = 0,
    WALK_MOUNT_ROOT,
    WALK_HOME,
    WALK_DOCUMENT,
    WALK_DOWNLOAD,
    WALK_ETC,
    WALK_SPOOL,
    WALK_USR,
};

struct classify_walk_ctx {
    struct dentry *top;
    struct dentry *second;
    struct dentry *third;
    struct dentry *fourth;
    struct dentry *root;
    const struct settings *cfg;
    __u32 hit;
    __u32 steps;
};

static long classify_walk_step(__u32 idx, void *data) {
    (void)idx;
    struct classify_walk_ctx *st = data;
    struct dentry *top = st->top;
    if (!top) return 1;
    if (top == st->root) {
        st->hit = WALK_MOUNT_ROOT;
        return 1;
    }
    struct dentry *parent = BPF_CORE_READ(top, d_parent);
    if (!parent || parent == top) return 1;
    struct inode *node = BPF_CORE_READ(parent, d_inode);
    if (!node) return 1;
    __u64 ino = BPF_CORE_READ(node, i_ino);
    if (!ino) return 1; // Unset optional anchors have inode zero.
    const struct settings *cfg = st->cfg;
    // Pre-filter on inode numbers before invoking inode_dev_id() so ordinary
    // non-anchor walk steps avoid Btrfs metadata reads and verifier branching.
    int ino_hit = (ino == cfg->home.ino) | (ino == cfg->documents.ino) |
                  (ino == cfg->downloads.ino) | (ino == cfg->dedicated.ino) |
                  (ino == cfg->etc.ino) | (ino == cfg->spool.ino) |
                  (ino == cfg->usr.ino);
    if (ino_hit) {
        __u32 dev = inode_dev_id(node);
        if (anchored_id(ino, dev, &cfg->home) && BPF_CORE_READ(node, i_uid.val) == cfg->uid) {
            st->hit = WALK_HOME;
            return 1;
        }
        if (anchored_id(ino, dev, &cfg->documents)) {
            st->hit = WALK_DOCUMENT;
            return 1;
        }
        if (anchored_id(ino, dev, &cfg->downloads) || anchored_id(ino, dev, &cfg->dedicated)) {
            st->hit = WALK_DOWNLOAD;
            return 1;
        }
        if (anchored_id(ino, dev, &cfg->etc)) {
            st->hit = WALK_ETC;
            return 1;
        }
        if (anchored_id(ino, dev, &cfg->spool)) {
            st->hit = WALK_SPOOL;
            return 1;
        }
        if (anchored_id(ino, dev, &cfg->usr)) {
            st->hit = WALK_USR;
            return 1;
        }
    }
    st->fourth = st->third;
    st->third = st->second;
    st->second = top;
    st->top = parent;
    st->steps++;
    return 0;
}

// Ascend to a pinned inode first. An inner name cannot hide Documents,
// and a similarly named directory in a source tree cannot create an alert.
static __noinline __u32 classify_with_cfg(struct dentry *leaf, struct vfsmount *mnt,
                                          const struct settings *cfg) {
    if (!cfg || !leaf) return OTHER;
    struct dentry *leaf_ptr = leaf;
    struct dentry *top = 0;
    if (bpf_probe_read_kernel(&top, sizeof(top), &leaf_ptr) || !top) return OTHER;
    struct dentry *root = mnt ? BPF_CORE_READ(mnt, mnt_root) : 0;
    struct classify_walk_ctx st = {
        .top = top,
        .second = top,
        .third = top,
        .fourth = top,
        .root = root,
        .cfg = cfg,
        .hit = WALK_NONE,
        .steps = 0,
    };
    if (bpf_core_enum_value_exists(enum bpf_func_id___hearth, BPF_FUNC_loop___hearth)) {
        bpf_loop(256, classify_walk_step, &st, 0);
    } else {
#pragma clang loop unroll(disable)
        for (__u32 i = 0; i < 64; i++) {
            if (classify_walk_step(i, &st)) break;
        }
    }
    switch (st.hit) {
    case WALK_MOUNT_ROOT:
        return mounted_folder(mnt, cfg);
    case WALK_HOME: {
        __u32 first = label_core(st.top), next = label_core(st.second);
        __u32 l3 = st.steps >= 2 ? label_core(st.third) : UNKNOWN;
        __u32 l4 = st.steps >= 3 ? label_core(st.fourth) : UNKNOWN;
        if (first == LOCAL_DIR && next == SHARE_DIR && st.steps >= 3) {
            __u32 local = local_class(l3, l4);
            if (local) return local;
        }
        // Only the one- and two-component rules require exact depth.
        int depth = st.steps == 0 ? 1 : st.steps == 1 ? 2 : 3;
        __u32 category = home_class_ex(first, next, l3, l4, label(leaf), depth);
        if (category) return category;
        return site_file(leaf) ? PERSISTENCE : OTHER;
    }
    case WALK_DOCUMENT:
        return DOCUMENT;
    case WALK_DOWNLOAD:
        return DOWNLOAD;
    case WALK_ETC:
        return etc_class(label_core(st.top), st.steps == 0);
    case WALK_SPOOL:
        return label_core(st.top) == CRON ? PERSISTENCE : OTHER;
    case WALK_USR:
        return site_file(leaf) ? PERSISTENCE : OTHER;
    default:
        return OTHER;
    }
}

static __always_inline __u32 classify(struct dentry *leaf, struct vfsmount *mnt) {
    return classify_with_cfg(leaf, mnt, monitored_cfg());
}

static __always_inline int recent(__u64 ts, __u64 then, __u64 seconds) {
    return ts >= then && ts - then <= seconds * 1000000000ULL;
}

static __always_inline int source(__u32 tag) {
    return tag == SOURCE || tag == FIREFOX || tag == CHROMIUM;
}

static __noinline int origin_writer(struct frame *e) {
    struct component key = {};
    __builtin_memcpy(key.bytes, e->comm, sizeof(e->comm));
    __u32 *value = bpf_map_lookup_elem(&categories, &key);
    if (value && source(*value)) return 1;
    struct task_struct *task = bpf_get_current_task_btf();
    struct file *image = task->mm->exe_file;
    return image && source(label(image->f_path.dentry));
}

static __always_inline void metadata(struct frame *e, struct inode *inode) {
    e->generation = inode->i_generation;
    e->ino = inode->i_ino;
    e->dev = inode_dev_id(inode);
}

// Ordinary writes by a downloader or soon after a tainted read update a
// bounded inode hint without emitting a record for every cache operation.
// The next reader sees the hint even after a rename or through a hard link.
static __noinline void provenance(struct frame *e, struct inode *inode, int read, int write) {
    struct origin_key key = {{e->ino, e->dev, inode->i_generation}, e->uid, 0};
    struct process_key task = {e->start, e->pid, e->uid};
    struct hint mark = {.ts=e->ts};
    int remember = e->category == DOWNLOAD;
    int cache = e->category == CACHE_DATA;
    if (cache) e->category = OTHER;
    // Keep credential reads visible even if their inode is also marked.
    if (read && !remember && (e->kind == EXEC || e->category != CREDENTIAL)) {
        struct hint *hit = bpf_map_lookup_elem(&origins, &key);
        if (hit && recent(e->ts, hit->ts, 900) && (e->kind == EXEC || e->start != hit->producer))
            e->category = DOWNLOAD;
    }
    if (read && e->category == DOWNLOAD)
        bpf_map_update_elem(&inputs, &task, &e->ts, BPF_ANY);
    if (write && !e->category) {
        __u64 *input = bpf_map_lookup_elem(&inputs, &task);
        if (input && recent(e->ts, *input, 10)) remember = 1;
        else if (!cache && origin_writer(e)) {
            remember = 1;
            mark.producer = e->start;
        }
    }
    if (remember) bpf_map_update_elem(&origins, &key, &mark, BPF_ANY);
}

static __noinline int memfd_image(struct file *file) {
    struct dentry *d = file->f_path.dentry;
    unsigned long magic = file->f_inode->i_sb->s_magic;
    if ((magic != TMPFS_MAGIC && magic != HUGETLBFS_MAGIC) || d != d->d_parent) return 0;
    char prefix[6];
    return !bpf_probe_read_kernel(prefix, sizeof(prefix), d->d_name.name) && memfd_name(prefix);
}

static __always_inline int is_3char(const unsigned char *name, __u32 len,
                                    char a, char b, char c) {
    char s[3];
    return name && len == 3 && !bpf_probe_read_kernel(s, 3, name) &&
           s[0] == a && s[1] == b && s[2] == c;
}

// Detect execution from /tmp/, /var/tmp/, or /dev/shm/ without bpf_d_path
// (unavailable in tp_btf). Handles both rootfs directories and tmpfs/devtmpfs mounts.
static __noinline int volatile_exec(struct dentry *leaf, struct vfsmount *mnt) {
    if (!leaf) return 0;
    struct dentry *root = mnt ? mnt->mnt_root : 0;
    struct dentry *top = leaf, *second = leaf, *third = leaf;
#pragma clang loop unroll(disable)
    for (int i = 0; i < 64; i++) {
        if (top == root) break;
        struct dentry *parent = top->d_parent;
        if (!parent || parent == top) break;
        third = second;
        second = top;
        top = parent;
    }
    if (mnt && top == root) {
        struct mount *m = (void *)mnt - bpf_core_field_offset(struct mount, mnt);
        struct mount *outer = BPF_CORE_READ(m, mnt_parent);
        if (outer && outer != m) {
            struct dentry *mp = BPF_CORE_READ(m, mnt_mountpoint);
            struct dentry *mp_parent = BPF_CORE_READ(mp, d_parent);
            struct dentry *mp_grand = BPF_CORE_READ(mp_parent, d_parent);
            const unsigned char *mp_name = BPF_CORE_READ(mp, d_name.name);
            __u32 mp_len = BPF_CORE_READ(mp, d_name.len);
            const unsigned char *p_name = BPF_CORE_READ(mp_parent, d_name.name);
            __u32 p_len = BPF_CORE_READ(mp_parent, d_name.len);
            int mp_at_root = mp_parent && mp_parent == mp_grand;
            if (mp_at_root && is_3char(mp_name, mp_len, 't', 'm', 'p')) return 1;
            if (mp_grand && mp_grand == BPF_CORE_READ(mp_grand, d_parent)) {
                if (is_3char(mp_name, mp_len, 't', 'm', 'p') &&
                    is_3char(p_name, p_len, 'v', 'a', 'r'))
                    return 1;
                if (is_3char(mp_name, mp_len, 's', 'h', 'm') &&
                    is_3char(p_name, p_len, 'd', 'e', 'v'))
                    return 1;
            }
            if (mp_at_root) {
                struct mount *outer2 = BPF_CORE_READ(outer, mnt_parent);
                if (outer2 && outer2 != outer) {
                    struct dentry *omp = BPF_CORE_READ(outer, mnt_mountpoint);
                    struct dentry *omp_p = BPF_CORE_READ(omp, d_parent);
                    if (omp_p && omp_p == BPF_CORE_READ(omp_p, d_parent)) {
                        const unsigned char *on = BPF_CORE_READ(omp, d_name.name);
                        __u32 ol = BPF_CORE_READ(omp, d_name.len);
                        if (is_3char(mp_name, mp_len, 's', 'h', 'm') &&
                            is_3char(on, ol, 'd', 'e', 'v'))
                            return 1;
                        if (is_3char(mp_name, mp_len, 't', 'm', 'p') &&
                            is_3char(on, ol, 'v', 'a', 'r'))
                            return 1;
                    }
                }
            }
            if (mp_at_root && is_3char(mp_name, mp_len, 'v', 'a', 'r') &&
                second != leaf &&
                is_3char(second->d_name.name, second->d_name.len, 't', 'm', 'p'))
                return 1;
            return 0;
        }
    }
    if (top != root && top->d_parent != top) return 0;
    if (second != leaf &&
        is_3char(second->d_name.name, second->d_name.len, 't', 'm', 'p'))
        return 1;
    if (third != leaf) {
        if (is_3char(second->d_name.name, second->d_name.len, 'v', 'a', 'r') &&
            is_3char(third->d_name.name, third->d_name.len, 't', 'm', 'p'))
            return 1;
        if (is_3char(second->d_name.name, second->d_name.len, 'd', 'e', 'v') &&
            is_3char(third->d_name.name, third->d_name.len, 's', 'h', 'm'))
            return 1;
    }
    return 0;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(on_fork, struct task_struct *parent, struct task_struct *child) {
    (void)ctx;
    if (child->pid != child->tgid && monitored()) {
        struct task_struct *pleader = parent ? parent->group_leader : 0;
        struct task_taint *ptt = pleader ? bpf_task_storage_get(&task_taint_storage, pleader, 0, 0) : 0;
        if (ptt) {
            struct task_taint copy = *ptt;
            bpf_task_storage_get(&task_taint_storage, child, &copy, BPF_LOCAL_STORAGE_GET_F_CREATE);
        }
        return 0;
    }
    if (child->pid == child->tgid && monitored()) {
        struct frame e = {};
        process(&e, FORK, child, parent);
        struct process_key from = {e.pstart, e.ppid, e.uid}, to = {e.start, e.pid, e.uid};
        __u64 *input = bpf_map_lookup_elem(&inputs, &from);
        if (input && recent(e.ts, *input, 10)) {
            __u64 ts = *input;
            bpf_map_update_elem(&inputs, &to, &ts, BPF_ANY);
        }
        lineage(&e, child, parent);
        emit(&e);
    }
    return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(on_exec, struct task_struct *task, int old_pid, struct linux_binprm *bprm) {
    (void)ctx; (void)old_pid;
    if (monitored()) {
        struct frame e = {};
        process(&e, EXEC, task, task->real_parent);
        struct file *file = bprm->file;
        struct inode *inode = file->f_inode;
        metadata(&e, inode);
        if (memfd_image(file)) e.category = MEMFD_EXEC;
        else {
            e.category = read_class(classify(file->f_path.dentry, file->f_path.mnt));
            provenance(&e, inode, 1, 0);
            e.category = image_class(e.category, inode->i_uid.val, inode->i_mode);
            if (e.category == OTHER && interpreter(file->f_path.dentry))
                e.category = INTERPRETER;
        }
        lineage(&e, task, task->real_parent);
        emit(&e);
    } else if (privileged_audit()) {
        struct file *file = bprm->file;
        int is_memfd = memfd_image(file);
        if (is_memfd || volatile_exec(file->f_path.dentry, file->f_path.mnt)) {
            struct frame e = {};
            process(&e, EXEC, task, task->real_parent);
            metadata(&e, file->f_inode);
            e.category = is_memfd ? MEMFD_EXEC : USER_EXEC;
            emit(&e);
        }
    }
    return 0;
}

static __always_inline void forget_udp(void);
SEC("tp_btf/sched_process_exit")
int BPF_PROG(on_exit_group, struct task_struct *task) {
    (void)ctx;
    forget_udp();
    if (monitored() && !task->signal->live.counter) {
        struct frame e = {};
        process(&e, EXIT, task, task->real_parent);
        struct process_key key = {e.start, e.pid, e.uid};
        bpf_map_delete_elem(&inputs, &key);
        bpf_map_delete_elem(&task_cred_epoch, &key);
        emit(&e);
    }
    return 0;
}

SEC("fentry/security_file_open")
int BPF_PROG(on_open, struct file *file) {
    (void)ctx;
    struct inode *inode = file->f_inode;
    if ((inode->i_mode & 0170000) != 0100000) return 0;
    __u32 dev = inode_dev_id(inode);
    __u32 zero = 0;
    __u32 *h_act = bpf_map_lookup_elem(&honey_active, &zero);
    if (h_act && *h_act) {
        struct anchor hkey = {.ino = inode->i_ino, .dev = dev};
        if (bpf_map_lookup_elem(&honey_inodes, &hkey)) {
            struct task_struct *task = bpf_get_current_task_btf();
            if (!daemon_task(task)) {
                __u32 uid = (__u32)bpf_get_current_uid_gid();
                struct task_struct *leader = task->group_leader;
                int was_watching = 0;
                if (leader) {
                    struct process_key pkey = {leader->start_boottime, (__u32)leader->tgid, 0};
                    struct proc_lineage *pl = bpf_map_lookup_elem(&proc_lineage_map, &pkey);
                    __u64 root = (pl && pl->uid == uid && pl->root)
                        ? pl->root
                        : (leader->start_boottime ^ ((__u64)leader->tgid << 32));
                    struct task_taint init = {
                        .root = root,
                        .uid = uid,
                        .zone = (pl && pl->uid == uid) ? pl->zone : 0,
                        .flags = ((pl && pl->uid == uid) ? pl->flags : 0) | WATCH,
                        .quarantined = 0,
                    };
                    struct task_taint *tt = bpf_task_storage_get(
                        &task_taint_storage, leader, &init, BPF_LOCAL_STORAGE_GET_F_CREATE);
                    if (tt && tt->uid == uid) {
                        was_watching = (tt->flags & WATCH) != 0;
                        tt->flags |= WATCH;
                    }
                    if (pl && pl->uid == uid)
                        pl->flags |= WATCH;
                }
                struct rate_key rk = {leader ? leader->start_boottime : 0, (__u32)task->tgid, RATE_HONEY};
                if (!was_watching || rate_bucket_allow(&telemetry_rate, &rk, bpf_ktime_get_ns(), 4, uid, 0)) {
                    struct frame he = {};
                    current(&he, OPEN);
                    metadata(&he, inode);
                    he.category = CREDENTIAL;
                    he.reason = THREAT;
                    emit(&he);
                }
                return 0;
            }
        }
    }
    const struct settings *cfg = monitored_cfg();
    if (!cfg) return 0;
    unsigned int mode = file->f_mode;
    // Keep a single verifier path into the 256-component walk. Short-circuit
    // tests here can make the kernel reverify it for each access mode.
    unsigned int access = (mode & 3) | (file->f_flags & O_TRUNC);
    if (!access) return 0;
    __u32 location = classify_with_cfg(file->f_path.dentry, file->f_path.mnt, cfg);
    int read = access & 1;                  // FMODE_READ
    int write = access & (2 | O_TRUNC);     // FMODE_WRITE or truncation
    __u32 cat = read_class(location);
    // Defer current() and frame assembly until needed; skip ordinary read-only opens
    // whose inode has no active download-origin hint.
    if (!write && (cat == OTHER || cat == CACHE_DATA)) {
        struct origin_key okey = {{inode->i_ino, dev, inode->i_generation}, cfg->uid, 0};
        if (!bpf_map_lookup_elem(&origins, &okey)) return 0;
    }
    struct frame e = {};
    current(&e, OPEN);
    e.generation = inode->i_generation;
    e.ino = inode->i_ino;
    e.dev = dev;
    e.category = cat;
    provenance(&e, inode, read, write);
    if (e.category == OTHER) return 0;
    if (read) {
        if (e.category == CREDENTIAL) {
            bump_cred_epoch(e.start, e.pid, e.uid);
        }
        int bypass_rate = (e.category == CREDENTIAL || e.category == PERSISTENCE ||
                           e.category == SENSITIVE_PERSISTENCE);
        if (bypass_rate) {
            if (telemetry_allow(RATE_SENSITIVE_FILE, 64)) emit(&e);
        } else if (telemetry_allow(RATE_FILE, 64)) {
            emit(&e);
        }
    }
    if (write) {
        // A moved download opened read-write in Documents still counts
        // toward the write burst as well as the origin of the read.
        if (location != OTHER && location != CACHE_DATA) e.category = change_class(location);
        e.kind = WRITE;
        __u32 bucket = (e.category == PERSISTENCE || e.category == SENSITIVE_PERSISTENCE ||
                        e.category == CREDENTIAL) ? RATE_SENSITIVE_FILE : RATE_FILE;
        __u32 limit = 64;
        if (telemetry_allow(bucket, limit)) emit(&e);
    }
    return 0;
}

static __noinline void mutation(struct dentry *d, struct inode *inode, __u32 kind, struct vfsmount *mnt) {
    if (!inode || (inode->i_mode & 0170000) != 0100000) return;
    __u32 category = change_class(classify(d, mnt));
    if (category == OTHER || category == CACHE_DATA) return;
    struct frame e = {};
    current(&e, kind);
    metadata(&e, inode);
    e.category = category;
    if (kind == RENAME && category == DOWNLOAD) provenance(&e, inode, 0, 1);
    __u32 bucket = (category == PERSISTENCE || category == SENSITIVE_PERSISTENCE ||
                    category == CREDENTIAL) ? RATE_SENSITIVE_FILE : RATE_FILE;
    __u32 limit = bucket == RATE_SENSITIVE_FILE ? 32 : 64;
    if (telemetry_allow(bucket, limit)) emit(&e);
}

static __always_inline void rename_entries(struct dentry *old, struct dentry *dest,
                                           struct vfsmount *from, struct vfsmount *to) {
    struct inode *node = old->d_inode;
    mutation(old, node, RENAME, from);
    // An overwrite can affect two distinct inodes. The receiver deduplicates
    // repeated observations of the same document by (device, inode).
    struct inode *replaced = dest->d_inode;
    mutation(dest, replaced ? replaced : node, RENAME, to);
}

SEC("fentry/security_path_unlink")
int BPF_PROG(on_path_unlink, struct path *dir, struct dentry *d) {
    (void)ctx;
    if (monitored()) mutation(d, d->d_inode, UNLINK, dir->mnt);
    return 0;
}

SEC("fentry/security_path_rename")
int BPF_PROG(on_path_rename, struct path *from, struct dentry *old,
             struct path *to, struct dentry *dest) {
    (void)ctx;
    if (monitored()) rename_entries(old, dest, from->mnt, to->mnt);
    return 0;
}

SEC("fentry/security_path_truncate")
int BPF_PROG(on_path_truncate, struct path *path) {
    (void)ctx;
    if (monitored()) mutation(path->dentry, path->dentry->d_inode, TRUNCATE, path->mnt);
    return 0;
}

SEC("fentry/security_file_truncate")
int BPF_PROG(on_file_truncate, struct file *file) {
    (void)ctx;
    if (monitored()) mutation(file->f_path.dentry, file->f_inode, TRUNCATE, file->f_path.mnt);
    return 0;
}

// On builds without the path hooks, retain dentry and inode-anchor
// coverage. These hooks have no mount pointer.
SEC("fentry/security_inode_unlink")
int BPF_PROG(on_inode_unlink, struct inode *dir, struct dentry *d) {
    (void)ctx; (void)dir;
    if (monitored()) mutation(d, d->d_inode, UNLINK, 0);
    return 0;
}

SEC("fentry/security_inode_rename")
int BPF_PROG(on_inode_rename, struct inode *from, struct dentry *old,
             struct inode *to, struct dentry *dest) {
    (void)ctx; (void)from; (void)to;
    if (monitored()) rename_entries(old, dest, 0, 0);
    return 0;
}

static __always_inline int resized(struct dentry *d, struct iattr *attr) {
    if ((attr->ia_valid & 8) && monitored()) // ATTR_SIZE
        mutation(d, d->d_inode, TRUNCATE, 0);
    return 0;
}

SEC("fentry/security_inode_setattr")
int BPF_PROG(on_setattr, void *idmap, struct dentry *d, struct iattr *attr) {
    (void)ctx; (void)idmap;
    return resized(d, attr);
}

SEC("fentry/security_inode_setattr")
int BPF_PROG(on_old_setattr, struct dentry *d, struct iattr *attr) {
    (void)ctx;
    return resized(d, attr);
}

#ifndef AF_PACKET
#define AF_PACKET 17
#endif
#ifndef AF_VSOCK
#define AF_VSOCK 40
#endif
#ifndef AF_XDP
#define AF_XDP 44
#endif

static __always_inline int is_covert_family(__u16 family) {
    return family == AF_PACKET || family == AF_VSOCK || family == AF_XDP;
}

static __noinline void emit_network_frame(const __u8 *ip, __u16 host_port, __u32 kind,
                                          int category, __u32 family_proto) {
    struct frame e = {};
    current(&e, kind);
    e.category = category;
    e.family = (__u8)(family_proto >> 8);
    e.port = host_port;
    e.protocol = (__u8)(family_proto & 0xff);
    __builtin_memcpy(e.ip, ip, sizeof(e.ip));
    emit(&e);
}

static __always_inline int is_covert_protocol(__u16 stype, __u16 sk_proto) {
    if (stype == 3) return 1; // SOCK_RAW
    return sk_proto == 1 || sk_proto == 58 || sk_proto == 47 || sk_proto == 132 ||
           sk_proto == 50 || sk_proto == 4 || sk_proto == 41;
}

// Only inspect the kernel's address copy. For connected sendmsg() without
// msg_name use the socket peer, including connections inherited across exec.
static __always_inline int network(struct socket *sock, void *name, int len, __u32 kind) {
    struct sock *sk = sock->sk;
    if (!sk) return 0;
    __u16 family = sk->__sk_common.skc_family;
    if (is_covert_family(family)) {
        __u32 bucket = (kind == CONNECT) ? RATE_CONNECT : RATE_SEND;
        if (!telemetry_allow(bucket, 64)) return 0;
        __u8 zero_ip[16] = {};
        emit_network_frame(zero_ip, 0, kind, UDP, ((__u32)family << 8));
        return 0;
    }
    __u16 stype = (__u16)(sock->type & 15);
    __u16 sk_proto = sk->sk_protocol;
    if (stype == 1 && sk_proto == 262) sk_proto = 6; // IPPROTO_MPTCP == TCP parity
    int covert = is_covert_protocol(stype, sk_proto);
    if (!covert && stype != 1 && stype != 2) return 0;
    if (family != 2 && family != 10) return 0;
    __be16 port = 0;
    __u8 a[16] = {};
    // Ignore caller-supplied msg_name on established TCP sockets (skc_dport != 0);
    // only unconnected TCP (e.g., MSG_FASTOPEN) honors msg_name.
    if (kind == SENDMSG && stype == 1 && sk->__sk_common.skc_dport != 0) {
        name = NULL;
        len = 0;
    }
    if (name) {
        struct { __u16 family; __be16 port; } header;
        if (len < (int)sizeof(header) || bpf_probe_read_kernel(&header, sizeof(header), name))
            return 0;
        if (kind == SENDMSG && !header.family) header.family = family;
        family = header.family;
        port = header.port;
        if (family == 2) {
            if (len < 16 || bpf_probe_read_kernel(a, 4, name + 4)) return 0;
        } else if (family == 10) {
            if (len < 24 || bpf_probe_read_kernel(a, 16, name + 8)) return 0;
        } else return 0;
    } else if (kind == SENDMSG) {
        port = sk->__sk_common.skc_dport;
        if (family == 2) {
            __be32 addr = sk->__sk_common.skc_daddr;
            __builtin_memcpy(a, &addr, sizeof(addr));
        } else if (bpf_probe_read_kernel(a, sizeof(a), &sk->__sk_common.skc_v6_daddr))
            return 0;
    }
    __u16 host_port = bpf_ntohs(port);
    int category = OTHER;
    __u8 wire_proto = 0;
    if (covert) {
        if (!(family == 10 ? external_ipv6(a) : external_ipv4(a))) return 0;
        category = UDP;
        wire_proto = 0;
    } else {
        category = socket_class(family == 10, a, host_port, stype == 1);
        if (!category) return 0;
        wire_proto = stype == 1 ? 6 : 17;
    }
    // Emit immediately on CONNECT, on first/new-peer SENDMSG, and on the first
    // SENDMSG after a credential read (cred_epoch) or task switch (tgid).
    // Throttle repeated same-peer SENDMSG to >= 1s and cap distinct-peer loops
    // to 64/sec per task so UDP/QUIC floods cannot overflow rb_telemetry (V2-042).
    if (kind == CONNECT) {
        if (!telemetry_allow(RATE_CONNECT, 64)) return 0;
    } else if (kind == SENDMSG) {
        __u64 sk_key = (__u64)(unsigned long)sk;
        __u64 now = bpf_ktime_get_ns();
        __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
        __u32 cred_epoch = current_cred_epoch();
        int cred_advanced = 0;
        struct send_rate_val *prev = bpf_map_lookup_elem(&send_rate_cache, &sk_key);
        if (prev) {
            cred_advanced = prev->cred_epoch != cred_epoch || prev->tgid != tgid;
            __u32 diff = (prev->family ^ family) | (prev->port ^ host_port) |
                         (prev->tgid ^ tgid) | (prev->cred_epoch ^ cred_epoch);
#pragma unroll
            for (int i = 0; i < 16; i++) diff |= prev->peer[i] ^ a[i];
            if (!diff && prev->ts && now >= prev->ts && now - prev->ts < 1000000000ULL)
                return 0;
            if (!cred_advanced && !telemetry_allow(RATE_SEND, 64))
                return 0;
            prev->ts = now;
            prev->family = family;
            prev->port = host_port;
            prev->tgid = tgid;
            prev->cred_epoch = cred_epoch;
            __builtin_memcpy(prev->peer, a, 16);
        } else {
            if (!telemetry_allow(RATE_SEND, 64))
                return 0;
            struct send_rate_val init = {
                .ts = now,
                .port = host_port,
                .family = family,
                .tgid = tgid,
                .cred_epoch = cred_epoch,
            };
            __builtin_memcpy(init.peer, a, 16);
            bpf_map_update_elem(&send_rate_cache, &sk_key, &init, BPF_ANY);
        }
    }
    emit_network_frame(a, host_port, kind, category, ((__u32)family << 8) | wire_proto);
    return 0;
}

SEC("fentry/security_socket_connect")
int BPF_PROG(on_connect, struct socket *sock, void *address, int len) {
    (void)ctx;
    return monitored() ? network(sock, address, len, CONNECT) : 0;
}

SEC("fentry/security_socket_sendmsg")
int BPF_PROG(on_sendmsg, struct socket *sock, struct msghdr *msg) {
    (void)ctx;
    return monitored() ? network(sock, msg->msg_name, msg->msg_namelen, SENDMSG) : 0;
}

// clone and clone3 both use kernel_clone. Inspect the kernel's own flags
// after copy-in so a later userspace edit cannot change this observation.
SEC("fentry/kernel_clone")
int BPF_PROG(on_clone, struct kernel_clone_args *args) {
    (void)ctx;
    if ((args->flags & CLONE_NEWUSER) && monitored() && telemetry_allow(RATE_SYSCALL, 32)) {
        struct frame e = {};
        current(&e, USERNS);
        emit(&e);
    }
    return 0;
}

static __always_inline int mem_event_kind(int is_mprotect, unsigned long prot, unsigned long flags) {
    if (!(prot & PROT_EXEC)) return NUM_KINDS;
    if (prot & PROT_WRITE) return RWX;
    if (is_mprotect) return MPROTECT;
    return (flags & MAP_ANONYMOUS) ? ANON_EXEC : NUM_KINDS;
}

#if defined(__TARGET_ARCH_x86) || defined(__TARGET_ARCH_arm64)
// PID 1 (systemd) routinely loads BPF_PROG_TYPE_CGROUP_* programs for unit
// sandboxing (IPAddressDeny=, RestrictAddressFamilies=, DevicePolicy=, etc.).
// Exclude only those cgroup sandbox loads while continuing to audit kernel
// module loads (init_module/finit_module) and non-cgroup BPF loads.
static __always_inline int systemd_cgroup_bpf_load(const void *uattr, unsigned long size) {
    if ((__u32)(bpf_get_current_pid_tgid() >> 32) != 1) return 0;
    if (!uattr || size < sizeof(__u32)) return 0;
    __u32 prog_type = 0;
    if (bpf_probe_read_user(&prog_type, sizeof(prog_type), uattr) < 0) return 0;
    return is_cgroup_bpf_prog(prog_type);
}
#endif

// Native x86-64, x32, IA32 compatibility, and aarch64 syscall ABI normalization (H9).
// Maps critical syscalls into the canonical telemetry path across architectures.
// Note: userfaultfd is intentionally not aliased to VM_WRITEV because Proton/Wine,
// QEMU live migration, and JVM/GC runtimes invoke it routinely without cross-process writes.
SEC("tp_btf/sys_enter")
int BPF_PROG(on_syscall, struct pt_regs *regs, long id) {
    (void)ctx;
    int kind = NUM_KINDS;
    __u8 covert_family = 0;
#if defined(__TARGET_ARCH_x86)
    if (regs->cs == 0x23) {
        // IA32 compatibility ABI (__USER32_CS): linux/arch/x86/entry/syscalls/syscall_32.tbl
        switch (id) {
        case 356: kind = MEMFD; break;       // __NR_ia32_memfd_create
        case 447: kind = MEMFD; break;       // __NR_ia32_memfd_secret
        case 358: kind = EXECVEAT; break;    // __NR_ia32_execveat
        case 26:  kind = PTRACE; break;      // __NR_ia32_ptrace
        case 347: kind = PTRACE; break;      // __NR_ia32_process_vm_readv
        case 438: kind = PTRACE; break;      // __NR_ia32_pidfd_getfd
        case 348: kind = VM_WRITEV; break;   // __NR_ia32_process_vm_writev
        case 425: kind = IO_URING; break;    // __NR_ia32_io_uring_setup
        case 128:                            // __NR_ia32_init_module
        case 350: kind = MODULE; break;      // __NR_ia32_finit_module
        case 359:                            // __NR_ia32_socket (domain = ebx)
            if (!is_covert_family((__u16)regs->bx)) return 0;
            covert_family = (__u8)regs->bx;
            kind = CONNECT;
            break;
        case 357:                            // __NR_ia32_bpf (cmd=ebx, uattr=ecx, size=edx)
            if ((__u32)regs->bx != BPF_PROG_LOAD) return 0;
            if (systemd_cgroup_bpf_load((const void *)(unsigned long)(__u32)regs->cx,
                                        (__u32)regs->dx))
                return 0;
            kind = MODULE;
            break;
        case 310:                            // __NR_ia32_unshare (arg1 = ebx)
            if (!(regs->bx & CLONE_NEWUSER)) return 0;
            kind = USERNS;
            break;
        case 192:                            // __NR_ia32_mmap2 (prot = edx, flags = esi)
            kind = mem_event_kind(0, regs->dx, regs->si);
            if (kind == NUM_KINDS) return 0;
            break;
        case 125:                            // __NR_ia32_mprotect (prot = edx)
        case 380:                            // __NR_ia32_pkey_mprotect (prot = edx)
            kind = mem_event_kind(1, regs->dx, 0);
            if (kind == NUM_KINDS) return 0;
            break;
        default: return 0;
        }
    } else if (regs->cs == 0x33) {
        // Strip __X32_SYSCALL_BIT (0x40000000) so x32 syscalls cannot evade detection.
        long nr = id & ~0x40000000L;
        switch (nr) {
        case __NR_memfd_create:
        case 447: kind = MEMFD; break;       // memfd_secret (x86-64 / x32)
        case __NR_execveat:
        case 545: kind = EXECVEAT; break;    // x32 execveat
        case __NR_ptrace:
        case 521:                            // x32 ptrace
        case 310:                            // __NR_process_vm_readv
        case 539:                            // x32 process_vm_readv (unistd_x32.h)
        case 438: kind = PTRACE; break;      // pidfd_getfd (x86-64 / x32)
        case __NR_process_vm_writev:
        case 540:                            // x32 process_vm_writev (unistd_x32.h)
            kind = VM_WRITEV;
            break;
        case __NR_io_uring_setup: kind = IO_URING; break;
        case __NR_init_module:
        case __NR_finit_module: kind = MODULE; break;
#ifdef __NR_socket
        case __NR_socket:
            if (!is_covert_family((__u16)regs->di)) return 0;
            covert_family = (__u8)regs->di;
            kind = CONNECT;
            break;
#endif
#ifdef __NR_bpf
        case __NR_bpf:
            if ((__u32)regs->di != BPF_PROG_LOAD) return 0;
            if (systemd_cgroup_bpf_load((const void *)(unsigned long)regs->si, (__u32)regs->dx))
                return 0;
            kind = MODULE;
            break;
#endif
        case __NR_unshare:
            if (!(regs->di & CLONE_NEWUSER)) return 0;
            kind = USERNS;
            break;
        case __NR_mmap:
            kind = mem_event_kind(0, regs->dx, regs->r10);
            if (kind == NUM_KINDS) return 0;
            break;
        case __NR_mprotect:
        case __NR_pkey_mprotect:
            kind = mem_event_kind(1, regs->dx, 0);
            if (kind == NUM_KINDS) return 0;
            break;
        default: return 0;
        }
    } else {
        return 0;
    }
#elif defined(__TARGET_ARCH_arm64)
    // Linux asm-generic/unistd.h canonical AArch64 syscall numbers.
    switch (id) {
    case 279: kind = MEMFD; break;           // __NR_memfd_create
    case 447: kind = MEMFD; break;           // __NR_memfd_secret
    case 281: kind = EXECVEAT; break;        // __NR_execveat
    case 117: kind = PTRACE; break;          // __NR_ptrace
    case 270: kind = PTRACE; break;          // __NR_process_vm_readv
    case 438: kind = PTRACE; break;          // __NR_pidfd_getfd
    case 271: kind = VM_WRITEV; break;       // __NR_process_vm_writev
    case 425: kind = IO_URING; break;        // __NR_io_uring_setup
    case 105:                                // __NR_init_module
    case 273: kind = MODULE; break;          // __NR_finit_module
    case 198:                                // __NR_socket
        if (!is_covert_family((__u16)PT_REGS_PARM1(regs))) return 0;
        covert_family = (__u8)PT_REGS_PARM1(regs);
        kind = CONNECT;
        break;
    case 280:                                // __NR_bpf
        if ((__u32)PT_REGS_PARM1(regs) != BPF_PROG_LOAD) return 0;
        if (systemd_cgroup_bpf_load((const void *)(unsigned long)PT_REGS_PARM2(regs),
                                    (__u32)PT_REGS_PARM3(regs)))
            return 0;
        kind = MODULE;
        break;
    case 97:                                 // __NR_unshare
        if (!(PT_REGS_PARM1(regs) & CLONE_NEWUSER)) return 0;
        kind = USERNS;
        break;
    case 222:                                // __NR_mmap
        kind = mem_event_kind(0, PT_REGS_PARM3(regs), PT_REGS_PARM4(regs));
        if (kind == NUM_KINDS) return 0;
        break;
    case 226:                                // __NR_mprotect
    case 288:                                // __NR_pkey_mprotect
        kind = mem_event_kind(1, PT_REGS_PARM3(regs), 0);
        if (kind == NUM_KINDS) return 0;
        break;
    default: return 0;
    }
#else
    (void)regs;
    (void)id;
    return 0;
#endif
    if (kind == NUM_KINDS) return 0;
    if (monitored()) {
        if (covert_family) {
            if (!telemetry_allow(RATE_CONNECT, 32)) return 0;
            struct frame e = {};
            current(&e, CONNECT);
            e.category = UDP;
            e.family = covert_family;
            e.port = 0;
            e.protocol = 0;
            emit(&e);
            return 0;
        }
        __u32 bucket = (kind == MPROTECT || kind == ANON_EXEC || kind == RWX)
            ? RATE_MEM : RATE_SYSCALL;
        __u32 limit = bucket == RATE_MEM ? 16 : 32;
        if (!telemetry_allow(bucket, limit)) return 0;
        struct frame e = {};
        current(&e, kind);
        emit(&e);
    } else if ((kind == MEMFD || kind == PTRACE || kind == VM_WRITEV ||
                kind == MODULE || kind == IO_URING) && privileged_audit()) {
        struct frame e = {};
        current(&e, kind);
        emit(&e);
    }
    return 0;
}

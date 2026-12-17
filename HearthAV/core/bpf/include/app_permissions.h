// SPDX-License-Identifier: GPL-2.0-only
#pragma once
struct app_endpoint {
    __u64 cgroup;
    __u32 uid;
    __u16 port;
    __u8 family, reserved;
    __u8 ip[16];
};
_Static_assert(sizeof(struct app_endpoint)==32,"app endpoint ABI");
struct app_window { __u64 end; __u64 once; };
MAP(app_permissions,HASH,struct app_endpoint,struct app_window,32,0);

static __noinline int app_retry(struct dns_key *k, __u16 port) {
    struct app_endpoint key={.cgroup=bpf_get_current_cgroup_id(),
        .uid=(__u32)bpf_get_current_uid_gid(),.port=port,.family=k->family};
    __builtin_memcpy(key.ip,k->ip,16);
    struct app_window *value=bpf_map_lookup_elem(&app_permissions,&key);
    if (!value || value->end <= bpf_ktime_get_boot_ns()) return 0;
    // Exactly one successful delete wins, even on concurrent retries.
    return !value->once || !bpf_map_delete_elem(&app_permissions,&key);
}

// SPDX-License-Identifier: GPL-2.0-only
// Cgroup-SKB runs with the local socket in both directions. Unlike a
// device-wide TC mirror, no guessing from a reused port, process name or
// address tuple is needed, even with loopback, veth and interface churn.
#include "include/wall.h"

// Read at most six extension headers. Parse UDP/TCP on first IPv4/IPv6
// fragments (frag_state == 1) and flag trailing fragments (frag_state == 2)
// so hw_packet() still enforces HW_DENY/HW_THROTTLE and byte accounting via skb->sk.
static __noinline int hw_transport(struct __sk_buff *skb, struct hw_header *h, int *frag_state) {
    __u8 ip[40];
    __u32 length = skb->len;
    __u32 offset;
    *frag_state = 0;
    if (skb->protocol == bpf_htons(0x0800)) {
        if (bpf_skb_load_bytes(skb,0,ip,20) || (ip[0] >> 4) != 4) return -1;
        offset = (ip[0] & 15) * 4;
        if (offset < 20) return -1;
        h->family = 2;
        h->protocol = ip[9];
        __builtin_memcpy(h->remote,ip+(h->ingress ? 12 : 16),4);
        __builtin_memcpy(h->local,ip+(h->ingress ? 16 : 12),4);
        if ((ip[6] & 0x1f) || ip[7]) {
            if (h->protocol != 6 && h->protocol != 17) return 0;
            if (offset > length || length - offset > (1U << 20)) return -1;
            h->payload_len = length - offset;
            *frag_state = 2;
            return offset;
        }
        if (ip[6] & 0x20) *frag_state = 1;
    } else if (skb->protocol == bpf_htons(0x86dd)) {
        if (bpf_skb_load_bytes(skb,0,ip,40) || (ip[0] >> 4) != 6) return -1;
        h->family = 10;
        h->protocol = ip[6];
        __builtin_memcpy(h->remote,ip+(h->ingress ? 8 : 24),16);
        __builtin_memcpy(h->local,ip+(h->ingress ? 24 : 8),16);
        offset = 40;
#pragma clang loop unroll(disable)
        for (int i = 0; i < 6; i++) {
            if (h->protocol == 44) {
                __u8 frag[8];
                if (bpf_skb_load_bytes(skb,offset,frag,8)) return -1;
                offset += 8;
                h->protocol = frag[0];
                __u16 frag_off = ((__u16)frag[2] << 8) | (frag[3] & 0xf8);
                if (frag_off) {
                    if (offset > length || length - offset > (1U << 20)) return -1;
                    h->payload_len = length - offset;
                    *frag_state = 2;
                    return offset;
                }
                if (frag[3] & 1) *frag_state = 1;
                continue;
            }
            if (h->protocol != 0 && h->protocol != 43 && h->protocol != 60) break;
            __u8 ext[2];
            if (bpf_skb_load_bytes(skb,offset,ext,2)) return -1;
            offset += ((__u32)ext[1]+1)*8;
            h->protocol = ext[0];
        }
        if (h->protocol == 0 || h->protocol == 43 || h->protocol == 44 || h->protocol == 60)
            return -1;
    } else return 0;
    __u8 t[20];
    if (h->protocol == 6) {
        if (bpf_skb_load_bytes(skb,offset,t,20) || (t[12] >> 4) < 5) return -1;
        offset += (t[12] >> 4)*4;
        h->tcp_flags = t[13];
        __be32 seq;
        __builtin_memcpy(&seq,t+4,4);
        h->seq = bpf_ntohl(seq);
    } else if (h->protocol == 17) {
        if (bpf_skb_load_bytes(skb,offset,t,8)) return -1;
        offset += 8;
    } else return 0;
    if (offset > length || length-offset > (1U << 20)) return -1;
    __u16 source = ((__u16)t[0]<<8)|t[1], dest = ((__u16)t[2]<<8)|t[3];
    if (!source || !dest) return 0;
    h->port = h->ingress ? source : dest;
    h->local_port = h->ingress ? dest : source;
    h->payload_len = length-offset;
    return offset;
}

enum hw_capture_kind { HW_UNKNOWN, HW_NONE, HW_TLS, HW_SSH, HW_DNS };

// Only accept a possible protocol prefix. Check the remaining bytes even
// when the prefix is split across writes. Any mismatch ends this tap.
static __always_inline int hw_prefix(struct __sk_buff *skb, __u32 kind,
                                     __u32 offset, __u32 index, __u32 len) {
    if (index > 3) return 0;
    __u32 n = len < 4-index ? len : 4-index;
    __u32 piece = 0;
    barrier_var(n);
    if (!n || n > 4 || bpf_skb_load_bytes(skb,offset,&piece,n)) return 0;
    // A single bounded read avoids one verifier branch per byte. Move the
    // fragment into position in the four-byte prefix (x86-64 wire ABI).
    __u32 mask = (0xffffffffU >> ((4-n)*8)) << (index*8);
    piece = (piece << (index*8)) & mask;
    if (kind == HW_TLS)
        return !((piece ^ 0x0316) & mask & 0xffff) && (piece & 0xff0000) <= 0x040000;
    return (piece & mask) == (0x2d485353U & mask); // SSH-
}

// Other traffic is represented by timing and length only. Use the atomic
// byte counter to bound aggregate capture even under concurrent writes.
// For DNS over UDP apply the datagram bound to each sampled message.
static __always_inline __u32 hw_capture(struct __sk_buff *skb, const struct hw_header *h,
                                        struct hw_dir *dir, __u32 offset, __u64 consumed) {
    __u32 n = h->payload_len;
    if (!n) return 0;
    if (h->protocol == 17) {
        if (n > HW_DATAGRAM) return 0;
        if (h->port == 53) return n;
        // Public long-header classification only. Never inspect a
        // protected field or assume the packet is authentic.
        __u8 header[5];
        if (h->ingress || n < 1200 || consumed > HW_CAPTURE-n ||
            bpf_skb_load_bytes(skb,offset,header,5)) return 0;
        __be32 version;
        __builtin_memcpy(&version,header+1,4);
        __u8 kind = header[0] & 0xf0;
        return (kind == 0xc0 && version == bpf_htonl(1)) ||
               (kind == 0xd0 && version == bpf_htonl(0x6b3343cf)) ? n : 0;
    }
    if (consumed >= HW_CAPTURE) return 0;
    if (!consumed) {
        __u8 first;
        if (bpf_skb_load_bytes(skb,offset,&first,1)) return 0;
        dir->kind = h->port == 53 ? HW_DNS :
            first == 0x16 ? HW_TLS : first == 'S' ? HW_SSH : HW_NONE;
    }
    __u32 kind = dir->kind;
    if (kind != HW_DNS) {
        if (kind != HW_TLS && kind != HW_SSH) return 0;
        if (consumed < 4 && !hw_prefix(skb,kind,offset,consumed,n)) {
            dir->kind = HW_NONE;
            return 0;
        }
    }
    return n > HW_CAPTURE-consumed ? HW_CAPTURE-consumed : n;
}

static __noinline void hw_publish(struct __sk_buff *skb, struct hw_header *h,
                                  struct hw_dir *dir, __u32 offset, int metadata_only) {
    __u64 packets = __sync_fetch_and_add(&dir->packets,1);
    __u64 consumed = __sync_fetch_and_add(&dir->bytes,h->payload_len);
    // Keep small flows and handshake fragments at full resolution. For
    // bulk traffic keep periodic metadata without flooding the reactor.
    if (packets >= 64 && h->ts - dir->sampled_at < 100000000ULL &&
        (metadata_only || h->protocol != 6 || dir->kind == HW_NONE || consumed >= HW_CAPTURE)) return;
    dir->sampled_at = h->ts;
    __u32 key = 0;
    struct hw_record *record = bpf_map_lookup_elem(&hw_scratch,&key);
    if (!record) { HW_COUNT(dropped); return; }
    __u64 size = metadata_only ? 0 : hw_capture(skb,h,dir,offset,consumed);
    barrier_var(size);
    if (size > HW_CAPTURE) size = 0;
    if (size && bpf_skb_load_bytes(skb,offset,record->payload,size)) {
        HW_COUNT(malformed);
        size = 0;
    }
    h->captured = size;
    record->h = *h;
    __u64 rb_flags = BPF_RB_FORCE_WAKEUP;
    __u32 zero = 0;
    const __u32 *bat = bpf_map_lookup_elem(&rb_battery_mode, &zero);
    int tainted = (h->taint_flags & (MEMFD_ORIGIN | AGENT_LINEAGE | DOWNLOAD_ORIGIN | HW_FD_RECEIVED)) != 0;
    if (bat && *bat && !tainted) {
        struct wake_state *ws = bpf_map_lookup_elem(&hw_wake_state, &zero);
        __u64 avail = bpf_ringbuf_query(&hw_samples, BPF_RB_AVAIL_DATA);
        if (ws && avail < RB_WAKE_WATERMARK_BYTES &&
            h->ts >= ws->last_wake_ns &&
            h->ts - ws->last_wake_ns < RB_WAKE_INTERVAL_NS) {
            rb_flags = BPF_RB_NO_WAKEUP;
        } else if (ws) {
            ws->last_wake_ns = h->ts;
        }
    }
    if (bpf_ringbuf_output(&hw_samples,record,sizeof(*h)+size,rb_flags)) HW_COUNT(dropped);
    else HW_COUNT(sampled);
}

// Only fresh confirmations of a socket-originated flow can count
// toward ingress cross-view totals. Keep keys private to this generation.
static __noinline void hw_remember(const struct hw_header *h, __u32 revision) {
    struct hw_tuple tuple = {.port=h->port,.local_port=h->local_port,
        .family=h->family,.protocol=h->protocol};
    __builtin_memcpy(tuple.local,h->local,16);
    __builtin_memcpy(tuple.remote,h->remote,16);
    struct hw_seen seen = {.ts=h->ts,.revision=revision};
    bpf_map_update_elem(&hw_outgoing,&tuple,&seen,BPF_ANY);
}

// A throttle is a bounded 256 KiB/s egress policer. Keep control-only
// frames moving. Never busy-wait, sleep, hold a socket lock or redirect.
static __always_inline int hw_police(struct hw_flow *flow, __u64 now, __u32 bytes) {
    __u64 next = flow->next_send;
    if (now < next) return 1;
    __u64 charge = (__u64)bytes * 3815;
    if (charge > 250000000ULL) charge = 250000000ULL;
    flow->next_send = now+charge;
    return 0;
}

static __always_inline int hw_packet(struct __sk_buff *skb, int ingress) {
    __u32 revision = hw_revision();
    if (!(revision & 3)) return 1;
    struct bpf_sock *sk = skb->sk;
    if (!sk) return 1;
    sk = bpf_sk_fullsock(sk);
    if (!sk) return 1;
    struct hw_identity *id = bpf_sk_storage_get(&hw_identity,sk,0,0);
    if (!id) return 1;
    __u64 cookie = bpf_get_socket_cookie(skb);
    if (!cookie || id->uid != bpf_get_socket_uid(skb)) {
        HW_COUNT(unattributed);
        return 1;
    }
    if (!id->cookie) id->cookie = cookie;
    struct hw_header h = {.ts=bpf_ktime_get_ns(),.start=id->start,.cgroup=id->cgroup,
        .cookie=cookie,.lineage=id->lineage,.exe=id->exe,.uid=id->uid,.pid=id->pid,
        .taint_flags=id->taint_flags,.ingress=ingress,.version=1};
    // Only the current authoritative leaf binding may identify a
    // supervised job, including after an administrator unbinds a zone.
    __u32 *zone = bpf_map_lookup_elem(&agent_cgroups,&h.cgroup);
    if (zone) {
        h.zone_id = *zone;
        h.taint_flags |= AGENT_LINEAGE;
    }
    int frag_state = 0;
    int offset = hw_transport(skb,&h,&frag_state);
    if (offset < 0) { HW_COUNT(malformed); return 1; }
    if (!offset) return 1;
    // Exclude local service traffic except client-attributed DNS stub queries
    // (127.0.0.1:53, 127.0.0.53:53, 127.0.0.54:53, ::1:53) so systemd-resolved
    // never masks the caller. Non-53 loopback and DoT/DoH proxies remain outside
    // this stub-attribution scope; hw_publish() rate-limits bulk flows (>=64 pkts/100ms).
    if (h.family == 2 && h.remote[0] == 127) {
        int is_local_dns = h.port == 53 && h.remote[1] == 0 && h.remote[2] == 0 &&
                           (h.remote[3] == 53 || h.remote[3] == 54 || h.remote[3] == 1);
        if (!is_local_dns) return 1;
    }
    if (h.family == 10 && h.remote[15] == 1) {
        __u32 nonzero = 0;
#pragma unroll
        for (int i = 0; i < 15; i++) nonzero |= h.remote[i];
        if (!nonzero && h.port != 53) return 1;
    }
    // Retain sampling under the socket's original tainted identity even across
    // cross-lineage execve (id->shared > 1) so fork()+execve(/bin/sh) or
    // SCM_RIGHTS handoff cannot blind HearthWall on tainted actors (RV-B-05).
    int tainted_owner = (id->taint_flags != 0) ||
        (h.taint_flags & (MEMFD_ORIGIN | AGENT_LINEAGE | DOWNLOAD_ORIGIN | HW_FD_RECEIVED)) != 0;
    if (frag_state == 1) {
        id->frag_port = h.port;
        id->frag_local_port = h.local_port;
    } else if (frag_state == 2) {
        if (h.protocol != 6 && h.protocol != 17) {
            h.protocol = (__u8)sk->protocol;
            if (h.protocol != 6 && h.protocol != 17) return 1;
        }
        int unconnected_udp = (h.protocol == 17 && !sk->dst_port);
        h.port = sk->dst_port ? bpf_ntohs(sk->dst_port) : id->frag_port;
        h.local_port = sk->src_port ? (__u16)sk->src_port : id->frag_local_port;
        const struct hw_rule *r = hw_policy(id,revision,cookie);
        // For unconnected UDP sockets (sk->dst_port == 0), match trailing fragments
        // against hw_target_ip() so concurrent sends to another peer cannot overwrite
        // id->frag_port and evade active HW_DENY/HW_THROTTLE rules (RV-B-12).
        int matched = r && ((unconnected_udp || !h.port) ?
            hw_target_ip(r,h.family,h.protocol,h.remote) :
            hw_target(r,h.family,h.protocol,h.port,h.remote));
        int action = matched ? r->action : 0;
        if (action == HW_DENY) {
            HW_COUNT(denied);
            return 0;
        }
        __u16 flow_port = (unconnected_udp && matched && r->port)
            ? r->port
            : (h.port ? h.port : (matched ? r->port : 0));
        if (flow_port) {
            h.port = flow_port;
            struct hw_peer fkey = {.cookie=cookie,.port=flow_port,.protocol=h.protocol,.family=h.family};
            __builtin_memcpy(fkey.remote,h.remote,16);
            struct hw_flow *flow = bpf_map_lookup_elem(&hw_flows,&fkey);
            if ((!flow || flow->revision != revision) && !ingress) {
                struct hw_flow initial = {.revision=revision,.owner_start=h.start,.uid=h.uid};
                bpf_map_update_elem(&hw_flows,&fkey,&initial,BPF_ANY);
                flow = bpf_map_lookup_elem(&hw_flows,&fkey);
            }
            if (flow && flow->revision == revision) {
                if (!ingress && action == HW_THROTTLE && hw_police(flow,h.ts,h.payload_len)) {
                    HW_COUNT(throttled);
                    return 0;
                }
                struct hw_dir *dir = ingress ? &flow->rx : &flow->tx;
                if ((id->shared <= 1 || tainted_owner) && h.local_port) {
                    // Publish metadata-only sample (captured=0, payload_len=h.payload_len)
                    // so userspace observes full fragmented UDP exfiltration volume (RV-B-12).
                    hw_publish(skb,&h,dir,offset,1);
                } else {
                    __sync_fetch_and_add(&dir->packets,1);
                    __sync_fetch_and_add(&dir->bytes,h.payload_len);
                }
            }
        }
        return 1;
    }
    struct hw_peer key = {.cookie=cookie,.port=h.port,.protocol=h.protocol,.family=h.family};
    __builtin_memcpy(key.remote,h.remote,16);
    const struct hw_rule *r = hw_policy(id,revision,cookie);
    int action = r && hw_target(r,h.family,h.protocol,h.port,h.remote) ? r->action : 0;
    if (action == HW_DENY && (h.payload_len || h.protocol == 17)) {
        HW_COUNT(denied);
        return 0;
    }
    // Cross-lineage shared sockets (id->shared > 1) suppress attributed samples
    // only for untainted owners; tainted owners (MEMFD/AGENT/DOWNLOAD) retain
    // sampling under their original tainted identity (RV-B-05).
    if (id->shared > 1 && !tainted_owner && !id->taint_flags) {
        if (!ingress && action == HW_THROTTLE && (h.payload_len || h.protocol != 6)) {
            struct hw_flow *flow = bpf_map_lookup_elem(&hw_flows,&key);
            if (!flow || flow->revision != revision) {
                struct hw_flow initial = {.revision=revision,.owner_start=h.start,.uid=h.uid};
                bpf_map_update_elem(&hw_flows,&key,&initial,BPF_ANY);
                flow = bpf_map_lookup_elem(&hw_flows,&key);
            }
            if (flow && hw_police(flow,h.ts,h.payload_len)) {
                HW_COUNT(throttled);
                return 0;
            }
        }
        return 1;
    }
    struct hw_flow *flow = bpf_map_lookup_elem(&hw_flows,&key);
    if (!flow || flow->revision != revision) {
        if (ingress) return 1;
        hw_remember(&h,revision);
        struct hw_flow initial = {.revision=revision,.owner_start=h.start,.uid=h.uid};
        bpf_map_update_elem(&hw_flows,&key,&initial,BPF_ANY);
        flow = bpf_map_lookup_elem(&hw_flows,&key);
        if (!flow) { HW_COUNT(dropped); return 1; }
    }
    if (!h.payload_len && h.protocol == 6) return 1;
    if (!ingress && action == HW_THROTTLE && hw_police(flow,h.ts,h.payload_len)) {
        HW_COUNT(throttled);
        return 0;
    }
    hw_publish(skb,&h,ingress ? &flow->rx : &flow->tx,offset,0);
    return 1;
}
SEC("cgroup_skb/egress")
int wall_egress(struct __sk_buff *skb) { return hw_packet(skb,0); }
SEC("cgroup_skb/ingress")
int wall_ingress(struct __sk_buff *skb) { return hw_packet(skb,1); }

SEC("sockops")
int wall_sockops(struct bpf_sock_ops *ops) {
    if (!(hw_revision() & 3) || !ops->sk) return 1;
    struct hw_identity *id = bpf_sk_storage_get(&hw_identity,ops->sk,0,0);
    if (!id || (id->shared > 1 && !id->taint_flags))
        return 1;
    if (ops->op == BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB) {
        HW_COUNT(established);
        bpf_sock_ops_cb_flags_set(ops,ops->bpf_sock_ops_cb_flags | BPF_SOCK_OPS_RETRANS_CB_FLAG);
    } else if (ops->op == BPF_SOCK_OPS_RETRANS_CB) HW_COUNT(retransmits);
    return 1;
}

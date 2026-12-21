// SPDX-License-Identifier: GPL-2.0-only
// One ELF, one map namespace, one loader. No cross-loader map reuse.
#include <linux/bpf.h>
#include <linux/errno.h>
#include <linux/fcntl.h>
#include <linux/magic.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#ifndef __VMLINUX_H__
#define __VMLINUX_H__
#endif
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>
#include "include/core_types.h"
#include "include/hearth_maps.h"
#include "sensor.bpf.c"
#include "gate.bpf.c"
#include "self.bpf.c"
#include "net_lsm.bpf.c"
#include "wall_identity.bpf.c"
#include "wall_packets.bpf.c"
#include "wall_xdp.bpf.c"
#include "net_cgroup_fallback.bpf.c"
#include "sock_kill.bpf.c"
char LICENSE[] SEC("license") = "GPL";

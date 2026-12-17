// SPDX-License-Identifier: GPL-2.0-only
#include <linux/types.h>
#include "gate.h"

struct zone { struct component key; __u32 scope; };
extern const struct zone zones[];

int configure(int argc, char *const argv[], struct policy *p, int pins[MAX_GRANTS]);
int changed(int argc, char *const argv[], const struct policy *p);

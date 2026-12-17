// SPDX-License-Identifier: GPL-2.0-only
#include <linux/types.h>
#include "gate.h"

int configure(int argc, char *const argv[], struct policy *p, int pins[MAX_GRANTS]);
int changed(int argc, char *const argv[], const struct policy *p);

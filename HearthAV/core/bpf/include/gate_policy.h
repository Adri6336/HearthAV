// SPDX-License-Identifier: GPL-2.0-only
#pragma once
// Keep legacy scopes separate from the event vocabulary.
#define OTHER GATE_OTHER
#define STARTUP GATE_STARTUP
#define PTRACE GATE_PTRACE
#define component gate_component
#define classify gate_classify
#include "../../../confinement/lsm/policy.h"
#undef classify
#undef component
#undef PTRACE
#undef STARTUP
#undef OTHER

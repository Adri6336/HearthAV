#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

gcc -std=c11 -O2 -Wall -Wextra -Werror twin_watchdog.c -o twin_watchdog
chmod 0755 twin_watchdog
echo "Built: $SCRIPT_DIR/twin_watchdog"

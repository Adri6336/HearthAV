#!/usr/bin/env bash
set -euo pipefail

umask 022

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Resolve hi_core.c directory: explicit env/arg > ../blue > ../src
CORE_DIR="${HI_CORE_DIR:-}"
SINGLE_ITERS="${1:-40000}"
THREADS="${2:-4}"
SEED="${3:-20261220}"

if [[ -z "${CORE_DIR}" ]]; then
    if [[ -f "${SCRIPT_DIR}/../blue/hi_core.c" ]]; then
        CORE_DIR="${SCRIPT_DIR}/../blue"
    elif [[ -f "${SCRIPT_DIR}/../src/hi_core.c" ]]; then
        CORE_DIR="${SCRIPT_DIR}/../src"
    else
        echo '{"status":"ERROR","detail":"hi_core.c not found in ../blue or ../src"}' >&2
        exit 2
    fi
fi

if [[ ! -f "${CORE_DIR}/hi_core.c" || ! -f "${CORE_DIR}/hi_core.h" ]]; then
    echo "{\"status\":\"ERROR\",\"detail\":\"Missing hi_core.c or hi_core.h in ${CORE_DIR}\"}" >&2
    exit 2
fi

BUILD_TMP="$(mktemp -d /tmp/hi_fuzz_build_XXXXXX)"
cleanup() {
    rm -rf "${BUILD_TMP}"
}
trap cleanup EXIT

FUZZ_BIN="${BUILD_TMP}/fuzz_hi_core_asan"

gcc -std=c11 -D_GNU_SOURCE -O1 -g \
    -fsanitize=address,undefined \
    -fno-omit-frame-pointer \
    -Wall -Wextra -Werror \
    -I"${CORE_DIR}" \
    "${SCRIPT_DIR}/fuzz_hi_core.c" \
    "${CORE_DIR}/hi_core.c" \
    -o "${FUZZ_BIN}" \
    -pthread

export ASAN_OPTIONS="detect_leaks=1:halt_on_error=1:abort_on_error=1:strict_string_checks=1"
export UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1"

"${FUZZ_BIN}" "${SINGLE_ITERS}" "${THREADS}" "${SEED}"

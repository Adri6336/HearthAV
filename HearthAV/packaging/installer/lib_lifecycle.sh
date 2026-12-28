# SPDX-License-Identifier: GPL-2.0-only
# HearthAV Installer Library: lifecycle, cleanup traps, workspaces, disk checks & logging.

WORK_DIR=""
BUILD_WORK_DIR=""
SUDO_KEEPALIVE_PID=""
SUDO_AUTHED=0
LOCK_COPROC_PID=""
LOCK_COPROC_WFD=""
INSTALL_STARTED=0
INSTALL_COMMITTED=0
INSTALL_CHILD=""
SERVICE_SNAPSHOT=""
DOWNLOADS_CREATED=""
CACHE_CREATED=""
NEW_RESCUE=""
PACKAGES_ATTEMPTED=0

cleanup() {
    local rc=$?
    trap - EXIT
    trap '' INT TERM HUP
    set +e
    if [[ -t 1 && ${TERM:-} != dumb ]]; then
        printf '\033[?25h' 2>/dev/null
    fi
    if [[ $INSTALL_STARTED == 1 && $INSTALL_COMMITTED == 0 && $rc != 0 ]]; then
        if [[ -s "$WORK_DIR/installed" ]]; then
            warn "HearthAV was installed before the interruption. Check $LOG_FILE for details."
        else
            local has_tui_error=0
            if [[ ${TUI_ERROR_RENDERED:-0} -eq 1 ]]; then
                has_tui_error=1
            elif [[ ${TUI_ACTIVE:-0} -eq 1 && -f ${TUI_STATE:-} && ! -L ${TUI_STATE:-} ]] &&
                 grep -q '"tone": "fail"' -- "$TUI_STATE" 2>/dev/null; then
                has_tui_error=1
            fi
            if [[ $has_tui_error -eq 1 ]]; then
                printf '%s\n' "Installation stopped (exit $rc). Cleaning up this attempt. Log: $LOG_FILE" >>"$LOG_FILE" 2>/dev/null || true
                warn "Cleaned up this attempt (exit $rc). Full log: $LOG_FILE"
            else
                warn "Installation stopped (exit $rc). Cleaning up this attempt. Log: $LOG_FILE"
            fi
            if [[ -n $SERVICE_SNAPSHOT ]]; then
                "$PY_BIN" -IB "$HEARTH_DIR/src/setup/setup_rollback.py" restore <<<"$SERVICE_SNAPSHOT" >>"$LOG_FILE" 2>&1 ||
                    { printf '%s\n' "Warning: could not restore every service." >>"$LOG_FILE" 2>/dev/null || true
                      [[ $has_tui_error -eq 0 ]] && warn "Could not restore every service. Check $LOG_FILE."; }
            fi
            if [[ -n $DOWNLOADS_CREATED && ! -L $HOME/Downloads &&
                  $(stat -c '%d:%i' -- "$HOME/Downloads" 2>/dev/null) == "$DOWNLOADS_CREATED" ]]; then
                rmdir -- "$HOME/Downloads" 2>/dev/null ||
                    { printf '%s\n' "Warning: kept ~/Downloads because it is in use or no longer empty." >>"$LOG_FILE" 2>/dev/null || true
                      [[ $has_tui_error -eq 0 ]] && warn "Kept ~/Downloads because it is in use or no longer empty."; }
            fi
            if [[ $PACKAGES_ATTEMPTED == 1 ]]; then
                printf '%s\n' "Note: shared system packages, threat databases and build caches may have been updated." >>"$LOG_FILE" 2>/dev/null || true
                [[ $has_tui_error -eq 0 ]] && warn "Shared system packages, threat databases and build caches may have been updated."
            fi
        fi
    fi
    if [[ -n $SUDO_KEEPALIVE_PID ]]; then
        kill "$SUDO_KEEPALIVE_PID" 2>/dev/null
        wait "$SUDO_KEEPALIVE_PID" 2>/dev/null
    fi
    if declare -F revoke_priv_ticket >/dev/null 2>&1; then
        revoke_priv_ticket
    fi
    if declare -F stop_tui_session >/dev/null 2>&1; then
        stop_tui_session 2>/dev/null || true
    fi
    if [[ -n $LOCK_COPROC_WFD ]]; then
        exec {LOCK_COPROC_WFD}>&- 2>/dev/null || true
        LOCK_COPROC_WFD=""
    fi
    if [[ -n $LOCK_COPROC_PID ]]; then
        wait "$LOCK_COPROC_PID" 2>/dev/null || true
        LOCK_COPROC_PID=""
    fi
    local dir
    for dir in "$BUILD_WORK_DIR" "$WORK_DIR"; do
        if [[ -n $dir && -d $dir ]]; then
            rm -rf -- "$dir" || warn "Could not remove installer workspace $dir."
        fi
    done
    if [[ -n $CACHE_CREATED && ! -L $CACHE_DIR &&
          $(stat -c '%d:%i' -- "$CACHE_DIR" 2>/dev/null) == "$CACHE_CREATED" ]]; then
        rmdir -- "$CACHE_DIR" 2>/dev/null || true
    fi
    exit "$rc"
}

cancel_install() {
    trap '' INT TERM HUP
    if [[ -n $INSTALL_CHILD ]]; then
        kill -TERM "$INSTALL_CHILD" 2>/dev/null || true
        wait "$INSTALL_CHILD" 2>/dev/null || true
    fi
    exit "$1"
}

# A signal sent only to the shell must reach the active step. Wait for its
# rollback before removing the bundle, temporary files or sudo credentials.
run_install_step() {
    local rc=0
    "$@" <&0 &
    INSTALL_CHILD=$!
    wait "$INSTALL_CHILD" || rc=$?
    INSTALL_CHILD=""
    return "$rc"
}

register_cleanup_traps() {
    trap cleanup EXIT
    trap 'cancel_install 130' INT
    trap 'cancel_install 143' TERM
    trap 'cancel_install 129' HUP
}

# ── Private mode-0700 workspace (never run shims/scripts from /tmp) ──────────
make_private_workdir() {
    local base="" cache_parent="${CACHE_DIR%/*}"
    # The ISO, Rescue package and bundle can exhaust a laptop's runtime tmpfs.
    # Keep purge work outside the cache that it removes.
    if [[ $CHECK_ONLY -eq 0 && $cache_parent == /* && -d $cache_parent && ! -L $cache_parent &&
            -O $cache_parent && -w $cache_parent ]]; then
        base="$cache_parent"
    elif [[ -n ${XDG_RUNTIME_DIR:-} && -d ${XDG_RUNTIME_DIR} && ! -L ${XDG_RUNTIME_DIR} && -O ${XDG_RUNTIME_DIR} && -w ${XDG_RUNTIME_DIR} ]]; then
        base="$XDG_RUNTIME_DIR"
    else
        base="${TMPDIR:-/tmp}"
    fi
    local dir
    dir=$(mktemp -d "$base/hearthav-work.XXXXXXXX") || return 1
    chmod 0700 "$dir"
    printf '%s' "$dir"
}

make_private_build_workdir() {
    # Stage large build artifacts (core-stage, rescue-out, HearthAV-Setup.run) on disk under
    # $CACHE_DIR ($HOME) instead of $XDG_RUNTIME_DIR tmpfs, preventing ENOSPC on 4-16 GiB RAM
    # hosts and enabling Ubuntu Snap Docker bind mounts.
    if [[ ! -e $CACHE_DIR && ! -L $CACHE_DIR ]]; then
        mkdir -p -- "${CACHE_DIR%/*}"
        if mkdir -m 0700 -- "$CACHE_DIR"; then
            CACHE_CREATED=$(stat -c '%d:%i' -- "$CACHE_DIR")
        fi
    fi
    # Older caches may be readable by other users. A private build subfolder
    # is safe in an owner-controlled parent, but never reuse or seal a public cache.
    local mode
    mode=$(stat -c '%a' -- "$CACHE_DIR" 2>/dev/null || true)
    [[ -d $CACHE_DIR && ! -L $CACHE_DIR && -O $CACHE_DIR && -w $CACHE_DIR &&
       $mode =~ ^7[0145][0145]$ ]] || fail "Unsafe installer cache directory: $CACHE_DIR."
    BUILD_WORK_DIR=$(mktemp -d "$CACHE_DIR/build.XXXXXXXX")
}

check_free_space_mib() {
    local target_dir=$1 min_mib=$2 label=${3:-build workspace}
    local avail_mib=""
    avail_mib=$(LC_ALL=C df -B1 --output=avail -- "$target_dir" 2>/dev/null | awk 'NR==2 && $1 ~ /^[0-9]+$/ {print int($1 / 1048576); exit}' || true)
    if [[ ! $avail_mib =~ ^[0-9]+$ ]]; then
        avail_mib=$(LC_ALL=C df -Pm -- "$target_dir" 2>/dev/null | awk 'NR==2 {for (i=5; i<=NF; i++) if ($i ~ /^[0-9]+%$/ && $(i-1) ~ /^[0-9]+$/ && $(i-2) ~ /^[0-9]+$/ && $(i-3) ~ /^[0-9]+$/) {print $(i-1); exit}}' || true)
    fi
    if [[ ! $avail_mib =~ ^[0-9]+$ ]]; then
        avail_mib=$(LC_ALL=C df -Pm -- "$target_dir" 2>/dev/null | awk 'NR==2 {print $(NF-2)}' || true)
    fi
    if [[ $avail_mib =~ ^[0-9]+$ ]] && (( 10#$avail_mib < 10#$min_mib )); then
        fail "Not enough free disk space in $target_dir for $label (need at least ${min_mib} MiB, only ${avail_mib} MiB available)."
    fi
}

prepare_log() {
    local new_log mode
    mkdir -p -m 0700 "$LOG_DIR"
    mode=$(stat -c '%a' -- "$LOG_DIR" 2>/dev/null || true)
    [[ -d $LOG_DIR && ! -L $LOG_DIR && -O $LOG_DIR && $mode =~ ^7[0145][0145]$ ]] ||
        fail "Unsafe installer log directory: $LOG_DIR."
    # Replace the directory entry without truncating an existing link target.
    new_log=$(mktemp "$LOG_DIR/.install.XXXXXXXX")
    mv -fT -- "$new_log" "$LOG_FILE"
}

_existing_parent_dir() {
    local d
    for d in "$@"; do
        if [[ -d $d ]]; then
            printf '%s' "$d"
            return 0
        fi
    done
    printf '/'
}

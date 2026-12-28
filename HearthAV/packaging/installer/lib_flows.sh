# SPDX-License-Identifier: GPL-2.0-only
# HearthAV Installer Library: main installation pipeline (build, bundle, setup & finalize).

begin_install() {
    acquire_outer_lock
    if [[ $IS_INSTALLED -eq 1 ]] && ! verify_desktop_manifest; then
        warn "Existing desktop runtime manifest drift or __pycache__ tampering detected; refreshing cleanly from verified source."
    fi
    INSTALL_STARTED=1
    start_sudo_keepalive
    SERVICE_SNAPSHOT=$("$PY_BIN" -IB "$HEARTH_DIR/src/setup/setup_rollback.py" snapshot "$@") ||
        fail "Could not record service settings. Check systemd before retrying."
}

# ── Steps 2–4: Build or reuse verified cache ───────────────────────────────
ensure_rust_toolchain() {
    if [[ $OPT_UNIFIED -ne 1 ]]; then
        tui_update --step 1 --status skip --detail "not required" --percent 28 --draw --in-place
        return 0
    fi
    if cargo_is_modern; then
        tui_update --step 1 --status ok --detail "$(rustc --version | awk '{print $1" "$2}') ready" \
            --percent 28 --activity "Using existing Rust toolchain: $(rustc --version)" --draw --in-place
        return 0
    fi
    # Keep bootstrap downloads and the default compiler selection out of
    # ~/.cargo, shell profiles, or global rustup defaults. Reuse a private
    # 0700 cache under $CACHE_DIR/rust-toolchain only when no Cargo config
    # files exist and all directories pass symlink/ownership/mode checks.
    local use_persistent_rust=0 rust_cache_root="$CACHE_DIR/rust-toolchain"
    local rust_cache_up="$CACHE_DIR/rust-toolchain/rustup"
    local rust_cache_cargo="$CACHE_DIR/rust-toolchain/cargo"
    local _safe_rust_cache _rc_d _rc_m _post_ok _rustc_path rust_bin_dir
    if [[ $FORCE_REBUILD -eq 0 ]] && ensure_private_cache_dir; then
        _safe_rust_cache=1
        for _rc_d in "$rust_cache_root" "$rust_cache_up" "$rust_cache_cargo"; do
            if [[ -e $_rc_d || -L $_rc_d ]]; then
                _rc_m=$(stat -c '%a' -- "$_rc_d" 2>/dev/null || true)
                if [[ ! -d $_rc_d || -L $_rc_d || ! -O $_rc_d || $_rc_m != "700" ]]; then
                    _safe_rust_cache=0
                    break
                fi
            fi
        done
        if [[ $_safe_rust_cache -eq 1 ]] &&
           [[ ! -e "$rust_cache_cargo/config" && ! -L "$rust_cache_cargo/config" &&
              ! -e "$rust_cache_cargo/config.toml" && ! -L "$rust_cache_cargo/config.toml" ]]; then
            if mkdir -p -m 0700 -- "$rust_cache_root" "$rust_cache_up" "$rust_cache_cargo" 2>/dev/null; then
                _post_ok=1
                for _rc_d in "$rust_cache_root" "$rust_cache_up" "$rust_cache_cargo"; do
                    _rc_m=$(stat -c '%a' -- "$_rc_d" 2>/dev/null || true)
                    if [[ ! -d $_rc_d || -L $_rc_d || ! -O $_rc_d || $_rc_m != "700" ]]; then
                        _post_ok=0
                        break
                    fi
                done
                if [[ $_post_ok -eq 1 ]]; then
                    export RUSTUP_HOME="$rust_cache_up" CARGO_HOME="$rust_cache_cargo"
                    use_persistent_rust=1
                fi
            fi
        fi
    fi
    if [[ $use_persistent_rust -eq 0 ]]; then
        mkdir -p -m 0700 -- "$BUILD_WORK_DIR/rustup" "$BUILD_WORK_DIR/cargo"
        export RUSTUP_HOME="$BUILD_WORK_DIR/rustup" CARGO_HOME="$BUILD_WORK_DIR/cargo"
    fi
    export RUSTUP_TOOLCHAIN=stable
    if [[ $use_persistent_rust -eq 1 && -d "$rust_cache_cargo/bin" && ! -L "$rust_cache_cargo/bin" && -O "$rust_cache_cargo/bin" ]]; then
        local _cb_mode
        _cb_mode=$(stat -c '%a' -- "$rust_cache_cargo/bin" 2>/dev/null || true)
        if [[ $_cb_mode =~ ^7[0145][0145]$ && -x "$rust_cache_cargo/bin/cargo" && -x "$rust_cache_cargo/bin/rustc" ]]; then
            local _saved_path=$PATH
            export PATH="$rust_cache_cargo/bin:$PATH"
            if cargo_is_modern; then
                tui_update --step 1 --status ok --detail "$(rustc --version | awk '{print $1" "$2}') cached" \
                    --percent 28 --activity "Reusing verified cached Rust toolchain: $(rustc --version)" --draw --in-place
                return 0
            fi
            export PATH="$_saved_path"
        fi
    fi
    if command -v rustup >/dev/null 2>&1; then
        if [[ $use_persistent_rust -eq 1 ]]; then
            _rustc_path=$(rustup which rustc 2>/dev/null || true)
            rust_bin_dir=""
            if [[ -n $_rustc_path && $_rustc_path == /* ]]; then
                rust_bin_dir=$(dirname -- "$_rustc_path")
            fi
            if [[ -n $rust_bin_dir && $rust_bin_dir == /* && -d $rust_bin_dir && ! -L $rust_bin_dir ]]; then
                local _saved_path=$PATH
                export PATH="$rust_bin_dir:$PATH"
                if cargo_is_modern; then
                    tui_update --step 1 --status ok --detail "$(rustc --version | awk '{print $1" "$2}') cached" \
                        --percent 28 --activity "Reusing cached rustup toolchain: $(rustc --version)" --draw --in-place
                    return 0
                fi
                export PATH="$_saved_path"
            fi
        fi
        tui_run --step 1 --pct-start 21 --pct-end 28 \
            --headline "Preparing a temporary Rust toolchain…" \
            -- rustup toolchain install stable --profile minimal --no-self-update
        _rustc_path=$(rustup which rustc 2>/dev/null || true)
        rust_bin_dir=""
        if [[ -n $_rustc_path && $_rustc_path == /* ]]; then
            rust_bin_dir=$(dirname -- "$_rustc_path")
        fi
        if [[ -n $rust_bin_dir && $rust_bin_dir == /* && -d $rust_bin_dir && ! -L $rust_bin_dir ]]; then
            export PATH="$rust_bin_dir:$PATH"
        else
            export PATH="$RUSTUP_HOME/toolchains/stable-$RUST_TARGET/bin:$PATH"
        fi
    else
        RUSTUP_INIT_SH="$BUILD_WORK_DIR/rustup-init.sh"
        tui_run --step 1 --pct-start 21 --pct-end 28 \
            --headline "Preparing a temporary Rust toolchain…" \
            -- /bin/bash -c '
                set -euo pipefail
                out="$1"
                py_bin="$2"
                hearth_dir="$3"
                CURL_HOME=/nonexistent curl -q --proto "=https" --tlsv1.3 -fsSL -o "$out" https://sh.rustup.rs || \
                    CURL_HOME=/nonexistent curl -q --proto "=https" --tlsv1.2 -fsSL -o "$out" https://sh.rustup.rs
                "$py_bin" -IB "$hearth_dir/src/setup/setup_selfprotect.py" verify-bootstrap --script "$out"
                /bin/sh "$out" -y --profile minimal --default-toolchain stable --no-modify-path
            ' _ "$RUSTUP_INIT_SH" "$PY_BIN" "$HEARTH_DIR"
        export PATH="$CARGO_HOME/bin:$PATH"
    fi
    cargo_is_modern || fail "The Unified Core needs Rust 1.85 or newer. Check $LOG_FILE."
}

_resolve_incremental_cargo_cache() {
    local target_dir="$CACHE_DIR/cargo-target" mode
    INC_CARGO_CACHE=""
    [[ $FORCE_REBUILD -eq 0 ]] || return 0
    ensure_private_cache_dir || return 0
    if [[ -e $target_dir || -L $target_dir ]]; then
        mode=$(stat -c '%a' -- "$target_dir" 2>/dev/null || true)
        [[ -d $target_dir && ! -L $target_dir && -O $target_dir && $mode == "700" ]] || return 0
    else
        mkdir -p -m 0700 -- "$target_dir" 2>/dev/null || return 0
    fi
    mode=$(stat -c '%a' -- "$target_dir" 2>/dev/null || true)
    if [[ -d $target_dir && ! -L $target_dir && -O $target_dir && $mode == "700" ]]; then
        INC_CARGO_CACHE="$target_dir"
    fi
}

build_unified_core() {
    CORE_STAGE="$BUILD_WORK_DIR/core-stage"
    BUILD_TMP="$BUILD_WORK_DIR/tmp"
    mkdir -p -m 0700 -- "$BUILD_TMP"
    if [[ $OPT_UNIFIED -eq 1 ]]; then
        BAT_JOBS=4
        BAT_NICE=0
        read -r BAT_JOBS BAT_NICE < <(
            "$PY_BIN" -IB "$HEARTH_DIR/src/setup/setup_platform.py" battery 2>/dev/null | \
            "$PY_BIN" -IB -c 'import json, sys; d = json.load(sys.stdin); print(d.get("cargo_jobs", 4), d.get("nice", 0))' 2>/dev/null || echo "4 0"
        ) || true
        [[ $BAT_JOBS =~ ^[0-9]+$ ]] && (( 10#$BAT_JOBS >= 1 )) || BAT_JOBS=4
        [[ $BAT_NICE =~ ^[0-9]+$ ]] || BAT_NICE=0
        INC_CARGO_CACHE=""
        _resolve_incremental_cargo_cache
        # Failing a requested build must not silently replace a working core
        # with a scanner-only installation. Keep Cargo's temp target on disk via TMPDIR.
        tui_run --step 2 --pct-start 29 --pct-end 52 \
            --headline "Compiling Unified eBPF/Rust Defense Core (battery-paced, -j$BAT_JOBS)…" \
            -- /usr/bin/env TMPDIR="$BUILD_TMP" CARGO_BUILD_JOBS="$BAT_JOBS" HEARTH_CARGO_CACHE="$INC_CARGO_CACHE" \
               /usr/bin/nice -n "$BAT_NICE" /bin/bash -c '"$4" -IB "$1/packaging/build-core.py" --fetch-only --target "$3" && "$4" -IB "$1/packaging/build-core.py" --unified "$2"' _ "$HEARTH_DIR" "$CORE_STAGE" "$RUST_TARGET" "$PY_BIN"
        CORE_BUILT=1
        tui_update --step 2 --status ok --detail "hearthd + hearth-ctl + scan worker" --percent 52 --draw --in-place
    else
        tui_update --step 2 --status skip --detail "unselected" --percent 52 --draw --in-place
    fi
}

build_rescue_and_bundle() {
    if [[ $OPT_RESCUE -eq 1 ]]; then
        OFFLINE_TARGET="$BUILD_WORK_DIR/HearthAV-Offline-amd64.deb"
        OFFLINE_ARGS=()
        [[ $CORE_BUILT -eq 1 ]] && OFFLINE_ARGS+=(--core "$CORE_STAGE")
        tui_run --step 3 --pct-start 53 --pct-end 58 \
            --headline "Building host-matched Offline Boot Scanner companion…" \
            -- /usr/bin/env HEARTH_VERBOSE=1 "$PY_BIN" -IB "$HEARTH_DIR/packaging/build-offline.py" "${OFFLINE_ARGS[@]}" "$OFFLINE_TARGET"
        OFFLINE_DEB=$OFFLINE_TARGET
        verify_companion_deb "$OFFLINE_DEB" "hearthav-offline" || \
            fail "HearthAV-Offline-amd64.deb failed strict script-free .deb verification. Check $LOG_FILE."

        if [[ -n $RESCUE_DEB ]]; then
            tui_update --activity "Reusing verified local Debian Live Rescue image: $(basename "$RESCUE_DEB")" --percent 64 --draw --in-place
        else
            if ! _trusted_docker_bin >/dev/null 2>&1; then
                fail "Debian Live Offline Recovery requires Docker (docker.io), but a trusted docker binary is not available. Install docker.io and re-run ./install-hearthav.sh. Full log: $LOG_FILE"
            fi
            tui_run --step 3 --pct-start 58 --pct-end 60 \
                --headline "Waiting for FreshClam threat databases before building Debian Live Rescue…" \
                -- /bin/bash -c "$wait_clamav_dbs_cmd" _ "$PRIV_TOOL" "$PRIV_OPT"
            RESCUE_OUT="$BUILD_WORK_DIR/rescue-out"
            RESCUE_ARGS=(--deb-only)
            [[ $CORE_BUILT -eq 1 ]] && RESCUE_ARGS+=(--core "$CORE_STAGE")
            [[ $FORCE_REBUILD -eq 1 ]] && RESCUE_ARGS+=(--refresh)
            if [[ -z $RESCUE_PATH ]]; then
                RESCUE_PATH=$(prepare_docker_path) || \
                    fail "Docker daemon did not become ready for Debian Live Rescue. Check 'sudo systemctl status docker' and $LOG_FILE."
            fi
            tui_run --step 3 --pct-start 60 --pct-end 68 \
                --headline "Building Debian Live Rescue image in Docker (~5 min on first run)…" \
                -- /usr/bin/env PATH="$RESCUE_PATH" "$PY_BIN" -IB "$HEARTH_DIR/packaging/build-rescue.py" "${RESCUE_ARGS[@]}" "$RESCUE_OUT"
            [[ -f "$RESCUE_OUT/HearthAV-Rescue-amd64.deb" ]] || \
                fail "build-rescue.py finished without producing HearthAV-Rescue-amd64.deb. Check $LOG_FILE."
            RESCUE_DEB="$RESCUE_OUT/HearthAV-Rescue-amd64.deb"
            verify_companion_deb "$RESCUE_DEB" "hearthav-rescue" || \
                fail "build-rescue.py output failed strict script-free .deb verification. Check $LOG_FILE."
            NEW_RESCUE="$RESCUE_DEB"
        fi
    else
        OFFLINE_DEB=""
        RESCUE_DEB=""
    fi

    BUILD_SETUP_ARGS=()
    [[ $CORE_BUILT -eq 1 ]] && BUILD_SETUP_ARGS+=(--core "$CORE_STAGE")
    [[ -n $OFFLINE_DEB ]]   && BUILD_SETUP_ARGS+=(--offline "$OFFLINE_DEB")
    [[ -n $RESCUE_DEB ]]    && BUILD_SETUP_ARGS+=(--rescue "$RESCUE_DEB")

    tui_run --step 3 --pct-start 68 --pct-end 72 \
        --headline "Packaging verified local HearthAV installer bundle…" \
        -- "$PY_BIN" -IB "$HEARTH_DIR/packaging/build-setup.py" "${BUILD_SETUP_ARGS[@]}" "$SETUP_BUNDLE"

    if [[ $OPT_RESCUE -eq 1 ]]; then
        tui_update --step 3 --status ok --detail "Debian Live Rescue bundled" --percent 72 --draw --in-place
    else
        tui_update --step 3 --status skip --detail "offline recovery disabled" --percent 72 --draw --in-place
    fi
}

# ── Step 5: Install and verify while the previous installation is recoverable.
run_setup_bundle() {
    if [[ ! -e "$HOME/Downloads" && ! -L "$HOME/Downloads" ]]; then
        mkdir -m 0755 -- "$HOME/Downloads"
        DOWNLOADS_CREATED=$(stat -c '%d:%i' -- "$HOME/Downloads")
        tui_update --activity "Created ~/Downloads for download scanning and HearthGate." --draw --in-place
    fi

    SETUP_ARGS=()
    [[ $OPT_ENHANCED -eq 1 ]]   && SETUP_ARGS+=(--enhanced)         || SETUP_ARGS+=(--no-enhanced)
    [[ $OPT_INSPECTOR -eq 1 ]]  && SETUP_ARGS+=(--inspector)        || SETUP_ARGS+=(--no-inspector)
    [[ $OPT_QUARANTINE -eq 1 ]] && SETUP_ARGS+=(--auto-quarantine)  || SETUP_ARGS+=(--no-auto-quarantine)
    [[ $OPT_PAUSE -eq 1 ]]      && SETUP_ARGS+=(--pause-process)    || SETUP_ARGS+=(--no-pause-process)
    [[ $OPT_IMMUNE -eq 1 ]]     && SETUP_ARGS+=(--immune-heal)      || SETUP_ARGS+=(--no-immune-heal)
    [[ $OPT_DESKTOP -eq 1 ]]    && SETUP_ARGS+=(--desktop-shortcut) || SETUP_ARGS+=(--no-desktop-shortcut)
    [[ $OPT_WATCH -eq 1 ]]      && SETUP_ARGS+=(--autostart)        || SETUP_ARGS+=(--no-autostart)
    SETUP_ARGS+=(--desktop-theme "$TUI_THEME")

    EFFECTIVE_GATE="off"
    GATE_SKIPPED_WARNING=""
    if [[ $CORE_BUILT -eq 1 ]]; then
        SETUP_ARGS+=(--unified --wall "$BEST_WALL")
        if [[ $OPT_GATE -eq 1 ]]; then
            if gate_dir_eligible; then
                EFFECTIVE_GATE="enforce"
            else
                GATE_SKIPPED_WARNING="HearthGate was left off because ~ or ~/Downloads is a symlink or writable by others/a shared group. Fix permissions (for example: chmod go-w ~/Downloads) and re-run ./install-hearthav.sh."
                printf 'Warning: %s\n' "$GATE_SKIPPED_WARNING" >>"$LOG_FILE" 2>/dev/null || true
                tui_update --activity "Warning: $GATE_SKIPPED_WARNING" --draw --in-place || true
            fi
        fi
        SETUP_ARGS+=(--gate "$EFFECTIVE_GATE")
    elif [[ $OPT_WATCH -eq 1 ]]; then
        SETUP_ARGS+=(--no-unified)
    else
        SETUP_ARGS+=(--scanner-only)
    fi

    if [[ $OPT_RESCUE -eq 1 && -n $RESCUE_DEB ]]; then
        SETUP_ARGS+=(--offline --rescue)
    else
        SETUP_ARGS+=(--no-offline --no-rescue)
    fi

    PACKAGES_ATTEMPTED=1
    SETUP_ENV=(HEARTH_VERBOSE=1 HEARTH_SOURCE_INSTALL=1 "HEARTH_RESULT=$WORK_DIR/installed")
    if [[ $IS_INSTALLED -eq 1 ]]; then
        issue_installer_maintenance_lease "update" && verify_installer_maintenance_lease "update" ||
            fail "Could not establish verified CLOCK_BOOTTIME maintenance lease for update."
    fi
    # In GUI mode (when an active display exists), do NOT pre-issue a 120s lease before opening the
    # interactive window (Polkit pkexec enforces fresh interactive auth when the user clicks Install).
    # In terminal mode — including headless `--gui` fallback (RC-56) — issue a fresh root-signed lease
    # right before setup_core runs.
    if [[ $USE_GUI -eq 1 && ( -n ${DISPLAY:-} || -n ${WAYLAND_DISPLAY:-} ) ]]; then
        tui_update --step 4 --status running --headline "Opening graphical HearthAV setup window…" --percent 75 --draw --in-place
        run_install_step /usr/bin/env "${SETUP_ENV[@]}" /bin/sh "$SETUP_BUNDLE" "${SETUP_ARGS[@]}" >>"$LOG_FILE" 2>&1
    else
        refresh_priv_ticket
        if [[ $SUDO_AUTHED -eq 1 && -e "$SEAL_DIR/lease.key" ]] &&
           [[ $IS_INSTALLED -eq 1 || -e /etc/hearthd/desktop.json ]]; then
            CORE_UPDATE_LEASE="$WORK_DIR/core-maintenance.lease"
            issue_installer_maintenance_lease "update" "$CORE_UPDATE_LEASE" ||
                fail "Could not issue privileged maintenance lease for Unified Core update."
            SETUP_ENV+=("HEARTH_MAINTENANCE_LEASE=$CORE_UPDATE_LEASE")
        fi
        tui_run --step 4 --pct-start 72 --pct-end 94 \
            --headline "Installing and verifying HearthAV, services and selected protections…" \
            -- /usr/bin/env "${SETUP_ENV[@]}" HEARTH_NONINTERACTIVE_SUDO=1 "HEARTH_CHIME_FILE=$WORK_DIR/chime" /bin/sh "$SETUP_BUNDLE" --terminal --yes "${SETUP_ARGS[@]}"
    fi
}

# ── Step 6: The bundle verifies the selected services and files before it
# releases its backups. Never declare an already committed install failed
# because an optional cache, boot helper or final screen could not be saved.
finalize_post_install() {
    INSTALL_COMMITTED=1
    if [[ ! -f "$WORK_DIR/installed" || -L "$WORK_DIR/installed" ]] ||
       ! grep -qxE '[01]( [01]){8} [012]' "$WORK_DIR/installed"; then
        warn "Setup finished without reporting the final options. Skipping cache and boot changes. See $LOG_FILE."
        exit 0
    fi
    read -r CORE_BUILT OPT_WATCH OPT_RESCUE OPT_DESKTOP OPT_ENHANCED OPT_INSPECTOR OPT_QUARANTINE OPT_PAUSE OPT_IMMUNE GATE_MODE < "$WORK_DIR/installed"
    case "$GATE_MODE" in
        1) EFFECTIVE_GATE=enforce ;;
        2) EFFECTIVE_GATE=shadow ;;
        *) EFFECTIVE_GATE=off ;;
    esac
    tui_update --step 4 --status ok --percent 94 --detail "installation verified" || true
    DONE_LINES=()
    STEP6_STATUS="ok"
    STEP6_DETAIL="post-install checks passed"
    DONE_TITLE="HearthAV $VERSION installed"
    DONE_TONE="ok"

    post_install_warning() {
        warn "$1"
        STEP6_STATUS="warn"
        DONE_TONE="warn"
        STEP6_DETAIL="installed with warnings"
        DONE_LINES+=("$1")
    }

    if ! refresh_priv_ticket --soft; then
        post_install_warning "Administrator session expired; some post-install steps could not be finalized."
    fi

    if [[ -n $GATE_SKIPPED_WARNING && $CORE_BUILT -eq 1 && $EFFECTIVE_GATE == "off" ]]; then
        post_install_warning "$GATE_SKIPPED_WARNING"
    fi

    cache_rescue >>"$LOG_FILE" 2>&1 || post_install_warning "Could not cache the verified Rescue package."
    CACHE_READY=1
    if ! cache_bundle >>"$LOG_FILE" 2>&1; then
        CACHE_READY=0
        post_install_warning "Could not cache the verified setup bundle."
    fi
    seal_desktop_generation >>"$LOG_FILE" 2>&1 || post_install_warning "Could not seal desktop runtime manifest and generation receipt."
    if [[ $CORE_BUILT -eq 1 && $WANT_SYSCTL -eq 1 && -f "$HEARTH_DIR/system/90-hearthav-quiet-shield.conf" && -d /etc/sysctl.d ]]; then
        if [[ ! -e /etc/sysctl.d/90-hearthav-quiet-shield.conf ]] || (
            [[ -f /etc/sysctl.d/90-hearthav-quiet-shield.conf && ! -L /etc/sysctl.d/90-hearthav-quiet-shield.conf ]] &&
            grep -qE '^# (Managed by HearthAV Quiet Shield|HearthAV Quiet Shield \(Phase 1\))' /etc/sysctl.d/90-hearthav-quiet-shield.conf 2>/dev/null
        ); then
            run_as_root /bin/bash -c '
                export PATH=/usr/sbin:/usr/bin:/sbin:/bin
                src=$1 dst=/etc/sysctl.d/90-hearthav-quiet-shield.conf
                [ -f "$src" ] && [ ! -L "$src" ] && [ -d /etc/sysctl.d ] && [ ! -L /etc/sysctl.d ] || exit 1
                [ ! -L "$dst" ] || exit 1
                if [ -e "$dst" ]; then
                    [ -f "$dst" ] && grep -qE "^# (Managed by HearthAV Quiet Shield|HearthAV Quiet Shield \(Phase 1\))" "$dst" 2>/dev/null || exit 1
                fi
                if [ -f "$dst" ] && cmp -s -- "$src" "$dst"; then exit 0; fi
                install -o 0 -g 0 -m 0644 -- "$src" "$dst" || exit 1
                if command -v sysctl >/dev/null 2>&1; then
                    sysctl -p "$dst" >/dev/null 2>&1 || true
                fi
            ' _ "$HEARTH_DIR/system/90-hearthav-quiet-shield.conf" >>"$LOG_FILE" 2>&1 ||
                post_install_warning "Could not install Quiet Shield sysctl drop-in (/etc/sysctl.d/90-hearthav-quiet-shield.conf)."
        fi
    elif [[ $CORE_BUILT -eq 1 && $WANT_SYSCTL -eq 0 && -f /etc/sysctl.d/90-hearthav-quiet-shield.conf && ! -L /etc/sysctl.d/90-hearthav-quiet-shield.conf ]] &&
        grep -qE '^# (Managed by HearthAV Quiet Shield|HearthAV Quiet Shield \(Phase 1\))' /etc/sysctl.d/90-hearthav-quiet-shield.conf 2>/dev/null; then
        run_as_root rm -f -- /etc/sysctl.d/90-hearthav-quiet-shield.conf >>"$LOG_FILE" 2>&1 || true
    fi
    if [[ -f "$HEARTH_DIR/system/org.hearthav.authority.policy" && ! -L "$HEARTH_DIR/system/org.hearthav.authority.policy" && -d /usr/share/polkit-1/actions ]]; then
        run_as_root /bin/bash -c '
            export PATH=/usr/sbin:/usr/bin:/sbin:/bin
            src=$1 dst=/usr/share/polkit-1/actions/org.hearthav.authority.policy
            [ -f "$src" ] && [ ! -L "$src" ] && [ -d /usr/share/polkit-1/actions ] && [ ! -L /usr/share/polkit-1/actions ] || exit 1
            [ ! -L "$dst" ] || exit 1
            if [ -f "$dst" ] && cmp -s -- "$src" "$dst"; then exit 0; fi
            install -o 0 -g 0 -m 0644 -- "$src" "$dst" || exit 1
        ' _ "$HEARTH_DIR/system/org.hearthav.authority.policy" >>"$LOG_FILE" 2>&1 ||
            post_install_warning "Could not install Silent Silicon Polkit authority policy (/usr/share/polkit-1/actions/org.hearthav.authority.policy)."
    fi
    if [[ $CORE_BUILT -eq 1 && -f "$HEARTH_DIR/system/org.hearthav.control.policy" && ! -L "$HEARTH_DIR/system/org.hearthav.control.policy" && -d /usr/share/polkit-1/actions ]]; then
        run_as_root /bin/bash -c '
            export PATH=/usr/sbin:/usr/bin:/sbin:/bin
            src=$1 dst=/usr/share/polkit-1/actions/org.hearthav.control.policy
            [ -f "$src" ] && [ ! -L "$src" ] && [ -d /usr/share/polkit-1/actions ] && [ ! -L /usr/share/polkit-1/actions ] || exit 1
            [ ! -L "$dst" ] || exit 1
            if [ -f "$dst" ] && cmp -s -- "$src" "$dst"; then exit 0; fi
            install -o 0 -g 0 -m 0644 -- "$src" "$dst" || exit 1
        ' _ "$HEARTH_DIR/system/org.hearthav.control.policy" >>"$LOG_FILE" 2>&1 ||
            post_install_warning "Could not install HearthAV Polkit control policy (/usr/share/polkit-1/actions/org.hearthav.control.policy)."
    fi
    clear_post_reboot_helper || post_install_warning "Could not remove the earlier activation helper."
    if [[ $WILL_ACTIVATE_BPF_LSM -eq 1 && $CORE_BUILT -eq 1 ]]; then
        enable_bpf_lsm_boot || true
        if [[ $BPF_LSM_CONFIGURED_NOW -eq 1 ]]; then
            DONE_TITLE="Reboot Once to Activate BPF LSM & HearthWall"
            DONE_TONE="warn"
            DONE_LINES+=("BPF LSM is configured in $BOOTLOADER.")
            if [[ $CACHE_READY == 1 ]] && schedule_post_reboot_hearthwall; then
                DONE_LINES+=(
                    "Restart and sign in to finish enabling HearthWall."
                    "Manual activation after reboot: bash \"$AUTOSTART_SCRIPT\""
                )
            else
                post_install_warning "Could not schedule activation. Re-run ./install-hearthav.sh after reboot."
            fi
            [[ -n $BPF_LSM_UNDO_CMD ]] && DONE_LINES+=("Revert boot setting anytime: $BPF_LSM_UNDO_CMD")
        else
            post_install_warning "BPF LSM activation did not finish. Check $LOG_FILE before retrying."
        fi
    elif [[ $ENSURE_BPF_LSM_PERSISTED -eq 1 && $CORE_BUILT -eq 1 ]]; then
        enable_bpf_lsm_boot || true
        if [[ $BPF_LSM_CONFIGURED_NOW -ne 1 ]]; then
            post_install_warning "BPF LSM is active now, but could not be verified in $BOOTLOADER for future reboots. Check $LOG_FILE before rebooting."
        elif [[ $BPF_LSM_UPDATED_NOW -eq 1 ]]; then
            DONE_LINES+=("Re-persisted BPF LSM in $BOOTLOADER so protection survives reboots.")
            [[ -n $BPF_LSM_UNDO_CMD ]] && DONE_LINES+=("Revert boot setting anytime: $BPF_LSM_UNDO_CMD")
        fi
        DONE_LINES+=("Open HearthAV from Applications or run 'hearthav gui'.")
    else
        DONE_LINES+=("Open HearthAV from Applications or run 'hearthav gui'.")
    fi
    if [[ $OPT_WATCH -eq 0 ]]; then
        DONE_LINES+=("Background checks are off. Start scans manually in HearthAV.")
    fi
    if [[ $OPT_RESCUE -eq 1 ]]; then
        DONE_LINES+=("Verified Rescue ISO and checksum saved in ~/HearthAV-Rescue/ (HearthAV-Rescue-amd64.iso).")
    fi
    DONE_LINES+=("Uninstall with ./install-hearthav.sh --uninstall")
    if [[ $OPT_INSPECTOR -eq 1 && ${XDG_SESSION_TYPE:-} == "wayland" && ${XDG_CURRENT_DESKTOP:-} == *GNOME* ]]; then
        DONE_LINES+=("GNOME Wayland: sign out and back in once to activate Bash Inspector.")
    fi

    CALLOUT_JSON=$("$PY_BIN" -IB -c '
import json, sys
print(json.dumps({"title": sys.argv[1], "tone": sys.argv[2], "lines": sys.argv[3:]}))
' "$DONE_TITLE" "$DONE_TONE" "${DONE_LINES[@]}") || CALLOUT_JSON='{"title":"HearthAV installed","tone":"ok","lines":[]}'

    CHIME_FLAGS=()
    if [[ $STEP6_STATUS == "ok" && -f "$WORK_DIR/chime" && ! -L "$WORK_DIR/chime" && -O "$WORK_DIR/chime" ]] &&
       grep -qx "install-ready" "$WORK_DIR/chime" 2>/dev/null; then
        CHIME_FLAGS=(--play-chime)
    fi

    APP_BIN="$APP_DIR/hearthav"
    FINISH_DRAW=(--draw --in-place)
    CONFIRM_CHIME=()
    if [[ $USE_GUI -eq 0 && $NO_LAUNCH -eq 0 && $AUTO_YES -eq 0 && -x $APP_BIN &&
          ( -n ${DISPLAY:-} || -n ${WAYLAND_DISPLAY:-} ) ]] && { [[ -t 0 ]] || { : </dev/tty; } 2>/dev/null; }; then
        # The interactive question keeps the final result on screen through resizes.
        FINISH_DRAW=()
        CONFIRM_CHIME=("${CHIME_FLAGS[@]}")
    else
        FINISH_DRAW+=("${CHIME_FLAGS[@]}")
    fi

    tui_update --step 5 --status "$STEP6_STATUS" --detail "$STEP6_DETAIL" --percent 100 \
        --headline "HearthAV installation complete" \
        --callout-json "$CALLOUT_JSON" "${FINISH_DRAW[@]}" || warn "HearthAV installed. Could not display the final summary."

    if [[ ${#FINISH_DRAW[@]} -eq 0 ]] && tui_confirm open "${CONFIRM_CHIME[@]}"; then
        nohup "$PY_BIN" -IB "$APP_BIN" gui </dev/null >/dev/null 2>&1 &
        printf '  %s✓ HearthAV is opening!%s\n' "$C_GREEN" "$C_RESET"
    fi
    print_support_callout
}

run_main_install() {
    acquire_outer_lock
    prepare_log

    make_private_build_workdir
    if [[ $OPT_RESCUE -eq 1 && $USE_CACHED_BUNDLE -eq 0 ]]; then
        stage_verified_rescue_deb
        if [[ -z $STAGED_RESCUE_DEB && $PKG_FAMILY == "apt" ]] && ! _trusted_docker_bin >/dev/null 2>&1; then
            if ! /usr/bin/dpkg-query -W -f='${Status}\n' docker.io 2>/dev/null | grep -qx "install ok installed"; then
                local local_has_docker=0 _mp
                for _mp in "${MISSING_PKGS[@]}"; do
                    [[ $_mp == "docker.io" ]] && local_has_docker=1
                done
                [[ $local_has_docker -eq 0 ]] && MISSING_PKGS+=(docker.io)
            fi
        fi
    fi

    if [[ $USE_CACHED_BUNDLE -eq 0 ]]; then
        local local_need_mib=600
        [[ $OPT_UNIFIED -eq 1 ]] && local_need_mib=$((local_need_mib + 2000))
        [[ $OPT_RESCUE -eq 1 ]]  && local_need_mib=$((local_need_mib + 1200))
        check_free_space_mib "$BUILD_WORK_DIR" "$local_need_mib" "HearthAV local build & staging"
    else
        check_free_space_mib "$BUILD_WORK_DIR" 600 "cached HearthAV bundle copy"
    fi
    if [[ ${#MISSING_PKGS[@]} -gt 0 ]]; then
        check_free_space_mib "$(_existing_parent_dir /var/cache /)" 500 "system package downloads"
    fi
    if [[ $OPT_RESCUE -eq 1 && $USE_CACHED_BUNDLE -eq 0 && -z $STAGED_RESCUE_DEB ]]; then
        check_free_space_mib "$(_existing_parent_dir /var/lib/docker /var/lib /)" 2000 "Debian Live Rescue Docker image"
    fi

    if [[ $OPT_RESCUE -eq 1 && $USE_CACHED_BUNDLE -eq 0 && -z $STAGED_RESCUE_DEB ]]; then
        begin_install --docker
    else
        begin_install
    fi

    # Switch into the live dashboard
    TUI_ACTIVE=1
    if [[ ${TUI_ALT_SCREEN:-0} -eq 1 ]]; then
        start_tui_session || true
    fi
    if [[ -t 1 && ${TERM:-} != dumb && $VERBOSE -eq 0 ]]; then
        printf '\033[2J\033[H'
    fi
    tui_update --percent 4 --headline "Starting HearthAV installation…" --draw --in-place

    # Keep existing protection running during builds. The desktop and core
    # transactions suspend their own services only after capturing their state.
    if [[ ${#MISSING_PKGS[@]} -gt 0 ]]; then
        if [[ $PKG_FAMILY == "apt" ]]; then
            install_apt_prerequisites "${MISSING_PKGS[@]}"
        elif [[ $PKG_FAMILY == "pacman" ]]; then
            PACKAGES_ATTEMPTED=1
            tui_run --step 0 --pct-start 5 --pct-end 18 \
                --headline "Installing ${#MISSING_PKGS[@]} Linux build & security packages (pacman)…" \
                -- "${PRIV_PREFIX[@]}" /usr/bin/pacman -Sy --needed --noconfirm "${MISSING_PKGS[@]}"
        elif [[ $PKG_FAMILY == "zypper" ]]; then
            PACKAGES_ATTEMPTED=1
            tui_run --step 0 --pct-start 5 --pct-end 18 \
                --headline "Installing ${#MISSING_PKGS[@]} Linux build & security packages (zypper)…" \
                -- "${PRIV_PREFIX[@]}" /usr/bin/zypper --non-interactive install --no-recommends "${MISSING_PKGS[@]}"
        else
            PACKAGES_ATTEMPTED=1
            tui_run --step 0 --pct-start 5 --pct-end 18 \
                --headline "Installing ${#MISSING_PKGS[@]} Linux build & security packages…" \
                -- "${PRIV_PREFIX[@]}" /usr/bin/dnf install -y "${MISSING_PKGS[@]}"
        fi
    else
        tui_update --step 0 --status ok --detail "all packages already installed" --percent 18 \
            --activity "All required Linux build and runtime packages are already installed." --draw --in-place
    fi

    verify_all_requirements_ready

    CORE_BUILT=0
    OFFLINE_DEB=""
    RESCUE_DEB="$STAGED_RESCUE_DEB"
    SETUP_BUNDLE="$BUILD_WORK_DIR/HearthAV-Setup.run"

    if [[ $USE_CACHED_BUNDLE -eq 1 ]]; then
        cp -- "$CACHE_DIR/HearthAV-Setup.run" "$SETUP_BUNDLE"
        chmod 0700 "$SETUP_BUNDLE"
        if ! verify_cached_artifact "$SETUP_BUNDLE" "$CACHE_DIR/HearthAV-Setup.run.sha256" \
             || ! verify_root_seal "setup_bundle" "$SETUP_BUNDLE" \
             || ! "$PY_BIN" -IB "$HEARTH_DIR/packaging/build-setup.py" --check-source "$SETUP_BUNDLE" >/dev/null 2>&1; then
            rm -f -- "$SETUP_BUNDLE"
            fail "Cached HearthAV-Setup.run failed root-seal or source integrity verification after copy. Re-run with --rebuild."
        fi
        [[ $OPT_UNIFIED -eq 1 ]] && CORE_BUILT=1
        [[ $OPT_OFFLINE -eq 1 ]] && OFFLINE_DEB="embedded"
        [[ $OPT_RESCUE -eq 1 ]]  && RESCUE_DEB="embedded"
        tui_update --step 1 --status skip --detail "reused root-sealed cache"
        if [[ $CORE_BUILT -eq 1 ]]; then
            tui_update --step 2 --status ok --detail "reused verified local core"
        else
            tui_update --step 2 --status skip --detail "unselected"
        fi
        if [[ $OPT_RESCUE -eq 1 ]]; then
            tui_update --step 3 --status ok --detail "reused verified offline & Rescue"
        else
            tui_update --step 3 --status skip --detail "offline recovery disabled"
        fi
        tui_update \
            --percent 68 --headline "Reusing root-sealed local build — ready to install…" \
            --activity "Verified cached bundle in $CACHE_DIR matches root seal ($SEAL_FILE) and repository sources." --draw --in-place
    else
        ensure_rust_toolchain
        build_unified_core
        build_rescue_and_bundle
    fi

    run_setup_bundle
    finalize_post_install
}

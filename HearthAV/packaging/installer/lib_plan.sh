# SPDX-License-Identifier: GPL-2.0-only
# HearthAV Installer Library: APT sources, option plan computation, Docker & FreshClam readiness.

APT_GET=()
select_apt_sources() {
    local args
    args=$("$PY_BIN" -IB "$HEARTH_DIR/src/setup/setup_apt.py") || fail "Could not select distribution APT sources."
    mapfile -t APT_GET <<< "$args"
    [[ ${APT_GET[0]:-} == /usr/bin/apt-get && ${APT_GET[2]:-} == Dir::Etc::sourcelist=/etc/apt/* ]] ||
        fail "Invalid APT package plan."
}

install_apt_prerequisites() {
    [[ ${#APT_GET[@]} -gt 0 ]] || select_apt_sources
    PACKAGES_ATTEMPTED=1
    tui_run --step 0 --pct-start 5 --pct-end 9 \
        --headline "Refreshing distribution package lists…" \
        -- "${PRIV_PREFIX[@]}" "${APT_GET[@]}" update
    tui_run --step 0 --pct-start 9 --pct-end 18 \
        --headline "Installing $# Linux build and security packages…" \
        -- "${PRIV_PREFIX[@]}" /usr/bin/env DEBIAN_FRONTEND=noninteractive "${APT_GET[@]}" -y --no-remove install -- "$@"
}

# ── Compute dynamic summary fields from current OPT_* toggles ────────────────
BEST_WALL="off"
WALL_SUMMARY=""
WALL_TONE="ok"
WILL_ACTIVATE_BPF_LSM=0
ENSURE_BPF_LSM_PERSISTED=0
GATE_DIR_OK=1
MISSING_PKGS=()
LOCAL_RESCUE_DEB=""
USE_CACHED_BUNDLE=0
BUNDLE_CACHE_SEAL_STATUS="none"
RESCUE_CACHE_SEAL_STATUS="none"

recompute_plan() {
    local plan_mode=${1:-install}
    # Enforce option dependencies
    if [[ $OPT_UNIFIED -eq 0 ]]; then
        OPT_BPF_LSM=0
        OPT_GATE=0
    fi
    if [[ $OPT_WATCH -eq 0 ]]; then
        OPT_ENHANCED=0
        OPT_QUARANTINE=0
        OPT_PAUSE=0
        OPT_IMMUNE=0
    fi
    # Barebones-only offline recovery is disallowed: offline companion and Debian Live Rescue are unified.
    if [[ $CAN_OFFLINE -eq 0 ]]; then
        if [[ -n $EXPLICIT_RESCUE_DEB ]]; then
            warn "Ignoring --rescue-deb: Debian Live Offline Recovery is unavailable on this host (${OFFLINE_REASON:-unsupported})."
        fi
        OPT_RESCUE=0
    fi
    OPT_OFFLINE=$OPT_RESCUE

    BEST_WALL="off"
    WALL_SUMMARY="Off"
    WALL_TONE="dim"
    WILL_ACTIVATE_BPF_LSM=0
    ENSURE_BPF_LSM_PERSISTED=0
    if [[ $OPT_UNIFIED -eq 1 && $OPT_BPF_LSM -eq 1 && $WANT_WALL -eq 1 ]]; then
        if [[ $BPF_LSM_STATE == "inactive" ]]; then
            BEST_WALL="off"
            if [[ $ENABLE_BPF_LSM -eq 1 && $KERNEL_HAS_BPF_LSM -eq 1 && $BOOTLOADER != "none" ]]; then
                WILL_ACTIVATE_BPF_LSM=1
                WALL_SUMMARY="BPF LSM ($BOOTLOADER) -> autonomous on reboot"
                WALL_TONE="warn"
            else
                WALL_SUMMARY="Off (BPF LSM inactive on this boot)"
                WALL_TONE="warn"
            fi
        elif [[ $BPF_LSM_STATE != "active" ]]; then
            BEST_WALL="off"
            WALL_SUMMARY="Off (BPF LSM state unavailable)"
            WALL_TONE="warn"
        elif [[ $SELINUX_ENFORCING -eq 1 ]]; then
            BEST_WALL="shadow"
            WALL_SUMMARY="Observe mode (shadow · SELinux enforcing)"
            WALL_TONE="ok"
            if [[ $ENABLE_BPF_LSM -eq 1 && $KERNEL_HAS_BPF_LSM -eq 1 && $BOOTLOADER != "none" && -n $TARGET_LSM ]]; then
                ENSURE_BPF_LSM_PERSISTED=1
            fi
        else
            BEST_WALL="autonomous"
            WALL_SUMMARY="Autonomous (BPF LSM active)"
            WALL_TONE="ok"
            if [[ $ENABLE_BPF_LSM -eq 1 && $KERNEL_HAS_BPF_LSM -eq 1 && $BOOTLOADER != "none" && -n $TARGET_LSM ]]; then
                ENSURE_BPF_LSM_PERSISTED=1
            fi
        fi
    elif [[ $OPT_UNIFIED -eq 0 ]]; then
        WALL_SUMMARY="Off (Unified Core unselected)"
    fi

    GATE_DIR_OK=1
    if [[ $OPT_UNIFIED -eq 1 && $OPT_GATE -eq 1 ]]; then
        if ! gate_dir_eligible --allow-missing-downloads; then
            GATE_DIR_OK=0
        fi
    fi

    # Skip package and multi-hundred-MiB cache hashing probes during uninstall/purge.
    if [[ $plan_mode == "uninstall" || $plan_mode == "purge" ]]; then
        LOCAL_RESCUE_DEB=""
        MISSING_PKGS=()
        USE_CACHED_BUNDLE=0
        return 0
    fi

    LOCAL_RESCUE_DEB=""
    RESCUE_CACHE_SEAL_STATUS="none"
    if [[ $OPT_RESCUE -eq 1 ]]; then
        if [[ -n $EXPLICIT_RESCUE_DEB ]]; then
            if [[ ! -f $EXPLICIT_RESCUE_DEB || -L $EXPLICIT_RESCUE_DEB || ! -s $EXPLICIT_RESCUE_DEB ]] ||
               ! verify_companion_deb "$EXPLICIT_RESCUE_DEB" "hearthav-rescue" ||
               [[ ! $(/usr/bin/dpkg-deb -f "$EXPLICIT_RESCUE_DEB" HearthAV-ISO-SHA256 2>/dev/null) =~ ^[0-9a-f]{64}$ ]]; then
                fail "Explicit --rescue-deb failed strict script-free Rescue .deb verification: $EXPLICIT_RESCUE_DEB"
            fi
            LOCAL_RESCUE_DEB=$EXPLICIT_RESCUE_DEB
        elif [[ $FORCE_REBUILD -eq 0 ]]; then
            local candidate="$CACHE_DIR/HearthAV-Rescue-amd64.deb"
            # Reuse ONLY a root-sealed, fresh cached Rescue package. Never auto-discover unsealed dist-all-in-one/.deb files.
            if [[ -f $candidate && ! -L $candidate && -s $candidate ]] && verify_cached_artifact "$candidate"; then
                local rseal_rc=0
                verify_root_seal "rescue_deb" "$candidate" || rseal_rc=$?
                if [[ $rseal_rc -eq 2 ]]; then
                    RESCUE_CACHE_SEAL_STATUS="unsealed"
                elif [[ $rseal_rc -ne 0 ]]; then
                    RESCUE_CACHE_SEAL_STATUS="mismatch"
                else
                    RESCUE_CACHE_SEAL_STATUS="sealed"
                    if cached_rescue_is_fresh &&
                       verify_companion_deb "$candidate" "hearthav-rescue" &&
                       [[ $(/usr/bin/dpkg-deb -f "$candidate" HearthAV-ISO-SHA256 2>/dev/null) =~ ^[0-9a-f]{64}$ ]]; then
                        LOCAL_RESCUE_DEB=$candidate
                    fi
                fi
            fi
        fi
    fi

    USE_CACHED_BUNDLE=0
    if [[ -z $EXPLICIT_RESCUE_DEB ]] && cached_bundle_is_valid; then
        USE_CACHED_BUNDLE=1
    fi

    if [[ $USE_CACHED_BUNDLE -eq 1 ]]; then
        APT_PKGS=(
            clamav-freshclam
            python3 python3-gi gir1.2-gtk-3.0 gir1.2-gtklayershell-0.1
            librsvg2-common libnotify-bin nftables
            curl ca-certificates
        )

        DNF_PKGS=(
            clamav-freshclam
            python3-gobject gtk3 librsvg2 libnotify nftables
            curl ca-certificates
        )
        if [[ $IS_RHEL_FAMILY -eq 1 && $OS_MAJOR == "9" ]]; then
            DNF_PKGS+=(python3.12)
        else
            DNF_PKGS+=(python3)
        fi
        if ! [[ $IS_RHEL_FAMILY -eq 1 && $OS_MAJOR == "10" ]]; then
            DNF_PKGS+=(gtk-layer-shell)
        fi
        [[ $OPT_UNIFIED -eq 1 ]] && DNF_PKGS+=(elfutils-libelf)

        PACMAN_PKGS=(
            clamav openssl
            python python-gobject gtk3 gtk-layer-shell
            librsvg libnotify nftables
            curl ca-certificates
        )
        [[ $OPT_UNIFIED -eq 1 ]] && PACMAN_PKGS+=(libelf)

        ZYPPER_PKGS=(
            clamav
            python3 python3-gobject gtk3 libgtk-layer-shell0
            librsvg-2-2 libnotify-tools nftables
            curl ca-certificates
        )
    else
        APT_PKGS=(
            gcc g++ libc6-dev linux-libc-dev
            libclamav-dev libssl-dev clamav-freshclam
            python3 python3-dev python3-gi gir1.2-gtk-3.0 gir1.2-gtklayershell-0.1
            librsvg2-common libnotify-bin nftables
            curl ca-certificates dpkg-dev make pkg-config
        )
        [[ $OPT_UNIFIED -eq 1 ]] && APT_PKGS+=(clang cmake libelf-dev zlib1g-dev libnftables-dev)
        if [[ $OPT_RESCUE -eq 1 && -z $LOCAL_RESCUE_DEB ]] && ! _trusted_docker_bin >/dev/null 2>&1; then
            APT_PKGS+=(docker.io)
        fi

        DNF_PKGS=(
            gcc gcc-c++ glibc-devel kernel-headers
            clamav-devel openssl-devel clamav-freshclam
            python3-gobject gtk3 librsvg2 libnotify nftables
            curl ca-certificates make pkgconf-pkg-config
        )
        if [[ $IS_RHEL_FAMILY -eq 1 && $OS_MAJOR == "9" ]]; then
            DNF_PKGS+=(python3.12 python3.12-devel)
        else
            DNF_PKGS+=(python3 python3-devel)
        fi
        if ! [[ $IS_RHEL_FAMILY -eq 1 && $OS_MAJOR == "10" ]]; then
            DNF_PKGS+=(gtk-layer-shell)
        fi
        [[ $OPT_UNIFIED -eq 1 ]] && DNF_PKGS+=(clang cmake elfutils-libelf elfutils-libelf-devel zlib-devel nftables-devel)

        PACMAN_PKGS=(
            gcc binutils glibc linux-api-headers
            clamav openssl
            python python-gobject gtk3 gtk-layer-shell
            librsvg libnotify nftables
            curl ca-certificates make pkgconf
        )
        [[ $OPT_UNIFIED -eq 1 ]] && PACMAN_PKGS+=(clang cmake libelf zlib)

        ZYPPER_PKGS=(
            gcc gcc-c++ glibc-devel linux-glibc-devel
            clamav-devel libopenssl-devel clamav
            python3 python3-devel python3-gobject gtk3 libgtk-layer-shell0
            librsvg-2-2 libnotify-tools nftables
            curl ca-certificates make pkg-config
        )
        [[ $OPT_UNIFIED -eq 1 ]] && ZYPPER_PKGS+=(clang cmake libelf-devel zlib-devel nftables-devel)
    fi

    MISSING_PKGS=()
    local pkg
    if [[ $PKG_FAMILY == "apt" ]]; then
        for pkg in "${APT_PKGS[@]}"; do
            if ! /usr/bin/dpkg-query -W -f='${Status}\n' "$pkg" 2>/dev/null | grep -qx "install ok installed"; then
                MISSING_PKGS+=("$pkg")
            fi
        done
    elif [[ $PKG_FAMILY == "dnf" ]]; then
        for pkg in "${DNF_PKGS[@]}"; do
            if [[ $pkg == "curl" ]]; then
                if command -v curl >/dev/null 2>&1 || rpm -q --whatprovides curl >/dev/null 2>&1; then
                    continue
                fi
            fi
            if ! rpm -q "$pkg" >/dev/null 2>&1 && ! rpm -q --whatprovides "$pkg" >/dev/null 2>&1; then
                MISSING_PKGS+=("$pkg")
            fi
        done
    elif [[ $PKG_FAMILY == "pacman" ]]; then
        for pkg in "${PACMAN_PKGS[@]}"; do
            if ! /usr/bin/pacman -Q "$pkg" >/dev/null 2>&1; then
                MISSING_PKGS+=("$pkg")
            fi
        done
    elif [[ $PKG_FAMILY == "zypper" ]]; then
        for pkg in "${ZYPPER_PKGS[@]}"; do
            if ! rpm -q "$pkg" >/dev/null 2>&1 && ! rpm -q --whatprovides "$pkg" >/dev/null 2>&1; then
                MISSING_PKGS+=("$pkg")
            fi
        done
    fi
}

# ── Helper: wait for Docker readiness and build Debian Live Rescue reliably ──
prepare_docker_path() {
    # Wait up to 20s for dockerd socket to become ready after installing/starting docker.io.
    # Only trust root-owned system docker binaries before passing to privilege tool.
    local docker_bin docker_dir i q_docker q_priv_cmd="" _p
    docker_bin=$(_trusted_docker_bin 2>/dev/null || true)
    [[ -n $docker_bin && -x $docker_bin ]] || return 1
    docker_dir=${docker_bin%/*}
    [[ -n $docker_dir ]] || docker_dir="/"
    for i in $(seq 1 20); do
        if "$docker_bin" info >/dev/null 2>&1; then
            if [[ ":${PATH}:" == *":${docker_dir}:"* ]]; then
                printf '%s' "$PATH"
                return 0
            fi
            q_docker="'${docker_bin//\'/\'\\\'\'}'"
            (umask 077 && mkdir -p -m 0700 -- "$WORK_DIR/bin" && cat > "$WORK_DIR/bin/docker" <<SHIM
#!/bin/sh
exec $q_docker "\$@"
SHIM
            ) || return 1
            chmod 0700 -- "$WORK_DIR/bin/docker"
            printf '%s' "$WORK_DIR/bin:$PATH"
            return 0
        fi
        if run_as_root "$docker_bin" info >/dev/null 2>&1; then
            q_docker="'${docker_bin//\'/\'\\\'\'}'"
            q_priv_cmd=""
            for _p in "${PRIV_PREFIX[@]}"; do
                q_priv_cmd+=" '${_p//\'/\'\\\'\'}'"
            done
            (umask 077 && mkdir -p -m 0700 -- "$WORK_DIR/bin" && cat > "$WORK_DIR/bin/docker" <<SHIM
#!/bin/sh
exec$q_priv_cmd $q_docker "\$@"
SHIM
            ) || return 1
            chmod 0700 -- "$WORK_DIR/bin/docker"
            printf '%s' "$WORK_DIR/bin:$PATH"
            return 0
        fi
        sleep 1
    done
    return 1
}

start_freshclam_updater() {
    command -v systemctl >/dev/null 2>&1 || return 0
    if systemctl list-unit-files clamav-freshclam-once.timer 2>/dev/null | grep -q 'clamav-freshclam-once\.timer' &&
       systemctl is-enabled clamav-freshclam-once.timer >/dev/null 2>&1; then
        if ! systemctl is-active --quiet clamav-freshclam-once.service 2>/dev/null; then
            run_as_root /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin systemctl start --no-block clamav-freshclam-once.service >>"$LOG_FILE" 2>&1 || true
        fi
    elif systemctl list-unit-files clamav-freshclam.service 2>/dev/null | grep -q 'clamav-freshclam\.service'; then
        run_as_root /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin systemctl enable --now clamav-freshclam.service >>"$LOG_FILE" 2>&1 || true
    fi
}

RESCUE_PATH=""
verify_all_requirements_ready() {
    # Verify compilers, BPF clang target, Docker daemon, and FreshClam readiness
    # immediately after Step 1 and before starting Step 2/Step 3 builds.
    local missing_reqs=() _c _pycfg clang_bin="" probe_out=""
    start_freshclam_updater

    if [[ $USE_CACHED_BUNDLE -eq 1 ]]; then
        return 0
    fi

    command -v cc >/dev/null 2>&1 || missing_reqs+=("cc (C compiler)")
    command -v make >/dev/null 2>&1 || missing_reqs+=("make")
    if ! command -v pkg-config >/dev/null 2>&1 && ! command -v pkgconf >/dev/null 2>&1; then
        missing_reqs+=("pkg-config (or pkgconf)")
    fi

    if [[ $OPT_UNIFIED -eq 1 ]]; then
        if ! command -v g++ >/dev/null 2>&1 && ! command -v c++ >/dev/null 2>&1; then
            missing_reqs+=("g++ (or c++ compiler)")
        fi
        command -v cmake >/dev/null 2>&1 || missing_reqs+=("cmake")

        _pycfg=""
        for _c in "${PY_BIN}-config" python3-config python3.14-config python3.13-config python3.12-config python3.11-config python3.10-config; do
            if [[ $_c == /* ]]; then
                [[ -x $_c ]] && { _pycfg=$_c; break; }
            elif command -v "$_c" >/dev/null 2>&1; then
                _pycfg=$_c
                break
            fi
        done
        [[ -n $_pycfg ]] || missing_reqs+=("python3-config / python3-dev headers")

        for _c in clang clang-20 clang-19 clang-18 clang-17 clang-16 clang-15 clang-14; do
            if command -v "$_c" >/dev/null 2>&1; then
                clang_bin=$_c
                break
            fi
        done
        if [[ -z $clang_bin ]]; then
            missing_reqs+=("clang (14+ with -target bpf)")
        else
            probe_out="$BUILD_WORK_DIR/.bpf-probe.o"
            rm -f -- "$probe_out"
            if ! printf 'int hearth_bpf_probe(void) { return 0; }\n' | "$clang_bin" -O2 -target bpf -x c -c - -o "$probe_out" >>"$LOG_FILE" 2>&1; then
                missing_reqs+=("$clang_bin (-target bpf compile probe failed)")
            fi
            rm -f -- "$probe_out"
        fi
    fi

    if [[ $OPT_RESCUE -eq 1 && -z $STAGED_RESCUE_DEB ]]; then
        if command -v systemctl >/dev/null 2>&1 &&
           systemctl list-unit-files docker.service 2>/dev/null | grep -q 'docker\.service'; then
            run_as_root /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin systemctl enable --now docker.socket docker.service >>"$LOG_FILE" 2>&1 || true
        fi
        if ! _trusted_docker_bin >/dev/null 2>&1; then
            fail "Debian Live Offline Recovery requires Docker (docker.io), but a trusted docker binary is not available. Install docker.io and re-run ./install-hearthav.sh. Full log: $LOG_FILE"
        fi
        if ! RESCUE_PATH=$(prepare_docker_path); then
            fail "Docker daemon did not become ready for Debian Live Rescue. Check 'sudo systemctl status docker' and $LOG_FILE."
        fi
        local _db_ready=0 _s _e
        for _s in main daily bytecode; do
            for _e in .cld .cvd; do
                if [[ -f "/var/lib/clamav/${_s}${_e}" && -s "/var/lib/clamav/${_s}${_e}" && ! -L "/var/lib/clamav/${_s}${_e}" ]]; then
                    _db_ready=$((_db_ready + 1))
                    break
                fi
            done
        done
        if [[ $_db_ready -lt 3 ]] &&
           ! command -v freshclam >/dev/null 2>&1 &&
           ! systemctl list-unit-files clamav-freshclam.service 2>/dev/null | grep -q 'clamav-freshclam\.service' &&
           ! systemctl list-unit-files clamav-freshclam-once.timer 2>/dev/null | grep -q 'clamav-freshclam-once\.timer'; then
            missing_reqs+=("clamav-freshclam (needed to fetch 3/3 ClamAV threat databases for Rescue)")
        fi
    fi

    if [[ ${#missing_reqs[@]} -gt 0 ]]; then
        local _joined="" _r
        for _r in "${missing_reqs[@]}"; do
            _joined="${_joined:+$_joined, }$_r"
        done
        fail "Missing required build prerequisites after Step 1: ${_joined}. Check $LOG_FILE."
    fi
}

wait_clamav_dbs_cmd='
    priv_bin="$1"
    priv_opt="$2"
    _run_priv() {
        if [ "$priv_bin" = "/usr/bin/run0" ]; then
            "$priv_bin" "--setenv=HEARTH_RUN0_UID=$(id -u)" -- "$@"
        elif [ -n "$priv_opt" ]; then
            "$priv_bin" "$priv_opt" -- "$@"
        else
            "$priv_bin" -- "$@"
        fi
    }
    db_dir=/var/lib/clamav
    SECONDS=0
    ran_manual=0
    while true; do
        ready=0
        for s in main daily bytecode; do
            for e in .cld .cvd; do
                if [ -f "$db_dir/${s}${e}" ] && [ -s "$db_dir/${s}${e}" ] && [ ! -L "$db_dir/${s}${e}" ]; then
                    ready=$((ready + 1)); break
                fi
            done
        done
        echo "ClamAV databases ready: $ready/3"
        [ "$ready" -eq 3 ] && exit 0
        elapsed=$SECONDS
        if [ "$elapsed" -ge 20 ] && [ "$ran_manual" -eq 0 ]; then
            ran_manual=1
            if ! systemctl is-active --quiet clamav-freshclam.service 2>/dev/null &&
               ! systemctl is-active --quiet clamav-freshclam-once.service 2>/dev/null; then
                if systemctl is-enabled clamav-freshclam-once.timer >/dev/null 2>&1; then
                    echo "Triggering clamav-freshclam-once.service to fetch threat databases..."
                    _run_priv /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin systemctl start clamav-freshclam-once.service || true
                else
                    echo "Running freshclam to fetch threat databases..."
                    _run_priv /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin freshclam || true
                fi
            fi
        fi
        [ "$elapsed" -ge 300 ] && exit 1
        sleep 5
    done
'

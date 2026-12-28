# SPDX-License-Identifier: GPL-2.0-only
# HearthAV Installer Library: rescue-only install, preview (--check) & interactive menu.

run_install_rescue_only() {
    if [[ $CAN_OFFLINE -eq 0 ]]; then
        fail "Debian Live Rescue requires an x86_64 Debian/Ubuntu/Pop!_OS UEFI systemd-boot system (${OFFLINE_REASON:-unsupported})."
    fi
    acquire_outer_lock
    prepare_log
    write_tui_state "install-rescue"

    make_private_build_workdir
    stage_verified_rescue_deb
    check_free_space_mib "$BUILD_WORK_DIR" 1500 "Debian Live Rescue build"
    if [[ -z $STAGED_RESCUE_DEB ]]; then
        begin_install --docker
    else
        begin_install
    fi

    TUI_ACTIVE=1
    if [[ -t 1 && ${TERM:-} != dumb && $VERBOSE -eq 0 ]]; then
        printf '\033[2J\033[H'
    fi
    tui_update --percent 5 --draw --in-place

    # Step 1: Ensure Docker (when building), build tools, libclamav-dev, and ClamAV threat databases are ready
    local need_pkgs=()
    for p in gcc libc6-dev libclamav-dev libssl-dev clamav-freshclam dpkg-dev make pkg-config python3-dev docker.io; do
        if [[ $p == docker.io ]] && { [[ -n $STAGED_RESCUE_DEB ]] || _trusted_docker_bin >/dev/null 2>&1; }; then
            continue
        fi
        if ! /usr/bin/dpkg-query -W -f='${Status}\n' "$p" 2>/dev/null | grep -qx "install ok installed"; then
            need_pkgs+=("$p")
        fi
    done
    if [[ ${#need_pkgs[@]} -gt 0 ]]; then
        check_free_space_mib "$(_existing_parent_dir /var/cache /)" 500 "system package downloads"
        install_apt_prerequisites "${need_pkgs[@]}"
    fi
    local rescue_path=""
    if [[ -z $STAGED_RESCUE_DEB ]]; then
        check_free_space_mib "$(_existing_parent_dir /var/lib/docker /var/lib /)" 2000 "Debian Live Rescue Docker image"
        run_as_root /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin systemctl enable --now docker.socket docker.service >>"$LOG_FILE" 2>&1 || true
        if ! _trusted_docker_bin >/dev/null 2>&1; then
            fail "Debian Live Rescue requires Docker (docker.io), but a trusted docker binary is not available. Install docker.io and re-run ./install-hearthav.sh --install-rescue."
        fi
        if ! rescue_path=$(prepare_docker_path); then
            fail "Docker daemon did not become ready. Check 'sudo systemctl status docker' and $LOG_FILE."
        fi
    fi
    start_freshclam_updater
    if [[ -z $STAGED_RESCUE_DEB ]]; then
        tui_run --step 0 --pct-start 18 --pct-end 25 \
            --headline "Waiting for FreshClam threat databases (3/3)…" \
            -- /bin/bash -c "$wait_clamav_dbs_cmd" _ "$PRIV_TOOL" "$PRIV_OPT"
    else
        tui_update --step 0 --status ok --detail "using verified local Rescue package" --percent 25 --draw --in-place
    fi

    # Step 2: Build host-matched hearthav-offline companion (Rescue depends on hearthav-offline)
    local existing_core_stage=""
    for cand_core in "$CACHE_DIR/core-stage" "$REPO_ROOT/core-stage"; do
        if [[ -d $cand_core && ! -L $cand_core ]] && "$PY_BIN" -IB -c '
import os, pathlib, sys
sys.path.insert(0, sys.argv[1] + "/src/audit_policy")
sys.path.insert(0, sys.argv[1])
import guard
rep = guard.verify_core(pathlib.Path(sys.argv[2]), os.getuid())
raise SystemExit(0 if rep.get("unified") and not rep.get("failures") else 1)
' "$HEARTH_DIR" "$cand_core" >/dev/null 2>&1; then
            existing_core_stage=$cand_core
            break
        fi
    done
    local off_deb="$BUILD_WORK_DIR/HearthAV-Offline-amd64.deb"
    local off_args=()
    [[ -n $existing_core_stage ]] && off_args+=(--core "$existing_core_stage")
    tui_run --step 1 --pct-start 25 --pct-end 35 \
        --headline "Building host-matched Offline Boot Scanner companion…" \
        -- /usr/bin/env HEARTH_VERBOSE=1 "$PY_BIN" -IB "$HEARTH_DIR/packaging/build-offline.py" "${off_args[@]}" "$off_deb"

    # Step 3: Build (or reuse verified staged) HearthAV-Rescue-amd64.deb
    local rescue_deb="$STAGED_RESCUE_DEB"
    if [[ -n $rescue_deb ]]; then
        tui_update --step 2 --status ok --detail "using verified $(basename "$rescue_deb")" --percent 80 --draw --in-place
    else
        if [[ -z $rescue_path ]]; then
            if ! rescue_path=$(prepare_docker_path); then
                fail "Docker daemon did not become ready. Check 'sudo systemctl status docker' and $LOG_FILE."
            fi
        fi
        local rescue_out="$BUILD_WORK_DIR/rescue-out"
        local rescue_args=(--deb-only)
        [[ -n $existing_core_stage ]] && rescue_args+=(--core "$existing_core_stage")
        [[ $FORCE_REBUILD -eq 1 ]] && rescue_args+=(--refresh)
        tui_run --step 2 --pct-start 35 --pct-end 82 \
            --headline "Building Debian Live Rescue image in Docker (~5 min on first run)…" \
            -- /usr/bin/env PATH="$rescue_path" "$PY_BIN" -IB "$HEARTH_DIR/packaging/build-rescue.py" "${rescue_args[@]}" "$rescue_out"
        rescue_deb="$rescue_out/HearthAV-Rescue-amd64.deb"
        verify_companion_deb "$rescue_deb" "hearthav-rescue" || \
            fail "build-rescue.py output failed strict script-free .deb verification. See $LOG_FILE."
        NEW_RESCUE="$rescue_deb"
    fi

    verify_companion_deb "$off_deb" "hearthav-offline" || \
        fail "HearthAV-Offline-amd64.deb failed strict script-free .deb verification. See $LOG_FILE."
    if [[ -n $STAGED_RESCUE_DEB ]]; then
        verify_companion_deb "$rescue_deb" "hearthav-rescue" || \
            fail "HearthAV-Rescue-amd64.deb failed strict script-free .deb verification. See $LOG_FILE."
    fi

    # The bundled and source-only paths share one APT + ISO transaction.
    refresh_priv_ticket
    PACKAGES_ATTEMPTED=1
    tui_run --step 3 --pct-start 82 --pct-end 99 \
        --headline "Installing HearthAV Rescue and verifying the bootable ISO…" \
        -- /usr/bin/env HEARTH_NONINTERACTIVE_SUDO=1 HEARTH_VERBOSE=1 "$PY_BIN" -IB -c '
import subprocess, sys
sys.path.insert(0, sys.argv[1] + "/src/setup")
sys.path.insert(0, sys.argv[1])
import setup_desktop
try:
    setup_desktop.install_rescue_only(*sys.argv[2:])
except (OSError, ValueError, subprocess.SubprocessError) as exc:
    sys.exit(str(exc))
' "$HEARTH_DIR" "$off_deb" "$rescue_deb"

    INSTALL_COMMITTED=1
    cache_rescue >>"$LOG_FILE" 2>&1 || warn "Rescue installed, but could not cache the verified package."
    DONE_JSON=$("$PY_BIN" -IB -c '
import json
print(json.dumps({
    "title": "Debian Live Rescue Installed & Verified",
    "tone": "ok",
    "lines": [
        "Verified USB image saved to ~/HearthAV-Rescue/HearthAV-Rescue-amd64.iso with its SHA-256 checksum.",
        "Open HearthAV -> Offline scan and click Refresh to select Debian Live Graphical Scan.",
        "Note: Disable Secure Boot in UEFI firmware if your laptop has Secure Boot enabled.",
    ]
}))
') || DONE_JSON='{"title":"Debian Live Rescue Installed","tone":"ok","lines":[]}'
    tui_update --step 3 --status ok --detail "verified vmlinuz, initrd.img & host.py" \
        --percent 100 --headline "Debian Live Rescue is ready!" --callout-json "$DONE_JSON" --draw --in-place ||
        warn "Rescue installed. Could not display the final summary."
    exit 0
}

# ── Preview-only (--check) ───────────────────────────────────────────────────
run_preview_check() {
    write_tui_state "preview"
    CHECK_LINES=()
    if [[ ! -d /run/systemd/system ]]; then
        CHECK_LINES+=("Warning: systemd is not active on this host/container; live installation requires systemd.")
    fi
    if [[ $PKG_FAMILY == apt && ${#MISSING_PKGS[@]} -gt 0 ]]; then
        select_apt_sources
        CHECK_LINES+=("APT distribution archives only (${APT_GET[2]#*=}).")
    fi
    if [[ ${#MISSING_PKGS[@]} -gt 0 ]]; then
        CHECK_LINES+=("Packages to install (${#MISSING_PKGS[@]}): ${MISSING_PKGS[*]}")
    else
        CHECK_LINES+=("System packages: all required build and runtime packages are installed.")
    fi
    if [[ $OPT_UNIFIED -eq 1 ]]; then
        CHECK_LINES+=("Rust toolchain: $(if [[ $USE_CACHED_BUNDLE -eq 1 ]]; then echo 'cached (root-sealed)'; elif cargo_is_modern; then rustc --version; else echo 'will use a temporary stable toolchain via rustup'; fi)")
    fi
    if [[ $USE_CACHED_BUNDLE -eq 1 ]]; then
        CHECK_LINES+=("Installer cache: root-sealed bundle in $CACHE_DIR verified against $SEAL_FILE.")
    elif [[ $BUNDLE_CACHE_SEAL_STATUS == "unsealed" ]]; then
        CHECK_LINES+=("Installer cache: unsealed bundle in $CACHE_DIR (no root seal at $SEAL_FILE) — will ignore and rebuild fresh from source.")
    elif [[ $BUNDLE_CACHE_SEAL_STATUS == "mismatch" ]]; then
        CHECK_LINES+=("Installer cache: root seal mismatch at $SEAL_FILE — rejecting cache and rebuilding fresh from source.")
    fi
    if [[ $RESCUE_CACHE_SEAL_STATUS == "unsealed" ]]; then
        CHECK_LINES+=("Rescue cache: unsealed Rescue .deb in $CACHE_DIR — will rebuild fresh from source.")
    elif [[ $RESCUE_CACHE_SEAL_STATUS == "mismatch" ]]; then
        CHECK_LINES+=("Rescue cache: root seal mismatch for cached Rescue .deb — rejecting and rebuilding fresh.")
    fi
    if [[ $WILL_ACTIVATE_BPF_LSM -eq 1 ]]; then
        CHECK_LINES+=("BPF LSM boot change ($BOOTLOADER): lsm=$TARGET_LSM")
    elif [[ $ENSURE_BPF_LSM_PERSISTED -eq 1 ]]; then
        CHECK_LINES+=("BPF LSM boot check ($BOOTLOADER): will verify lsm=$TARGET_LSM persists across reboots.")
    fi
    if [[ $OPT_UNIFIED -eq 1 && $OPT_GATE -eq 1 && $GATE_DIR_OK -eq 0 ]]; then
        CHECK_LINES+=("HearthGate: will stay off because ~ or ~/Downloads is a symlink or writable by others/a shared group (try: chmod go-w ~/Downloads).")
    fi
    if [[ $OPT_RESCUE -eq 0 && $CAN_OFFLINE -eq 1 ]]; then
        CHECK_LINES+=("Debian Live Offline Recovery: skipped by --no-rescue (barebones recovery is disabled)")
    elif [[ $OPT_RESCUE -eq 1 ]]; then
        CHECK_LINES+=("HearthAV Rescue will be installed and a bootable ISO saved in ~/HearthAV-Rescue/.")
    fi
    CHECK_LINES+=("Preview complete (--check). No changes were made to your computer.")
    CALLOUT_JSON=$("$PY_BIN" -IB -c '
import json, sys
print(json.dumps({"title": "Preview Only (--check)", "tone": "ok", "lines": sys.argv[1:]}))
' "${CHECK_LINES[@]}")
    tui_update --headline "Recommended protection preview — no changes made" --callout-json "$CALLOUT_JSON"
    tui_render --no-activity
}

# ── Interactive GUI-Options Menu (default when opening without -y) ───────────
run_interactive_menu() {
    if [[ ! -t 0 ]] && ! { : </dev/tty; } 2>/dev/null; then
        fail "Standard input is not interactive. Re-run with --yes (-y) to install without prompting."
    fi
    CHOICE_JSON="$WORK_DIR/menu-choice.json"
    MENU_EXTRA_ARGS=()
    MENU_ARMED_TIER=$(detect_armed_protection_tier)
    if [[ $MENU_ARMED_TIER -ge 1 ]]; then
        MENU_CHALLENGE=$("$PY_BIN" -IB "$HEARTH_DIR/src/setup/setup_selfprotect.py" challenge) || \
            fail "Could not generate ephemeral confirmation challenge for interactive menu."
        [[ $MENU_CHALLENGE =~ ^HEARTH-[A-Z0-9]{4,}$ ]] || fail "Invalid ephemeral menu challenge."
        MENU_EXTRA_ARGS+=(--challenge "$MENU_CHALLENGE")
    fi
    "$PY_BIN" -IB "$TUI_PY" menu --state "$TUI_STATE" --out "$CHOICE_JSON" "${TUI_FLAGS[@]}" "${MENU_EXTRA_ARGS[@]}"
    CHOSEN_ACTION=$("$PY_BIN" -IB -c 'import json, sys; print(json.load(open(sys.argv[1])).get("action", "quit"))' "$CHOICE_JSON")
    case "$CHOSEN_ACTION" in
        quit)
            printf '\n  No changes were made.\n'
            exit 0
            ;;
        uninstall)
            MENU_CHALLENGE_VERIFIED=1
            run_uninstall 0
            ;;
        purge)
            MENU_CHALLENGE_VERIFIED=1
            run_uninstall 1
            ;;
        install)
            local menu_opts
            menu_opts=$("$PY_BIN" -IB -c '
import json, sys
opts = json.load(open(sys.argv[1])).get("options", {})
keys = ("unified", "bpf_lsm", "gate", "watch", "enhanced", "inspector", "quarantine", "pause", "immune", "rescue", "desktop")
defaults = [int(x) for x in sys.argv[2:]]
print(" ".join("1" if opts.get(k, bool(d)) else "0" for k, d in zip(keys, defaults)))
' "$CHOICE_JSON" "$OPT_UNIFIED" "$OPT_BPF_LSM" "$OPT_GATE" "$OPT_WATCH" "$OPT_ENHANCED" \
  "$OPT_INSPECTOR" "$OPT_QUARANTINE" "$OPT_PAUSE" "$OPT_IMMUNE" "$OPT_RESCUE" "$OPT_DESKTOP") ||
                fail "Could not read selected installation options from $CHOICE_JSON."
            IFS=' ' read -r OPT_UNIFIED OPT_BPF_LSM OPT_GATE OPT_WATCH OPT_ENHANCED \
                OPT_INSPECTOR OPT_QUARANTINE OPT_PAUSE OPT_IMMUNE OPT_RESCUE OPT_DESKTOP <<< "$menu_opts"
            OPT_OFFLINE=$OPT_RESCUE
            write_tui_state "install"
            ;;
        *)
            fail "Unexpected menu action: $CHOSEN_ACTION"
            ;;
    esac
}

# SPDX-License-Identifier: GPL-2.0-only
# HearthAV Installer Library: outer lock, uninstall & full purge flows.

# ── Foolproof Uninstall & Full Uninstall (Purge All Records) ─────────────────
has_root_hearthav_components() {
    local p
    for p in /etc/hearthd /usr/lib/hearthav-core /usr/lib/hearthav-offline \
             /usr/lib/hearthav-rescue-image /usr/lib/hearthav /usr/bin/hearth-ctl \
             /usr/bin/hearth-sandbox /var/lib/hearthd /var/lib/hearthav-offline \
             /var/lib/hearthav-rescue /var/lib/hearthav-guard /var/lib/private/hearthav-guard \
             /var/lib/hearthav-installer-seal \
             /run/hearthd /run/hearthav-offline \
             /etc/sysctl.d/90-hearthav-quiet-shield.conf \
             /usr/share/polkit-1/actions/org.hearthav.authority.policy \
             /usr/share/polkit-1/actions/org.hearthav.control.policy \
             /etc/kernelstub/hearthav-lsm.prev \
             /etc/default/grub.hearthav.state /etc/default/grub.hearthav.bak \
             /etc/kernel/hearthav-lsm.state /etc/kernel/hearthav-bls-lsm.state; do
        [[ -e $p || -L $p ]] && return 0
    done
    builtin compgen -G "/var/lib/hearthav-removed-*" >/dev/null 2>&1 && return 0
    if command -v systemctl >/dev/null 2>&1; then
        if systemctl list-unit-files --no-legend --no-pager 'hearthd.*' 'hearth-*' 'hearthav-*' 2>/dev/null | grep -q .; then
            return 0
        fi
    fi
    if [[ -x /usr/bin/dpkg-query ]]; then
        for p in hearthav-rescue hearthav-offline hearthav; do
            /usr/bin/dpkg-query -W -f='${Status}\n' "$p" 2>/dev/null | grep -qE "installed|config-files" && return 0
        done
    fi
    return 1
}

MENU_CHALLENGE_VERIFIED=0

detect_armed_protection_tier() {
    local tier=0
    if [[ -n ${SEAL_FILE:-} && -f "$SEAL_FILE" && ! -L "$SEAL_FILE" ]] || [[ -n ${XDG_CONFIG_SAFE:-} && -f "$XDG_CONFIG_SAFE/systemd/user/hearthav-desktop.service" && ! -L "$XDG_CONFIG_SAFE/systemd/user/hearthav-desktop.service" ]] || [[ -n ${HOME:-} && -f "$HOME/.config/systemd/user/hearthav-desktop.service" && ! -L "$HOME/.config/systemd/user/hearthav-desktop.service" ]] || [[ -n ${APP_DIR:-} && -f "$APP_DIR/.desktop-install" && ! -L "$APP_DIR/.desktop-install" ]] || [[ -n ${HOME:-} && -d "$HOME/.local/state/hearthav-desktop" && ! -L "$HOME/.local/state/hearthav-desktop" ]]; then
        tier=2
    fi
    if [[ ( -f /etc/hearthd/desktop.json && ! -L /etc/hearthd/desktop.json ) ||
          ( -f /usr/lib/hearthav-core/hearthd && ! -L /usr/lib/hearthav-core/hearthd ) ]]; then
        tier=2
        if [[ -r /etc/hearthd/kernel && ! -L /etc/hearthd/kernel ]] && grep -qxE 'guarded|lsm' /etc/hearthd/kernel 2>/dev/null; then
            tier=3
        fi
    fi
    printf '%s' "$tier"
}

acquire_outer_lock() {
    if [[ -n ${LOCK_COPROC_PID:-} ]] && kill -0 "$LOCK_COPROC_PID" 2>/dev/null; then
        return 0
    fi
    local lock_base=""
    if [[ -n ${XDG_RUNTIME_DIR:-} && ${XDG_RUNTIME_DIR} == /* && -d ${XDG_RUNTIME_DIR} && ! -L ${XDG_RUNTIME_DIR} && -O ${XDG_RUNTIME_DIR} && -w ${XDG_RUNTIME_DIR} ]]; then
        lock_base="${XDG_RUNTIME_DIR%/}"
    else
        mkdir -p -m 0700 "$CACHE_DIR" 2>/dev/null || true
        if [[ -d $CACHE_DIR && ! -L $CACHE_DIR && -O $CACHE_DIR && -w $CACHE_DIR ]]; then
            lock_base="$CACHE_DIR"
        fi
    fi
    [[ -n $lock_base ]] || fail "Cannot establish a private owner-only installer lock directory."
    local lock_file="$lock_base/hearthav-installer.lock"
    # Zero-TOCTOU coprocess lock: setup_selfprotect.py opens via O_NOFOLLOW|O_NONBLOCK,
    # verifies regular owner-only inode, acquires LOCK_EX|LOCK_NB, prints OK, and holds
    # the exact locked descriptor until stdin EOF on exit/SIGKILL (no flock CLI needed).
    coproc HEARTH_LOCK_COPROC { "$PY_BIN" -IB "$HEARTH_DIR/src/setup/setup_selfprotect.py" hold-lock --lock "$lock_file"; }
    LOCK_COPROC_PID=$HEARTH_LOCK_COPROC_PID
    LOCK_COPROC_WFD=${HEARTH_LOCK_COPROC[1]}
    local lock_status=""
    IFS= read -r -t 10 lock_status <&"${HEARTH_LOCK_COPROC[0]}" || true
    exec {HEARTH_LOCK_COPROC[0]}<&- 2>/dev/null || true
    if [[ $lock_status == "BUSY" ]]; then
        fail "Another HearthAV install, update, or uninstall is already running ($lock_file)."
    elif [[ $lock_status != "OK" ]]; then
        fail "Unsafe installer lockfile detected (refused symlink/FIFO/foreign file): $lock_file"
    fi
}

run_uninstall() {
    local purge=$1
    local mode="uninstall"
    [[ $purge -eq 1 ]] && mode="purge"

    acquire_outer_lock
    write_tui_state "$mode"

    local armed_tier
    armed_tier=$(detect_armed_protection_tier)
    local min_block_tier=2
    [[ $purge -eq 1 ]] && min_block_tier=1
    if [[ $MENU_CHALLENGE_VERIFIED -eq 1 ]]; then
        # Already verified interactively inside menu with a live ephemeral challenge.
        :
    elif [[ $AUTO_YES -eq 1 && $armed_tier -ge $min_block_tier ]]; then
        # Dual-Gate Anti-APT Disarm Guard: block blind non-interactive --purge -y (>=P1) / --uninstall -y (>=P2)
        # unless a verified HEARTH_OWNER_AUTH_TOKEN is supplied.
        if ! "$PY_BIN" -IB "$HEARTH_DIR/src/setup/setup_selfprotect.py" authorize-destructive \
                --action "$mode" --auto-yes --tier "$armed_tier" --seal-file "$SEAL_FILE" >/dev/null 2>&1; then
            fail "Blocked non-interactive --$mode -y while P$armed_tier self-protection is armed. Run interactively in a terminal or set a verified HEARTH_OWNER_AUTH_TOKEN."
        fi
    elif [[ $AUTO_YES -eq 0 ]]; then
        local confirm_args=()
        if [[ $armed_tier -ge $min_block_tier ]]; then
            local challenge
            challenge=$("$PY_BIN" -IB "$HEARTH_DIR/src/setup/setup_selfprotect.py" challenge) || \
                fail "Could not generate ephemeral confirmation challenge; refusing unsafe $mode."
            [[ $challenge =~ ^HEARTH-[A-Z0-9]{4,}$ ]] || fail "Invalid confirmation challenge; refusing $mode."
            confirm_args+=(--challenge "$challenge")
        fi
        tui_confirm "$mode" "${confirm_args[@]}" || { printf '  Cancelled.\n'; exit 0; }
    fi

    # Keep uninstall log in a private mktemp(0600) file if purging ~/.local/state/hearthav-desktop
    if [[ $purge -eq 1 ]]; then
        LOG_FILE=$(umask 077 && mktemp /tmp/hearthav-purge.XXXXXXXXXX.log)
        chmod 0600 "$LOG_FILE"
        write_tui_state "$mode"
    else
        prepare_log
    fi
    local need_sudo=0
    if has_root_hearthav_components; then
        need_sudo=1
        start_sudo_keepalive
    fi
    if [[ $armed_tier -ge 1 ]]; then
        issue_installer_maintenance_lease "$mode" && verify_installer_maintenance_lease "$mode" ||
            fail "Could not establish verified CLOCK_BOOTTIME maintenance lease for $mode."
    fi

    TUI_ACTIVE=1
    if [[ -t 1 && ${TERM:-} != dumb && $VERBOSE -eq 0 ]]; then
        printf '\033[2J\033[H'
    fi
    tui_update --percent 5 --draw --in-place

    # Step 1: Stop user monitor & HearthAV desktop processes
    tui_run --step 0 --pct-start 5 --pct-end 25 --allow-warn \
        --headline "Stopping HearthAV monitor, Bash Inspector & desktop app…" \
        -- /bin/bash -c '
            for unit in hearthav-desktop.service hearthav-notify.service hearthav-bash-inspector.service hearthav-relay.service; do
                systemctl --user disable --now "$unit" 2>/dev/null || true
                systemctl --user reset-failed "$unit" 2>/dev/null || true
            done
            pkill -u "$(id -u)" -f "hearthav-desktop/(hearthav|bash_inspector\.py|hearth-engine)" 2>/dev/null || true
            sleep 0.5
            echo "Stopped user services and desktop processes."
        '

    # Step 2: Remove Unified Core system services, nftables table, /etc/hearthd & archive /var/lib/hearthd
    if [[ $need_sudo -eq 1 ]]; then
        local core_lease=""
        if [[ -e "$SEAL_DIR/lease.key" ]]; then
            core_lease="$WORK_DIR/core-maintenance.lease"
            issue_installer_maintenance_lease "$mode" "$core_lease" ||
                fail "Could not issue privileged maintenance lease for Unified Core removal."
        fi
        tui_run --step 1 --pct-start 25 --pct-end 55 --allow-warn \
            --headline "Removing Unified Core services, firewall table & core binaries…" \
            -- "${PRIV_PREFIX[@]}" /bin/bash -c '
                export PATH=/usr/sbin:/usr/bin:/sbin:/bin
                hearth_dir="$1"
                user_uid="$2"
                purge_mode="$3"
                py_bin="$4"
                core_lease="$5"
                core_removed=0
                if [ -f /etc/hearthd/desktop.json ]; then
                    owner_uid=$("$py_bin" -IBS -c "import json, sys; d = json.load(open(sys.argv[1])); print(d.get(\"desktop_uid\", \"\"))" /etc/hearthd/desktop.json 2>/dev/null || true)
                    if [ -n "$owner_uid" ] && [ "$owner_uid" != "$user_uid" ]; then
                        echo "Warning: /etc/hearthd/desktop.json was owned by UID $owner_uid (current UID $user_uid); continuing uninstall."
                    fi
                    if [ -f "$hearth_dir/src/setup/setup_core.py" ]; then
                        lease_args=()
                        if [ -n "$core_lease" ]; then
                            lease_args=(--lease "$core_lease")
                        fi
                        if "$py_bin" -IBS "$hearth_dir/src/setup/setup_core.py" remove "$user_uid" "${lease_args[@]}"; then
                            core_removed=1
                        fi
                    fi
                fi
                for unit in hearthd.service hearth-anchor.service hearth-gate.service hearth-recovery.service \
                            hearth-feedd.timer hearth-feedd.service hearthav-offline.service \
                            hearth-journal.socket hearthav-guard.service hearthav-exec-gate.service \
                            hearth-managed.service hearth-managed-early.service; do
                    systemctl disable --now "$unit" 2>/dev/null || true
                    systemctl reset-failed "$unit" 2>/dev/null || true
                done
                for _w in 1 2 3 4 5 6 7 8 9 10; do
                    systemctl is-active --quiet hearthd.service 2>/dev/null || break
                    sleep 0.2
                done
                while IFS= read -r munit; do
                    [ -n "$munit" ] || continue
                    systemctl disable --now "$munit" 2>/dev/null || true
                    systemctl reset-failed "$munit" 2>/dev/null || true
                done < <(
                    systemctl --no-pager --no-legend --full --plain list-units --all \
                        "hearthd.*" "hearth-*.service" "hearth-*.timer" "hearth-*.socket" \
                        "hearthav-*.service" "hearthav-*.timer" "hearthav-*.socket" 2>/dev/null | awk "{print \$1}"
                    systemctl --no-pager --no-legend list-unit-files \
                        "hearthd.*" "hearth-*" "hearthav-*" 2>/dev/null | awk "{print \$1}"
                )
                if command -v nft >/dev/null 2>&1; then
                    if nft list table inet avfw 2>/dev/null | grep -q "HearthAV unified firewall"; then
                        nft delete table inet avfw 2>/dev/null || true
                        echo "Removed HearthAV nftables table (inet avfw)."
                    fi
                fi
                if [ "$core_removed" = "0" ] && [ -d /sys/fs/selinux ] && command -v semanage >/dev/null 2>&1; then
                    semanage fcontext -d "/usr/lib/hearthav-core(/.*)?" 2>/dev/null || true
                fi
                rm -rf -- /usr/lib/hearthav-core
                rm -f -- /usr/bin/hearth-ctl /usr/bin/hearth-sandbox \
                      /usr/share/polkit-1/actions/org.hearthav.control.policy \
                      /usr/share/polkit-1/actions/org.hearthav.authority.policy
                rm -f -- /usr/lib/systemd/system/hearthd.service \
                      /usr/lib/systemd/system/hearth-gate.service \
                      /usr/lib/systemd/system/hearth-recovery.service \
                      /usr/lib/systemd/system/hearth-feedd.service \
                      /usr/lib/systemd/system/hearth-feedd.timer \
                      /usr/lib/systemd/system/hearth-agent.slice \
                      /usr/lib/systemd/system/hearth-journal.socket \
                      /usr/lib/systemd/system/hearth-journal@.service \
                      /usr/lib/systemd/system/hearth-online@.service \
                      /usr/lib/systemd/system/hearth-managed.service \
                      /usr/lib/systemd/system/hearth-managed-early.service \
                      /usr/lib/systemd/system/hearthav-job@.service \
                      /usr/lib/systemd/system/hearthav-monitor@.service \
                      /usr/lib/systemd/system/hearthav-lsm@.service \
                      /usr/lib/systemd/system/hearthav-shield@.service \
                      /usr/lib/systemd/system/hearthav-input@.service \
                      /usr/lib/systemd/system/hearthav-protect@.service \
                      /usr/lib/systemd/system/hearthav-sensor@.service \
                      /usr/lib/systemd/system/hearthav-verify@.service \
                      /usr/lib/systemd/system/hearthav-guard.service \
                      /usr/lib/systemd/system/hearthav-exec-gate.service \
                      /usr/lib/sysusers.d/hearthd.conf
                rm -f -- /etc/hearthd/kernel /etc/hearthd/enroll /etc/hearthd/firewall \
                      /etc/hearthd/wall /etc/hearthd/gate /etc/hearthd/package.index \
                      /etc/hearthd/desktop.json
                if [ -f /etc/sysctl.d/90-hearthav-quiet-shield.conf ] && [ ! -L /etc/sysctl.d/90-hearthav-quiet-shield.conf ] &&
                   grep -q -e "^# Managed by HearthAV Quiet Shield" -e "^# HearthAV Quiet Shield (Phase 1)" /etc/sysctl.d/90-hearthav-quiet-shield.conf 2>/dev/null; then
                    rm -f -- /etc/sysctl.d/90-hearthav-quiet-shield.conf
                fi
                rmdir /etc/hearthd 2>/dev/null || true
                # Keep /var/lib/hearthav-installer-seal intact until Step 4 completes root-sealed
                # generation-receipt verification (cleaned immediately after Step 4, RC-36).
                rm -rf -- /run/hearthd
                if [ -e /var/lib/hearthd ]; then
                    if [ "$purge_mode" = "1" ]; then
                        rm -rf -- /var/lib/hearthd
                    else
                        backup=$(mktemp -d /var/lib/hearthav-removed-XXXXXXXX)
                        mv /var/lib/hearthd "$backup/hearthd"
                        echo "Archived previous core state to $backup/hearthd."
                    fi
                fi
                systemctl daemon-reload 2>/dev/null || true
                echo "Removed Unified Core files and system units."
            ' _ "$HEARTH_DIR" "$(id -u)" "$purge" "$PY_BIN" "$core_lease"

        # Step 3: Clean staged ESP Rescue artifacts FIRST, stop .deb units, then purge packages
        refresh_priv_ticket --soft || true
        tui_run --step 2 --pct-start 55 --pct-end 75 --allow-warn \
            --headline "Cleaning staged UEFI Rescue files & removing Offline/Rescue packages…" \
            -- /bin/bash -c '
                hearth_dir="$1"
                py_bin="$2"
                purge_mode="$3"
                dpkg_fmt="$4"
                priv_bin="$5"
                priv_opt="$6"
                _run_priv() {
                    if [ "$priv_bin" = "/usr/bin/run0" ]; then
                        "$priv_bin" "--setenv=HEARTH_RUN0_UID=$(id -u)" -- "$@"
                    elif [ -n "$priv_opt" ]; then
                        "$priv_bin" "$priv_opt" -- "$@"
                    else
                        "$priv_bin" -- "$@"
                    fi
                }
                if [ -f "$hearth_dir/src/setup/setup_desktop.py" ]; then
                    esp_script=$("$py_bin" -IB -c "import ast, pathlib, sys
tree = ast.parse(pathlib.Path(sys.argv[1]).read_text(encoding=\"utf-8\"))
for node in tree.body:
    if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == \"_CLEANUP_ESP_PY\" for t in node.targets):
        val = ast.literal_eval(node.value)
        if isinstance(val, str):
            sys.stdout.write(val)
            raise SystemExit(0)
raise SystemExit(1)" "$hearth_dir/src/setup/setup_desktop.py") || esp_script=""
                    if [ -n "$esp_script" ]; then
                        printf "%s" "$esp_script" | _run_priv "$py_bin" -IBS - || echo "Warning: staged ESP Rescue cleanup reported an error."
                    fi
                fi
                pkgs=()
                if [ -x /usr/bin/apt-get ] && [ -x /usr/bin/dpkg-query ]; then
                    for p in hearthav-rescue hearthav-offline hearthav; do
                        st=$(/usr/bin/dpkg-query -W -f="$dpkg_fmt" "$p" 2>/dev/null || true)
                        if printf "%s\n" "$st" | grep -q "installed"; then
                            pkgs+=("$p")
                        elif [ "$purge_mode" = "1" ] && printf "%s\n" "$st" | grep -q "config-files"; then
                            pkgs+=("$p")
                        fi
                    done
                fi
                if [ "${#pkgs[@]}" -gt 0 ]; then
                    _run_priv /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin DEBIAN_FRONTEND=noninteractive /usr/bin/apt-get --no-download -y purge "${pkgs[@]}" || true
                    echo "Removed system packages: ${pkgs[*]}"
                else
                    echo "No system HearthAV packages installed."
                fi
                _run_priv /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin rm -rf -- /usr/lib/hearthav-offline /usr/lib/hearthav-rescue-image /run/hearthav-offline
                _run_priv /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin systemctl daemon-reload 2>/dev/null || true
                echo "Offline companion & staged ESP cleanup complete."
            ' _ "$HEARTH_DIR" "$PY_BIN" "$purge" '${Status}\n' "$PRIV_TOOL" "$PRIV_OPT"
    else
        tui_update --step 1 --status skip --detail "no root core components found" --percent 55
        tui_update --step 2 --status skip --detail "no system packages found" --percent 75 --draw --in-place
    fi

    # Step 4: Clean user app folder, shortcuts, CLI launcher, autostart, GNOME extension & decoys
    tui_run --step 3 --pct-start 75 --pct-end "$([[ $purge -eq 1 ]] && echo 85 || echo 100)" --allow-warn \
        --headline "Cleaning desktop app, shortcuts, GNOME extension & decoy files…" \
        -- /bin/bash -c '
            hearth_dir="$1"
            cache_dir="$2"
            py_bin="$3"
            xdg_cfg="$4"
            xdg_data="$5"
            xdg_state="$6"
            purge_mode="$7"
            seal_file="$8"
            if [ -f "$cache_dir/generation-receipt.json" ] && [ ! -L "$cache_dir/generation-receipt.json" ] && [ -f "$seal_file" ] && [ ! -L "$seal_file" ]; then
                "$py_bin" -IB - "$hearth_dir" "$cache_dir/generation-receipt.json" "$HOME" "$purge_mode" "$seal_file" "$xdg_data" "$xdg_state" "$cache_dir" <<'"'"'RCPTEOF'"'"' 2>/dev/null || true
import json, os, pathlib, sys
sys.path.insert(0, sys.argv[1] + "/src/setup")
import setup_selfprotect as sp
try:
    if len(sys.argv) < 9:
        raise SystemExit(1)
    seal_path = pathlib.Path(sys.argv[5])
    entries = sp._read_seal_entries(seal_path, expect_root=True)
    if not entries or "generation_receipt" not in entries:
        raise SystemExit(1)
    fd = os.open(sys.argv[2], sp._OPEN_RO)
    try:
        raw = sp._read_regular_fd_bounded(fd, expected_uid=os.getuid(), allow_group_read=True, max_bytes=4 * 1024 * 1024)
    finally:
        os.close(fd)
    if raw is None:
        raise SystemExit(1)
    rcpt = json.loads(raw.decode("utf-8"))
    home = pathlib.Path(sys.argv[3])
    allowed = [
        home / ".local/share/hearthav-desktop",
        pathlib.Path(sys.argv[6]) / "hearthav-desktop",
        pathlib.Path(sys.argv[7]) / "hearthav-desktop",
        pathlib.Path(sys.argv[8]),
    ]
    sp.execute_receipt_removal(
        rcpt,
        purge=(sys.argv[4] == "1"),
        root_boundary=home,
        expected_receipt_sha256=entries["generation_receipt"],
        allowed_prefixes=allowed,
    )
except (OSError, ValueError):
    pass
RCPTEOF
            fi
            seen_states=""
            for st_dir in "$xdg_state/hearthav-desktop" "$HOME/.local/state/hearthav-desktop" \
                          "$xdg_state/hearthav" "$HOME/.local/state/hearthav"; do
                case ":$seen_states:" in *":$st_dir:"*) continue ;; esac
                seen_states="${seen_states:+$seen_states:}$st_dir"
                if [ -f "$hearth_dir/src/monitoring/deception.py" ] && [ -d "$st_dir" ]; then
                    "$py_bin" -IB -c "import pathlib, sys; r = pathlib.Path(sys.argv[1]); sys.path[:0] = [str(p) for p in sorted((r / 'src').iterdir()) if p.is_dir()] + [str(r)]; import deception; deception.cleanup(pathlib.Path(sys.argv[2]))" "$hearth_dir" "$st_dir" 2>/dev/null || true
                fi
            done
            if command -v gnome-extensions >/dev/null 2>&1; then
                gnome-extensions disable bash-inspector@hearthav.local 2>/dev/null || true
            fi
            for data_base in "$xdg_data" "$HOME/.local/share"; do
                rm -rf -- "$data_base/hearthav-desktop"
                rm -rf -- "$data_base/.hearthav-"*
                rm -f --  "$data_base/applications/hearthav-desktop.desktop"
                rm -rf -- "$data_base/gnome-shell/extensions/bash-inspector@hearthav.local"
                rm -rf -- "$data_base/gnome-shell/extensions/hearthav-bash"*
            done
            if [ -L "$HOME/.local/bin/hearthav" ]; then
                target=$(readlink "$HOME/.local/bin/hearthav" 2>/dev/null || true)
                case "$target" in
                    "$HOME/.local/share/hearthav-desktop/"*|"$xdg_data/hearthav-desktop/"*)
                        rm -f -- "$HOME/.local/bin/hearthav"
                        ;;
                    /usr/bin/hearthav)
                        [ -e /usr/bin/hearthav ] || rm -f -- "$HOME/.local/bin/hearthav"
                        ;;
                esac
            fi
            rm -f -- "$HOME/Desktop/HearthAV.desktop"
            for cfg_base in "$xdg_cfg" "$HOME/.config"; do
                rm -f -- "$cfg_base/systemd/user/hearthav-desktop.service"
                rm -f -- "$cfg_base/systemd/user/default.target.wants/hearthav-desktop.service"
                rm -f -- "$cfg_base/autostart/hearthav-bash-inspector.desktop"
                rm -f -- "$cfg_base/autostart/hearthav-activate-bpf-lsm.desktop"
            done
            rm -f -- "$cache_dir/activate-bpf-lsm.sh" "$HOME/.cache/hearthav-installer/activate-bpf-lsm.sh" \
                     "$cache_dir/desktop-manifest.json" "$cache_dir/generation-receipt.json" \
                     "$HOME/.cache/hearthav-installer/desktop-manifest.json" \
                     "$HOME/.cache/hearthav-installer/generation-receipt.json"
            systemctl --user daemon-reload 2>/dev/null || true
            echo "Removed desktop app, shortcuts, CLI launcher, autostart entries, GNOME extension, and decoys."
        ' _ "$HEARTH_DIR" "$CACHE_DIR" "$PY_BIN" "$XDG_CONFIG_SAFE" "$XDG_DATA_SAFE" "$XDG_STATE_SAFE" "$purge" "$SEAL_FILE"

    # Now that Step 4 has completed root-sealed receipt verification, remove this user's root seal.
    if [[ $need_sudo -eq 1 && $purge -eq 0 ]]; then
        run_as_root /bin/bash -c 'shopt -s nullglob
            rm -f -- "/var/lib/hearthav-installer-seal/uid-$1.sha256"
            rem_seals=(/var/lib/hearthav-installer-seal/uid-*.sha256)
            if [ "${#rem_seals[@]}" -eq 0 ]; then
                rm -f -- /var/lib/hearthav-installer-seal/setup_selfprotect.py \
                      /var/lib/hearthav-installer-seal/lease.key \
                      /run/hearthav-lease-nonces /run/hearthav-lease-nonces.lock
            fi
            rmdir /var/lib/hearthav-installer-seal 2>/dev/null || true' _ "$(id -u)" 2>/dev/null || true
    fi

    # Step 5 (Purge only): Remove ALL records, state, quarantine, cache, /etc/hearthd, BPF LSM boot opt
    if [[ $purge -eq 1 ]]; then
        if [[ $need_sudo -eq 1 ]]; then
            refresh_priv_ticket --soft || true
        fi
        tui_run --step 4 --pct-start 85 --pct-end 100 --allow-warn \
            --headline "Purging all history, quarantine, cache, /etc/hearthd & boot entry…" \
            -- /bin/bash -c '
                need_sudo="$1"
                cache_dir="$2"
                xdg_cfg="$3"
                xdg_cache="$4"
                xdg_state="$5"
                user_uid="$6"
                priv_bin="$7"
                priv_opt="$8"
                _run_priv() {
                    if [ "$priv_bin" = "/usr/bin/run0" ]; then
                        "$priv_bin" "--setenv=HEARTH_RUN0_UID=$(id -u)" -- "$@"
                    elif [ -n "$priv_opt" ]; then
                        "$priv_bin" "$priv_opt" -- "$@"
                    else
                        "$priv_bin" -- "$@"
                    fi
                }
                for st_base in "$xdg_state" "$HOME/.local/state"; do
                    rm -rf -- "$st_base/hearthav-desktop" "$st_base/hearthav"
                done
                rm -rf -- "$cache_dir" "$HOME/.cache/hearthav-installer" \
                       "$xdg_cache/hearthav-rescue-build" "$HOME/.cache/hearthav-rescue-build"
                for cfg_base in "$xdg_cfg"; do
                    rm -rf -- "$cfg_base/hearthav-desktop" "$cfg_base/hearthav"
                done
                rm -rf -- "$HOME/.config/hearthav-desktop" "$HOME/.config/hearthav"
                if [ "$need_sudo" = "1" ]; then
                    _run_priv /bin/bash -c "shopt -s nullglob
                        rm -rf -- /etc/hearthd /var/lib/hearthd /var/lib/hearthav-offline \
                               /var/lib/hearthav-rescue /var/lib/hearthav-guard \
                               /var/lib/private/hearthav-guard \
                               /var/lib/hearthav-removed-* /run/hearthd /run/hearthav-offline
                        if [ -f /etc/sysctl.d/90-hearthav-quiet-shield.conf ] && [ ! -L /etc/sysctl.d/90-hearthav-quiet-shield.conf ] &&
                           grep -q -e \"^# Managed by HearthAV Quiet Shield\" -e \"^# HearthAV Quiet Shield (Phase 1)\" /etc/sysctl.d/90-hearthav-quiet-shield.conf 2>/dev/null; then
                            rm -f -- /etc/sysctl.d/90-hearthav-quiet-shield.conf
                        fi
                        if [ -f /usr/share/polkit-1/actions/org.hearthav.authority.policy ] && [ ! -L /usr/share/polkit-1/actions/org.hearthav.authority.policy ] &&
                           grep -q \"org.hearthav.authority.\" /usr/share/polkit-1/actions/org.hearthav.authority.policy 2>/dev/null; then
                            rm -f -- /usr/share/polkit-1/actions/org.hearthav.authority.policy
                        fi
                        if [ -f /usr/share/polkit-1/actions/org.hearthav.control.policy ] && [ ! -L /usr/share/polkit-1/actions/org.hearthav.control.policy ] &&
                           grep -q \"org.hearthav.control\" /usr/share/polkit-1/actions/org.hearthav.control.policy 2>/dev/null; then
                            rm -f -- /usr/share/polkit-1/actions/org.hearthav.control.policy
                        fi
                        rm -f -- \"/var/lib/hearthav-installer-seal/uid-\$1.sha256\"
                        rem_seals=(/var/lib/hearthav-installer-seal/uid-*.sha256)
                        if [ \"\${#rem_seals[@]}\" -eq 0 ]; then
                            rm -f -- /var/lib/hearthav-installer-seal/setup_selfprotect.py \
                                  /var/lib/hearthav-installer-seal/lease.key \
                                  /run/hearthav-lease-nonces /run/hearthav-lease-nonces.lock
                        fi
                        rmdir /var/lib/hearthav-installer-seal 2>/dev/null || true" _ "$user_uid" 2>/dev/null || true
                fi
                echo "Purged all user and system HearthAV records, quarantine, and caches."
            ' _ "$need_sudo" "$CACHE_DIR" "$XDG_CONFIG_SAFE" "$XDG_CACHE_SAFE" "$XDG_STATE_SAFE" "$(id -u)" "$PRIV_TOOL" "$PRIV_OPT"
        local purge_tone="ok"
        local purge_title="Full Uninstall Complete (All Records Purged)"
        local purge_lines=(
            "Removed HearthAV app, Unified Core, firewall rules, Offline Scanner, Rescue, and decoys."
            "Purged all scan history, quarantine, logs, caches, /etc/hearthd, and HearthAV boot options."
            "Your computer is back to a clean slate. Re-run ./install-hearthav.sh anytime to reinstall."
        )
        if [[ $need_sudo -eq 1 ]]; then
            if ! refresh_priv_ticket --soft || ! revert_bpf_lsm_boot; then
                purge_tone="warn"
                purge_title="Full Uninstall Complete (Boot Revert Warning)"
                purge_lines=(
                    "Removed HearthAV app, Unified Core, firewall rules, Offline Scanner, Rescue, and decoys."
                    "Purged scan history, quarantine, logs, caches, and /etc/hearthd."
                    "Warning: could not revert BPF LSM in $BOOTLOADER. Check $LOG_FILE before rebooting."
                )
            fi
        fi
        local residual=() _rp
        for _rp in "$APP_DIR" "$XDG_CONFIG_SAFE/systemd/user/hearthav-desktop.service" \
                   "$HOME/.config/systemd/user/hearthav-desktop.service" \
                   "$XDG_STATE_SAFE/hearthav-desktop" "$HOME/.local/state/hearthav-desktop"; do
            [[ -e $_rp || -L $_rp ]] && residual+=("$_rp")
        done
        if [[ $need_sudo -eq 1 ]]; then
            for _rp in /etc/hearthd /usr/lib/hearthav-core /usr/bin/hearth-ctl /usr/lib/hearthav \
                       /var/lib/hearthd /var/lib/hearthav-installer-seal; do
                [[ -e $_rp || -L $_rp ]] && residual+=("$_rp")
            done
        fi
        local exit_rc=0
        if [[ ${#residual[@]} -gt 0 ]]; then
            purge_tone="warn"
            purge_title="Full Uninstall Incomplete — Some Files Remain"
            purge_lines=(
                "Some HearthAV components could not be removed: ${residual[*]}"
                "Check $LOG_FILE and re-run ./install-hearthav.sh --purge."
            )
            exit_rc=1
        fi
        DONE_JSON=$("$PY_BIN" -IB -c '
import json, sys
print(json.dumps({"title": sys.argv[1], "tone": sys.argv[2], "lines": sys.argv[3:]}))
' "$purge_title" "$purge_tone" "${purge_lines[@]}")
    else
        local uninst_tone="ok"
        local uninst_title="HearthAV Uninstalled"
        local uninst_lines=(
            "Removed HearthAV app, Unified Core, firewall rules, Offline Scanner, Rescue, and decoys."
            "Preserved your history & quarantine in ~/.local/state/hearthav-desktop/."
            "To wipe all saved records too, run: ./install-hearthav.sh --purge"
        )
        local residual=() _rp
        for _rp in "$APP_DIR" "$XDG_CONFIG_SAFE/systemd/user/hearthav-desktop.service" \
                   "$HOME/.config/systemd/user/hearthav-desktop.service"; do
            [[ -e $_rp || -L $_rp ]] && residual+=("$_rp")
        done
        if [[ $need_sudo -eq 1 ]]; then
            for _rp in /etc/hearthd/desktop.json /usr/lib/hearthav-core /usr/bin/hearth-ctl /usr/lib/hearthav; do
                [[ -e $_rp || -L $_rp ]] && residual+=("$_rp")
            done
        fi
        local exit_rc=0
        if [[ ${#residual[@]} -gt 0 ]]; then
            uninst_tone="warn"
            uninst_title="Uninstall Incomplete — Some Files Remain"
            uninst_lines=(
                "Some HearthAV components could not be removed: ${residual[*]}"
                "Check $LOG_FILE and re-run ./install-hearthav.sh --uninstall."
            )
            exit_rc=1
        fi
        DONE_JSON=$("$PY_BIN" -IB -c '
import json, sys
print(json.dumps({"title": sys.argv[1], "tone": sys.argv[2], "lines": sys.argv[3:]}))
' "$uninst_title" "$uninst_tone" "${uninst_lines[@]}")
    fi

    local final_headline="Removal complete."
    [[ ${exit_rc:-0} -ne 0 ]] && final_headline="Removal finished with warnings."
    tui_update --percent 100 --headline "$final_headline" --callout-json "$DONE_JSON" --draw --in-place
    exit "${exit_rc:-0}"
}

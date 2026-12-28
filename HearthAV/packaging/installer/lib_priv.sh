# SPDX-License-Identifier: GPL-2.0-only
# HearthAV Installer Library: privilege escalation helpers & Python >= 3.10 bootstrap.

_is_trusted_priv_bin() {
    local bin=$1 allow_run0_link=${2:-0} target="" st_info="" uid="" mode=""
    if [[ -L $bin ]]; then
        [[ $allow_run0_link -eq 1 && $bin == "/usr/bin/run0" ]] || return 1
        target=$(readlink -f -- "$bin" 2>/dev/null || true)
        [[ $target == "/usr/bin/systemd-run" || $target == /usr/lib/systemd/* ]] || return 1
    else
        target=$bin
    fi
    [[ -f $target && -x $target && ! -L $target ]] || return 1
    st_info=$(stat -c '%u:%a' -- "$target" 2>/dev/null || true)
    uid=${st_info%%:*}; mode=${st_info#*:}
    [[ $uid == "0" && $mode =~ ^[0-7]?[0-7][0145][0145]$ ]]
}

_is_trusted_system_py() {
    local bin=$1 target="" root_uid="" st_info="" uid="" mode=""
    [[ $bin == /usr/bin/python3* ]] || return 1
    root_uid=$(stat -L -c '%u' -- /usr/bin 2>/dev/null || printf '0')
    case "$root_uid" in
        0|65534) ;;
        *) root_uid=0 ;;
    esac
    target=$(readlink -f -- "$bin" 2>/dev/null || true)
    [[ $target == /usr/bin/python3* && -f $target && -x $target && ! -L $target ]] || return 1
    st_info=$(stat -c '%u:%a' -- "$target" 2>/dev/null || true)
    uid=${st_info%%:*}; mode=${st_info#*:}
    [[ ( $uid == "0" || $uid == "$root_uid" ) && $mode =~ ^[0-7][0145][0145]$ ]]
}

PRIV_TOOL=""
PRIV_PREFIX=()
PRIV_OPT=""
detect_priv_tool() {
    PRIV_TOOL=""; PRIV_PREFIX=(); PRIV_OPT=""
    if _is_trusted_priv_bin /usr/bin/sudo; then
        PRIV_TOOL="/usr/bin/sudo"; PRIV_PREFIX=(/usr/bin/sudo -n --); PRIV_OPT="-n"
    elif _is_trusted_priv_bin /usr/bin/run0 1; then
        PRIV_TOOL="/usr/bin/run0"; PRIV_PREFIX=(/usr/bin/run0 "--setenv=HEARTH_RUN0_UID=$(id -u)" --)
    elif _is_trusted_priv_bin /usr/bin/doas; then
        PRIV_TOOL="/usr/bin/doas"; PRIV_PREFIX=(/usr/bin/doas --)
    elif _is_trusted_priv_bin /usr/sbin/doas; then
        PRIV_TOOL="/usr/sbin/doas"; PRIV_PREFIX=(/usr/sbin/doas --)
    fi
}
_priv_is_sudo() { [[ $PRIV_TOOL == "/usr/bin/sudo" ]]; }
_priv_exec_interactive() { if _priv_is_sudo; then /usr/bin/sudo -- "$@"; else "${PRIV_PREFIX[@]}" "$@"; fi; }
_priv_revoke_now() { if _priv_is_sudo; then /usr/bin/sudo -k 2>/dev/null || true; fi; }
_priv_sudo_check_n() { /usr/bin/sudo -n /usr/bin/true 2>/dev/null; }
_priv_sudo_v() { if [[ -t 0 ]]; then /usr/bin/sudo -v; else /usr/bin/sudo -v </dev/tty; fi; }
_priv_sudo_keepalive_tick() { /usr/bin/sudo -n -v 2>/dev/null; }

run_as_root() {
    [[ -n $PRIV_TOOL && ${#PRIV_PREFIX[@]} -gt 0 ]] || detect_priv_tool
    [[ ${#PRIV_PREFIX[@]} -gt 0 ]] || fail "Administrator permission requires '/usr/bin/sudo', '/usr/bin/run0', or 'doas', none of which are installed."
    "${PRIV_PREFIX[@]}" "$@"
}

revoke_priv_ticket() {
    [[ $SUDO_AUTHED == 1 ]] && _priv_revoke_now
}

refresh_priv_ticket() {
    local soft=0
    if [[ ${1:-} == "--soft" ]]; then
        soft=1
    fi
    [[ ${SUDO_AUTHED:-0} -eq 1 && -n ${PRIV_TOOL:-} ]] || return 0
    if _priv_is_sudo; then
        _priv_sudo_check_n && return 0
    else
        "${PRIV_PREFIX[@]}" /usr/bin/true 2>/dev/null && return 0
    fi
    if [[ -t 0 ]] || { : </dev/tty; } 2>/dev/null; then
        tui_sock_call '{"cmd":"suspend_tty","banner":"Approve administrator permission to continue installation."}' || true
        printf '\n  %sApprove administrator permission to continue.%s\n' "$C_BOLD" "$C_RESET"
        if _priv_is_sudo; then
            if ! _priv_sudo_v; then
                tui_sock_call '{"cmd":"resume_tty"}' || true
                [[ $soft -eq 1 ]] && return 1
                fail "Administrator permission is required to finish installation."
            fi
        elif [[ -t 0 ]]; then
            if ! "${PRIV_PREFIX[@]}" /usr/bin/true; then
                tui_sock_call '{"cmd":"resume_tty"}' || true
                [[ $soft -eq 1 ]] && return 1
                fail "Administrator permission via ${PRIV_TOOL##*/} is required to finish installation."
            fi
        else
            if ! "${PRIV_PREFIX[@]}" /usr/bin/true </dev/tty; then
                tui_sock_call '{"cmd":"resume_tty"}' || true
                [[ $soft -eq 1 ]] && return 1
                fail "Administrator permission via ${PRIV_TOOL##*/} is required to finish installation."
            fi
        fi
        tui_sock_call '{"cmd":"resume_tty"}' || true
        return 0
    fi
    [[ $soft -eq 1 ]] && return 1
    fail "Administrator session expired or cannot be refreshed in non-interactive mode. Re-run ./install-hearthav.sh in a terminal."
}

start_sudo_keepalive() {
    detect_priv_tool
    [[ -n $PRIV_TOOL ]] || fail "Administrator permission is required (no trusted privilege tool installed)."
    printf '\n  %sApprove system packages and services if prompted.%s\n' "$C_BOLD" "$C_RESET"
    tui_sock_call '{"cmd":"suspend_tty","banner":"Approve system packages and services if prompted."}' || true
    if _priv_is_sudo; then
        _priv_sudo_v || { tui_sock_call '{"cmd":"resume_tty"}' || true; fail "Administrator permission is required."; }
        SUDO_AUTHED=1
        (
            sp=""
            trap '[[ -n $sp ]] && kill "$sp" 2>/dev/null || true; exit 0' TERM INT HUP EXIT
            while kill -0 "$$" 2>/dev/null; do
                _priv_sudo_keepalive_tick || exit 0
                sleep 50 & sp=$!; wait "$sp" 2>/dev/null || true; sp=""
            done
        ) </dev/null >/dev/null 2>&1 &
        SUDO_KEEPALIVE_PID=$!
    else
        "${PRIV_PREFIX[@]}" /usr/bin/true || { tui_sock_call '{"cmd":"resume_tty"}' || true; fail "Administrator permission via ${PRIV_TOOL##*/} is required."; }
        SUDO_AUTHED=1
    fi
    tui_sock_call '{"cmd":"resume_tty"}' || true
}

# Probe active root-owned Python >= 3.10 (handles EL9 python3.12 alongside system 3.9).
find_python_bin() {
    local root_uid cand uid mode
    root_uid=$(stat -L -c '%u' -- /usr/bin 2>/dev/null || printf '0')
    case "$root_uid" in
        0|65534) ;;
        *) root_uid=0 ;;
    esac
    for cand in /usr/bin/python3 /usr/bin/python3.14 /usr/bin/python3.13 /usr/bin/python3.12 /usr/bin/python3.11 /usr/bin/python3.10; do
        [[ -x $cand ]] || continue
        uid=$(stat -L -c '%u' -- "$cand" 2>/dev/null || printf '')
        mode=$(stat -L -c '%a' -- "$cand" 2>/dev/null || printf '')
        [[ ( $uid == "0" || $uid == "$root_uid" ) && $mode =~ ^[0-7][0145][0145]$ ]] || continue
        if "$cand" -I -B -S -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
            printf '%s' "$cand"
            return 0
        fi
    done
    return 1
}

bootstrap_python_bin() {
    detect_priv_tool
    if [[ -z $PRIV_TOOL ]]; then
        if [[ $IS_RHEL_FAMILY -eq 1 && $OS_MAJOR == "9" ]]; then
            fail "HearthAV requires Python 3.10 or newer, and no trusted privilege tool is available to install it. On $OS_PRETTY, run: sudo dnf install -y python3.12 python3.12-devel && ./install-hearthav.sh"
        fi
        fail "HearthAV requires Python 3.10 or newer under /usr/bin, and no trusted privilege tool is available to install it."
    fi
    if [[ ! -t 0 ]] && ! { : </dev/tty; } 2>/dev/null; then
        if [[ $IS_RHEL_FAMILY -eq 1 && $OS_MAJOR == "9" ]]; then
            fail "HearthAV requires Python 3.10 or newer (non-interactive session cannot bootstrap it). On $OS_PRETTY, run: sudo dnf install -y python3.12 python3.12-devel && ./install-hearthav.sh"
        fi
        fail "HearthAV requires Python 3.10 or newer under /usr/bin (non-interactive session cannot bootstrap it)."
    fi
    local _boot_ok=0
    printf '  %sPython 3.10+ not found; attempting to install it via %s…%s\n' "$C_YELLOW" "$PKG_FAMILY" "$C_RESET" >&2
    if [[ $PKG_FAMILY == "dnf" ]]; then
        if [[ $IS_RHEL_FAMILY -eq 1 && $OS_MAJOR == "9" ]]; then
            _priv_exec_interactive /usr/bin/dnf install -y python3.12 python3.12-devel && _boot_ok=1 || true
        else
            _priv_exec_interactive /usr/bin/dnf install -y python3 python3-devel && _boot_ok=1 || true
        fi
    elif [[ $PKG_FAMILY == "apt" ]]; then
        local _apt_cmd=() _apt_out="" _apt_c _apt_src="" _apt_matches=() _st _u _m
        if _is_trusted_system_py /usr/bin/python3 && [[ -f "$HEARTH_DIR/src/setup/setup_apt.py" && ! -L "$HEARTH_DIR/src/setup/setup_apt.py" ]]; then
            if _apt_out=$(/usr/bin/python3 -IB "$HEARTH_DIR/src/setup/setup_apt.py" 2>/dev/null); then
                mapfile -t _apt_cmd <<< "$_apt_out"
                if [[ ${#_apt_cmd[@]} -lt 3 || ${_apt_cmd[0]} != "/usr/bin/apt-get" || ${_apt_cmd[2]:-} != Dir::Etc::sourcelist=/etc/apt/* ]]; then
                    _apt_cmd=()
                fi
            fi
        fi
        if [[ ${#_apt_cmd[@]} -eq 0 ]]; then
            for _apt_c in "/etc/apt/sources.list.d/${OS_ID}.sources" "/etc/apt/sources.list.d/${OS_ID}.list" \
                          "/etc/apt/sources.list.d/ubuntu.sources" "/etc/apt/sources.list.d/debian.sources" \
                          "/etc/apt/sources.list.d/system.sources" "/etc/apt/sources.list"; do
                if [[ -f $_apt_c && ! -L $_apt_c && -s $_apt_c ]] &&
                   grep -qE '^[[:space:]]*[^#[:space:]]' -- "$_apt_c" 2>/dev/null; then
                    _st=$(stat -c '%u:%a' -- "$_apt_c" 2>/dev/null || true)
                    _u=${_st%%:*}; _m=${_st#*:}
                    if [[ $_u == "0" && $_m =~ ^[0-7]*[0145][0145]$ ]]; then
                        _apt_matches+=("$_apt_c")
                    fi
                fi
            done
            if [[ ${#_apt_matches[@]} -eq 1 ]]; then
                _apt_src=${_apt_matches[0]}
                _apt_cmd=(/usr/bin/apt-get -o "Dir::Etc::sourcelist=$_apt_src" -o "Dir::Etc::sourceparts=-")
            else
                fail "HearthAV requires Python 3.10 or newer under /usr/bin, and could not isolate a single verified distribution APT source for automatic bootstrap. Install python3 (>= 3.10) and python3-dev manually, then re-run ./install-hearthav.sh."
            fi
        fi
        if _priv_exec_interactive "${_apt_cmd[@]}" update &&
           _priv_exec_interactive /usr/bin/env DEBIAN_FRONTEND=noninteractive "${_apt_cmd[@]}" -y --no-remove install -- python3 python3-dev; then
            _boot_ok=1
        fi
    elif [[ $PKG_FAMILY == "pacman" ]]; then
        _priv_exec_interactive /usr/bin/pacman -Sy --needed --noconfirm python && _boot_ok=1 || true
    elif [[ $PKG_FAMILY == "zypper" ]]; then
        _priv_exec_interactive /usr/bin/zypper --non-interactive install --no-recommends python3 python3-devel && _boot_ok=1 || true
    fi
    if [[ $_boot_ok -eq 1 ]]; then
        SUDO_AUTHED=1
    else
        _priv_revoke_now
    fi
}

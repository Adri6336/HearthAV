# SPDX-License-Identifier: GPL-2.0-only
# HearthAV Installer Library: LunaTUI session control, state JSON generation & support callout.

tui_sock_call() {
    local payload=$1
    [[ -n $TUI_SESSION_PID && -S $TUI_SOCK && ! -L $TUI_SOCK ]] || return 1
    kill -0 "$TUI_SESSION_PID" 2>/dev/null || return 1
    "$PY_BIN" -IB -c '
import json, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(2.0)
try:
    s.connect(sys.argv[1])
    s.sendall(sys.argv[2].encode("utf-8") + b"\n")
    buf = bytearray()
    while len(buf) < 65536:
        chunk = s.recv(min(4096, 65536 - len(buf)))
        if not chunk:
            break
        nl = chunk.find(b"\n")
        if nl >= 0:
            buf.extend(chunk[:nl])
            break
        buf.extend(chunk)
    obj = json.loads(buf.decode("utf-8"))
    raise SystemExit(0 if isinstance(obj, dict) and obj.get("ok") is True else 1)
except (OSError, UnicodeDecodeError, ValueError, RecursionError):
    raise SystemExit(1)
finally:
    s.close()
' "$TUI_SOCK" "$payload" >/dev/null 2>&1
}

start_tui_session() {
    [[ -z $TUI_SESSION_PID && -t 0 && -t 1 && ${TERM:-} != dumb && $VERBOSE -eq 0 && $ASCII_ONLY -eq 0 && $TUI_THEME == "xp" ]] || return 0
    [[ -f $TUI_STATE && ! -L $TUI_STATE ]] || return 0
    "$PY_BIN" -IB "$TUI_PY" session --sock "$TUI_SOCK" --state "$TUI_STATE" "${TUI_FLAGS[@]}" </dev/null >/dev/null 2>&1 &
    TUI_SESSION_PID=$!
    local _i
    for _i in 1 2 3 4 5 6 7 8 9 10; do
        [[ -S $TUI_SOCK && ! -L $TUI_SOCK ]] && return 0
        kill -0 "$TUI_SESSION_PID" 2>/dev/null || { TUI_SESSION_PID=""; return 1; }
        sleep 0.05
    done
    kill -TERM "$TUI_SESSION_PID" 2>/dev/null || true
    wait "$TUI_SESSION_PID" 2>/dev/null || true
    TUI_SESSION_PID=""
    return 1
}

stop_tui_session() {
    [[ -n $TUI_SESSION_PID ]] || return 0
    tui_sock_call '{"cmd":"shutdown"}' || true
    kill -TERM "$TUI_SESSION_PID" 2>/dev/null || true
    wait "$TUI_SESSION_PID" 2>/dev/null || true
    TUI_SESSION_PID=""
}

tui_update() {
    "$PY_BIN" -IB "$TUI_PY" update --state "$TUI_STATE" "${TUI_RUN_FLAGS[@]}" "$@"
}

tui_render() {
    "$PY_BIN" -IB "$TUI_PY" render --state "$TUI_STATE" "${TUI_FLAGS[@]}" "$@"
}

tui_confirm() {
    "$PY_BIN" -IB "$TUI_PY" confirm --state "$TUI_STATE" "${TUI_RUN_FLAGS[@]}" "$@"
}

tui_run() {
    run_install_step "$PY_BIN" -IB "$TUI_PY" run --state "$TUI_STATE" "${TUI_RUN_FLAGS[@]}" "$@"
}

write_tui_state() {
    local mode=${1:-install}
    recompute_plan "$mode"

    local rust_status="not required"
    if [[ $OPT_UNIFIED -eq 1 ]]; then
        if [[ $USE_CACHED_BUNDLE -eq 1 ]]; then
            rust_status="cached build (skipping recompile)"
        elif cargo_is_modern; then
            rust_status="$(rustc --version 2>/dev/null | awk '{print "rustc "$2}') (ready)"
        else
            rust_status="temporary stable toolchain via rustup"
        fi
    fi

    local offline_spec="Off" offline_tone="dim"
    if [[ $CAN_OFFLINE -eq 0 ]]; then
        offline_spec="Unavailable (${OFFLINE_REASON:-requires UEFI systemd-boot})"
    elif [[ $OPT_RESCUE -eq 1 ]]; then
        offline_spec="Debian Live Offline Recovery (HearthAV Rescue)"
        offline_tone="ok"
    else
        offline_spec="Skipped (--no-rescue; barebones disabled)"
        offline_tone="warn"
    fi

    local kernel_spec="$KREL" kernel_tone="text"
    if [[ $BPF_LSM_STATE == "active" ]]; then
        kernel_spec="$KREL · BPF LSM active"
        kernel_tone="ok"
    elif [[ $WILL_ACTIVATE_BPF_LSM -eq 1 ]]; then
        kernel_spec="$KREL · BPF LSM -> $BOOTLOADER"
        kernel_tone="warn"
    elif [[ $BPF_LSM_STATE == "inactive" ]]; then
        kernel_spec="$KREL · BPF LSM inactive"
        kernel_tone="warn"
    fi

    local core_spec="Off (File scanner only)" core_tone="text"
    if [[ $OPT_UNIFIED -eq 1 ]]; then
        core_spec="Unified eBPF/Rust (hearthd + hearth-ctl)"
        core_tone="ok"
    elif [[ $CAN_UNIFIED -eq 0 ]]; then
        core_spec="Unavailable ($UNIFIED_REASON)"
        core_tone="warn"
    fi

    local gate_spec="Off" gate_tone="dim"
    if [[ $OPT_UNIFIED -eq 1 && $OPT_GATE -eq 1 ]]; then
        if [[ $GATE_DIR_OK -eq 1 ]]; then
            gate_spec="Enforce on ~/Downloads"
            gate_tone="ok"
        else
            gate_spec="Off (check ~ / ~/Downloads links or shared write permissions)"
            gate_tone="warn"
        fi
    fi

    local pkg_spec="All dependencies installed"
    [[ ${#MISSING_PKGS[@]} -gt 0 ]] && pkg_spec="${#MISSING_PKGS[@]} package(s) to install ($PKG_FAMILY)"

    local build_spec="Fresh build from cloned repo" build_tone="text"
    if [[ $USE_CACHED_BUNDLE -eq 1 ]]; then
        build_spec="Verified root-sealed cached build (fast)"
        build_tone="ok"
    elif [[ $BUNDLE_CACHE_SEAL_STATUS == "unsealed" ]]; then
        build_spec="Fresh build from source (unsealed cache ignored)"
        build_tone="warn"
    elif [[ $BUNDLE_CACHE_SEAL_STATUS == "mismatch" ]]; then
        build_spec="Fresh build from source (cache seal mismatch — rejected)"
        build_tone="warn"
    fi

    local wall_opt_lbl="HearthWall + BPF LSM ($BOOTLOADER)"
    [[ $BPF_LSM_STATE == "active" ]] && wall_opt_lbl="HearthWall network limits (autonomous)"

    local can_bpf_opt=0
    [[ $CAN_UNIFIED -eq 1 && ($BPF_LSM_STATE == "active" || ($BPF_LSM_STATE == "inactive" && $KERNEL_HAS_BPF_LSM -eq 1 && $BOOTLOADER != "none")) ]] && can_bpf_opt=1

    "$PY_BIN" -IB - "$TUI_STATE" "$mode" \
        "$HOST_NAME" "$LOG_FILE" "$VERSION" "$OS_PRETTY ($ARCH)" \
        "$kernel_spec" "$kernel_tone" "$core_spec" "$core_tone" \
        "$WALL_SUMMARY" "$WALL_TONE" "$gate_spec" "$gate_tone" \
        "$offline_spec" "$offline_tone" "$pkg_spec" "$build_spec" "$build_tone" \
        "$rust_status" "$IS_INSTALLED" "$wall_opt_lbl" \
        "$CAN_UNIFIED" "$OPT_UNIFIED" "$can_bpf_opt" "$OPT_BPF_LSM" \
        "$OPT_GATE" "$OPT_WATCH" "$OPT_ENHANCED" "$OPT_INSPECTOR" \
        "$OPT_QUARANTINE" "$OPT_PAUSE" "$OPT_IMMUNE" "$CAN_OFFLINE" \
        "$OPT_OFFLINE" "$OPT_RESCUE" "$CAN_DESKTOP_ICON" "$OPT_DESKTOP" \
        "$PKG_FAMILY" "$ARCH" <<'PYEOF'
import json, pathlib, sys, time

(out_path, mode, host, log_file, version, os_str,
 kernel_spec, kernel_tone, core_spec, core_tone,
 wall_spec, wall_tone, gate_spec, gate_tone,
 offline_spec, offline_tone, pkg_spec, build_spec, build_tone,
 rust_status, is_installed, wall_opt_lbl,
 can_uni, opt_uni, can_bpf, opt_bpf,
 opt_gate, opt_watch, opt_enh, opt_insp,
 opt_quar, opt_pause, opt_imm, can_off,
 opt_off, opt_resc, can_desk, opt_desk,
 pkg_fam, arch) = sys.argv[1:]

b = lambda v: v == "1"
installed = b(is_installed)

mon_parts = []
if b(opt_watch):
    mon_parts.append("Enhanced" if b(opt_enh) else "Standard")
if b(opt_insp):
    mon_parts.append("Bash Inspector")
if b(opt_quar):
    mon_parts.append("Quarantine")
if b(opt_pause):
    mon_parts.append("Pause")
mon_spec = " · ".join(mon_parts) if mon_parts else "Manual scans only"
mon_tone = "ok" if mon_parts else "dim"

imm_spec = "HearthImmune baseline & recovery" if b(opt_imm) else "Off"
imm_tone = "ok" if b(opt_imm) else "dim"

specs = [
    {"label": "Release",  "value": f"HearthAV {version} (Ar Lorg Dóchais)", "tone": "bright"},
    {"label": "Status",   "value": "Installed (update / uninstall ready)" if installed else "Not installed yet", "tone": "ok" if installed else "text"},
    {"label": "OS",       "value": os_str, "tone": "text"},
    {"label": "Kernel",   "value": kernel_spec, "tone": kernel_tone},
    {"label": "Core",     "value": core_spec, "tone": core_tone},
    {"label": "Wall",     "value": wall_spec, "tone": wall_tone},
    {"label": "Gate",     "value": gate_spec, "tone": gate_tone},
    {"label": "Monitor",  "value": mon_spec, "tone": mon_tone},
    {"label": "Immune",   "value": imm_spec, "tone": imm_tone},
    {"label": "Offline",  "value": offline_spec, "tone": offline_tone},
    {"label": "Build",    "value": build_spec, "tone": build_tone},
]

if mode == "uninstall":
    steps = [
        {"title": "Stop HearthAV user monitor & apps",      "detail": "hearthav-desktop.service & UI", "status": "pending"},
        {"title": "Remove Unified Core & firewall rules",   "detail": "hearthd, hearth-gate, avfw table", "status": "pending"},
        {"title": "Remove Offline Boot Scanner & Rescue",   "detail": "hearthav-offline & hearthav-rescue", "status": "pending"},
        {"title": "Clean desktop app, shortcuts & decoys",  "detail": "keeps history & quarantine safe", "status": "pending"},
    ]
    headline = "Uninstalling HearthAV (preserving history & quarantine)…"
elif mode == "purge":
    steps = [
        {"title": "Stop HearthAV user monitor & apps",      "detail": "hearthav-desktop.service & UI", "status": "pending"},
        {"title": "Remove Unified Core & firewall rules",   "detail": "hearthd, hearth-gate, avfw table", "status": "pending"},
        {"title": "Remove Offline Boot Scanner & Rescue",   "detail": "hearthav-offline & hearthav-rescue", "status": "pending"},
        {"title": "Clean desktop app, shortcuts & decoys",  "detail": "app, autostart & GNOME extension", "status": "pending"},
        {"title": "Purge ALL records, state & boot option", "detail": "history, quarantine, cache, /etc/hearthd", "status": "pending"},
    ]
    headline = "Full Uninstall — purging HearthAV and all saved records…"
elif mode == "install-rescue":
    steps = [
        {"title": "Docker & ClamAV threat databases",      "detail": "docker.io & FreshClam (3/3)", "status": "pending"},
        {"title": "Ensure Offline Boot Scanner companion", "detail": "hearthav-offline prerequisite", "status": "pending"},
        {"title": "Build Debian Live Rescue image",        "detail": "isolated Docker build (~5 min)", "status": "pending"},
        {"title": "Install Rescue and create USB ISO",     "detail": "~/HearthAV-Rescue/", "status": "pending"},
    ]
    headline = "Building and installing HearthAV Debian Live Rescue…"
else:
    steps = [
        {"title": "System packages & kernel security", "detail": pkg_spec, "status": "pending"},
        {"title": "Rust compiler toolchain",           "detail": rust_status, "status": "pending"},
        {"title": "Unified eBPF/Rust Defense Core",    "detail": core_spec, "status": "pending"},
        {"title": "Debian Live Offline Recovery",      "detail": offline_spec, "status": "pending"},
        {"title": "Install HearthAV & Protections",    "detail": "Desktop + Services + Preferences", "status": "pending"},
        {"title": "Verify & finalize protection",      "detail": "Self-test, Rescue image & services", "status": "pending"},
    ]
    headline = "Recommended Protection Plan Ready — press Enter to install"

options = [
    {"id": "unified", "label": "Unified protection · Recommended", "enabled": b(opt_uni), "available": b(can_uni),
     "help": "Turn off to scan files without the core."},
    {"id": "bpf_lsm", "label": wall_opt_lbl, "enabled": b(opt_bpf), "available": b(can_bpf)},
    {"id": "gate", "label": "HearthGate blocking in ~/Downloads", "enabled": b(opt_gate), "available": b(can_uni),
     "help": "Checks direct launches from this folder. Subfolders are excluded."},
    {"id": "watch", "label": "Check files in the background at sign-in", "enabled": b(opt_watch), "available": pkg_fam != "steam"},
    {"id": "enhanced", "label": "Enhanced monitoring", "enabled": b(opt_enh), "available": pkg_fam != "steam",
     "help": "Checks more frequently at higher sensitivity and uses more power."},
    {"id": "inspector", "label": "Bash clipboard inspector", "enabled": b(opt_insp), "available": arch == "x86_64" and pkg_fam != "steam",
     "help": "Reviews copied commands locally and clears them during review."},
    {"id": "quarantine", "label": "Quarantine confirmed downloads", "enabled": b(opt_quar), "available": pkg_fam != "steam",
     "help": "Automatic actions require two matching scans. False positives are possible."},
    {"id": "pause", "label": "Pause matching apps for five seconds", "enabled": b(opt_pause), "available": pkg_fam != "steam"},
    {"id": "immune", "label": "HearthImmune behavioral containment & recovery", "enabled": b(opt_imm), "available": pkg_fam != "steam",
     "help": "Live behavioral containment (M1/M2), pre-write shadow recovery, and 'hearthav immune' thaw/verify/undo."},
    {"id": "rescue", "label": "HearthAV Rescue (Debian Live)", "enabled": b(opt_resc), "available": b(can_off),
     "mandatory": b(can_off) and b(opt_resc), "help": "Saves a verified bootable ISO in ~/HearthAV-Rescue/."},
    {"id": "desktop", "label": "Add a shortcut in ~/Desktop", "enabled": b(opt_desk), "available": b(can_desk)},
]

state = {
    "mode": mode,
    "version": version,
    "user": "hearthav",
    "host": host,
    "log_path": log_file,
    "started_at": time.time(),
    "percent": 0,
    "headline": headline,
    "installed": installed,
    "specs": specs,
    "steps": steps,
    "options": options,
    "activity": [],
    "callout": None,
}
pathlib.Path(out_path).write_text(json.dumps(state, indent=2), encoding="utf-8")
PYEOF
}

print_support_callout() {
    local osc8=0 b="${C_BOLD:-}" r="${C_RESET:-}"
    if [[ -t 1 && -n ${TERM:-} && ${TERM:-} != dumb && ${TERM:-} != linux && -z ${NO_COLOR:-} && ${ASCII_ONLY:-0} -eq 0 ]]; then
        osc8=1
    fi
    _osc8_pair() {
        local label=$1 url=$2
        if [[ $osc8 -eq 1 ]]; then
            printf '      \033]8;;%s\033\\%s\033]8;;\033\\: \033]8;;%s\033\\%s\033]8;;\033\\\n' "$url" "$label" "$url" "$url"
        else
            printf '      %s: %s\n' "$label" "$url"
        fi
    }
    printf '\n%sWays to give%s\n' "$b" "$r"
    printf '%s\n' 'HearthAV is free, open-source Linux security built for everyone. If it helps protect your computer, please consider giving back:'
    printf '%s\n' '  - Support HearthAV development:'
    _osc8_pair 'GitHub Sponsors' 'https://github.com/sponsors/Adri6336'
    _osc8_pair 'Buy Me a Coffee' 'https://buymeacoffee.com/spacecowgoesmoo'
    _osc8_pair 'Cash App ($TechPriest49)' 'https://cash.app/$TechPriest49'
    printf '%s\n' '  - Support victims of abuse and violation:'
    _osc8_pair 'Donate directly to RAINN' 'https://give.rainn.org/donate'
    printf '\n'
}

# SPDX-License-Identifier: GPL-2.0-only
# HearthAV Installer Library: BPF LSM bootloader edits & post-reboot HearthWall activator.

# ── Helper: safely activate or revert BPF LSM in kernelstub / GRUB / systemd-boot ──
BPF_LSM_CONFIGURED_NOW=0
BPF_LSM_UPDATED_NOW=0
BPF_LSM_UNDO_CMD=""

_change_bpf_lsm_boot() {
    # Keep the edit, regeneration and any recovery in one authorization.
    [[ $BOOTLOADER != none ]] || return 0
    local grub_cfg=""
    if [[ $BOOTLOADER == "grub" ]]; then
        if run_as_root test -f /boot/grub2/grub.cfg; then
            grub_cfg=/boot/grub2/grub.cfg
        elif run_as_root test -f /boot/grub/grub.cfg; then
            grub_cfg=/boot/grub/grub.cfg
        fi
    fi
    run_as_root "$PY_BIN" -IBS - "$HEARTH_DIR" "$BOOTLOADER" "$TARGET_LSM" "$KREL" "$grub_cfg" "$1" 2>>"$LOG_FILE" <<'PYEOF'
import errno, json, os, re, shutil, signal, stat, subprocess, sys, tempfile
from pathlib import Path

source, loader, target_lsm, kernel, grub_cfg, action = sys.argv[1:]
enable = action == "enable"
os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
for sig in (signal.SIGHUP, signal.SIGTERM):
    signal.signal(sig, signal.default_int_handler)

def run(*args):
    subprocess.run(args, check=True, stdout=sys.stderr, stdin=subprocess.DEVNULL)

def _fsync_dir(folder):
    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_DIRECTORY", 0)
    try:
        dfd = os.open(folder, flags)
    except OSError:
        return
    try:
        os.fsync(dfd)
    except OSError:
        pass
    finally:
        os.close(dfd)

def read(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022 or st.st_nlink != 1:
            raise ValueError(f"Unsafe boot configuration: {path}")
        return stream.read().decode("utf-8")

def stage(path, text, original=None):
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".hearthav-")
    tmp = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(text.encode("utf-8"))
            stream.flush()
            if original:
                st = original.lstat()
                try:
                    os.fchown(fd, st.st_uid, st.st_gid)
                except OSError as exc:
                    if exc.errno not in (errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EINVAL):
                        raise
                try:
                    shutil.copystat(original, tmp)
                except OSError as exc:
                    if exc.errno not in (errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EINVAL):
                        raise
            else:
                try:
                    os.fchmod(fd, 0o644)
                except OSError as exc:
                    if exc.errno not in (errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EINVAL):
                        raise
            os.fsync(fd)
        return tmp
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise

def record(path, text):
    # Never replace an earlier install's undo record, even a dangling symlink.
    # Allow an exact idempotent match so re-running after an interrupted edit succeeds safely.
    if os.path.lexists(path):
        if read(path) == text:
            return False
        raise FileExistsError(f"Refusing to overwrite existing boot state record: {path}")
    tmp = stage(path, text)
    try:
        os.link(tmp, path)
    finally:
        tmp.unlink()
    return True

def _read_esp_entry(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1 or st.st_size > 65536:
            raise ValueError(f"Unsafe ESP boot entry: {path}")
        return stream.read().decode("utf-8", errors="strict")

def _kernelstub_esp_has_bpf(cfg_data):
    """Verify managed systemd-boot *-current.conf entries on the ESP effectively enable bpf."""
    user = cfg_data.get("user") if isinstance(cfg_data, dict) else None
    if not isinstance(user, dict) or not user.get("setup_loader"):
        return True
    esp_raw = user.get("esp_path")
    if not isinstance(esp_raw, str) or not esp_raw.startswith("/") or ".." in Path(esp_raw).parts:
        return True
    entries_dir = Path(esp_raw) / "loader" / "entries"
    if not entries_dir.is_dir():
        return True
    current_entries = sorted(entries_dir.glob("*-current.conf"))
    if not current_entries:
        return True
    for entry in current_entries:
        try:
            text = _read_esp_entry(entry)
        except (OSError, ValueError):
            return False
        lsm_tokens = []
        for raw_line in text.splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            parts = stripped.split()
            if parts[0] == "options" and len(parts) > 1:
                for token in parts[1:]:
                    if token.startswith("lsm="):
                        lsm_tokens.append(token)
        # Linux honors the last lsm= parameter across all options lines in a BLS entry.
        if not lsm_tokens or "bpf" not in lsm_tokens[-1][4:].split(","):
            return False
    return True

def kernelstub():
    cfg = Path("/etc/kernelstub/configuration")
    marker = Path("/etc/kernelstub/hearthav-lsm.prev")
    def load_cfg():
        return json.loads(read(cfg))
    def option(data=None):
        opts = (load_cfg() if data is None else data)["user"]["kernel_options"]
        if not isinstance(opts, list) or not all(isinstance(s, str) for s in opts):
            raise ValueError("Invalid kernelstub options")
        options = [s for s in opts if s.startswith("lsm=")]
        if len(options) > 1 or (options and not re.fullmatch(r"lsm=[a-z0-9_]+(,[a-z0-9_]+)*", options[0])):
            raise ValueError("Ambiguous kernelstub LSM options")
        return options[0] if options else ""

    if not enable and not marker.exists():
        return
    cfg_data = load_cfg()
    old = option(cfg_data)
    created_marker = False
    if enable:
        if "bpf" in old[4:].split(","):
            if _kernelstub_esp_has_bpf(cfg_data):
                return print("ALREADY")
            # Configuration already includes bpf, but the ESP loader entry is stale.
            run("kernelstub")
            os.sync()
            if not _kernelstub_esp_has_bpf(load_cfg()):
                raise ValueError("kernelstub did not sync BPF LSM to the EFI boot entry")
            return print("UPDATED", old, old, sep="\t")
        new = old + ",bpf" if old else "lsm=" + target_lsm
        created_marker = record(marker, (old or "ADD") + "\n" + new + "\n")
    else:
        previous, *expected = read(marker).splitlines()
        if previous == "PREEXISTING":
            marker.unlink()
            return
        if previous != "ADD" and not re.fullmatch(r"lsm=[a-z0-9_]+(,[a-z0-9_]+)*", previous):
            raise ValueError("Unknown kernelstub recovery record")
        new = "" if previous == "ADD" else previous
        if "bpf" not in old[4:].split(",") or (expected and expected != [old]) or (new and old != new + ",bpf"):
            raise ValueError("Kernelstub options changed since installation")
        if not expected and previous == "ADD":
            # Legacy markers didn't bind the option. Keep any other modules.
            keep = [module for module in old[4:].split(",") if module != "bpf"]
            new = "lsm=" + ",".join(keep) if keep else ""
    try:
        if old:
            run("kernelstub", "-d", old)
        if new:
            run("kernelstub", "-a", new)
        os.sync()
        if enable:
            after = load_cfg()
            if option(after) != new or not _kernelstub_esp_has_bpf(after):
                raise ValueError("kernelstub did not persist BPF LSM to configuration and EFI boot entry")
    except BaseException:
        # kernelstub may have changed its JSON even when an EFI update failed.
        if new and option() == new:
            run("kernelstub", "-d", new)
        if old and not option():
            run("kernelstub", "-a", old)
        os.sync()
        if enable and created_marker and option() == old:
            marker.unlink(missing_ok=True)
        raise
    if enable:
        print("UPDATED", new, old, sep="\t")
    else:
        marker.unlink()

def regenerate(operation, token):
    if loader == "systemd-boot":
        if shutil.which("reinstall-kernels"):
            return run("reinstall-kernels")
        if shutil.which("kernel-install"):
            for image in (Path("/lib/modules") / kernel / "vmlinuz", Path("/boot") / f"vmlinuz-{kernel}"):
                if image.is_file() and not image.is_symlink():
                    return run("kernel-install", "add", kernel, str(image))
        if shutil.which("dracut"):
            return run("dracut", "--regenerate-all", "--force")
        raise ValueError("No systemd-boot kernel regeneration tool (reinstall-kernels, kernel-install + vmlinuz, or dracut) is available")
    if shutil.which("update-grub"):
        return run("update-grub")
    if not grub_cfg:
        raise ValueError("Missing GRUB configuration")
    args = []
    if grub_cfg == "/boot/grub2/grub.cfg":
        help_text = subprocess.run(["grub2-mkconfig", "--help"], capture_output=True)
        if b"--update-bls-cmdline" in help_text.stdout + help_text.stderr:
            args.append("--update-bls-cmdline")
    run("grub2-mkconfig", *args, "-o", grub_cfg)
    if grub_cfg == "/boot/grub2/grub.cfg" and shutil.which("grubby") and Path("/boot/loader/entries").is_dir() and operation and token:
        arg = "--args=" if operation == "replace" else "--remove-args="
        run("grubby", "--update-kernel=ALL", arg + token)

def boot_file():
    sys.path.insert(0, source + "/src/setup")
    sys.path.insert(0, source)
    import setup_desktop as setup
    grub = loader == "grub"
    config = Path("/etc/default/grub" if grub else "/etc/kernel/cmdline")
    marker = Path("/etc/default/grub.hearthav.state" if grub else "/etc/kernel/hearthav-lsm.state")
    backup = Path("/etc/default/grub.hearthav.bak")
    if not enable and not marker.exists():
        return
    original = read(config)
    if enable:
        edit = setup._edit_grub_bpf_lsm if grub else setup._edit_cmdline_bpf_lsm
        status, updated, state, token = edit(original, target_lsm)
        if status == "ALREADY":
            return print(status)
        change = ("replace", token)
        restore = ("replace", state["previous_token"]) if "previous_token" in state else ("remove", token)
    else:
        state = json.loads(read(marker))
        if grub:
            changed, updated, change = setup._revert_grub_bpf_lsm(original, state)
        else:
            changed, updated = setup._revert_cmdline_bpf_lsm(original, state)
            change = ("", "")
        if not changed:
            if state.get("action") == "preexisting":
                marker.unlink()
            return
        tok = state.get("new_token") or state.get("added_token")
        restore = ("replace", tok) if tok else ("", "")
    # Stage the replacement first, preserving the original mode, owner and metadata.
    # A same-directory link keeps the exact old inode available even on ENOSPC.
    tmp = stage(config, updated, config)
    created_marker = False
    try:
        if enable:
            created_marker = record(marker, json.dumps(state, sort_keys=True) + "\n")
        keep_backup = grub and enable and created_marker
        previous = backup if keep_backup else config.with_name(config.name + ".hearthav.restore")
        linked = False
        try:
            if read(config) != original:
                raise ValueError(f"Boot configuration changed during setup: {config}")
            os.link(config, previous, follow_symlinks=False)
            linked = True
            try:
                tmp.replace(config)
                regenerate(*change)
                os.sync()
            except BaseException:
                if previous.samefile(config):
                    previous.unlink()
                elif read(config) == updated:
                    previous.replace(config)
                    regenerate(*restore)
                    os.sync()
                else:
                    raise ValueError(f"Boot configuration changed; original kept at {previous}")
                raise
        except BaseException:
            if enable and created_marker and (not linked or not os.path.lexists(previous)):
                marker.unlink(missing_ok=True)
            raise
        if not keep_backup:
            previous.unlink()
        if enable:
            print("UPDATED", token, sep="\t")
        else:
            marker.unlink()
            if grub:
                backup.unlink(missing_ok=True)
    finally:
        tmp.unlink(missing_ok=True)

def bls_entries():
    sys.path.insert(0, source + "/src/setup")
    sys.path.insert(0, source)
    import setup_bootloader as bl
    entries_dir = None
    for cand in (Path("/boot/loader/entries"), Path("/efi/loader/entries")):
        if cand.is_dir() and list(cand.glob("*.conf")):
            entries_dir = cand
            break
    if entries_dir is None:
        return
    marker = Path("/etc/kernel/hearthav-bls-lsm.state")
    if not enable and not marker.exists():
        return
    if enable:
        planned = []
        states = {}
        last_tok = ""
        for conf in sorted(entries_dir.glob("*.conf")):
            if conf.is_symlink() or not conf.is_file():
                continue
            original = read(conf)
            try:
                status, updated, st, token = bl._edit_bls_entry_bpf_lsm(original, target_lsm)
            except ValueError:
                continue
            if status == "ALREADY":
                last_tok = token
                continue
            planned.append((conf, original, updated))
            states[conf.name] = st
            last_tok = token
        if planned:
            marker.parent.mkdir(parents=True, exist_ok=True)
            staged = []
            replaced = []
            created_marker = False
            try:
                for conf, original, updated in planned:
                    staged.append((conf, original, stage(conf, updated, conf)))
                created_marker = record(marker, json.dumps(states, sort_keys=True) + "\n")
                _fsync_dir(marker.parent)
                for conf, original, tmp in staged:
                    tmp.replace(conf)
                    replaced.append((conf, original))
                _fsync_dir(entries_dir)
                os.sync()
                print("UPDATED", last_tok, sep="\t")
            except BaseException:
                for conf, original in reversed(replaced):
                    try:
                        restore_tmp = stage(conf, original, conf)
                        restore_tmp.replace(conf)
                    except BaseException:
                        pass
                _fsync_dir(entries_dir)
                if created_marker:
                    marker.unlink(missing_ok=True)
                    _fsync_dir(marker.parent)
                raise
            finally:
                for _, _, tmp in staged:
                    tmp.unlink(missing_ok=True)
        elif last_tok:
            print("ALREADY")
    else:
        states = json.loads(read(marker))
        if not isinstance(states, dict):
            raise ValueError("Invalid BLS recovery record")
        for name, st in states.items():
            if not isinstance(name, str) or "/" in name or name in ("", ".", "..") or not name.endswith(".conf"):
                raise ValueError(f"Unsafe BLS entry name in recovery record: {name!r}")
            conf = entries_dir / name
            if conf.is_symlink() or not conf.is_file():
                continue
            original = read(conf)
            changed, updated = bl._revert_bls_entry_bpf_lsm(original, st)
            if changed:
                tmp = stage(conf, updated, conf)
                try:
                    tmp.replace(conf)
                finally:
                    tmp.unlink(missing_ok=True)
        _fsync_dir(entries_dir)
        os.sync()
        marker.unlink(missing_ok=True)
        _fsync_dir(marker.parent)

if loader == "kernelstub":
    kernelstub()
elif loader in ("grub", "systemd-boot"):
    boot_file()
elif loader == "systemd-boot-bls":
    bls_entries()
PYEOF
}

enable_bpf_lsm_boot() {
    BPF_LSM_CONFIGURED_NOW=0
    BPF_LSM_UPDATED_NOW=0
    BPF_LSM_UNDO_CMD=""
    [[ ( $WILL_ACTIVATE_BPF_LSM -eq 1 || $ENSURE_BPF_LSM_PERSISTED -eq 1 ) && -n $TARGET_LSM ]] || return 0
    local result status option previous
    if ! result=$(_change_bpf_lsm_boot enable); then
        tui_update --activity "Warning: could not configure BPF LSM in $BOOTLOADER. Check $LOG_FILE before rebooting."
        return 0
    fi
    IFS=$'\t' read -r status option previous <<< "$result"
    if [[ $status == ALREADY ]]; then
        BPF_LSM_CONFIGURED_NOW=1
        tui_update --activity "BPF LSM already configured in $BOOTLOADER (persists across reboots)."
    elif [[ $status == UPDATED ]]; then
        BPF_LSM_CONFIGURED_NOW=1
        BPF_LSM_UPDATED_NOW=1
        if [[ $BOOTLOADER == kernelstub ]]; then
            BPF_LSM_UNDO_CMD="sudo kernelstub -d \"$option\""
            if [[ -n $previous && $previous != "$option" ]]; then
                BPF_LSM_UNDO_CMD+=" && sudo kernelstub -a \"$previous\""
            fi
        else
            BPF_LSM_UNDO_CMD="./install-hearthav.sh --purge (also removes HearthAV and its data)"
        fi
        tui_update --activity "Configured $BOOTLOADER with $option (all existing LSMs preserved)."
    fi
}

revert_bpf_lsm_boot() {
    _change_bpf_lsm_boot revert || {
        tui_update --activity "Warning: could not revert BPF LSM in $BOOTLOADER. Check $LOG_FILE before rebooting."
        return 1
    }
}

# ── Helper: one-shot post-reboot HearthWall activation prompt ────────────────
AUTOSTART_FINISH="$XDG_CONFIG_SAFE/autostart/hearthav-activate-bpf-lsm.desktop"
AUTOSTART_SCRIPT="$CACHE_DIR/activate-bpf-lsm.sh"

clear_post_reboot_helper() {
    rm -f -- "$AUTOSTART_FINISH" || return 1
    if [[ -e $AUTOSTART_SCRIPT || -L $AUTOSTART_SCRIPT ]]; then
        if ! rm -f -- "$AUTOSTART_SCRIPT" 2>/dev/null; then
            # In guarded BPF LSM mode, protected_disk pins activate-bpf-lsm.sh
            # against non-root unlink; fall back to root unlink only after
            # verifying owner-only regular file and parent directory.
            if [[ ${SUDO_AUTHED:-0} -eq 1 && -n ${PY_BIN:-} ]]; then
                run_as_root "$PY_BIN" -IBS -c '
import os, pathlib, stat, sys
target = pathlib.Path(sys.argv[1])
uid = int(sys.argv[2])
try:
    dfd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        pst, st = os.fstat(dfd), os.stat(target.name, dir_fd=dfd, follow_symlinks=False)
        if not stat.S_ISDIR(pst.st_mode) or pst.st_uid != uid or (pst.st_mode & 0o022): raise SystemExit(1)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_nlink != 1: raise SystemExit(1)
        os.unlink(target.name, dir_fd=dfd)
    finally: os.close(dfd)
except FileNotFoundError: pass
' "$AUTOSTART_SCRIPT" "$(id -u)" || return 1
            else
                return 1
            fi
        fi
    fi
}

schedule_post_reboot_hearthwall() {
    local cached_bundle="$CACHE_DIR/HearthAV-Setup.run"
    ensure_private_cache_dir || return 1
    verify_cached_artifact "$cached_bundle" || return 1
    verify_root_seal "setup_bundle" "$cached_bundle" || return 1
    local autostart_dir="${AUTOSTART_FINISH%/*}"
    mkdir -p -m 0700 -- "$autostart_dir" || return 1
    local ad_mode
    ad_mode=$(stat -c '%a' -- "$autostart_dir" 2>/dev/null || true)
    [[ -d $autostart_dir && ! -L $autostart_dir && -O $autostart_dir && $ad_mode =~ ^7[0145][0145]$ ]] || return 1
    local bundle_sha
    bundle_sha=$(tr -d '[:space:]' < "${cached_bundle}.sha256" 2>/dev/null || true)
    [[ $bundle_sha =~ ^[0-9a-f]{64}$ ]] || return 1
    # Validate Desktop Entry safety for Exec= / Icon= paths (reject single/double quotes,
    # control chars, shell metachars, and Desktop Entry % expansions across ALL interpolated paths).
    local py_exec_path=$PY_BIN
    local installed_sp="$SEAL_DIR/setup_selfprotect.py"
    "$PY_BIN" -IB -c '
import re, sys
for s in sys.argv[1:]:
    if not s or not s.startswith("/") or re.search(r"[%\x00-\x1f\x27\"\x60$\\;|&<>()]", s):
        raise SystemExit(1)
' "$AUTOSTART_SCRIPT" "$APP_DIR" "$py_exec_path" "$SEAL_FILE" "$installed_sp" || return 1
    local extra_args=()
    extra_args+=(--gate "${EFFECTIVE_GATE:-off}")
    [[ $OPT_WATCH -eq 1 ]]      && extra_args+=(--autostart)        || extra_args+=(--no-autostart)
    [[ $OPT_ENHANCED -eq 1 ]]   && extra_args+=(--enhanced)         || extra_args+=(--no-enhanced)
    [[ $OPT_INSPECTOR -eq 1 ]]  && extra_args+=(--inspector)        || extra_args+=(--no-inspector)
    [[ $OPT_QUARANTINE -eq 1 ]] && extra_args+=(--auto-quarantine)  || extra_args+=(--no-auto-quarantine)
    [[ $OPT_PAUSE -eq 1 ]]      && extra_args+=(--pause-process)    || extra_args+=(--no-pause-process)
    [[ $OPT_IMMUNE -eq 1 ]]     && extra_args+=(--immune-heal)      || extra_args+=(--no-immune-heal)
    # Skip 448 MiB Rescue reinstall on post-reboot HearthWall activation; Rescue is already installed.
    extra_args+=(--no-offline --no-rescue)
    [[ $OPT_DESKTOP -eq 1 ]]    && extra_args+=(--desktop-shortcut) || extra_args+=(--no-desktop-shortcut)
    local quoted_args=""
    local arg
    for arg in "${extra_args[@]}"; do
        quoted_args+=" $(printf '%q' "$arg")"
    done
    local q_finish q_script q_bundle q_app q_py q_seal
    q_finish=$(printf '%q' "$AUTOSTART_FINISH")
    q_script=$(printf '%q' "$AUTOSTART_SCRIPT")
    q_bundle=$(printf '%q' "$cached_bundle")
    q_app=$(printf '%q' "$APP_DIR")
    q_py=$(printf '%q' "$PY_BIN")
    q_seal=$(printf '%q' "$SEAL_FILE")
    local script_tmp finish_tmp
    script_tmp=$(mktemp "$CACHE_DIR/.activate.XXXXXXXX") || return 1
    cat > "$script_tmp" <<EOF || { rm -f -- "$script_tmp"; return 1; }
#!/bin/bash -p
set -euo pipefail
PATH="/usr/sbin:/usr/bin:/sbin:/bin"
export PATH
lsms=\$(tr -d '\n' < /sys/kernel/security/lsm 2>/dev/null || true)
if [[ ",\$lsms," != *",bpf,"* ]]; then
    exit 0
fi
FINISH=$q_finish
SELF=$q_script
BUNDLE=$q_bundle
APP_DIR=$q_app
PY_BIN=$q_py
SEAL_FILE=$q_seal
DESKTOP_JSON=/etc/hearthd/desktop.json
EXPECTED_SHA="$bundle_sha"
OPT_IMMUNE=$OPT_IMMUNE
EXTRA_ARGS=($quoted_args)
if [[ ! -d "\$APP_DIR" || ! -f "\$DESKTOP_JSON" ]]; then
    rm -f -- "\$FINISH" "\$SELF"
    exit 0
fi
RUN_DIR=\$(umask 077 && mktemp -d "\${TMPDIR:-/tmp}/hearthav-activate.XXXXXXXXXX")
trap 'rm -rf -- "\$RUN_DIR"' EXIT
RUN_BUNDLE="\$RUN_DIR/HearthAV-Setup.run"
# Verify the root-owned seal and atomically copy & hash \$BUNDLE into a private 0700 path (eliminates TOCTOU).
"\$PY_BIN" -IB - "\$SEAL_FILE" "\$BUNDLE" "\$RUN_BUNDLE" "\$EXPECTED_SHA" <<'SEALPY'
import hashlib, os, pathlib, re, stat, sys

seal = pathlib.Path(sys.argv[1])
src = pathlib.Path(sys.argv[2])
dst = pathlib.Path(sys.argv[3])
expected = sys.argv[4]
uid = os.getuid()

try:
    dst_st = os.lstat(seal.parent)
    if not stat.S_ISDIR(dst_st.st_mode) or dst_st.st_uid != 0 or (dst_st.st_mode & 0o022) != 0:
        raise SystemExit(1)
    fd_s = os.open(seal, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    st_s = os.fstat(fd_s)
    if (not stat.S_ISREG(st_s.st_mode) or st_s.st_uid != 0 or st_s.st_nlink != 1
            or (st_s.st_mode & 0o022) != 0 or not (0 < st_s.st_size <= 4096)):
        os.close(fd_s)
        raise SystemExit(1)
    with os.fdopen(fd_s, "rb") as f:
        raw = f.read(4097).decode("ascii", errors="strict")
except (OSError, UnicodeError):
    raise SystemExit(1)

found = None
for line in raw.splitlines():
    parts = line.strip().split()
    if not parts:
        continue
    if len(parts) != 2 or parts[0] not in ("setup_bundle", "rescue_deb", "activator_script", "desktop_manifest", "generation_receipt", "owner_auth_token") or not re.fullmatch(r"[0-9a-f]{64}", parts[1]):
        raise SystemExit(1)
    if parts[0] == "setup_bundle":
        if found is not None:
            raise SystemExit(1)
        found = parts[1]
if found != expected:
    raise SystemExit(1)

try:
    fd_in = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    st_in = os.fstat(fd_in)
    if (not stat.S_ISREG(st_in.st_mode) or st_in.st_uid != uid or st_in.st_nlink != 1
            or (st_in.st_mode & 0o077) != 0 or st_in.st_size <= 0):
        os.close(fd_in)
        raise SystemExit(1)
    h = hashlib.sha256()
    fd_out = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o700)
    with os.fdopen(fd_in, "rb") as fin, os.fdopen(fd_out, "wb") as fout:
        while chunk := fin.read(1024 * 1024):
            fout.write(chunk)
            h.update(chunk)
        fout.flush()
        os.fsync(fout.fileno())
    if h.hexdigest() != expected:
        raise SystemExit(1)
except OSError:
    raise SystemExit(1)
SEALPY
wall_mode="autonomous"
if [[ -r /sys/fs/selinux/enforce ]] && [[ \$(tr -d '\n' < /sys/fs/selinux/enforce) == "1" ]]; then
    wall_mode="shadow"
fi
if [[ -t 0 && -t 1 && -z "\${DISPLAY:-}" && -z "\${WAYLAND_DISPLAY:-}" ]]; then
    /bin/sh "\$RUN_BUNDLE" --terminal --finish-activation --unified --wall "\$wall_mode" "\${EXTRA_ARGS[@]}"
else
    /bin/sh "\$RUN_BUNDLE" --finish-activation --unified --wall "\$wall_mode" "\${EXTRA_ARGS[@]}"
fi
if [[ \$OPT_IMMUNE -eq 1 && -f "\$APP_DIR/hearth_immune.py" ]]; then
    "\$PY_BIN" -IB -c 'import sys; from pathlib import Path; sys.path.insert(0, sys.argv[1]); import hearth_immune; hearth_immune.initialize_baseline(home=Path.home(), state_dir=Path.home() / ".local/state/hearthav-desktop/immune")' "\$APP_DIR" 2>/dev/null || true
fi
# Remove the one-shot trigger ONLY after activation succeeds cleanly.
rm -f -- "\$FINISH"
# When hearthd just armed guarded BPF LSM mode, protected_disk pins \$SELF
# against non-root unlink; removing \$FINISH already disarms autostart.
rm -f -- "\$SELF" 2>/dev/null || true
EOF
    chmod 0700 "$script_tmp" && mv -fT -- "$script_tmp" "$AUTOSTART_SCRIPT" ||
        { rm -f -- "$script_tmp"; return 1; }
    # Root-seal the post-reboot activator script AND install setup_selfprotect.py under
    # root-owned $SEAL_DIR (0644 root:root, pinned by protected_disk; NEVER in $APP_DIR!).
    write_root_seal "activator_script" "$AUTOSTART_SCRIPT" ||
        { rm -f -- "$AUTOSTART_SCRIPT"; return 1; }
    install_root_selfprotect_helper ||
        { rm -f -- "$AUTOSTART_SCRIPT"; return 1; }
    finish_tmp=$(mktemp "$autostart_dir/.hearthav.XXXXXXXX") ||
        { rm -f -- "$AUTOSTART_SCRIPT"; return 1; }
    cat > "$finish_tmp" <<EOF || { rm -f -- "$finish_tmp" "$AUTOSTART_SCRIPT"; return 1; }
[Desktop Entry]
Type=Application
Name=Finish HearthAV BPF LSM Protection
Comment=Activate HearthWall and full kernel LSM enforcement after reboot
Exec="$PY_BIN" -IB "$installed_sp" exec-verified-activator --script "$AUTOSTART_SCRIPT" --seal "$SEAL_FILE"
Icon=$APP_DIR/system/hearthav.svg
Terminal=false
X-GNOME-Autostart-enabled=true
EOF
    chmod 0644 "$finish_tmp" && mv -fT -- "$finish_tmp" "$AUTOSTART_FINISH" ||
        { rm -f -- "$finish_tmp" "$AUTOSTART_SCRIPT"; return 1; }
}

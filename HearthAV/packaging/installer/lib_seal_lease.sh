# SPDX-License-Identifier: GPL-2.0-only
# HearthAV Installer Library: root seals, runtime manifests, generation receipts & maintenance leases.

# ── Root-owned cache seal helpers (RV-A-01) ──────────────────────────────────
# Exit codes for verify_root_seal:
#   0 = valid root-owned seal exists and matches target SHA-256
#   2 = unsealed (seal directory, file, or artifact key absent)
#   1 = mismatch, tampering, unsafe permissions, or I/O error
verify_root_seal() {
    local kind=$1 target=$2
    "$PY_BIN" -IB - "$SEAL_DIR" "$SEAL_FILE" "$kind" "$target" <<'PYEOF'
import errno, hashlib, os, pathlib, re, stat, sys

seal_dir = pathlib.Path(sys.argv[1])
seal_file = pathlib.Path(sys.argv[2])
kind = sys.argv[3]
target = pathlib.Path(sys.argv[4])
uid = os.getuid()

if kind not in ("setup_bundle", "rescue_deb", "activator_script", "desktop_manifest", "generation_receipt", "owner_auth_token"):
    raise SystemExit(1)

try:
    dst = os.lstat(seal_dir)
except FileNotFoundError:
    raise SystemExit(2)
except OSError:
    raise SystemExit(1)
if not stat.S_ISDIR(dst.st_mode) or dst.st_uid != 0 or (dst.st_mode & 0o022) != 0:
    raise SystemExit(1)

try:
    fd_s = os.open(seal_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
except FileNotFoundError:
    raise SystemExit(2)
except OSError:
    raise SystemExit(1)

try:
    st_s = os.fstat(fd_s)
    if (not stat.S_ISREG(st_s.st_mode) or st_s.st_uid != 0 or st_s.st_nlink != 1
            or (st_s.st_mode & 0o022) != 0 or not (0 < st_s.st_size <= 4096)):
        os.close(fd_s)
        raise SystemExit(1)
    with os.fdopen(fd_s, "rb") as f:
        raw = f.read(4097).decode("ascii", errors="strict")
except (OSError, UnicodeError):
    raise SystemExit(1)

expected = None
for line in raw.splitlines():
    line = line.strip()
    if not line:
        continue
    parts = line.split()
    if len(parts) != 2 or parts[0] not in ("setup_bundle", "rescue_deb", "activator_script", "desktop_manifest", "generation_receipt", "owner_auth_token") or not re.fullmatch(r"[0-9a-f]{64}", parts[1]):
        raise SystemExit(1)
    if parts[0] == kind:
        if expected is not None:
            raise SystemExit(1)
        expected = parts[1]

if expected is None:
    raise SystemExit(2)

try:
    fd_t = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    st_t = os.fstat(fd_t)
    if (not stat.S_ISREG(st_t.st_mode) or st_t.st_uid != uid or st_t.st_nlink != 1
            or (st_t.st_mode & 0o077) != 0 or st_t.st_size <= 0):
        os.close(fd_t)
        raise SystemExit(1)
    h = hashlib.sha256()
    with os.fdopen(fd_t, "rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    if h.hexdigest() != expected:
        raise SystemExit(1)
except OSError:
    raise SystemExit(1)
PYEOF
}

write_root_seal() {
    local kind=$1 target=$2 digest=${3:-}
    [[ $SUDO_AUTHED -eq 1 ]] || return 1
    if [[ -z $digest ]]; then
        digest=$("$PY_BIN" -IB - "$target" <<'PYEOF'
import hashlib, os, stat, sys

fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
st = os.fstat(fd)
if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1
        or (st.st_mode & 0o077) != 0 or st.st_size <= 0):
    os.close(fd)
    raise SystemExit(1)
h = hashlib.sha256()
with os.fdopen(fd, "rb") as f:
    while chunk := f.read(1024 * 1024):
        h.update(chunk)
print(h.hexdigest())
PYEOF
        ) || return 1
    fi
    [[ $digest =~ ^[0-9a-f]{64}$ ]] || return 1
    run_as_root "$PY_BIN" -IBS - "$SEAL_DIR" "$SEAL_FILE" "$kind" "$digest" <<'PYEOF'
import os, pathlib, re, stat, sys, tempfile

seal_dir = pathlib.Path(sys.argv[1])
seal_file = pathlib.Path(sys.argv[2])
kind = sys.argv[3]
digest = sys.argv[4]

if os.geteuid() != 0 or kind not in ("setup_bundle", "rescue_deb", "activator_script", "desktop_manifest", "generation_receipt", "owner_auth_token") or not re.fullmatch(r"[0-9a-f]{64}", digest):
    raise SystemExit(1)

parent_st = os.lstat(seal_dir.parent)
if not stat.S_ISDIR(parent_st.st_mode) or parent_st.st_uid != 0 or (parent_st.st_mode & 0o022) != 0:
    raise SystemExit(1)

try:
    os.mkdir(seal_dir, 0o755)
except FileExistsError:
    pass
dst = os.lstat(seal_dir)
if not stat.S_ISDIR(dst.st_mode) or dst.st_uid != 0:
    raise SystemExit(1)
os.chmod(seal_dir, 0o755)

entries = {}
try:
    fd_old = os.open(seal_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st_old = os.fstat(fd_old)
        if stat.S_ISREG(st_old.st_mode) and st_old.st_uid == 0 and st_old.st_nlink == 1 and st_old.st_size <= 4096:
            with os.fdopen(fd_old, "rb") as f:
                for line in f.read(4096).decode("ascii", errors="strict").splitlines():
                    parts = line.strip().split()
                    if len(parts) == 2 and parts[0] in ("setup_bundle", "rescue_deb", "activator_script", "desktop_manifest", "generation_receipt", "owner_auth_token") and re.fullmatch(r"[0-9a-f]{64}", parts[1]):
                        entries[parts[0]] = parts[1]
        else:
            os.close(fd_old)
    except (OSError, UnicodeError):
        pass
except FileNotFoundError:
    pass

entries[kind] = digest
payload = "".join(f"{k} {entries[k]}\n" for k in sorted(entries)).encode("ascii")
fd_tmp, tmp_path = tempfile.mkstemp(dir=str(seal_dir), prefix="." + seal_file.name + ".tmp.")
try:
    with os.fdopen(fd_tmp, "wb") as f:
        f.write(payload)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp_path, 0o644)
    os.chown(tmp_path, 0, 0)
    os.replace(tmp_path, seal_file)
    dir_fd = os.open(seal_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_CLOEXEC)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
except Exception:
    try:
        os.unlink(tmp_path)
    except OSError:
        pass
    raise
PYEOF
}

# Install root-owned immutable copy of setup_selfprotect.py under $SEAL_DIR (pinned by
# protected_disk in anchors.rs; never placed in user-writable $APP_DIR).
install_root_selfprotect_helper() {
    [[ $SUDO_AUTHED -eq 1 ]] || return 1
    local src="$HEARTH_DIR/src/setup/setup_selfprotect.py"
    [[ -f $src && ! -L $src ]] || return 1
    run_as_root "$PY_BIN" -IBS - "$SEAL_DIR" "$src" <<'PYEOF'
import os, pathlib, stat, sys, tempfile

seal_dir = pathlib.Path(sys.argv[1])
src = pathlib.Path(sys.argv[2])
if os.geteuid() != 0:
    raise SystemExit(1)
parent_st = os.lstat(seal_dir.parent)
if not stat.S_ISDIR(parent_st.st_mode) or parent_st.st_uid != 0 or (parent_st.st_mode & 0o022) != 0:
    raise SystemExit(1)
try:
    os.mkdir(seal_dir, 0o755)
except FileExistsError:
    pass
dst_st = os.lstat(seal_dir)
if not stat.S_ISDIR(dst_st.st_mode) or dst_st.st_uid != 0 or (dst_st.st_mode & 0o022) != 0:
    raise SystemExit(1)
fd_in = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
try:
    st_in = os.fstat(fd_in)
    if not stat.S_ISREG(st_in.st_mode) or st_in.st_size <= 0 or st_in.st_size > 2 * 1024 * 1024:
        raise SystemExit(1)
    data = os.read(fd_in, st_in.st_size + 1)
finally:
    os.close(fd_in)
if len(data) != st_in.st_size:
    raise SystemExit(1)
target = seal_dir / "setup_selfprotect.py"
fd_tmp, tmp_path = tempfile.mkstemp(dir=str(seal_dir), prefix=".setup_selfprotect.tmp.")
try:
    with os.fdopen(fd_tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp_path, 0o644)
    os.chown(tmp_path, 0, 0)
    os.replace(tmp_path, target)
    dfd = os.open(seal_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_CLOEXEC)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
except Exception:
    try:
        os.unlink(tmp_path)
    except OSError:
        pass
    raise
PYEOF
}

ensure_root_lease_key() {
    [[ $SUDO_AUTHED -eq 1 ]] || return 1
    run_as_root "$PY_BIN" -IBS - "$SEAL_DIR" <<'PYEOF'
import os, pathlib, secrets, stat, sys, tempfile

seal_dir = pathlib.Path(sys.argv[1])
if os.geteuid() != 0:
    raise SystemExit(1)
parent_st = os.lstat(seal_dir.parent)
if not stat.S_ISDIR(parent_st.st_mode) or parent_st.st_uid != 0 or (parent_st.st_mode & 0o022) != 0:
    raise SystemExit(1)
try:
    os.mkdir(seal_dir, 0o755)
except FileExistsError:
    pass
dst_st = os.lstat(seal_dir)
if not stat.S_ISDIR(dst_st.st_mode) or dst_st.st_uid != 0 or (dst_st.st_mode & 0o022) != 0:
    raise SystemExit(1)
key_path = seal_dir / "lease.key"
if os.path.lexists(key_path):
    kst = os.lstat(key_path)
    if stat.S_ISREG(kst.st_mode) and not stat.S_ISLNK(kst.st_mode) and kst.st_uid == 0 and (kst.st_mode & 0o077) == 0 and 16 <= kst.st_size <= 4096:
        raise SystemExit(0)
    raise SystemExit(1)
fd_tmp, tmp_path = tempfile.mkstemp(dir=str(seal_dir), prefix=".lease.key.tmp.")
try:
    with os.fdopen(fd_tmp, "wb") as f:
        f.write(secrets.token_bytes(32))
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp_path, 0o600)
    os.chown(tmp_path, 0, 0)
    os.replace(tmp_path, key_path)
    dfd = os.open(seal_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_CLOEXEC)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
except Exception:
    try:
        os.unlink(tmp_path)
    except OSError:
        pass
    raise
PYEOF
}

# P1/P3 Generation Integrity & Lifecycle Helpers (runtime manifest, generation receipt,
# and short-lived CLOCK_BOOTTIME maintenance leases).
seal_desktop_generation() {
    [[ -d $APP_DIR && ! -L $APP_DIR ]] || return 0
    mkdir -p -m 0700 -- "$CACHE_DIR" 2>/dev/null || return 1
    local tier manifest_out receipt_out m_sha r_sha
    tier=$(detect_armed_protection_tier)
    manifest_out="$CACHE_DIR/desktop-manifest.json"
    receipt_out="$CACHE_DIR/generation-receipt.json"
    m_sha=$("$PY_BIN" -IB - "$HEARTH_DIR" "$APP_DIR" "$manifest_out" <<'PYEOF'
import json, os, pathlib, stat, sys
sys.path.insert(0, sys.argv[1] + "/src/setup")
import setup_selfprotect as sp
app = pathlib.Path(sys.argv[2]).resolve()
uid = os.getuid()
dir_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_DIRECTORY", 0) | os.O_CLOEXEC

def _purge_pycache_fd(pc_fd, depth=0):
    if depth > 8:
        raise OSError("Nested __pycache__ depth limit exceeded")
    for entry in sorted(os.listdir(pc_fd)):
        st = os.lstat(entry, dir_fd=pc_fd)
        if stat.S_ISLNK(st.st_mode):
            os.unlink(entry, dir_fd=pc_fd)
        elif stat.S_ISDIR(st.st_mode):
            if st.st_uid != uid:
                raise PermissionError("Foreign-owned subdir inside __pycache__")
            sub = os.open(entry, dir_flags, dir_fd=pc_fd)
            try:
                _purge_pycache_fd(sub, depth + 1)
            finally:
                os.close(sub)
            os.rmdir(entry, dir_fd=pc_fd)
        elif stat.S_ISREG(st.st_mode):
            if st.st_uid != uid:
                raise PermissionError("Foreign-owned file inside __pycache__")
            # Unlink even when st_nlink > 1: unlinkat strictly detaches our directory entry
            # without touching any external hardlink target, eliminating Tier 4 hardlink .pyc aliases (RC-47).
            os.unlink(entry, dir_fd=pc_fd)
        else:
            raise PermissionError("Unexpected special file inside __pycache__")

def _clean_all_pycache(dir_fd, depth=0):
    if depth > 16:
        return
    for entry in sorted(os.listdir(dir_fd)):
        st = os.lstat(entry, dir_fd=dir_fd)
        if entry == "__pycache__":
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != uid:
                raise SystemExit(1)
            pc_fd = os.open(entry, dir_flags, dir_fd=dir_fd)
            try:
                _purge_pycache_fd(pc_fd)
            finally:
                os.close(pc_fd)
            os.rmdir(entry, dir_fd=dir_fd)
        elif stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode) and st.st_uid == uid:
            sub = os.open(entry, dir_flags, dir_fd=dir_fd)
            try:
                _clean_all_pycache(sub, depth + 1)
            finally:
                os.close(sub)

# Recursively remove ALL user-owned __pycache__ trees under APP_DIR via dir_fd O_NOFOLLOW
# so the sealed runtime tree is strictly bytecode-free at every depth (RC-37, RC-47).
try:
    root_fd = os.open(app, dir_flags)
    try:
        _clean_all_pycache(root_fd)
    finally:
        os.close(root_fd)
except (OSError, PermissionError):
    raise SystemExit(1)

files = []
for dp, dns, fns in os.walk(app, topdown=True, followlinks=False):
    dns[:] = sorted(dns)
    if "__pycache__" in dns:
        raise SystemExit(1)
    for fn in sorted(fns):
        if fn.endswith((".pyc", ".pyo")):
            raise SystemExit(1)
        fp = pathlib.Path(dp) / fn
        if not fp.is_symlink() and fp.is_file():
            files.append(fp)
manifest = sp.build_protected_runtime_manifest(app, files)
sp.atomic_write_durable(pathlib.Path(sys.argv[3]), (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)
print(manifest["manifest_sha256"])
PYEOF
    ) || return 1
    r_sha=$("$PY_BIN" -IB - "$HEARTH_DIR" "$APP_DIR" "$receipt_out" "$tier" "$XDG_STATE_SAFE" "$CACHE_DIR" <<'PYEOF'
import json, os, pathlib, sys
sys.path.insert(0, sys.argv[1] + "/src/setup")
import setup_selfprotect as sp
app = pathlib.Path(sys.argv[2]).resolve()
files = []
for dp, dns, fns in os.walk(app, topdown=True, followlinks=False):
    dns[:] = sorted(dns)
    for fn in sorted(fns):
        fp = pathlib.Path(dp) / fn
        if not fp.is_symlink() and fp.is_file():
            files.append(fp)
rcpt = sp.build_generation_receipt(
    generation=1,
    uid=os.getuid(),
    protection_tier=int(sys.argv[4]),
    app_files=files,
    state_paths=[pathlib.Path(sys.argv[5]) / "hearthav-desktop"],
    purge_only_paths=[pathlib.Path(sys.argv[6])],
)
sp.atomic_write_durable(pathlib.Path(sys.argv[3]), (json.dumps(rcpt, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)
print(rcpt["receipt_sha256"])
PYEOF
    ) || return 1
    if [[ $SUDO_AUTHED -eq 1 ]]; then
        ensure_root_lease_key || true
        write_root_seal "desktop_manifest" "$manifest_out" "$m_sha" || true
        write_root_seal "generation_receipt" "$receipt_out" "$r_sha" || true
    fi
}

verify_desktop_manifest() {
    local manifest_in="$CACHE_DIR/desktop-manifest.json"
    # Symlinked APP_DIR is NEVER trusted (RC-48): fail closed immediately.
    if [[ -L $APP_DIR ]]; then
        return 1
    fi
    if [[ ! -d $APP_DIR ]]; then
        if [[ -e $SEAL_FILE || -L $SEAL_FILE ]]; then
            "$PY_BIN" -IB - "$HEARTH_DIR" "$SEAL_FILE" <<'PYEOF'
import pathlib, sys
sys.path.insert(0, sys.argv[1] + "/src/setup")
import setup_selfprotect as sp
entries = sp._read_seal_entries(pathlib.Path(sys.argv[2]), expect_root=True)
if entries is None or "desktop_manifest" in entries:
    raise SystemExit(1)
raise SystemExit(0)
PYEOF
            return $?
        fi
        return 0
    fi
    if [[ ! -e $SEAL_FILE && ! -L $SEAL_FILE && ! -e $manifest_in && ! -L $manifest_in ]]; then
        return 0
    fi
    "$PY_BIN" -IB - "$HEARTH_DIR" "$APP_DIR" "$manifest_in" "$SEAL_FILE" <<'PYEOF'
import json, os, pathlib, sys
sys.path.insert(0, sys.argv[1] + "/src/setup")
import setup_selfprotect as sp
app = pathlib.Path(sys.argv[2])
mpath = pathlib.Path(sys.argv[3])
seal = pathlib.Path(sys.argv[4])
exp_sha = None
if os.path.lexists(seal):
    entries = sp._read_seal_entries(seal, expect_root=True)
    # Fail closed on unreadable, non-root, symlinked, or tampered root seal (RC-38).
    if entries is None:
        raise SystemExit(1)
    if "desktop_manifest" in entries:
        exp_sha = entries["desktop_manifest"]
    elif not os.path.lexists(mpath):
        raise SystemExit(0)
try:
    fd = os.open(mpath, sp._OPEN_RO)
    try:
        raw = sp._read_regular_fd_bounded(fd, expected_uid=os.getuid(), allow_group_read=True, max_bytes=4 * 1024 * 1024)
    finally:
        os.close(fd)
    if raw is None:
        raise SystemExit(1)
    manifest = json.loads(raw.decode("utf-8"))
except (OSError, ValueError):
    raise SystemExit(1)
ok = sp.verify_runtime_manifest(app, manifest, expected_manifest_sha256=exp_sha)
raise SystemExit(0 if ok else 1)
PYEOF
}

issue_installer_maintenance_lease() {
    local action=$1
    local out_lease=${2:-"$WORK_DIR/maintenance.lease"}
    [[ -n $WORK_DIR && -d $WORK_DIR && ! -L $WORK_DIR ]] || return 1
    if [[ ${SUDO_AUTHED:-0} -eq 1 ]] && ensure_root_lease_key 2>/dev/null; then
        # Pure-stdlib root signing emitting JSON on stdout: ZERO root writes in user-owned $WORK_DIR
        # and ZERO root sys.path imports from user-writable $HEARTH_DIR (RC-51).
        local lease_json
        lease_json=$(run_as_root "$PY_BIN" -IBS - "$action" "$(id -u)" "$SEAL_DIR/lease.key" <<'PYEOF'
import hashlib, hmac, json, os, pathlib, re, secrets, stat, sys, time
action = sys.argv[1]
target_uid = int(sys.argv[2])
key_path = pathlib.Path(sys.argv[3])
open_ro = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
if os.geteuid() != 0 or action not in ("update", "uninstall", "purge") or not (0 <= target_uid <= 65534):
    raise SystemExit(1)
bfd = os.open("/proc/sys/kernel/random/boot_id", open_ro)
try:
    boot_id = os.read(bfd, 64).decode("ascii", errors="strict").strip().lower()
finally:
    os.close(bfd)
if not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", boot_id):
    raise SystemExit(1)
kfd = os.open(key_path, open_ro)
try:
    kst = os.fstat(kfd)
    if not stat.S_ISREG(kst.st_mode) or kst.st_uid != 0 or (kst.st_mode & 0o077) != 0 or not (16 <= kst.st_size <= 4096):
        raise SystemExit(1)
    with os.fdopen(kfd, "rb") as kf:
        kfd = -1
        key = kf.read(kst.st_size + 1)
finally:
    if kfd >= 0:
        os.close(kfd)
if len(key) != kst.st_size:
    raise SystemExit(1)
now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
body = {
    "uid": target_uid,
    "action": action,
    "boot_id": boot_id,
    "issued_boot_ns": now_ns,
    "expires_boot_ns": now_ns + 120 * 1_000_000_000,
    "nonce": secrets.token_hex(16),
}
canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("ascii")
body["mac"] = hmac.new(key, canonical, hashlib.sha256).hexdigest()
print(json.dumps(body, sort_keys=True))
PYEOF
        ) || return 1
        printf '%s\n' "$lease_json" | "$PY_BIN" -IB - "$HEARTH_DIR" "$out_lease" <<'PYEOF'
import json, pathlib, sys
sys.path.insert(0, sys.argv[1] + "/src/setup")
import setup_selfprotect as sp
raw = sys.stdin.read().strip()
try:
    if not isinstance(json.loads(raw), dict):
        raise SystemExit(1)
except ValueError:
    raise SystemExit(1)
sp.atomic_write_durable(pathlib.Path(sys.argv[2]), (raw + "\n").encode("utf-8"), mode=0o600)
PYEOF
        return $?
    fi
    "$PY_BIN" -IB - "$HEARTH_DIR" "$action" "$WORK_DIR/lease.key" "$out_lease" <<'PYEOF'
import json, os, pathlib, secrets, sys, time
sys.path.insert(0, sys.argv[1] + "/src/setup")
import setup_selfprotect as sp
action = sys.argv[2]
key_path = pathlib.Path(sys.argv[3])
lease_path = pathlib.Path(sys.argv[4])
key = secrets.token_bytes(32)
sp.atomic_write_durable(key_path, key, mode=0o600)
now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
lease = sp.issue_maintenance_lease(uid=os.getuid(), action=action, now_boot_ns=now_ns, ttl_s=120, secret_key=key)
sp.atomic_write_durable(lease_path, (json.dumps(lease, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)
PYEOF
}

verify_installer_maintenance_lease() {
    local action=$1
    local lease_file=${2:-"$WORK_DIR/maintenance.lease"}
    [[ -n $WORK_DIR && -f "$lease_file" ]] || return 1
    if [[ ${SUDO_AUTHED:-0} -eq 1 && -e "$SEAL_DIR/lease.key" ]]; then
        # Pure-stdlib root verifier with flock + expiry-only pruning: ZERO root $HEARTH_DIR imports (RC-51).
        run_as_root "$PY_BIN" -IBS - "$action" "$(id -u)" "$SEAL_DIR/lease.key" "$lease_file" "/run/hearthav-lease-nonces" <<'PYEOF'
import fcntl, hashlib, hmac, json, os, pathlib, re, stat, sys, tempfile, time
action = sys.argv[1]
target_uid = int(sys.argv[2])
key_path = pathlib.Path(sys.argv[3])
lease_path = pathlib.Path(sys.argv[4])
store = pathlib.Path(sys.argv[5])
open_ro = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
max_ttl = 120 * 1_000_000_000
max_nonce_bytes = 512 * 1024
if os.geteuid() != 0:
    raise SystemExit(1)
try:
    bfd = os.open("/proc/sys/kernel/random/boot_id", open_ro)
    try:
        current_boot_id = os.read(bfd, 64).decode("ascii", errors="strict").strip().lower()
    finally:
        os.close(bfd)
    if not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", current_boot_id):
        raise SystemExit(1)
    kfd = os.open(key_path, open_ro)
    try:
        kst = os.fstat(kfd)
        if not stat.S_ISREG(kst.st_mode) or kst.st_uid != 0 or (kst.st_mode & 0o077) != 0 or not (16 <= kst.st_size <= 4096):
            raise SystemExit(1)
        with os.fdopen(kfd, "rb") as kf:
            kfd = -1
            key = kf.read(kst.st_size + 1)
    finally:
        if kfd >= 0:
            os.close(kfd)
    if len(key) != kst.st_size:
        raise SystemExit(1)
    lfd = os.open(lease_path, open_ro)
    try:
        lst = os.fstat(lfd)
        if not stat.S_ISREG(lst.st_mode) or lst.st_uid not in (0, target_uid) or (lst.st_mode & 0o077) != 0 or not (0 < lst.st_size <= 8192):
            raise SystemExit(1)
        with os.fdopen(lfd, "rb") as lf:
            lfd = -1
            raw = lf.read(lst.st_size + 1)
    finally:
        if lfd >= 0:
            os.close(lfd)
    if len(raw) != lst.st_size:
        raise SystemExit(1)
    lease = json.loads(raw.decode("utf-8"))
except (OSError, ValueError):
    raise SystemExit(1)
if not isinstance(lease, dict):
    raise SystemExit(1)
l_uid = lease.get("uid")
l_act = lease.get("action")
l_bid = lease.get("boot_id")
issued = lease.get("issued_boot_ns")
expires = lease.get("expires_boot_ns")
nonce = lease.get("nonce")
mac = lease.get("mac")
if (
    type(l_uid) is not int or l_uid != target_uid or l_act != action
    or not isinstance(l_bid, str) or not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", l_bid)
    or not hmac.compare_digest(l_bid.encode("ascii"), current_boot_id.encode("ascii"))
    or type(issued) is not int or type(expires) is not int
    or not isinstance(nonce, str) or not re.fullmatch(r"[0-9a-f]{32}", nonce)
    or not isinstance(mac, str) or not re.fullmatch(r"[0-9a-f]{64}", mac)
    or issued < 0 or expires <= issued or expires - issued > max_ttl
):
    raise SystemExit(1)
now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
if now_ns < issued or now_ns >= expires:
    raise SystemExit(1)
canonical = json.dumps(
    {"uid": l_uid, "action": l_act, "boot_id": l_bid, "issued_boot_ns": issued, "expires_boot_ns": expires, "nonce": nonce},
    sort_keys=True, separators=(",", ":"),
).encode("ascii")
expected = hmac.new(key, canonical, hashlib.sha256).hexdigest()
if not hmac.compare_digest(mac.encode("ascii"), expected.encode("ascii")):
    raise SystemExit(1)
lock_path = store.with_name(store.name + ".lock")
lock_fd = os.open(lock_path, os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR | os.O_CLOEXEC, 0o600)
try:
    lkst = os.fstat(lock_fd)
    if not stat.S_ISREG(lkst.st_mode) or lkst.st_uid != 0 or (lkst.st_mode & 0o077) != 0:
        raise SystemExit(1)
    fcntl.flock(lock_fd, fcntl.LOCK_EX)
    active = {}
    try:
        nfd = os.open(store, open_ro)
        try:
            nst = os.fstat(nfd)
            if not stat.S_ISREG(nst.st_mode) or nst.st_uid != 0 or (nst.st_mode & 0o077) != 0 or nst.st_size > max_nonce_bytes:
                raise SystemExit(1)
            with os.fdopen(nfd, "rb") as nf:
                nfd = -1
                nonce_raw = nf.read(max_nonce_bytes + 1)
            if len(nonce_raw) > max_nonce_bytes:
                raise SystemExit(1)
            for ln in nonce_raw.decode("ascii", errors="strict").splitlines():
                tok = ln.strip()
                if not tok:
                    continue
                parts = tok.split()
                if len(parts) == 2 and parts[0].isascii() and parts[0].isdigit() and re.fullmatch(r"[0-9a-f]{32}", parts[1]):
                    exp_ns = int(parts[0])
                    if exp_ns > now_ns:
                        active[parts[1]] = max(active.get(parts[1], 0), exp_ns)
                elif len(parts) == 1 and re.fullmatch(r"[0-9a-f]{32}", parts[0]):
                    active[parts[0]] = max(active.get(parts[0], 0), now_ns + max_ttl)
        finally:
            if nfd >= 0:
                os.close(nfd)
    except FileNotFoundError:
        pass
    except (OSError, UnicodeError):
        raise SystemExit(1)
    if nonce in active or len(active) >= 4096:
        raise SystemExit(1)
    active[nonce] = expires
    ordered = sorted(active.items(), key=lambda kv: (kv[1], kv[0]))
    payload = "".join(f"{exp} {nc}\n" for nc, exp in ordered).encode("ascii")
    fd_tmp, tmp_name = tempfile.mkstemp(dir=str(store.parent), prefix=".hearthav-nonces.")
    try:
        with os.fdopen(fd_tmp, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fchmod(fh.fileno(), 0o600)
            os.fsync(fh.fileno())
        os.replace(tmp_name, store)
    except OSError:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise SystemExit(1)
finally:
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
    except OSError:
        pass
    os.close(lock_fd)
raise SystemExit(0)
PYEOF
        return $?
    fi
    [[ -f "$WORK_DIR/lease.key" ]] || return 1
    "$PY_BIN" -IB - "$HEARTH_DIR" "$action" "$WORK_DIR/lease.key" "$lease_file" "$WORK_DIR/consumed-nonces.txt" <<'PYEOF'
import json, os, pathlib, sys
sys.path.insert(0, sys.argv[1] + "/src/setup")
import setup_selfprotect as sp
action = sys.argv[2]
key_path = pathlib.Path(sys.argv[3])
lease_path = pathlib.Path(sys.argv[4])
nonce_path = pathlib.Path(sys.argv[5])
try:
    kfd = os.open(key_path, sp._OPEN_RO)
    try:
        key = sp._read_regular_fd_bounded(kfd, expected_uid=os.getuid(), allow_group_read=False, min_bytes=16, max_bytes=4096)
    finally:
        os.close(kfd)
    lfd = os.open(lease_path, sp._OPEN_RO)
    try:
        raw = sp._read_regular_fd_bounded(lfd, expected_uid=os.getuid(), allow_group_read=False, max_bytes=8192)
    finally:
        os.close(lfd)
    if key is None or raw is None:
        raise SystemExit(1)
    lease = json.loads(raw.decode("utf-8"))
except (OSError, ValueError):
    raise SystemExit(1)
ok = sp.consume_maintenance_lease_locked(
    lease,
    uid=os.getuid(),
    action=action,
    secret_key=key,
    nonce_store_path=nonce_path,
    expected_store_uid=os.getuid(),
)
raise SystemExit(0 if ok else 1)
PYEOF
}

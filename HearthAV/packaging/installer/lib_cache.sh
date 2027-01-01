# SPDX-License-Identifier: GPL-2.0-only
# HearthAV Installer Library: hardened artifact cache, deb verification & source tree hashes.

# ── Hardened cache & companion .deb verification helpers (V2-001) ────────────
ensure_private_cache_dir() {
    # A cache lookup (including --check) must not create or chmod anything.
    [[ -d $CACHE_DIR && ! -L $CACHE_DIR && -O $CACHE_DIR && -w $CACHE_DIR ]] || return 1
    local mode
    mode=$(stat -c '%a' "$CACHE_DIR" 2>/dev/null || true)
    [[ $mode == "700" ]]
}

verify_companion_deb() {
    local deb_path=$1 expected_pkg=$2
    [[ -n $deb_path && -f $deb_path && ! -L $deb_path && -s $deb_path ]] || return 1
    "$PY_BIN" -IB -c '
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1] + "/src/setup")
sys.path.insert(0, sys.argv[1])
import setup_desktop
raise SystemExit(0 if setup_desktop._verified_deb(Path(sys.argv[2]), sys.argv[3]) else 1)
' "$HEARTH_DIR" "$deb_path" "$expected_pkg" >/dev/null 2>&1
}

tighten_committed_cache_dir() {
    # Only tighten a legacy owner-controlled 0755 cache after installation commits,
    # keeping failed/cancelled pre-commit runs non-mutating.
    [[ $INSTALL_COMMITTED -eq 1 ]] || return 1
    local mode
    mode=$(stat -c '%a' -- "$CACHE_DIR" 2>/dev/null || true)
    [[ -d $CACHE_DIR && ! -L $CACHE_DIR && -O $CACHE_DIR && -w $CACHE_DIR && $mode =~ ^7[0145][0145]$ ]] || return 1
    [[ $mode == "700" ]] || chmod 0700 -- "$CACHE_DIR"
}

stage_cached_artifact() {
    local src=$1 dst=$2 mode=$3 out_tmp_var=$4 out_sha_var=$5
    ensure_private_cache_dir || return 1
    local res tmp_file digest
    res=$("$PY_BIN" -IB - "$src" "$dst" "$mode" <<'PYEOF'
import hashlib, os, pathlib, stat, sys, tempfile

src = pathlib.Path(sys.argv[1])
dst = pathlib.Path(sys.argv[2])
mode = int(sys.argv[3], 8)
h = hashlib.sha256()
fd_in = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
st = os.fstat(fd_in)
if not stat.S_ISREG(st.st_mode) or st.st_size <= 0:
    os.close(fd_in)
    raise SystemExit(1)
with os.fdopen(fd_in, "rb") as fin:
    fd_tmp, tmp_name = tempfile.mkstemp(dir=str(dst.parent), prefix="." + dst.name + ".tmp.")
    try:
        with os.fdopen(fd_tmp, "wb") as fout:
            while chunk := fin.read(1024 * 1024):
                fout.write(chunk)
                h.update(chunk)
            fout.flush()
            os.fsync(fout.fileno())
        os.chmod(tmp_name, mode)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
print(f"{tmp_name}\t{h.hexdigest()}")
PYEOF
    ) || return 1
    IFS=$'\t' read -r tmp_file digest <<< "$res"
    [[ -n $tmp_file && -f $tmp_file && $digest =~ ^[0-9a-f]{64}$ ]] || {
        [[ -n $tmp_file ]] && rm -f -- "$tmp_file"
        return 1
    }
    printf -v "$out_tmp_var" '%s' "$tmp_file"
    printf -v "$out_sha_var" '%s' "$digest"
}

commit_staged_artifact() {
    local tmp_file=$1 dst=$2 digest=$3
    local sha_tmp
    sha_tmp=$(mktemp "$CACHE_DIR/.sha.XXXXXXXX") || { rm -f -- "$tmp_file"; return 1; }
    if printf '%s\n' "$digest" > "$sha_tmp" && chmod 0600 "$sha_tmp" &&
       mv -fT -- "$tmp_file" "$dst" && mv -fT -- "$sha_tmp" "${dst}.sha256"; then
        return 0
    fi
    rm -f -- "$tmp_file" "$sha_tmp"
    return 1
}

verify_cached_artifact() {
    local target=$1 sha_override=${2:-}
    ensure_private_cache_dir || return 1
    "$PY_BIN" -IB - "$target" "$sha_override" <<'PYEOF'
import hashlib, os, pathlib, re, stat, sys

target = pathlib.Path(sys.argv[1])
sha_file = pathlib.Path(sys.argv[2]) if sys.argv[2] else pathlib.Path(str(target) + ".sha256")
uid = os.getuid()

def open_private(p):
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    st = os.fstat(fd)
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_nlink != 1
            or (st.st_mode & 0o077) != 0 or st.st_size <= 0):
        os.close(fd)
        raise SystemExit(1)
    return fd

try:
    fd_sha = open_private(sha_file)
    with os.fdopen(fd_sha, "rb") as f:
        expected = f.read(128).decode("ascii", errors="strict").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise SystemExit(1)
    fd_t = open_private(target)
    h = hashlib.sha256()
    with os.fdopen(fd_t, "rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    if h.hexdigest() != expected:
        raise SystemExit(1)
except (OSError, UnicodeError):
    raise SystemExit(1)
PYEOF
}

CACHED_CORE_TREE_HASH=""
CACHED_RESCUE_TREE_HASH=""

core_tree_hash() {
    if [[ -n ${CACHED_CORE_TREE_HASH:-} ]]; then
        printf '%s\n' "$CACHED_CORE_TREE_HASH"
        return 0
    fi
    # Pruned os.walk hashing ONLY Core & setup sources + host ABI fingerprint (excludes
    # Cargo target/ & ClamAV DBs so daily FreshClam updates never recompile Rust Core).
    CACHED_CORE_TREE_HASH=$("$PY_BIN" -IB -c '
import hashlib, os, pathlib, sys
root = pathlib.Path(sys.argv[1])
arch, os_id, os_ver = sys.argv[2], sys.argv[3], sys.argv[4]
h = hashlib.sha256()
h.update(f"env:{arch}:{os_id}:{os_ver}:{sys.version_info[0]}.{sys.version_info[1]}\0".encode())
PRUNE = {"target", "__pycache__", ".git", "node_modules"}
for script_name in ("system/90-hearthav-quiet-shield.conf", "system/org.hearthav.authority.policy", "system/org.hearthav.control.policy", "packaging/build-offline.py", "packaging/build-setup.py", "packaging/build-core.py", "src/audit_policy/shipping_manifest.json", "src/audit_policy/state_fs.py", "src/setup/setup_stage.py", "src/setup/gate_eligibility.py", "src/setup/setup_apt.py", "src/setup/setup_rollback.py", "src/setup/setup_platform.py", "src/setup/setup_selfprotect.py", "src/offline_rescue/rescue_iso.py", "src/offline_rescue/crossview_snap.py", "src/offline_rescue/tpm2_lsk.py", "src/offline_rescue/rescue_power_therm.py", "src/offline_rescue/rescue_provenance.py", "src/offline_rescue/rescue_pipeline.py", "src/scanning/hearthprobe_deep_rules.py", "src/scanning/hearthprobe_deep_stream.py", "src/scanning/hearthprobe_deep.py", "src/monitoring/hearth_mesh_rules.py", "src/monitoring/hearth_mesh_bridge.py", "src/monitoring/hearth_mesh.py", "src/desktop_ui/installer_tui_term.py", "src/desktop_ui/installer_tui_luna.py", "src/desktop_ui/installer_tui_compositor.py", "src/desktop_ui/installer_tui_wm.py", "src/desktop_ui/installer_tui_session.py", "src/desktop_ui/installer_tui.py"):
    p = root / script_name
    if p.is_file() and not p.is_symlink():
        h.update(script_name.encode() + b"\0" + p.read_bytes() + b"\0")
for sub in ("core", "confinement/lsm", "confinement/sandbox", "confinement/sensor", "boot_rescue/offline_boot"):
    base = root / sub
    if not base.is_dir():
        continue
    for dirpath, dirnames, filenames in os.walk(base, topdown=True, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in PRUNE)
        for fname in sorted(filenames):
            p = pathlib.Path(dirpath) / fname
            if p.is_symlink() or not p.is_file():
                continue
            rel = str(p.relative_to(root)).encode()
            h.update(rel + b"\0" + p.read_bytes() + b"\0")
print(h.hexdigest())
' "$HEARTH_DIR" "$ARCH" "$OS_ID" "$OS_VERSION_ID")
    printf '%s\n' "$CACHED_CORE_TREE_HASH"
}

rescue_tree_hash() {
    if [[ -n ${CACHED_RESCUE_TREE_HASH:-} ]]; then
        printf '%s\n' "$CACHED_RESCUE_TREE_HASH"
        return 0
    fi
    # Pruned hash covering ALL Rescue runtime/scanner sources, assets, cert & ClamAV DB metadata
    # (invalidates cached Rescue .deb whenever Rescue/scanner code or FreshClam DBs update).
    CACHED_RESCUE_TREE_HASH=$("$PY_BIN" -IB -c '
import hashlib, os, pathlib, stat, sys
root = pathlib.Path(sys.argv[1])
sys.path.insert(0, str(root))
if (root / "packaging").is_dir():
    sys.path.insert(0, str(root / "packaging"))
if (root / "src").is_dir():
    for sub in sorted((root / "src").iterdir()):
        if sub.is_dir():
            sys.path.insert(0, str(sub))
import portable, recovery
h = hashlib.sha256()
PRUNE = {"target", "__pycache__", ".git", "node_modules"}
names = {
    "build-rescue.py", "rescue_iso.py", "build-offline.py", "offline_report.py",
    "crossview_snap.py", "tpm2_lsk.py", "desktop_choices.py",
    "alloy.py", "voices.py", "native/scanner/engine.c", "build.sh",
    "system/hearthav.svg", "system/alloy.svg", "system/voices.zip",
    *recovery.RUNTIME, *portable.sources(),
}
for name in sorted(names):
    p = portable.source_path(name) if hasattr(portable, "source_path") else (root / name)
    if p.is_file() and not p.is_symlink():
        h.update(name.encode() + b"\0" + p.read_bytes() + b"\0")
for sub in ("boot_rescue/rescue", "boot_rescue/offline_boot"):
    base = root / sub
    if not base.is_dir():
        continue
    for dirpath, dirnames, filenames in os.walk(base, topdown=True, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in PRUNE)
        for fname in sorted(filenames):
            p = pathlib.Path(dirpath) / fname
            if p.is_symlink() or not p.is_file():
                continue
            rel = str(p.relative_to(root)).encode()
            h.update(rel + b"\0" + p.read_bytes() + b"\0")
clam_dir = pathlib.Path("/var/lib/clamav")
for stem in ("main", "daily", "bytecode"):
    for ext in (".cld", ".cvd"):
        db = clam_dir / (stem + ext)
        try:
            st = db.lstat()
            if stat.S_ISREG(st.st_mode) and st.st_size > 0:
                h.update(f"clamdb:{db.name}:{st.st_size}:{st.st_mtime_ns}\0".encode())
        except OSError:
            pass
cert = pathlib.Path("/etc/clamav/certs/clamav.crt")
try:
    cst = cert.lstat()
    if stat.S_ISREG(cst.st_mode) and cst.st_size > 0:
        h.update(f"clamcert:{cst.st_size}:{cst.st_mtime_ns}\0".encode())
except OSError:
    pass
print(h.hexdigest())
' "$HEARTH_DIR")
    printf '%s\n' "$CACHED_RESCUE_TREE_HASH"
}

cached_rescue_is_fresh() {
    local rstamp="$CACHE_DIR/rescue-tree.sha256"
    [[ -f $rstamp && ! -L $rstamp && -O $rstamp ]] || return 1
    local cur prev
    cur=$(rescue_tree_hash)
    prev=$(cat "$rstamp" 2>/dev/null || true)
    [[ -n $cur && $cur == "$prev" ]]
}

cached_bundle_is_valid() {
    BUNDLE_CACHE_SEAL_STATUS="none"
    [[ $FORCE_REBUILD -eq 0 ]] || return 1
    local bundle="$CACHE_DIR/HearthAV-Setup.run"
    local cstamp="$CACHE_DIR/core-tree.sha256"
    ensure_private_cache_dir || return 1
    verify_cached_artifact "$bundle" || return 1
    local seal_rc=0
    verify_root_seal "setup_bundle" "$bundle" || seal_rc=$?
    if [[ $seal_rc -eq 2 ]]; then
        BUNDLE_CACHE_SEAL_STATUS="unsealed"
        return 1
    elif [[ $seal_rc -ne 0 ]]; then
        BUNDLE_CACHE_SEAL_STATUS="mismatch"
        return 1
    fi
    BUNDLE_CACHE_SEAL_STATUS="sealed"
    [[ -f $cstamp && ! -L $cstamp && -O $cstamp ]] || return 1
    local current_hash cached_hash
    current_hash=$(core_tree_hash)
    cached_hash=$(cat "$cstamp" 2>/dev/null || true)
    [[ -n $current_hash && $current_hash == "$cached_hash" ]] || return 1
    if [[ $OPT_RESCUE -eq 1 ]]; then
        cached_rescue_is_fresh || return 1
    fi
    "$PY_BIN" -IB "$HEARTH_DIR/packaging/build-setup.py" --check-source "$bundle" >/dev/null 2>&1 || return 1
    "$PY_BIN" -IB -c '
import sys, zipfile
bundle, want_core, want_off, want_rescue = sys.argv[1], sys.argv[2] == "1", sys.argv[3] == "1", sys.argv[4] == "1"
with zipfile.ZipFile(bundle) as zf:
    names = set(zf.namelist())
if want_core != ("core.bin" in names):
    raise SystemExit(1)
if want_off and "offline.deb" not in names:
    raise SystemExit(1)
if want_rescue and "rescue.deb" not in names:
    raise SystemExit(1)
' "$bundle" "$OPT_UNIFIED" "$OPT_OFFLINE" "$OPT_RESCUE" 2>/dev/null
}

# Publish only after setup has verified the replacement, and seal BEFORE atomic
# replacement so a seal failure leaves the previous sealed cache intact.
cache_rescue() {
    [[ -n $NEW_RESCUE ]] || return 0
    mkdir -p -m 0700 -- "$CACHE_DIR" || return 1
    tighten_committed_cache_dir || return 1
    local staged="" digest=""
    stage_cached_artifact "$NEW_RESCUE" "$CACHE_DIR/HearthAV-Rescue-amd64.deb" 0600 staged digest || return 1
    if ! write_root_seal "rescue_deb" "$staged" "$digest"; then
        rm -f -- "$staged"
        return 1
    fi
    commit_staged_artifact "$staged" "$CACHE_DIR/HearthAV-Rescue-amd64.deb" "$digest" &&
        save_tree_hash rescue_tree_hash rescue-tree.sha256
}

save_tree_hash() {
    local tmp
    tmp=$(mktemp "$BUILD_WORK_DIR/tree.XXXXXXXX") || return 1
    "$1" > "$tmp" && mv -fT -- "$tmp" "$CACHE_DIR/$2"
}

cache_bundle() {
    [[ $USE_CACHED_BUNDLE -eq 0 ]] || return 0
    mkdir -p -m 0700 -- "$CACHE_DIR" || return 1
    tighten_committed_cache_dir || return 1
    local staged="" digest=""
    stage_cached_artifact "$SETUP_BUNDLE" "$CACHE_DIR/HearthAV-Setup.run" 0700 staged digest || return 1
    if ! write_root_seal "setup_bundle" "$staged" "$digest"; then
        rm -f -- "$staged"
        return 1
    fi
    commit_staged_artifact "$staged" "$CACHE_DIR/HearthAV-Setup.run" "$digest" || return 1
    save_tree_hash core_tree_hash core-tree.sha256 || return 1
    if [[ $OPT_RESCUE -eq 1 && -z $EXPLICIT_RESCUE_DEB ]]; then
        save_tree_hash rescue_tree_hash rescue-tree.sha256 || return 1
    fi
}

STAGED_RESCUE_DEB=""
stage_verified_rescue_deb() {
    # Copy and verify any reusable Rescue .deb into private $BUILD_WORK_DIR BEFORE
    # deciding Docker packages or service snapshots so a failed check cleanly falls back.
    STAGED_RESCUE_DEB=""
    [[ $FORCE_REBUILD -eq 0 && -n $LOCAL_RESCUE_DEB ]] || return 0
    local dst="$BUILD_WORK_DIR/HearthAV-Rescue-amd64.deb"
    if ! cp -- "$LOCAL_RESCUE_DEB" "$dst" || ! chmod 0600 -- "$dst"; then
        rm -f -- "$dst"
        [[ -n $EXPLICIT_RESCUE_DEB ]] && fail "Could not stage --rescue-deb into build workspace: $EXPLICIT_RESCUE_DEB"
        LOCAL_RESCUE_DEB=""
        return 0
    fi
    if [[ $LOCAL_RESCUE_DEB == "$CACHE_DIR/HearthAV-Rescue-amd64.deb" ]]; then
        if verify_root_seal "rescue_deb" "$dst" && verify_companion_deb "$dst" "hearthav-rescue"; then
            STAGED_RESCUE_DEB="$dst"
        else
            rm -f -- "$dst"
            LOCAL_RESCUE_DEB=""
        fi
    else
        if verify_companion_deb "$dst" "hearthav-rescue" &&
           [[ $(/usr/bin/dpkg-deb -f "$dst" HearthAV-ISO-SHA256 2>/dev/null) =~ ^[0-9a-f]{64}$ ]]; then
            STAGED_RESCUE_DEB="$dst"
        else
            rm -f -- "$dst"
            fail "Explicit --rescue-deb failed strict verification after copy: $EXPLICIT_RESCUE_DEB"
        fi
    fi
}

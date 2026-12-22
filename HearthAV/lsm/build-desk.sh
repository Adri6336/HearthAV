#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
PATH=/usr/bin:/bin
export PATH
umask 077
edition=
if [ "${1:-}" = "--unified" ]; then
    edition=-DHEARTH_UNIFIED
    shift
fi
if [ "$(id -u)" = 0 ] || [ "$#" != 1 ]; then
    echo 'Use an unprivileged build account and one new, absolute output path.' >&2
    exit 2
fi
case "$1" in /*) ;; *) echo 'Expected an absolute output path.' >&2; exit 2 ;; esac
cd "$(dirname -- "$0")"
out=$(mktemp -- "$1.build.XXXXXXXX")
trap 'rm -f -- "$out"' EXIT
py_bin=
py_cfg=
for cand in /usr/bin/python3 /usr/bin/python3.14 /usr/bin/python3.13 /usr/bin/python3.12 /usr/bin/python3.11 /usr/bin/python3.10; do
    [ -x "$cand" ] || continue
    if "$cand" -I -B -S -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
        ver=$("$cand" -I -B -S -c 'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}")')
        if [ -x "/usr/bin/python${ver}-config" ]; then
            py_bin="$cand"
            py_cfg="/usr/bin/python${ver}-config"
            break
        elif [ "$cand" = "/usr/bin/python3" ] && [ -x /usr/bin/python3-config ]; then
            py_bin="$cand"
            py_cfg=/usr/bin/python3-config
            break
        fi
    fi
done
if [ -z "$py_bin" ] || [ -z "$py_cfg" ]; then
    echo 'Missing Python >= 3.10 development config (python3*-config).' >&2
    exit 1
fi
includes=$(env -i PATH="$PATH" "$py_cfg" --includes)
libraries=$(env -i PATH="$PATH" "$py_cfg" --embed --ldflags)
py_paths=$(env -i PATH="$PATH" "$py_bin" -IB -c '
import os, pathlib, re, stat, sys, sysconfig

def safe_dir(p):
    if not p:
        return None
    s = os.path.realpath(str(p))
    if not (s.startswith("/usr/lib/") or s.startswith("/usr/lib64/")):
        return None
    if not re.fullmatch(r"/[A-Za-z0-9_.+-]+(?:/[A-Za-z0-9_.+-]+)+", s):
        return None
    cur = pathlib.Path(s)
    if not cur.is_dir():
        return None
    for part in (cur, *cur.parents):
        try:
            st = part.lstat()
        except OSError:
            return None
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or (st.st_mode & 0o022):
            return None
    return s

stdlib = safe_dir(sysconfig.get_path("stdlib"))
platstdlib = safe_dir(sysconfig.get_path("platstdlib")) or stdlib
dynload = safe_dir(os.path.join(platstdlib, "lib-dynload")) if platstdlib else None
if not stdlib or not dynload:
    raise SystemExit("Could not verify root-owned Python stdlib/lib-dynload under /usr/lib or /usr/lib64")

sites = []
for cand in ("/usr/lib/python3/dist-packages", sysconfig.get_path("platlib"), sysconfig.get_path("purelib")):
    d = safe_dir(cand)
    if d and d not in sites:
        sites.append(d)
if not sites:
    raise SystemExit("Could not locate root-owned Python site/dist-packages directory")

gi_sites = [d for d in sites if (pathlib.Path(d) / "gi").is_dir()]
primary = gi_sites[0] if gi_sites else sites[0]
secondary = ""
for d in sites:
    if d != primary and (pathlib.Path(d) / "gi").is_dir():
        secondary = d
        break
if not secondary:
    for d in sites:
        if d != primary:
            secondary = d
            break
print("\t".join((sys.argv[1], stdlib, dynload, primary, secondary)))
' "$py_bin")
IFS='	' read -r py_exec py_stdlib py_dynload py_site py_site2 <<EOF
$py_paths
EOF
# The system python3-config emits individual compiler options.
set -f
site2_flag=
if [ -n "${py_site2:-}" ]; then
    site2_flag="-DHEARTH_PY_SITE2=\"$py_site2\""
fi
env -i PATH="$PATH" /usr/bin/cc -std=c11 -O2 -fPIE -pie -Wall -Wextra -Werror \
    -Wformat=2 -Wformat-security -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fstack-protector-strong \
    -Wl,-z,relro,-z,now,-z,noexecstack $edition \
    -DHEARTH_PY_EXEC="\"$py_exec\"" \
    -DHEARTH_PY_STDLIB="\"$py_stdlib\"" \
    -DHEARTH_PY_DYNLOAD="\"$py_dynload\"" \
    -DHEARTH_PY_SITE="\"$py_site\"" \
    $site2_flag \
    $includes -o "$out" desk.c $libraries
chmod 0755 "$out"
ln -T -- "$out" "$1"

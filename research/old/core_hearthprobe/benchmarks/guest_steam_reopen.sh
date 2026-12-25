#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Execute only in a disposable, resizable recovery image, never on the device.
# Reuse a previous lifecycle fixture after verified removal. A read-only
# HAVQA volume supplies this script, the bundle, digest, phase and network flag.
set -euo pipefail
umask 077
[[ $(systemd-detect-virt --vm) == kvm && $(id -u) == 1000 && $HOME == /home/deck ]]
grep -qx 'ID=steamos' /etc/os-release
[[ $(findmnt -nro LABEL /run/havqa) == HAVQA && -f removed.ok ]]
grep -qx 'HearthAV test notes' keep.txt
q=/run/havqa
new=$q/test.run
hash=$(cat "$q/digest")
phase=$(cat "$q/phase")
net=$(cat "$q/net")
app="$HOME/.local/share/hearthav-desktop"
menu="$HOME/.local/share/applications/hearthav-desktop.desktop"
history="$HOME/.local/state/hearthav-desktop/history.sqlite"
defs="$HOME/.local/share/hearthav-definitions"
[[ -s $history && -d $defs && ! -L $defs ]]
[[ $(cat history.inode) == "$(stat -c %i "$history")" ]]
[[ -z $(podman ps -aq) ]]
printf '%s  %s\n' "$hash" "$new" | sha256sum -c -
echo "STAGE $phase $net $hash"
podman --version
for i in {1..80}; do
  while IFS= read -r var; do case "$var" in DISPLAY=*|WAYLAND_DISPLAY=*|XAUTHORITY=*) export "$var";; esac; done < <(systemctl --user show-environment)
  if [[ -n "${WAYLAND_DISPLAY:-}" || -n "${DISPLAY:-}" ]]; then break; fi
  sleep 1
done
[[ -n "${WAYLAND_DISPLAY:-}${DISPLAY:-}" ]]
echo "Desktop ${WAYLAND_DISPLAY:-none} ${DISPLAY:-none}"
for p in kdialog zenity qdbus6 qdbus gio xdotool wmctrl kstart kstart5 kreadconfig6 xprop xwininfo;do command -v "$p" || true;done
zenity --version || true
kdialog --version || true
sh "$new" --check
if sh "$new" --unified --check; then exit 1; fi
echo PASS-unified-excluded
install_app() {
  printf 'y\n' | script -qe -c "sh $new --terminal" /dev/null > "$phase.log" 2>&1 || { tail -20 "$phase.log"; exit 1; }
  tail -10 "$phase.log"
}
verify_app() {
  python3 -IB "$q/steam_controls.py" "$new" "$hash" "$@"
}
launch_menu() {
  local mode=$1 id= path=
  [[ -z $(podman ps -aq) ]]
  for i in {1..90};do
    if busctl --user list --no-legend | awk '$1=="org.kde.plasmashell" && $2~/^[0-9]+$/ {ready=1} END{exit !ready}';then break;fi
    sleep 1
  done
  sleep 10
  busctl --user list --no-legend | awk '$1=="org.kde.plasmashell" || $1=="org.freedesktop.Notifications" { print $1,$3 }'
  [[ -n $(pgrep -u "$UID" -x plasmashell) ]]
  echo "OPEN $mode $(date +%s)"
  if [[ $mode == x11 ]]; then
    env -u WAYLAND_DISPLAY gio launch "$menu"
  else
    gio launch "$menu"
  fi
  local previous= state=
  for i in {1..820}; do
    state=$(ps -C kdialog,zenity,freshclam -o comm= |sort |tr '\n' ' ' || true)
    if [[ "$state" != "$previous" ]];then
      echo "HELPERS $(date +%s) $state"
      previous=$state
    fi
    id=$(podman ps -q)
    if [[ -n "$id" ]]; then
      path=$(podman inspect -f '{{.Path}}' "$id" 2>/dev/null || true)
      if [[ "$path" == /opt/hearthav/hearthav ]];then break;fi
      if [[ $i == 5 || $i == 25 ]];then
        podman ps --no-trunc --format '{{.Command}}'
        echo "OTHER $path"
      fi
    fi
    sleep 0.75
  done
  podman ps --no-trunc --format '{{.Command}}'
  [[ "$path" == /opt/hearthav/hearthav ]]
  [[ -n "$id" && "$id" == "$(podman ps -q)" ]]
  [[ $(podman inspect -f '{{.HostConfig.NetworkMode}}' "$id") == none ]]
  podman exec "$id" python3 -IBS -c '
import os,socket,sys
assert os.environ["GDK_BACKEND"] == sys.argv[1]
assert [i[1] for i in socket.if_nameindex()] == ["lo"]
assert "DBUS_SESSION_BUS_ADDRESS" not in os.environ
print("PASS-backend",sys.argv[1])
' "$mode"
  echo "CLOSE $mode $(date +%s) using the active guest test window"
  for i in {1..300}; do
    [[ -n "$(podman ps -aq)" ]] || break
    sleep 1
  done
  [[ -z "$(podman ps -aq)" ]]
  echo "CLOSED $mode"
}
case "$phase" in
  previous)
    [[ $net == online && ! -e $app && ! -e $menu && ! -e reopen-before.ok ]]
    install_app
    verify_app
    sha256sum "$app/image.id" "$app/steam.py" "$menu" >reopen-before.ok
    ;;
  update)
    [[ $net == online && -f reopen-before.ok && ! -e reopen-updated.ok ]]
    sha256sum -c --quiet reopen-before.ok
    install_app
    verify_app --refresh
    sha256sum "$app/image.id" "$app/steam.py" "$menu" >reopen-updated.ok
    ! cmp -s reopen-before.ok reopen-updated.ok || exit 1
    ;;
  offline-upgrade)
    [[ $net == offline && $(ls /sys/class/net) == lo && -f reopen-before.ok ]]
    sha256sum -c --quiet reopen-before.ok
    if printf 'y\n' | script -qe -c "sh $new --terminal" /dev/null > "$phase.log" 2>&1;then exit 1;fi
    tail -10 "$phase.log"
    grep -q 'couldn’t prepare the scanner' "$phase.log"
    sha256sum -c --quiet reopen-before.ok
    echo PASS-retained
    ;;
  previous-check)
    [[ $net == offline && $(ls /sys/class/net) == lo && -f reopen-before.ok ]]
    sha256sum -c --quiet reopen-before.ok
    verify_app
    sha256sum -c --quiet reopen-before.ok
    ;;
  desktop)
    [[ $net == offline && $(ls /sys/class/net) == lo && -f reopen-updated.ok ]]
    sha256sum -c --quiet reopen-updated.ok
    verify_app
    launch_menu wayland
    launch_menu x11
    sha256sum -c --quiet reopen-updated.ok
    ;;
  remove)
    [[ $net == offline && $(ls /sys/class/net) == lo && -f reopen-updated.ok ]]
    sha256sum -c --quiet reopen-updated.ok
    printf 'y\n' | script -qe -c "sh $new --terminal --remove" /dev/null
    [[ ! -e $app && ! -e $menu ]]
    touch reopen-removed.ok
    ;;
  removed)
    [[ $net == offline && $(ls /sys/class/net) == lo && -f reopen-removed.ok ]]
    [[ ! -e $app && ! -e $menu ]]
    ;;
  aged|missing)
    [[ $net == offline && $(ls /sys/class/net) == lo && -f reopen-updated.ok ]]
    sha256sum -c --quiet reopen-updated.ok
    [[ ! -e "reopen-$phase" && ! -L "reopen-$phase" ]]
    mkdir -m700 "reopen-$phase"
    shopt -s nullglob
    daily=("$defs"/daily.c[vl]d)
    code=("$defs"/bytecode.c[vl]d)
    [[ ${#daily[@]} == 1 && ${#code[@]} == 1 ]]
    for file in "${daily[0]}" "${code[0]}";do
      [[ -s "$file" && -f "$file" && ! -L "$file" && $(stat -c %h "$file") == 1 ]]
    done
    if [[ "$phase" == aged ]];then
      sha256sum "${daily[0]}" >"reopen-$phase/digest"
      touch -d '2 days ago' "${daily[0]}"
    else
      sha256sum "${code[0]}" >"reopen-$phase/digest"
      mv -n "${code[0]}" "reopen-$phase/saved"
    fi
    python3 -IBS - "$app" "$phase" <<'PY'
import sys
sys.path.insert(0,sys.argv[1])
import steam
assert steam.needs_update()
assert (steam.daily_age() is None) == (sys.argv[2] == "missing")
PY
    echo "EXPECT offline updater warning for $phase"
    launch_menu wayland
    if [[ "$phase" == aged ]];then
      sha256sum --quiet -c "reopen-$phase/digest"
    else
      [[ ! -e "${code[0]}" && -s "reopen-$phase/saved" ]]
    fi
    sha256sum -c --quiet reopen-updated.ok
    touch "reopen-$phase/done"
    ;;
  reconnect)
    [[ $net == online && -f reopen-missing/done && -s reopen-missing/saved ]]
    sha256sum -c --quiet reopen-updated.ok
    python3 -IBS - "$app" <<'PY'
import sys
sys.path.insert(0,sys.argv[1])
import steam
assert steam.needs_update() and steam.daily_age() is None
PY
    launch_menu wayland
    sha256sum -c --quiet reopen-updated.ok
    verify_app
    echo PASS-reconnect
    ;;
  progress-upgrade)
    [[ $net == online && -s reopen-updated.ok && ! -e reopen-previous.ok ]]
    sha256sum --quiet -c reopen-updated.ok
    install_app
    verify_app --refresh
    cp --no-clobber reopen-updated.ok reopen-previous.ok
    sha256sum "$app/image.id" "$app/steam.py" "$menu" > reopen-updated.ok
    ! cmp -s reopen-previous.ok reopen-updated.ok || exit 1
    echo PASS-update-progress
    ;;
  absent-scan|empty-scan)
    [[ $net == offline && $(ls /sys/class/net) == lo && -s reopen-missing/saved && -f reopen-missing/done ]]
    sha256sum -c --quiet reopen-updated.ok
    python3 -IBS - "$app" "$phase" "$history" "$hash" "$new" <<'PY'
from pathlib import Path
import hashlib, json, sqlite3, subprocess, sys, tempfile, zipfile
app=Path(sys.argv[1])
sys.path.insert(0,str(app))
import steam
with zipfile.ZipFile(sys.argv[5]) as build:
    for file in ["steam.py","scanner.py","hearthav"]:
        assert (app / file).read_bytes() == build.read(file)
assert hashlib.sha256(Path(sys.argv[5]).read_bytes()).hexdigest() == sys.argv[4]
assert steam.needs_update() and steam.daily_age() is None
file = Path("reopen-missing/digest").read_text().split("  ",1)[1].strip()
missing=Path(file)
assert missing.parent == steam.DATABASE and missing.name in ("bytecode.cvd","bytecode.cld")
assert not missing.exists() and not missing.is_symlink()
if sys.argv[2]=="empty-scan":
    with missing.open("xb"):
        pass
image=(app/"image.id").read_text().strip()
db=sqlite3.connect(Path(sys.argv[3]).as_uri()+"?mode=ro",uri=True)
seq=db.execute("SELECT max(seq) FROM activity").fetchone()[0]
with tempfile.TemporaryDirectory(dir=Path.home()) as name:
    note=Path(name)/"meeting.txt"
    note.write_bytes(b"Workshop notes, Friday at noon.\n")
    cmd=steam.run(image, "/opt/hearthav/hearthav","scan",str(note),app=app,database=steam.DATABASE,display=True)
    assert "--network=none" in cmd
    proc=subprocess.run(cmd,text=True,capture_output=True,timeout=200)
    print("SCAN_EXIT",proc.returncode,flush=True)
    print(proc.stdout,proc.stderr,flush=True)
    assert note.read_bytes() == b"Workshop notes, Friday at noon.\n"
actions=[r[0] for r in db.execute("SELECT action FROM activity WHERE seq > ? ORDER BY seq",(seq,))]
print("ACTIONS",actions,flush=True)
assert proc.returncode==2 and "scan_started" in actions and "scan_interrupted" in actions
assert "scan_completed" not in actions and not any("quarantin" in a for a in actions)
PY
    ;;
  *) exit 2 ;;
esac
[[ ! -e /usr/bin/hearth-ctl && ! -e /usr/bin/hearthav && -z $(podman ps -aq) ]]
[[ ! -e .config/systemd/user/hearthav-desktop.service && ! -e .config/autostart/hearthav-bash-inspector.desktop ]]
[[ $(cat history.inode) == "$(stat -c %i "$history")" && -s $history ]]
grep -qx 'HearthAV test notes' keep.txt
echo "PASS-end-$phase"

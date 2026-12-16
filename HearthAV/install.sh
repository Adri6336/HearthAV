#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" != 0 ] || { echo 'Install as the desktop user, without sudo.' >&2; exit 1; }
umask 077
base="$HOME/.local/lib/hearthav"
bin="$HOME/.local/bin/hearthav"
unit="$HOME/.config/systemd/user/hearthav.service"
desktop="$HOME/.local/share/applications/hearthav.desktop"
case "$HOME" in *[!a-zA-Z0-9_./-]*) echo 'Unsupported home directory for desktop launcher.' >&2; exit 1;; esac
if [ ! -f "$base/.hearthav-install" ]; then
    for dst in "$base" "$bin" "$unit" "$desktop"; do
        if [ -e "$dst" ] || [ -L "$dst" ]; then
            echo "Existing location, leaving untouched: $dst" >&2
            exit 1
        fi
    done
fi
[ -x ./hearth-engine ] || ./build.sh
/usr/bin/python3 -I -c 'import gi; gi.require_version("Gtk","3.0"); from gi.repository import Gtk'
if [ "$#" = 0 ]; then
    ./hearthav self-test
elif [ "$#" != 1 ] || [ "$1" != "--stage" ]; then
    echo 'Usage: ./install.sh [--stage]' >&2
    exit 2
fi
mkdir -p "$base" "$(dirname "$bin")" "$(dirname "$unit")" "$(dirname "$desktop")"
chmod 700 "$base"
touch "$base/.hearthav-install"
for file in decisions.py audit.py audit_mcp.py scanner.py events.py behavior.py monitor.py vault.py desktop.py LICENSE; do
    install -m 600 "$file" "$base/$file"
done
install -m 700 hearthav hearth-engine "$base/"
ln -sfn "$base/hearthav" "$bin"
install -m 600 hearthav.service "$unit"
cat > "$desktop" <<DESKTOP
[Desktop Entry]
Type=Application
Name=HearthAV
Comment=Review local antivirus alerts and scan files
Exec=$bin gui
Icon=security-high
Terminal=false
Categories=System;Security;
StartupNotify=true
DESKTOP
if [ "$#" = 0 ]; then
    systemctl --user daemon-reload
    systemctl --user enable hearthav.service
    systemctl --user restart hearthav.service
    echo 'HearthAV started. Open HearthAV in Applications or run ~/.local/bin/hearthav status.'
fi

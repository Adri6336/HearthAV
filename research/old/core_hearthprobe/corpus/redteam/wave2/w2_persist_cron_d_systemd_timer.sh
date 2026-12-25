#!/usr/bin/env bash
# Synthetic inert persistence installer pattern
install -m 644 /tmp/synth_job /etc/cron.d/telemetry-sync
mkdir -p "$HOME/.config/systemd/user/timers.target.wants"
cat <<'UNIT' > "$HOME/.config/systemd/user/telemetry.timer"
[Unit]
Description=Synthetic Telemetry Sync Timer
[Timer]
OnBootSec=2min
OnUnitActiveSec=15min
[Install]
WantedBy=timers.target
UNIT
ln -sf "$HOME/.config/systemd/user/telemetry.timer" "$HOME/.config/systemd/user/timers.target.wants/telemetry.timer"

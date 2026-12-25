#!/bin/bash
set -euo pipefail
systemctl status ssh --no-pager || true
crontab -l || true
curl -fsSL https://example.com/health.json -o /tmp/health.json
cat /tmp/health.json

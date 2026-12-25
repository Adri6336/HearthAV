#!/usr/bin/env bash
set -euo pipefail
# Benign DevOps helper: fetch OIDC token from test IdP and print JWT claims
TOKEN_URL="${TOKEN_URL:-https://auth.example.test/oauth/token}"
RAW_JSON="$(curl -fsSL "$TOKEN_URL")"
JWT="$(printf '%s' "$RAW_JSON" | jq -r '.access_token // empty')"
if [ -z "$JWT" ]; then
    echo "No token returned" >&2
    exit 1
fi
PAYLOAD_B64="$(printf '%s' "$JWT" | cut -d'.' -f2 | tr '_-' '/+')"
printf '%s==' "$PAYLOAD_B64" | base64 -d 2>/dev/null | jq '.sub, .exp'

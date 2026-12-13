#!/usr/bin/env bash
# Prints the room server's address for a website or app build, or nothing.
#   1. SFE_RELAY_URL, when set (a relay hosted anywhere).
#   2. Otherwise, with CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID, the
#      relay on that account's workers.dev address, if it is up.
# Never prints the token.
set -uo pipefail

if [ -n "${SFE_RELAY_URL:-}" ]; then
  echo "${SFE_RELAY_URL%/}"
  exit 0
fi
if [ -z "${CLOUDFLARE_API_TOKEN:-}" ] || [ -z "${CLOUDFLARE_ACCOUNT_ID:-}" ]; then
  echo "No room server set up, so rooms stay off in this build." >&2
  exit 0
fi

answer=$(curl -sS --max-time 20 -H "Authorization: Bearer $CLOUDFLARE_API_TOKEN" \
  "https://api.cloudflare.com/client/v4/accounts/$CLOUDFLARE_ACCOUNT_ID/workers/subdomain" 2>/dev/null)
if [ "$(echo "$answer" | jq -r '.success' 2>/dev/null)" != "true" ]; then
  echo "Cloudflare gave no workers.dev address (none picked yet, or the token or account ID was refused), so rooms stay off in this build." >&2
  exit 0
fi
sub=$(echo "$answer" | jq -r '.result.subdomain // empty')
if [ -z "$sub" ]; then
  echo "The Cloudflare account has no workers.dev address yet, so rooms stay off in this build." >&2
  exit 0
fi

url="https://sfe-relay.$sub.workers.dev"
if curl -fsS --max-time 15 "$url/" 2>/dev/null | grep -q '"sfe-relay"'; then
  echo "$url"
else
  echo "The relay at $url isn't answering yet, so rooms stay off in this build." >&2
fi

#!/usr/bin/env bash
# Makes sure the Cloudflare account has a workers.dev address, which a new
# account doesn't have until one is picked. Needs CLOUDFLARE_API_TOKEN and
# CLOUDFLARE_ACCOUNT_ID. Never prints the token.
set -euo pipefail

api="https://api.cloudflare.com/client/v4/accounts/$CLOUDFLARE_ACCOUNT_ID/workers/subdomain"
auth=(-H "Authorization: Bearer $CLOUDFLARE_API_TOKEN")

current=$(curl -sS "${auth[@]}" "$api" | jq -r '.result.subdomain // empty')
if [ -n "$current" ]; then
  echo "The account's workers.dev address is $current.workers.dev."
  exit 0
fi

for name in securefileencryptor "sfe-$(openssl rand -hex 4)" "sfe-$(openssl rand -hex 4)"; do
  answer=$(curl -sS "${auth[@]}" -X PUT -H "Content-Type: application/json" \
    --data "{\"subdomain\":\"$name\"}" "$api")
  if [ "$(echo "$answer" | jq -r '.success')" = "true" ]; then
    echo "Picked the workers.dev address $name.workers.dev."
    exit 0
  fi
  echo "Couldn't take $name.workers.dev: $(echo "$answer" | jq -c '.errors')"
done
echo "::error::Couldn't pick a workers.dev address. Open Workers & Pages in the Cloudflare dashboard once to pick one, then run this again."
exit 1

#!/usr/bin/env bash
# Machine-to-machine tokens from Ultidem: the client_credentials grant.
# No user, no browser — your service authenticates as ITSELF.
# Needs: bash, curl, jq, openssl.
#
# Prerequisite: enable the client_credentials grant type on your app at
# https://developer.ultidem.com.
set -euo pipefail

# shellcheck source=/dev/null
if [[ -f .env ]]; then set -a; source ./.env; set +a; fi

ISSUER="${ULTIDEM_ISSUER_URI:-https://oauth.ultidem.com}"
CLIENT_ID="${ULTIDEM_CLIENT_ID:?set ULTIDEM_CLIENT_ID (see .env.example)}"
CLIENT_SECRET="${ULTIDEM_CLIENT_SECRET:?set ULTIDEM_CLIENT_SECRET (see .env.example)}"

step() { printf '\n\033[1m── %s ─────────────────────────────\033[0m\n' "$1"; }

b64url_decode() {
  local data="${1//-/+}"
  data="${data//_//}"
  local pad=$(( (4 - ${#data} % 4) % 4 ))
  while (( pad-- > 0 )); do data="${data}="; done
  printf '%s' "$data" | openssl base64 -d -A
}

step "1. Discovery"
TOKEN_EP=$(curl -fsS "${ISSUER}/.well-known/openid-configuration" | jq -r .token_endpoint)
echo "token_endpoint = $TOKEN_EP"

step "2. client_credentials grant"
TOKENS=$(curl -fsS -u "${CLIENT_ID}:${CLIENT_SECRET}" \
  -d grant_type=client_credentials \
  "$TOKEN_EP")
ACCESS_TOKEN=$(echo "$TOKENS" | jq -r .access_token)

step "3. Decoded access-token claims"
b64url_decode "$(echo "$ACCESS_TOKEN" | cut -d. -f2)" | jq --arg debug "${DEBUG_CLAIMS:-0}" 'if $debug == "1" then . else {sub} end'

if [[ "${PRINT_TOKENS:-}" == "1" ]]; then
  step "Full access token (PRINT_TOKENS=1)"
  echo "$ACCESS_TOKEN"
fi

cat <<'EOF'

Use it against your API:
  curl -H "Authorization: Bearer <access_token>" http://localhost:4014/api/me
(see ../resource-server for verifying these tokens in your backend)

Note: Ultidem's account-verification primitive (the possession proof)
DOESN'T apply here. It asks a user's device for a fresh presentation; a
client_credentials token has no user — its sub IS the client — so there is
nothing to prove possession of. Trust an M2M token by its signature +
client ID/scope alone.
EOF

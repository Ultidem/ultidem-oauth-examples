#!/usr/bin/env bash
# Sign in with One — the raw OIDC wire protocol, one step at a time.
# Needs bash, curl, jq, openssl and the verifier sidecar configured for this issuer.
set -euo pipefail

# ── config ──────────────────────────────────────────────────────────────────
# Reads ./.env if present (cp .env.example .env and fill in your credentials).
# shellcheck source=/dev/null
if [[ -f .env ]]; then set -a; source ./.env; set +a; fi

ISSUER="${ULTIDEM_ISSUER_URI:-https://oauth.ultidem.com}"
CLIENT_ID="${ULTIDEM_CLIENT_ID:?set ULTIDEM_CLIENT_ID (see .env.example)}"
CLIENT_SECRET="${ULTIDEM_CLIENT_SECRET:?set ULTIDEM_CLIENT_SECRET (see .env.example)}"
REDIRECT_URI="${REDIRECT_URI:-http://localhost:4007/callback}"
SCOPE="openid profile email"

step() { printf '\n\033[1m── %s ─────────────────────────────\033[0m\n' "$1"; }

b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }

# ── 1. discovery ────────────────────────────────────────────────────────────
step "1. Discovery: ${ISSUER}/.well-known/openid-configuration"
DISCOVERY=$(curl -fsS "${ISSUER}/.well-known/openid-configuration")
echo "$DISCOVERY" | jq '{issuer, authorization_endpoint, token_endpoint, userinfo_endpoint, jwks_uri}'
AUTHZ_EP=$(echo "$DISCOVERY" | jq -r .authorization_endpoint)
TOKEN_EP=$(echo "$DISCOVERY" | jq -r .token_endpoint)
USERINFO_EP=$(echo "$DISCOVERY" | jq -r .userinfo_endpoint)
JWKS_URI=$(echo "$DISCOVERY" | jq -r .jwks_uri)

# ── 2. PKCE + state ─────────────────────────────────────────────────────────
step "2. Generate PKCE verifier/challenge (S256) and state"
CODE_VERIFIER=$(openssl rand 48 | b64url)             # 64 url-safe chars
CODE_CHALLENGE=$(printf '%s' "$CODE_VERIFIER" | openssl dgst -sha256 -binary | b64url)
NONCE=$(openssl rand -hex 16)
STATE=$(openssl rand -hex 16)


# ── 3. authorization request ────────────────────────────────────────────────
step "3. Authorization request (open this in your browser)"
urlencode() { jq -rn --arg v "$1" '$v|@uri'; }
AUTH_URL="${AUTHZ_EP}?response_type=code&client_id=$(urlencode "$CLIENT_ID")&redirect_uri=$(urlencode "$REDIRECT_URI")&scope=$(urlencode "$SCOPE")&state=${STATE}&nonce=${NONCE}&code_challenge=${CODE_CHALLENGE}&code_challenge_method=S256"
echo "$AUTH_URL"
cat <<'EOF'

Open the URL above and approve the request with One in your browser
(or scan the QR code with One on your phone). Your browser will
then be redirected to the redirect_uri. Nothing is listening there — that's
fine. Copy the FULL URL from your browser's address bar (it contains
?code=...&state=...) and paste it here.
EOF
read -r -p "Paste redirect URL: " REDIRECT_RESULT

CODE=$(echo "$REDIRECT_RESULT" | sed -n 's/.*[?&]code=\([^&]*\).*/\1/p')
RETURNED_STATE=$(echo "$REDIRECT_RESULT" | sed -n 's/.*[?&]state=\([^&]*\).*/\1/p')
[[ -n "$CODE" ]] || { echo "No code found in that URL." >&2; exit 1; }
[[ "$RETURNED_STATE" == "$STATE" ]] || { echo "State mismatch — aborting (possible CSRF)." >&2; exit 1; }

# ── 4. token exchange ───────────────────────────────────────────────────────
step "4. Token exchange (client_secret_basic + PKCE verifier)"
TOKENS=$(curl -fsS -u "${CLIENT_ID}:${CLIENT_SECRET}" \
  -d grant_type=authorization_code \
  -d "code=${CODE}" \
  -d "redirect_uri=${REDIRECT_URI}" \
  -d "code_verifier=${CODE_VERIFIER}" \
  "$TOKEN_EP")
ACCESS_TOKEN=$(echo "$TOKENS" | jq -r .access_token)
ID_TOKEN=$(echo "$TOKENS" | jq -r .id_token)
if [[ "${PRINT_TOKENS:-}" == "1" ]]; then
  # For testing the ../resource-server examples: PRINT_TOKENS=1 ./walkthrough.sh
  echo "full access_token:"
  echo "$ACCESS_TOKEN"
fi

# ── 5. ID token claims ──────────────────────────────────────────────────────
step "5. ID token claims (verified payload)"
VERIFIER="${ULTIDEM_VERIFIER_URL:-http://127.0.0.1:4100}"
ID_CLAIMS=$(jq -n --arg token "$ID_TOKEN" --arg audience "$CLIENT_ID" --arg nonce "$NONCE" \
  '{token:$token, audience:$audience, nonce:$nonce}' | \
  curl -fsS -H 'Content-Type: application/json' --data-binary @- "${VERIFIER%/}/token" | \
  jq -e --arg issuer "$ISSUER" 'if .ok != true then error("ID token refused: " + (.reason // "verification failed"))
    elif .claims.iss != $issuer then error("ID token refused: issuer mismatch")
    else .claims end')

# ── 6. userinfo ─────────────────────────────────────────────────────────────
step "6. Userinfo endpoint"
RESPONSE=$(curl -fsS -w '%{http_code}' -H "Authorization: Bearer ${ACCESS_TOKEN}" "$USERINFO_EP")
[[ "${RESPONSE: -3}" == 2?? ]] || { echo "UserInfo failed" >&2; exit 1; }
USERINFO=${RESPONSE%???}
jq -e --argjson id "$ID_CLAIMS" '(.sub | type == "string" and length > 0) and .sub == $id.sub' \
  <<<"$USERINFO" >/dev/null || { echo "Invalid UserInfo" >&2; exit 1; }
if [[ ${DEBUG_CLAIMS:-0} != 1 ]]; then
  jq '{sub}' <<<"$ID_CLAIMS"
  exit 0
fi
echo "$ID_CLAIMS" | jq .
echo "$USERINFO" | jq .

# ── 7. JWKS (what you'd verify the ML-DSA-87 signature against) ─────────────────
step "7. Provider JWKS"
curl -fsS "$JWKS_URI" | jq .

# ── summary ─────────────────────────────────────────────────────────────────
step "Ultidem sign-in"
show() { echo "$USERINFO" | jq -r --arg k "$1" 'if .[$k] != null then .[$k]|tostring else "(not shared)" end'; }
# `name` is optional — compose it from given/family when absent.
DISPLAY_NAME=$(echo "$USERINFO" | jq -r '.name // ([.given_name, .family_name] | map(select(. != null)) | join(" ")) | if . == "" then "(no name shared)" else . end')
echo "sub          : $(echo "$ID_CLAIMS" | jq -r .sub)"
echo "name         : $DISPLAY_NAME"
echo "given_name   : $(show given_name)"
echo "family_name  : $(show family_name)"
# An email claim is only ever released from a valid email-fact credential
# proof, so its presence IS the verification; there is no email_verified flag.
echo "email        : $(show email)"
echo
echo "Done. That is the entire protocol."

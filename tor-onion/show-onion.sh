#!/usr/bin/env bash
# Print this example's .onion address (and the exact redirect URI + APP_BASE_URL
# to register/configure). The address is minted by Tor on the first
# `docker compose up` and stored in the tor-data volume.
set -euo pipefail

cd "$(dirname "$0")"

if ! host="$(docker compose exec -T tor cat /var/lib/tor/ultidem-oauth/hostname 2>/dev/null)"; then
  echo "Could not read the .onion hostname yet." >&2
  echo "Start the stack first:  docker compose up --build" >&2
  echo "Then wait a few seconds for Tor to publish the service and re-run this." >&2
  exit 1
fi

host="$(printf '%s' "$host" | tr -d '[:space:]')"
echo "onion address     : $host"
echo "APP_BASE_URL      : http://$host"
echo "redirect URI      : http://$host/callback   (register this at developer.ultidem.com)"

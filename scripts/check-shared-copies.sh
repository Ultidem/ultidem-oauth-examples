#!/usr/bin/env bash
# Every example in this repo is self-contained: you copy ONE directory and it
# runs. That means a few helper files exist as byte-identical copies rather
# than as a shared module — and copies drift. This fails when they do.
#
# The first path in each group is the source of truth: fix that one, then
# `bash scripts/check-shared-copies.sh --fix` to copy it over the others.
#
# It also fails when a byte-identical copy exists that NO group covers, so
# "every duplicated file is checked" stays true as examples are added rather
# than being a claim someone has to re-audit by hand.
#
# Run: bash scripts/check-shared-copies.sh [--fix]
set -euo pipefail

cd "$(dirname "$0")/.."

# One group per line: the source of truth first, then its copies.
groups=(
  "spa-vanilla-pkce/age-session.js react-spa/age-session.js"
  "node-express/age-routes.js tor-onion/age-routes.js"
  "node-express/age-direct.js spa-vanilla-pkce/age-direct.js react-spa/age-direct.js tor-onion/age-direct.js"
  "node-express/public/age.js react-spa/public/age.js spa-vanilla-pkce/public/age.js tor-onion/public/age.js nextjs-authjs/public/age.js python-flask/static/age.js python-django/ultidem_example/static/age.js python-fastapi/static/age.js go-stdlib/age.js java-spring-boot/src/main/resources/static/age.js dotnet-aspnetcore/wwwroot/age.js ruby-rails/public/age.js php-plain/age.js"
  "node-express/age-check.js react-spa/age-check.js spa-vanilla-pkce/age-check.js tor-onion/age-check.js nextjs-authjs/age-check.js verifier-sidecar/age-check.js"
  "node-express/ultidem-verify.js react-spa/ultidem-verify.js spa-vanilla-pkce/ultidem-verify.js tor-onion/ultidem-verify.js verifier-sidecar/ultidem-verify.js"
  "node-express/public/one-signin.css dotnet-aspnetcore/wwwroot/one-signin.css go-stdlib/one-signin.css java-spring-boot/src/main/resources/static/one-signin.css nextjs-authjs/public/one-signin.css php-plain/one-signin.css python-django/ultidem_example/static/one-signin.css python-fastapi/static/one-signin.css python-flask/static/one-signin.css react-spa/src/one-signin.css ruby-rails/public/one-signin.css spa-vanilla-pkce/public/one-signin.css tor-onion/public/one-signin.css"
  "python-flask/age_check.py python-django/ultidem_example/age_check.py python-fastapi/age_check.py"
  "python-flask/ultidem_verify.py python-django/ultidem_example/ultidem_verify.py python-fastapi/ultidem_verify.py"
  "node-express/public/one-signin-inline.js dotnet-aspnetcore/wwwroot/one-signin-inline.js go-stdlib/one-signin-inline.js java-spring-boot/src/main/resources/static/one-signin-inline.js nextjs-authjs/public/one-signin-inline.js php-plain/one-signin-inline.js python-django/ultidem_example/static/one-signin-inline.js python-fastapi/static/one-signin-inline.js python-flask/static/one-signin-inline.js react-spa/public/one-signin-inline.js ruby-rails/public/one-signin-inline.js spa-vanilla-pkce/public/one-signin-inline.js tor-onion/public/one-signin-inline.js"
  "node-express/public/extension-signin.js dotnet-aspnetcore/wwwroot/extension-signin.js go-stdlib/extension-signin.js java-spring-boot/src/main/resources/static/extension-signin.js nextjs-authjs/public/extension-signin.js php-plain/extension-signin.js python-django/ultidem_example/static/extension-signin.js python-fastapi/static/extension-signin.js python-flask/static/extension-signin.js ruby-rails/public/extension-signin.js spa-vanilla-pkce/public/extension-signin.js tor-onion/public/extension-signin.js"
)

# Files whose contents COLLIDE without being copies of one another: each
# example's .dockerignore lists that example's own build artifacts, and short
# lists repeat. Keeping them out of a group is deliberate — an example that
# grows a new artifact to ignore must be free to say so alone. Matched on the
# basename.
coincidental=(
  ".dockerignore"
)

fix=0
if [ "${1:-}" = "--fix" ]; then
  fix=1
fi

status=0
for group in "${groups[@]}"; do
  # shellcheck disable=SC2206 # deliberate word splitting: the group is a list
  paths=($group)
  source_path="${paths[0]}"
  if [ ! -f "$source_path" ]; then
    echo "MISSING $source_path (source of truth)" >&2
    status=1
    continue
  fi
  want="$(sha256sum "$source_path" | cut -d' ' -f1)"
  echo "$want  $source_path (source of truth)"
  for copy in "${paths[@]:1}"; do
    if [ ! -f "$copy" ]; then
      echo "MISSING $copy" >&2
      status=1
      continue
    fi
    got="$(sha256sum "$copy" | cut -d' ' -f1)"
    if [ "$got" = "$want" ]; then
      echo "$got  $copy"
    elif [ "$fix" = 1 ]; then
      cp "$source_path" "$copy"
      echo "$want  $copy (copied from $source_path)"
    else
      echo "DRIFT   $copy" >&2
      echo "        $got != $want" >&2
      echo "        diff $source_path $copy" >&2
      status=1
    fi
  done
done

# ---------------------------------------------------------------------------
# Coverage: every set of byte-identical TRACKED files must be one declared
# group (or declared coincidental). Without this, adding a thirteenth port
# silently adds two unchecked copies.
# ---------------------------------------------------------------------------
declared="$(mktemp)"
hashes="$(mktemp)"
trap 'rm -f "$declared" "$hashes"' EXIT

index=0
for group in "${groups[@]}"; do
  for path in $group; do
    printf '%s\t%s\n' "$index" "$path" >>"$declared"
  done
  index=$((index + 1))
done

while IFS= read -r path; do
  [[ "${path##*/}" == .env* ]] && continue
  [ -f "$path" ] || continue
  printf '%s\t%s\n' "$(sha256sum "$path" | cut -d' ' -f1)" "$path"
done < <(git ls-files) >"$hashes"

is_coincidental() {
  local base
  base="$(basename "$1")"
  for name in "${coincidental[@]}"; do
    [ "$base" = "$name" ] && return 0
  done
  return 1
}

group_index_of() {
  awk -F'\t' -v want="$1" '$2 == want { print $1; found = 1; exit } END { if (!found) print "-" }' "$declared"
}

while IFS= read -r duplicate_set; do
  # shellcheck disable=SC2206 # deliberate word splitting: the set is a list
  members=($duplicate_set)
  skip=0
  for member in "${members[@]}"; do
    if is_coincidental "$member"; then
      skip=1
      break
    fi
  done
  [ "$skip" = 1 ] && continue

  # Covered means: every member is declared ("-" is not), and they all belong
  # to the SAME group.
  covered=1
  first=""
  for member in "${members[@]}"; do
    index="$(group_index_of "$member")"
    if [ "$index" = "-" ]; then
      covered=0
      break
    fi
    if [ -z "$first" ]; then
      first="$index"
    elif [ "$index" != "$first" ]; then
      covered=0
      break
    fi
  done
  if [ "$covered" = 0 ]; then
    echo "UNDECLARED byte-identical copies, not covered by any group:" >&2
    for member in "${members[@]}"; do
      echo "        $member" >&2
    done
    status=1
  fi
done < <(awk -F'\t' '{ set[$1] = set[$1] " " $2; n[$1]++ } END { for (h in set) if (n[h] > 1) print substr(set[h], 2) }' "$hashes")

if [ "$status" != 0 ]; then
  echo >&2
  echo "Shared copies have drifted, or a duplicated file is not covered by a group." >&2
  echo "Edit the source of truth, then run:" >&2
  echo "  bash scripts/check-shared-copies.sh --fix" >&2
  echo "A NEW duplicate needs a group added to this script (or a coincidental entry)." >&2
fi
exit "$status"

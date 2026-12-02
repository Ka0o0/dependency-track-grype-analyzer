#!/usr/bin/env bash
set -euo pipefail

DT_URL="${DT_URL:-http://localhost:8080}"
DT_URL="${DT_URL%/}"
DT_API_KEY="${DT_API_KEY:-}"
EXTENSION_POINT="${EXTENSION_POINT:-vuln-analyzer}"
EXTENSION_NAME="${EXTENSION_NAME:-grype}"
GRYPE_API_URL="${GRYPE_API_URL:-http://grype-server:8080}"
GRYPE_API_URL="${GRYPE_API_URL%/}"
GRYPE_API_TOKEN="${GRYPE_API_TOKEN:-}"
GRYPE_API_TOKEN_SECRET="${GRYPE_API_TOKEN_SECRET:-}"
IGNORE_UNFIXED="${IGNORE_UNFIXED:-false}"
RUN_TEST="${RUN_TEST:-true}"

die() {
  echo "error: $*" >&2
  exit 1
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

require_cmd curl
require_cmd jq

[[ -n "$DT_API_KEY" ]] || die "DT_API_KEY must be set"
[[ -n "$DT_URL" ]] || die "DT_URL must be set"

case "$IGNORE_UNFIXED" in
  true | false) ;;
  *) die "IGNORE_UNFIXED must be true or false" ;;
esac

case "$RUN_TEST" in
  true | false) ;;
  *) die "RUN_TEST must be true or false" ;;
esac

api() {
  local method="$1"
  local path="$2"
  local data="${3-}"
  local -a args=(
    -fsS
    -X "$method"
    "$DT_URL/api/v2$path"
    -H "X-Api-Key: $DT_API_KEY"
    # DT returns 204/304 with no body for config updates; Accept: application/json
    # makes JAX-RS reject those responses with 406.
    -H "Accept: */*"
  )
  if [[ -n "$data" ]]; then
    args+=(-H "Content-Type: application/json" --data "$data")
  fi
  curl "${args[@]}"
}

echo "Checking extension point '$EXTENSION_POINT'..."
extension_points="$(api GET /extension-points)"
jq -e --arg point "$EXTENSION_POINT" \
  'any(.items[]?; .name == $point)' <<<"$extension_points" >/dev/null \
  || die "extension point '$EXTENSION_POINT' was not found"

echo "Looking for extension '$EXTENSION_NAME'..."
extensions="$(api GET "/extension-points/$EXTENSION_POINT/extensions")"
jq -e --arg name "$EXTENSION_NAME" \
  'any(.items[]?; .name == $name)' <<<"$extensions" >/dev/null \
  || die "extension '$EXTENSION_NAME' was not found under '$EXTENSION_POINT'"

token_ref=""
if [[ -n "$GRYPE_API_TOKEN" ]]; then
  token_ref="${GRYPE_API_TOKEN_SECRET:-GRYPE_API_TOKEN}"
  [[ "$token_ref" =~ ^[A-Za-z0-9_-]{1,64}$ ]] \
    || die "GRYPE_API_TOKEN_SECRET must match ^[a-zA-Z0-9_-]{1,64}$"

  secret_body="$(jq -n \
    --arg name "$token_ref" \
    --arg value "$GRYPE_API_TOKEN" \
    '{name: $name, description: "Grype scan server bearer token", value: $value}')"

  status="$(curl -sS -o /dev/null -w '%{http_code}' \
    -X POST "$DT_URL/api/v2/secrets" \
    -H "X-Api-Key: $DT_API_KEY" \
    -H 'Accept: */*' \
    -H 'Content-Type: application/json' \
    --data "$secret_body")"

  if [[ "$status" == "409" ]]; then
    update_body="$(jq -n \
      --arg value "$GRYPE_API_TOKEN" \
      '{description: "Grype scan server bearer token", value: $value}')"
    api PATCH "/secrets/$token_ref" "$update_body" >/dev/null
    echo "Updated DT secret '$token_ref'"
  elif [[ "$status" == "201" ]]; then
    echo "Created DT secret '$token_ref'"
  else
    die "failed to store DT secret '$token_ref' (HTTP $status)"
  fi
elif [[ -n "$GRYPE_API_TOKEN_SECRET" ]]; then
  token_ref="$GRYPE_API_TOKEN_SECRET"
  [[ "$token_ref" =~ ^[A-Za-z0-9_-]{1,64}$ ]] \
    || die "GRYPE_API_TOKEN_SECRET must match ^[a-zA-Z0-9_-]{1,64}$"
fi

config="$(jq -n \
  --arg url "$GRYPE_API_URL" \
  --arg token_ref "$token_ref" \
  --argjson ignore_unfixed "$IGNORE_UNFIXED" \
  '{
    enabled: true,
    apiUrl: $url,
    ignoreUnfixed: $ignore_unfixed
  } + (if $token_ref == "" then {} else {apiToken: $token_ref} end)')"

echo "Updating runtime config for '$EXTENSION_POINT/$EXTENSION_NAME'..."
api PUT "/extension-points/$EXTENSION_POINT/extensions/$EXTENSION_NAME/config" \
  "$(jq -n --argjson config "$config" '{config: $config}')" >/dev/null

echo "Runtime config:"
jq . <<<"$config"

if [[ "$RUN_TEST" == "true" ]]; then
  echo "Running extension test..."
  test_result="$(api POST \
    "/extension-points/$EXTENSION_POINT/extensions/$EXTENSION_NAME/test" \
    "$(jq -n --argjson config "$config" '{config: $config}')")"

  echo "Test result:"
  jq . <<<"$test_result"

  jq -e 'all(.checks[]?; .status != "FAILED")' <<<"$test_result" >/dev/null \
    || die "extension test reported a failed check"
fi

echo "Grype analyzer enabled"

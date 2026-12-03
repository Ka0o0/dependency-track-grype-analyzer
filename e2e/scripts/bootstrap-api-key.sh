#!/usr/bin/env bash
# Bootstraps a fresh Dependency-Track instance for scripted use:
#   1. Logs in with the seeded admin/admin credentials. A fresh instance
#      refuses the login with HTTP 401 and body FORCE_PASSWORD_CHANGE.
#   2. Force-changes the admin password (DT requires this before anything else).
#   3. Creates an API key for the Administrators team.
#
# Writes (gitignored):
#   e2e/build/dt-admin-password  the new admin password
#   e2e/build/dt-api-key         the generated API key
#
# Environment:
#   DT_URL       base URL of the apiserver (default http://localhost:8080)
#   DT_USERNAME  admin username (default admin)
#   DT_PASSWORD  current admin password (default admin)
set -euo pipefail

DT_URL="${DT_URL:-http://localhost:8080}"
DT_URL="${DT_URL%/}"
DT_USERNAME="${DT_USERNAME:-admin}"
DT_PASSWORD="${DT_PASSWORD:-admin}"

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
BUILD_DIR="$ROOT/e2e/build"
PASSWORD_FILE="$BUILD_DIR/dt-admin-password"
KEY_FILE="$BUILD_DIR/dt-api-key"

die() {
  echo "error: $*" >&2
  exit 1
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

require_cmd curl
require_cmd jq

mkdir -p "$BUILD_DIR"

login() {
  local password="$1"
  curl -sS -w '\n%{http_code}' -X POST "$DT_URL/api/v1/user/login" \
    --data-urlencode "username=$DT_USERNAME" \
    --data-urlencode "password=$password"
}

echo "Logging in as $DT_USERNAME..."
login_result="$(login "$DT_PASSWORD")" || die "login request failed (is the apiserver up?)"
login_code="$(tail -n1 <<<"$login_result")"
login_body="$(sed '$d' <<<"$login_result")"

token=""
if [[ "$login_code" == "200" ]]; then
  token="$login_body"
elif [[ "$login_code" == "401" && "$login_body" == "FORCE_PASSWORD_CHANGE" ]]; then
  echo "Password change is forced; changing the admin password..."
  new_password="dt-$(openssl rand -hex 16 2>/dev/null || head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  status="$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$DT_URL/api/v1/user/forceChangePassword" \
    --data-urlencode "username=$DT_USERNAME" \
    --data-urlencode "password=$DT_PASSWORD" \
    --data-urlencode "newPassword=$new_password" \
    --data-urlencode "confirmPassword=$new_password")"
  [[ "$status" == "200" ]] || die "forceChangePassword failed (HTTP $status)"
  printf '%s\n' "$new_password" >"$PASSWORD_FILE"
  chmod 600 "$PASSWORD_FILE"
  echo "New admin password saved to $PASSWORD_FILE"
  DT_PASSWORD="$new_password"
  login_result="$(login "$DT_PASSWORD")" || die "re-login after password change failed"
  login_code="$(tail -n1 <<<"$login_result")"
  login_body="$(sed '$d' <<<"$login_result")"
  [[ "$login_code" == "200" ]] || die "re-login after password change failed (HTTP $login_code)"
  token="$login_body"
else
  die "login failed (HTTP $login_code): $login_body"
fi

echo "Looking up the Administrators team..."
team_uuid="$(curl -fsS "$DT_URL/api/v1/team" \
  -H "Authorization: Bearer $token" \
  -H "Accept: application/json" \
  | jq -er 'map(select(.name == "Administrators")) | first | .uuid')" \
  || die "Administrators team not found"

echo "Creating API key for the Administrators team..."
api_key="$(curl -fsS -X PUT "$DT_URL/api/v1/team/$team_uuid/key" \
  -H "Authorization: Bearer $token" \
  -H "Accept: application/json" \
  | jq -er '.key')" || die "API key creation failed"

printf '%s\n' "$api_key" >"$KEY_FILE"
chmod 600 "$KEY_FILE"
echo "API key saved to $KEY_FILE"

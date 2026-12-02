#!/usr/bin/env bash
set -euo pipefail

DT_URL="${DT_URL:-http://localhost:8080}"
DT_URL="${DT_URL%/}"
DT_API_KEY="${DT_API_KEY:-}"
PROJECT_NAME="${PROJECT_NAME:-grype-e2e}"
PROJECT_VERSION="${PROJECT_VERSION:-$(date +%s)}"
# Grype reports GHSA ids for maven packages (Log4Shell = GHSA-jfh8-c2jp-5v3q),
# so the default expectation is a GHSA id, not the CVE alias.
EXPECTED_VULN="${EXPECTED_VULN:-GHSA-jfh8-c2jp-5v3q}"
WAIT_SECONDS="${WAIT_SECONDS:-300}"
POLL_INTERVAL="${POLL_INTERVAL:-2}"

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
BOM_FILE="$ROOT/e2e/build/smoke-bom.json"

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
[[ "$WAIT_SECONDS" =~ ^[0-9]+$ ]] || die "WAIT_SECONDS must be an integer"
[[ "$POLL_INTERVAL" =~ ^[0-9]+$ ]] || die "POLL_INTERVAL must be an integer"

api_v1() {
  local method="$1"
  local path="$2"
  local data="${3-}"
  local -a args=(
    -fsS
    -X "$method"
    "$DT_URL/api/v1$path"
    -H "X-Api-Key: $DT_API_KEY"
    -H "Accept: application/json"
  )
  if [[ -n "$data" ]]; then
    args+=(-H "Content-Type: application/json" --data "$data")
  fi
  curl "${args[@]}"
}

mkdir -p "$(dirname "$BOM_FILE")"

jq -n \
  --arg timestamp "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg project "$PROJECT_NAME" \
  --arg version "$PROJECT_VERSION" \
  '{
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
    version: 1,
    metadata: {
      timestamp: $timestamp,
      component: {
        type: "application",
        "bom-ref": "grype-e2e-root",
        name: $project,
        version: $version
      }
    },
    components: [
      {
        type: "library",
        "bom-ref": "log4j-core-2.14.1",
        group: "org.apache.logging.log4j",
        name: "log4j-core",
        version: "2.14.1",
        purl: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
      }
    ]
  }' >"$BOM_FILE"

echo "Uploading BOM for $PROJECT_NAME/$PROJECT_VERSION..."
upload_response="$(curl -fsS \
  -X POST "$DT_URL/api/v1/bom" \
  -H "X-Api-Key: $DT_API_KEY" \
  -H 'Accept: application/json' \
  -F "autoCreate=true" \
  -F "projectName=$PROJECT_NAME" \
  -F "projectVersion=$PROJECT_VERSION" \
  -F "bom=@$BOM_FILE;type=application/json")"

token="$(jq -er '.token' <<<"$upload_response")"
project_uuid="$(jq -er '.projectUuid' <<<"$upload_response")"
echo "BOM upload token: $token"
echo "Project UUID: $project_uuid"

deadline=$((SECONDS + WAIT_SECONDS))
while true; do
  status="$(api_v1 GET "/bom/token/$token")"
  # Note: '.processing // true' would be wrong here — jq's // treats false as
  # falsy, so a completed BOM (processing=false) would read as true.
  processing="$(jq -r '.processing == false' <<<"$status")"
  if [[ "$processing" == "true" ]]; then
    break
  fi
  ((SECONDS < deadline)) || die "BOM processing did not finish within ${WAIT_SECONDS}s"
  sleep "$POLL_INTERVAL"
done

echo "BOM processing finished; waiting for Grype finding $EXPECTED_VULN..."
deadline=$((SECONDS + WAIT_SECONDS))
while true; do
  findings="$(api_v1 GET "/finding/project/$project_uuid")"
  match="$(jq --arg vuln "$EXPECTED_VULN" \
    '[ .[]?
       | select(((.attribution.analyzerIdentity // "") | ascii_downcase) == "grype"
                and (.vulnerability.vulnId // "") == $vuln) ] | first' \
    <<<"$findings")"

  if [[ "$match" != "null" ]]; then
    echo "Found grype-attributed finding:"
    jq . <<<"$match"
    echo "Smoke test passed"
    exit 0
  fi

  ((SECONDS < deadline)) || {
    echo "Findings after ${WAIT_SECONDS}s:" >&2
    jq . <<<"$findings" >&2 || true
    die "no grype-attributed finding for $EXPECTED_VULN"
  }
  sleep "$POLL_INTERVAL"
done

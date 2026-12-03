#!/usr/bin/env bash
# Runs the full e2e smoke test against a specific Dependency-Track apiserver
# image tag, on a fresh stack (postgres + apiserver data volumes are removed;
# the grype-db volume is PRESERVED across runs to skip the 2-3 minute DB
# download).
#
# Usage:
#   test-compatibility.sh <DT_IMAGE_TAG> [jar-only|plugin-lib]
#
#   jar-only    mount only plugin/target/vuln-analyzer-grype.jar (default)
#   plugin-lib  mount the whole e2e/build/plugin-lib directory (fallback for
#               images whose lib/ lacks a compatible dependency)
#
# Prints PASS or FAIL for the given DT version and tears the stack down.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
E2E_DIR="$ROOT/e2e"
JAR="$ROOT/plugin/target/vuln-analyzer-grype.jar"
PROJECT="grype-analyzer-e2e"
HEALTH_TIMEOUT="${HEALTH_TIMEOUT:-600}"

die() {
  echo "error: $*" >&2
  exit 1
}

if [[ $# -lt 1 || $# -gt 2 ]]; then
  die "usage: $0 <DT_IMAGE_TAG> [jar-only|plugin-lib]"
fi

DT_TAG="$1"
MODE="${2:-jar-only}"
case "$MODE" in
  jar-only | plugin-lib) ;;
  *) die "mode must be jar-only or plugin-lib" ;;
esac

if [[ -n "${MVN:-}" ]]; then
  mvn_bin="$MVN"
elif command -v mvn >/dev/null 2>&1; then
  mvn_bin=mvn
elif [[ -x /home/kai/.local/apache-maven-3.9.16/bin/mvn ]]; then
  mvn_bin=/home/kai/.local/apache-maven-3.9.16/bin/mvn
else
  echo "Maven not found; set MVN to the Maven executable" >&2
  exit 1
fi

compose_args=(-f "$E2E_DIR/docker-compose.yml")
if [[ "$MODE" == "jar-only" ]]; then
  compose_args+=(-f "$E2E_DIR/docker-compose.jar-only.yml")
fi

if [[ ! -f "$JAR" ]]; then
  echo "Plugin jar not found; building..."
  "$mvn_bin" -q -f "$ROOT/plugin/pom.xml" package
fi
if [[ "$MODE" == "plugin-lib" ]]; then
  MVN="$mvn_bin" "$SCRIPT_DIR/build-plugin-lib.sh"
fi

cd "$E2E_DIR"
export DT_APISERVER_VERSION="$DT_TAG"

fail() {
  echo
  echo "=== RESULT: FAIL (Dependency-Track $DT_TAG, mode: $MODE) ==="
  echo "   reason: $*"
  docker compose "${compose_args[@]}" down --remove-orphans >/dev/null 2>&1 || true
  exit 1
}

echo "=== Testing Dependency-Track $DT_TAG (mode: $MODE) ==="
echo "Tearing down any existing stack (keeping the grype-db volume)..."
docker compose "${compose_args[@]}" down --remove-orphans >/dev/null 2>&1 || true
docker volume rm -f "${PROJECT}_postgres-data" "${PROJECT}_apiserver-data" >/dev/null 2>&1 || true

echo "Starting fresh stack..."
docker compose "${compose_args[@]}" up -d --build || die "docker compose up failed"

echo "Waiting up to ${HEALTH_TIMEOUT}s for the apiserver to become healthy..."
deadline=$((SECONDS + HEALTH_TIMEOUT))
until [[ "$(docker inspect --format '{{.State.Health.Status}}' "${PROJECT}-apiserver-1" 2>/dev/null || echo missing)" == "healthy" ]]; do
  ((SECONDS < deadline)) || fail "apiserver did not become healthy within ${HEALTH_TIMEOUT}s"
  sleep 5
done
echo "Apiserver is healthy."

echo "Bootstrapping admin password and API key..."
DT_URL="http://localhost:${DT_PORT:-8080}" "$SCRIPT_DIR/bootstrap-api-key.sh" \
  || fail "bootstrap-api-key.sh failed"

export DT_URL="http://localhost:${DT_PORT:-8080}"
export DT_API_KEY="$(cat "$E2E_DIR/build/dt-api-key")"

echo "Enabling the grype analyzer..."
"$SCRIPT_DIR/enable-analyzer.sh" || fail "enable-analyzer.sh failed"

echo "Running smoke test..."
"$SCRIPT_DIR/smoke-test.sh" || fail "smoke-test.sh failed"

echo
echo "=== RESULT: PASS (Dependency-Track $DT_TAG, mode: $MODE) ==="
docker compose "${compose_args[@]}" down --remove-orphans >/dev/null 2>&1 || true

#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
OUT="$ROOT/e2e/build/plugin-lib"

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

rm -rf "$OUT"
mkdir -p "$OUT"

"$mvn_bin" -q -f "$ROOT/plugin/pom.xml" package dependency:copy-dependencies \
  -DincludeScope=runtime \
  -DoutputDirectory="$OUT"

cp "$ROOT"/plugin/target/vuln-analyzer-grype-*.jar "$OUT"/

echo "Prepared $OUT"

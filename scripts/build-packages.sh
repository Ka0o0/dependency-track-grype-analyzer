#!/usr/bin/env bash
# Build the grype-server binaries and the rpm/deb packages into dist/.
#
# Version precedence: explicit argument (local testing only) > git describe.
# Git is the single source of truth; the same derived version feeds both the
# Go binaries (ldflags) and the nfpm package version.
#
# Usage: scripts/build-packages.sh [version]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
SERVER_DIR="${REPO_ROOT}/server"
DIST_DIR="${REPO_ROOT}/dist"
SCAN_PKG="github.com/dependencytrack/grype-analyzer/server/internal/scan"

die() {
    echo "error: $*" >&2
    exit 1
}

if [ "$#" -gt 1 ]; then
    die "usage: $0 [version]  (the version is normally derived from git tags)"
fi

if [ "$#" -eq 1 ]; then
    VERSION="$1"
else
    git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree >/dev/null 2>&1 \
        || die "not inside a git repository; run from a checkout or pass a version"
    if ! VERSION="$(git -C "${REPO_ROOT}" describe --tags --dirty 2>/dev/null)"; then
        die "no tags reachable from HEAD; create one (git tag v1.0.0) or pass a version"
    fi
    VERSION="${VERSION#v}"
fi

if ! [[ "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+~.][0-9A-Za-z.~-]*)?$ ]]; then
    die "version '${VERSION}' is not MAJOR.MINOR.PATCH[-suffix] (git tag or override)"
fi

# RPM versions cannot contain '-'; map it to '~' (sorts as pre-release).
# (tr instead of ${var//-/~}: bash tilde-expands '~' in the replacement.)
VERSION_RPM="$(printf '%s' "${VERSION}" | tr '-' '~')"

echo "==> version: ${VERSION} (rpm: ${VERSION_RPM})"
mkdir -p "${DIST_DIR}"

LDFLAGS="-s -w -X ${SCAN_PKG}.appVersion=${VERSION}"

echo "==> building binaries"
(cd "${SERVER_DIR}" && CGO_ENABLED=0 go build -trimpath -ldflags "${LDFLAGS}" \
    -o "${DIST_DIR}/grype-server" ./cmd/grype-server)
(cd "${SERVER_DIR}" && CGO_ENABLED=0 go build -trimpath -ldflags "${LDFLAGS}" \
    -o "${DIST_DIR}/grype-healthcheck" ./cmd/grype-healthcheck)

command -v nfpm >/dev/null 2>&1 \
    || die "nfpm not found; install it from https://nfpm.goreleaser.com/install/"

echo "==> building deb"
(cd "${SERVER_DIR}/packaging" && VERSION="${VERSION}" \
    nfpm package -f nfpm.yaml -p deb -t "${DIST_DIR}/grype-server_${VERSION}_amd64.deb")

echo "==> building rpm"
(cd "${SERVER_DIR}/packaging" && VERSION="${VERSION_RPM}" \
    nfpm package -f nfpm.yaml -p rpm -t "${DIST_DIR}/grype-server_${VERSION_RPM}_amd64.rpm")

echo "==> done:"
ls -lh "${DIST_DIR}"

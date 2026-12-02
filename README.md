# Dependency-Track Grype Analyzer

This repository contains a Go server that embeds [Grype](https://github.com/anchore/grype) as a library and exposes a small HTTP API for vulnerability analysis. The Dependency-Track Java plugin lives in `plugin/` and is built separately; this README and the Makefile cover the server only.

The server keeps one Grype vulnerability DB and matcher set in memory, allows concurrent scans, refreshes the DB in the background, and atomically swaps providers on refresh.

## Build and run

```sh
make build          # go build ./...
make test           # go test ./... (offline unit tests)
make vet
make fmt-check
make run            # go run ./cmd/grype-server
make docker-build
```

The integration test is opt-in because it loads the real Grype DB:

```sh
make integration-test
```

## Server configuration

| Environment variable | Default | Description |
|---|---|---|
| `GRYPE_SERVER_ADDR` | `:8080` | HTTP listen address. |
| `GRYPE_SERVER_TOKEN` | unset | Optional bearer token. When set, every request must send `Authorization: Bearer <token>`. |
| `GRYPE_DB_DIR` | `/var/lib/grype-db` if present, otherwise `./grype-db` | Root directory for the Grype DB. |
| `GRYPE_DB_AUTO_UPDATE` | `true` | Download the DB on startup and refresh it in the background. |
| `GRYPE_DB_UPDATE_INTERVAL` | `24h` | Background refresh interval, with up to 10% jitter. |
| `GRYPE_DB_MAX_BUILT_AGE` | `720h` (30d) | Maximum accepted DB built age. |
| `GRYPE_HEALTHCHECK_URL` | derived from `GRYPE_SERVER_ADDR` | Optional full health URL used only by the container healthcheck binary. |

The container runs as UID/GID 65532, exposes port 8080, mounts `/var/lib/grype-db` as a volume, and uses a small Go binary for `HEALTHCHECK` (no curl required). The healthcheck sends the configured bearer token when `GRYPE_SERVER_TOKEN` is set.

## API

All errors are JSON: `{"error":"message"}`. Request bodies are limited to 10 MiB.

### `POST /v1/scans`

Request:

```json
{
  "packages": [
    {
      "bomRef": "cd72ef49-...",
      "purl": "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.18.0",
      "name": "jackson-databind",
      "version": "2.18.0",
      "type": "maven",
      "cpe": "cpe:2.3:a:...",
      "properties": {"aquasecurity:trivy:SrcName": "..."}
    }
  ],
  "os": {"family": "alpine", "name": "3.20"},
  "options": {"ignoreUnfixed": false}
}
```

`purl` is required for every package. All other package fields are optional; `name`, `version`, and package type are derived from the PURL when omitted. `type` carries the **PURL type** (for example `maven`, `npm`, `deb`, `apk`, `rpm`, `golang`, `pypi`, `gem`, `cargo`, `nuget`, `composer`, `cocoapods`, `swift`, `conan`, `hex`, `pub`) and is mapped directly to the corresponding syft package type. `name` is the PURL name without its namespace. CycloneDX component-type strings such as `library` are still accepted and fall back to the PURL type. If `os` is present, both `family` and `name` are required. `bomRef` is opaque and echoed back on each finding.

Supported optional properties:

- `aquasecurity:trivy:SrcName` / `aquasecurity:trivy:SrcVersion` — mapped to a Grype upstream package.
- `grype:upstream` — `name` or `name@version` upstream package.
- `grype:distro` — per-package distro override, e.g. `debian-12`.

Response:

```json
{
  "findings": [
    {
      "bomRef": "cd72ef49-...",
      "vulnerabilityId": "CVE-2024-1234",
      "purl": "pkg:maven/...",
      "severity": "High",
      "cvss": [{"version": "3.1", "vector": "...", "score": 7.5, "source": "nvd"}],
      "fixedVersion": "2.18.1",
      "fixState": "fixed",
      "description": "...",
      "references": ["https://..."],
      "cwe": ["CWE-502"],
      "dataSource": "https://..."
    }
  ]
}
```

`cvss`, `references`, and `cwe` are always arrays. `fixedVersion`, `fixState`, `description`, and `dataSource` are always present as strings (possibly empty). With `ignoreUnfixed: true`, findings with no fixed versions and fix state `not-fixed`, `wont-fix`, or empty are omitted.

### `GET /v1/health` and `GET /v1/db/status`

Both return the same shape; `/v1/db/status` is intended for detailed monitoring.

```json
{
  "status": "ok",
  "db": {
    "schemaVersion": "6",
    "built": "2026-12-02T10:00:00Z",
    "age": "2h0m0s",
    "valid": true,
    "from": "https://grype.anchore.io/databases",
    "path": "/var/lib/grype-db/6"
  }
}
```

`health` returns HTTP 200 while the process is alive; inspect `db.valid` for DB readiness. The container healthcheck treats `db.valid: false` as unhealthy.

# Dependency-Track Grype Analyzer

Grype vulnerability analysis for Dependency-Track 5.x. This repository contains:

- `server/`: a Go service that embeds [Grype](https://github.com/anchore/grype) v0.122.1 as a library and exposes a small HTTP API.
- `plugin/`: a Dependency-Track `vuln-analyzer` extension that calls the server and returns CycloneDX VDR findings.
- `e2e/`: a Docker Compose stack and scripts for an end-to-end smoke test.

The server keeps one Grype vulnerability DB and matcher set in memory, allows concurrent scans, refreshes the DB in the background, and atomically swaps providers on refresh.

## Architecture

```text
             +--------------------+   POST /v1/scans   +------------------+
             | Dependency-Track   | -----------------> | grype-server     |
             | apiserver          | <----------------- | (Go + Grype DB)  |
             | + grype plugin     |   VDR findings     |                  |
             +---------+----------+                    +--------+---------+
                       |                                       |
                       | BOM upload / findings / extensions API | DB refresh
                       v                                       v
             +--------------------+                    +------------------+
             | PostgreSQL         |                    | Anchore DB       |
             +--------------------+                    +------------------+
```

The plugin converts analyzable components to minimal package records, calls `POST /v1/scans`, and maps the response to a CycloneDX VDR document. Dependency-Track reconciles that VDR into normal findings, attributed to the `grype` analyzer.

## Quickstart (Docker Compose)

The compose stack uses the official `dependencytrack/apiserver:5-snapshot` image from Docker Hub. No `5.2.3` apiserver tag exists; override with `DT_APISERVER_VERSION` if you build your own image. The plugin jar and its runtime dependencies are mounted into the image's `lib-external/` directory, which is already on the entrypoint classpath.

```sh
make e2e-plugin-lib          # build plugin jar + runtime deps into e2e/build/plugin-lib
make e2e-up                  # docker compose up -d --build
```

The first Grype DB download takes roughly 2–3 minutes. On first start, Dependency-Track seeds an `admin` user with password `admin` and forces a password change. Log in at <http://localhost:8080>, create an API key for the Administrators team, then:

```sh
export DT_URL=http://localhost:8080
export DT_API_KEY='your-dt-api-key'

./e2e/scripts/enable-analyzer.sh   # configure + test the extension
./e2e/scripts/smoke-test.sh        # upload log4j-core 2.14.1 BOM and check findings
```

To protect the Grype API with a bearer token:

```sh
GRYPE_SERVER_TOKEN='shared-secret' make e2e-up
GRYPE_API_TOKEN='shared-secret' ./e2e/scripts/enable-analyzer.sh
```

`enable-analyzer.sh` stores the clear-text token as a Dependency-Track managed secret and puts the secret *name* in the extension config. Tear the stack down with `make e2e-down` (removes volumes).

## Server configuration

| Environment variable | Default | Description |
|---|---|---|
| `GRYPE_SERVER_ADDR` | `:8080` | HTTP listen address. |
| `GRYPE_SERVER_TOKEN` | unset | Optional bearer token. When set, every request must send `Authorization: Bearer <token>`. |
| `GRYPE_DB_DIR` | `/var/lib/grype-db` if it exists, otherwise `./grype-db` | Root directory for the Grype DB. |
| `GRYPE_DB_AUTO_UPDATE` | `true` | Download the DB on startup and refresh it in the background. |
| `GRYPE_DB_UPDATE_INTERVAL` | `24h` | Background refresh interval, with up to 10% jitter. Must be positive. |
| `GRYPE_DB_MAX_BUILT_AGE` | `720h` (30d) | Maximum accepted DB built age. Must be positive. |
| `GRYPE_HEALTHCHECK_URL` | derived from `GRYPE_SERVER_ADDR` | Optional base URL used only by the container healthcheck binary; `/v1/health` is appended. |

The container runs as UID/GID 65532, exposes port 8080, mounts `/var/lib/grype-db` as a volume, and uses a small Go binary for `HEALTHCHECK` (no curl required). The healthcheck sends the configured bearer token when `GRYPE_SERVER_TOKEN` is set.

## API contract

All errors are JSON: `{"error":"message"}`. Request bodies are limited to 10 MiB. When `GRYPE_SERVER_TOKEN` is set, every endpoint requires `Authorization: Bearer <token>`.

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

## Installing the plugin in an existing Dependency-Track instance

### Installing into a Docker Compose-based Dependency-Track deployment

Prerequisites: Java 25, Maven 3.9+, and the DT 5.2.3-SNAPSHOT API artifacts in the local Maven repository.

```sh
mvn -f /path/to/dependency-track/pom.xml install \
  -pl vuln-analysis/api,plugin/api,plugin/testing -am -DskipTests

mvn -f plugin/pom.xml package dependency:copy-dependencies \
  -DincludeScope=runtime -DoutputDirectory=e2e/build/plugin-lib
cp plugin/target/vuln-analyzer-grype-*.jar e2e/build/plugin-lib/
```

The plugin jar alone is not enough: Jackson, packageurl-java, protobuf, jspecify, and slf4j-api are runtime dependencies. That is why the whole `plugin-lib/` directory is mounted, not just the jar.

Then mount that directory into the official `dependencytrack/apiserver` (v5) image's `lib-external/` directory. The image keeps the application at `/opt/owasp/dependency-track` and its entrypoint already launches with `-cp 'dependency-track-apiserver.jar:lib/*:lib-external/*'`, so no entrypoint override is needed:

```yaml
services:
  apiserver:
    image: "dependencytrack/apiserver:5-snapshot"
    # ... your existing postgres/env configuration ...
    volumes:
      - ./plugin-lib:/opt/owasp/dependency-track/lib-external:ro
```

Restart the apiserver (`docker compose up -d --force-recreate apiserver`), then confirm the extension is visible:

```sh
curl -fsS -H "X-Api-Key: $DT_API_KEY" \
  "$DT_URL/api/v2/extension-points/vuln-analyzer/extensions" | jq '.items[] | select(.name == "grype")'
```

**Classpath note:** the official image launches with an explicit `-cp 'dependency-track-apiserver.jar:lib/*:lib-external/*'`, so a jar placed in `lib-external/` is picked up automatically. If you launch via `java -jar dependency-track-apiserver.jar`, the jar manifest enumerates `lib/*.jar` individually as generated at build time; a newly copied jar will not be on the classpath unless you add it to the manifest or launch with an explicit `-cp`. Prefer the explicit `-cp` form or `lib-external/`.

### Enabling via the extensions REST API

The config schema marks `apiToken` as `x-secret-ref`, so its value must be the **name of a DT managed secret**, not the token itself.

```sh
# Only needed when the Grype server has GRYPE_SERVER_TOKEN set.
curl -fsS -X POST "$DT_URL/api/v2/secrets" \
  -H "X-Api-Key: $DT_API_KEY" -H 'Content-Type: application/json' \
  -d '{"name":"GRYPE_API_TOKEN","description":"Grype scan server bearer token","value":"shared-secret"}'

curl -fsS -X PUT "$DT_URL/api/v2/extension-points/vuln-analyzer/extensions/grype/config" \
  -H "X-Api-Key: $DT_API_KEY" -H 'Content-Type: application/json' \
  -d '{"config":{"enabled":true,"apiUrl":"http://grype-server:8080","apiToken":"GRYPE_API_TOKEN","ignoreUnfixed":false}}'

curl -fsS -X POST "$DT_URL/api/v2/extension-points/vuln-analyzer/extensions/grype/test" \
  -H "X-Api-Key: $DT_API_KEY" -H 'Content-Type: application/json' \
  -d '{"config":{"enabled":true,"apiUrl":"http://grype-server:8080","apiToken":"GRYPE_API_TOKEN","ignoreUnfixed":false}}' | jq .
```

Omit `apiToken` entirely when the server has no bearer token. `enable-analyzer.sh` performs these steps for you.

## Security notes

- Set `GRYPE_SERVER_TOKEN` on the server and configure the plugin with a DT managed secret reference. The server compares bearer tokens in constant time.
- Use TLS (or a private Docker network) between Dependency-Track and the Grype server; the example URL is internal to the compose network.
- The plugin sends only package metadata: PURL, name, version, PURL type, CPE, component properties, and OS family/version when present. It does not send project metadata, source code, or credentials. Components marked with `dependencytrack:internal:is-internal-component` are stripped before the request.
- The DT API key used by the scripts needs system configuration and secret-management permissions. Store it as an environment variable, never in the repository.

## DB freshness and monitoring

Poll `GET /v1/health` or `GET /v1/db/status`:

- `db.valid` must be `true` for scans to be served.
- `db.built` and `db.age` show freshness; `db.schemaVersion`, `db.from`, and `db.path` identify the loaded DB.
- `db.error` is populated when the DB is unusable.

The container healthcheck fails when `db.valid` is false. `GRYPE_DB_AUTO_UPDATE=true` downloads on startup and refreshes every `GRYPE_DB_UPDATE_INTERVAL`; `GRYPE_DB_MAX_BUILT_AGE` rejects stale DBs. With auto-update disabled, preload a valid DB into `GRYPE_DB_DIR`.

## Grype version pinning policy

`server/go.mod` pins Grype to `v0.122.1` (DB schema v6). Upgrades are deliberate: update the pin, run `make test`, then run the opt-in `make integration-test` against the live Anchore DB before merging. CI unit tests are offline and do not require access to the Grype DB.

## Development

```sh
make fmt-check          # gofmt check
make build              # go build ./...
make vet                # go vet ./...
make test               # offline Go unit tests
make integration-test   # opt-in: real Grype DB download
make docker-build       # build the scratch-based server image

mvn -f plugin/pom.xml verify                 # 32 offline plugin tests
mvn -f plugin/pom.xml test                   # plugin tests only

docker compose -f e2e/docker-compose.yml config   # validate compose file
./e2e/scripts/enable-analyzer.sh                  # configure extension
./e2e/scripts/smoke-test.sh                       # end-to-end finding check
```

CI (`.github/workflows/ci.yml`) runs the Go checks and the Java 25 plugin build. The plugin job clones Dependency-Track `5.2.x` to install the snapshot API artifacts before `mvn verify`.

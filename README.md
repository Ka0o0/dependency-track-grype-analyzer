# Dependency-Track Grype Analyzer

Grype vulnerability analysis for Dependency-Track 5.x. This repository contains:

- `server/`: a Go service that embeds [Grype](https://github.com/anchore/grype) v0.122.1 as a library and exposes a small HTTP API.
- `plugin/`: a Dependency-Track `vuln-analyzer` extension that calls the server and returns CycloneDX VDR findings.
- `e2e/`: a Docker Compose stack and scripts for an end-to-end smoke test.

The server keeps one Grype vulnerability DB and matcher set in memory, allows concurrent scans, refreshes the DB in the background, and atomically swaps providers on refresh. Its matcher configuration mirrors the Grype CLI defaults: stock CPE matching is enabled, missing CPEs are not generated, and RPM packages without an explicit epoch use the `auto` missing-epoch strategy. The `os` field is also applied as package distro context for packages that do not carry their own distro, matching the CLI's SBOM provider behavior.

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

## Installation

Installing this analyzer consists of two independent parts:

1. **Grype server** — the scan service. Install it either as a native RPM/DEB service or as a Docker container.
2. **Dependency-Track plugin** — the `vuln-analyzer-grype` extension. Install it into the DT apiserver either by baking the JAR into a Compose-built image or by mounting it into `lib-external/`.

The server does not need to run on the same host as Dependency-Track; it only needs to be reachable at the URL configured in the plugin.

### 1. Install the Grype server

GitHub releases contain RPM and DEB packages for amd64 and the plugin JAR; the server image is published on GHCR. Choose one deployment method for the server.

#### Native packages (RPM / DEB)

**RPM (RHEL / Fedora / Rocky)**

Download `grype-server_<version>_amd64.rpm` from a release, then:

```sh
sudo dnf install ./grype-server_1.2.3_amd64.rpm   # or: yum localinstall
sudo systemctl enable --now grype-server
```

Configure via `/etc/sysconfig/grype-server`, then `sudo systemctl restart grype-server`.

**DEB (Debian / Ubuntu)**

Download `grype-server_<version>_amd64.deb` from a release, then:

```sh
sudo apt install ./grype-server_1.2.3_amd64.deb   # or: dpkg -i
sudo systemctl enable --now grype-server
```

Configure via `/etc/default/grype-server`, then `sudo systemctl restart grype-server`.

**systemd unit and service user**

Both packages install `/usr/lib/systemd/system/grype-server.service`: a simple service running as the dedicated `grype-server` system user (created by the post-install script, no login shell), with `Restart=on-failure` and hardening (`NoNewPrivileges`, `ProtectSystem=strict` with `ReadWritePaths=/var/lib/grype-db`, `PrivateTmp`). The vulnerability DB lives in `/var/lib/grype-db`, owned by that user. The environment file is shipped as a conffile (`%config(noreplace)` on RPM), so package upgrades keep local edits.

#### Docker image

Images are published to `ghcr.io/ka0o0/dependency-track-grype-analyzer`:

- `latest` — most recent tagged release
- `1.2.3` — a specific release (tag `v1.2.3`)
- `dev` — built from `main` on every push

The image is scratch-based: it contains only the static server binary, the healthcheck binary, and CA certificates, runs as non-root UID 65532, and mounts `/var/lib/grype-db` as a volume.

```sh
docker run -d --name grype-server \
  -p 8080:8080 \
  -v grype-db:/var/lib/grype-db \
  -e GRYPE_SERVER_TOKEN='shared-secret' \
  ghcr.io/ka0o0/dependency-track-grype-analyzer:latest
```

### 2. Install the plugin in Dependency-Track

The plugin is a single JAR named `vuln-analyzer-grype.jar`. Download it from the [latest release](https://github.com/Ka0o0/dependency-track-grype-analyzer/releases/latest):

```sh
mkdir -p plugin/target
curl -fL -o plugin/target/vuln-analyzer-grype.jar \
  https://github.com/Ka0o0/dependency-track-grype-analyzer/releases/latest/download/vuln-analyzer-grype.jar
```

To pin a specific release, replace `latest` with `download/v<version>` in the URL, for example `.../releases/download/v1.0.0/vuln-analyzer-grype.jar`.

Building from source is optional:

```sh
# Required once if the DT 5.2.3-SNAPSHOT API artifacts are not in ~/.m2:
mvn -f /path/to/dependency-track/pom.xml install \
  -pl vuln-analysis/api,plugin/api,plugin/testing -am -DskipTests

mvn -f plugin/pom.xml package
# produces plugin/target/vuln-analyzer-grype.jar
```

Both options below put the JAR in `/opt/owasp/dependency-track/lib-external/`, which the official apiserver image already includes on its classpath.

#### Option A: Bake the JAR into the apiserver image (Docker Compose build)

Use this when your DT deployment builds the apiserver image from Compose. An inline Dockerfile can extend the official image and copy the JAR in:

```yaml
services:
  apiserver:
    build:
      context: .
      dockerfile_inline: |
        FROM dependencytrack/apiserver:5.2.2
        COPY plugin/target/vuln-analyzer-grype.jar \
          /opt/owasp/dependency-track/lib-external/vuln-analyzer-grype.jar
    # ... your existing postgres/env configuration ...
```

Rebuild and restart the apiserver:

```sh
docker compose up -d --build apiserver
```

If your Compose version does not support `dockerfile_inline`, put the same two Dockerfile lines in `Dockerfile.apiserver` and use `dockerfile: Dockerfile.apiserver` instead. Adjust `context` and the `COPY` source path if your checkout is not the Compose project root.

#### Option B: Mount the JAR into `lib-external/` (Docker Compose volume)

Use this when you run the stock apiserver image and do not want to rebuild it:

```yaml
services:
  apiserver:
    image: dependencytrack/apiserver:5.2.2
    # ... your existing postgres/env configuration ...
    volumes:
      - ./plugin/target/vuln-analyzer-grype.jar:/opt/owasp/dependency-track/lib-external/vuln-analyzer-grype.jar:ro
```

Recreate the apiserver so the new classpath entry is picked up:

```sh
docker compose up -d --force-recreate apiserver
```

This repository's `e2e/docker-compose.jar-only.yml` applies exactly this override:

```sh
# After downloading plugin/target/vuln-analyzer-grype.jar as shown above:
docker compose -f e2e/docker-compose.yml -f e2e/docker-compose.jar-only.yml up -d --build
```

#### Fallback: mount the whole `plugin-lib/` directory

If a DT image's `lib/` does not provide compatible versions of the plugin's runtime dependencies (Jackson, packageurl-java, protobuf, jspecify, slf4j-api), bundle them next to the JAR and mount the whole directory:

```sh
# Maven and the DT snapshot artifacts are still needed to resolve dependencies.
mvn -f plugin/pom.xml dependency:copy-dependencies \
  -DincludeScope=runtime -DoutputDirectory=e2e/build/plugin-lib
cp plugin/target/vuln-analyzer-grype.jar e2e/build/plugin-lib/
```

```yaml
    volumes:
      - ./plugin-lib:/opt/owasp/dependency-track/lib-external:ro
```

`lib-external/` is loaded **after** `lib/` on the entrypoint classpath, so bundled jars cannot shadow the image's own versions; they only fill gaps.

**Classpath note:** the official image launches with an explicit `-cp 'dependency-track-apiserver.jar:lib/*:lib-external/*'`, so a JAR in `lib-external/` is picked up automatically. If you launch with `java -jar dependency-track-apiserver.jar`, the manifest enumerates `lib/*.jar` individually; a newly copied JAR will not be on the classpath unless you add it to the manifest or use an explicit `-cp`. Prefer `lib-external/`.

#### Enable the extension

After the apiserver restarts, confirm the extension is visible and configure it:

```sh
export DT_URL=http://localhost:8080
export DT_API_KEY='your-dt-api-key'

curl -fsS -H "X-Api-Key: $DT_API_KEY" \
  "$DT_URL/api/v2/extension-points/vuln-analyzer/extensions" | jq '.items[] | select(.name == "grype")'

export GRYPE_API_URL=http://grype-server:8080
./e2e/scripts/enable-analyzer.sh
```

`enable-analyzer.sh` enables the extension, stores the server URL, and can create a DT managed secret for `GRYPE_API_TOKEN`. See [Quickstart](#quickstart-docker-compose) for a complete local example.

## Quickstart (Docker Compose)

This runs the prepared stack using the volume-mount plugin option from [Installation](#2-install-the-plugin-in-dependency-track). Download the plugin JAR and start the services:

```sh
mkdir -p plugin/target
curl -fL -o plugin/target/vuln-analyzer-grype.jar \
  https://github.com/Ka0o0/dependency-track-grype-analyzer/releases/latest/download/vuln-analyzer-grype.jar
docker compose -f e2e/docker-compose.yml -f e2e/docker-compose.jar-only.yml up -d --build
```

The first Grype DB download takes roughly 2–3 minutes. Once the apiserver is healthy, bootstrap an API key — the script logs in with the seeded `admin`/`admin` credentials, force-changes the password (DT requires this), and creates an API key for the Administrators team:

```sh
DT_URL=http://localhost:8080 ./e2e/scripts/bootstrap-api-key.sh
# writes e2e/build/dt-api-key and e2e/build/dt-admin-password (both gitignored)

export DT_URL=http://localhost:8080
export DT_API_KEY="$(cat e2e/build/dt-api-key)"

./e2e/scripts/enable-analyzer.sh   # configure + test the extension
./e2e/scripts/smoke-test.sh        # upload log4j-core 2.14.1 BOM and check findings
```

To protect the Grype API with a bearer token:

```sh
GRYPE_SERVER_TOKEN='shared-secret' docker compose -f e2e/docker-compose.yml -f e2e/docker-compose.jar-only.yml up -d --build
GRYPE_API_TOKEN='shared-secret' ./e2e/scripts/enable-analyzer.sh
```

`enable-analyzer.sh` stores the clear-text token as a Dependency-Track managed secret and puts the secret *name* in the extension config. Tear the stack down with `docker compose -f e2e/docker-compose.yml -f e2e/docker-compose.jar-only.yml down -v` (removes volumes).

## Server configuration

| Environment variable       | Default                                                  | Description                                                                                |
|----------------------------|----------------------------------------------------------|--------------------------------------------------------------------------------------------|
| `GRYPE_SERVER_ADDR`        | `:8080`                                                  | HTTP listen address.                                                                       |
| `GRYPE_SERVER_TOKEN`       | unset                                                    | Optional bearer token. When set, every request must send `Authorization: Bearer <token>`.  |
| `GRYPE_DB_DIR`             | `/var/lib/grype-db` if it exists, otherwise `./grype-db` | Root directory for the Grype DB.                                                           |
| `GRYPE_DB_AUTO_UPDATE`     | `true`                                                   | Download the DB on startup and refresh it in the background.                               |
| `GRYPE_DB_UPDATE_INTERVAL` | `24h`                                                    | Background refresh interval, with up to 10% jitter. Must be positive.                      |
| `GRYPE_DB_MAX_BUILT_AGE`   | `720h` (30d)                                             | Maximum accepted DB built age. Must be positive.                                           |
| `GRYPE_HEALTHCHECK_URL`    | derived from `GRYPE_SERVER_ADDR`                         | Optional base URL used only by the container healthcheck binary; `/v1/health` is appended. |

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
      "purl": "pkg:rpm/fedora/kernel-core@7.3.3-300.fc45?arch=x86_64",
      "name": "kernel-core",
      "version": "7.3.3-300.fc45",
      "type": "rpm",
      "cpe": "cpe:2.3:a:...",
      "epoch": 1,
      "upstreams": [{"name": "kernel", "version": "7.3.3-300.fc45"}],
      "distro": {"family": "fedora", "name": "45"}
    }
  ],
  "os": {"family": "fedora", "name": "45"},
  "options": {"ignoreUnfixed": false}
}
```

`purl` is required for every package. `name`, `version`, and package type fall back to the PURL when omitted. `type` carries the **PURL type** (for example `maven`, `npm`, `deb`, `apk`, `rpm`, `golang`, `pypi`, `gem`, `cargo`, `nuget`, `composer`, `cocoapods`, `swift`, `conan`, `hex`, `pub`) and is mapped directly to the corresponding syft package type. `bomRef` is opaque and echoed back on each finding.

The server is a thin wrapper around Grype: it maps the explicit fields above into Syft/Grype packages and does not interpret Dependency-Track-specific PURL qualifiers or component properties. The plugin is responsible for deriving them:

- `os` comes from an explicit OS component, or from a PURL `distro` qualifier such as `distro=fedora-45`.
- `epoch` comes from the RPM PURL `epoch` qualifier.
- `upstreams` come from `upstream`/`sourcerpm` PURL qualifiers and the `aquasecurity:trivy:SrcName`, `aquasecurity:trivy:SrcVersion`, and `grype:upstream` component properties. A source RPM such as `kernel-7.3.3-300.fc45.src.rpm` becomes `{"name":"kernel","version":"7.3.3-300.fc45"}`.
- `distro` comes from the PURL `distro` qualifier or the `grype:distro` component property.
- Go module names include the namespace, for example `github.com/hashicorp/consul`.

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

## Compatibility

Verified with `e2e/scripts/test-compatibility.sh <tag> jar-only`: a fresh stack per run (postgres + apiserver data wiped, Grype DB volume preserved), the single plugin jar mounted into `lib-external/`, the extension enabled via the REST API, and a log4j-core 2.14.1 BOM scanned with the `GHSA-jfh8-c2jp-5v3q` finding attributed to the `grype` analyzer.

| DependencyTrack | Tested     | Working | Method   |
|-----------------|------------|---------|----------|
| 5.2.2 (release) | 2026-12-03 | Yes     | jar-only |
| 5-snapshot      | 2026-12-03 | Yes     | jar-only |
| 5.2-snapshot    | 2026-12-03 | Yes     | jar-only |

Reproduce a row:

```sh
./e2e/scripts/test-compatibility.sh 5.2.2 jar-only
# prints "=== RESULT: PASS (Dependency-Track 5.2.2, mode: jar-only) ==="
```

For untested or future versions, jar-only may fail if the image's own `lib/` lacks a compatible Jackson, protobuf, packageurl-java, jspecify, or slf4j-api. In that case re-test with the plugin-lib fallback (`./e2e/scripts/test-compatibility.sh <tag> plugin-lib`) and record the required method here.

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
make packages           # binaries + rpm/deb into dist/ (version from git tags)

mvn -f plugin/pom.xml verify                 # 32 offline plugin tests
mvn -f plugin/pom.xml test                   # plugin tests only

docker compose -f e2e/docker-compose.yml config   # validate compose file
./e2e/scripts/enable-analyzer.sh                  # configure extension
./e2e/scripts/smoke-test.sh                       # end-to-end finding check
./e2e/scripts/test-compatibility.sh 5.2.2 jar-only  # compatibility matrix run
```

CI (`.github/workflows/ci.yml`) runs the Go checks and the Java 25 plugin build. The plugin job clones Dependency-Track `5.2.x` to install the snapshot API artifacts before `mvn verify`.

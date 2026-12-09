# Dependency-Track Grype Analyzer

Grype vulnerability analysis for Dependency-Track 5.x. This project consists of:

- **Grype server**: a Go service that embeds [Grype](https://github.com/anchore/grype) v0.122.1 as a library and exposes a small HTTP API.
- **Dependency-Track plugin**: a Dependency-Track `vuln-analyzer` extension that calls the server and returns CycloneDX VDR findings.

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

```sh
docker run -d --name grype-server \
  -p 8080:8080 \
  -v grype-db:/var/lib/grype-db \
  -e GRYPE_SERVER_TOKEN='shared-secret' \
  ghcr.io/ka0o0/dependency-track-grype-analyzer:latest
```

#### Server configuration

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


### 2. Install the plugin in Dependency-Track Docker Images

**Classpath note:** the official image launches with an explicit `-cp 'dependency-track-apiserver.jar:lib/*:lib-external/*'`, so a JAR in `lib-external/` is picked up automatically. If you launch with `java -jar dependency-track-apiserver.jar`, the manifest enumerates `lib/*.jar` individually; a newly copied JAR will not be on the classpath unless you add it to the manifest or use an explicit `-cp`. Prefer `lib-external/`.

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

#### Enable and configure the extension

After the apiserver restarts, the analyzer should be visible in the Administration section of the settings:

![](./doc/images/settings-screenshot.png)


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


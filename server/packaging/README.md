# grype-server

Grype vulnerability analysis server for Dependency-Track 5.x. Embeds the
[Grype](https://github.com/anchore/grype) engine and vulnerability database,
exposes a small HTTP scan API, and keeps the database fresh in the background.

Full documentation: https://github.com/Ka0o0/dependency-track-grype-analyzer

## Configuration (environment variables)

| Variable                   | Default              | Description                                                                        |
|----------------------------|----------------------|------------------------------------------------------------------------------------|
| `GRYPE_SERVER_ADDR`        | `:8080`              | HTTP listen address.                                                               |
| `GRYPE_SERVER_TOKEN`       | unset                | Optional bearer token; when set, every request must send `Authorization: Bearer`.  |
| `GRYPE_DB_DIR`             | `/var/lib/grype-db`  | Root directory for the Grype DB.                                                   |
| `GRYPE_DB_AUTO_UPDATE`     | `true`               | Download the DB on startup and refresh it in the background.                        |
| `GRYPE_DB_UPDATE_INTERVAL` | `24h`                | Background refresh interval, with up to 10% jitter.                                 |
| `GRYPE_DB_MAX_BUILT_AGE`   | `720h` (30d)         | Maximum accepted DB built age.                                                      |
| `GRYPE_HEALTHCHECK_URL`    | derived from address | Base URL used only by the container healthcheck binary.                             |

## systemd

The package installs `/usr/lib/systemd/system/grype-server.service`, which runs
as the dedicated `grype-server` system user created at install time. Configure
the service via its environment file (`/etc/default/grype-server` on Debian,
`/etc/sysconfig/grype-server` on RPM-based distros), then restart it:

```sh
sudo systemctl enable --now grype-server
```

## API

`POST /v1/scans` scans packages and returns CycloneDX VDR-style findings;
`GET /v1/health` and `GET /v1/db/status` report DB readiness and freshness.
All errors are JSON: `{"error":"message"}`. See the project homepage for the
full API contract.

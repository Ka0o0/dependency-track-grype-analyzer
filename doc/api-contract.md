

# API contract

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

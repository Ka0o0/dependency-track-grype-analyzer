#!/bin/sh
set -e

# Dedicated system account for the service; no login shell, home at the DB dir.
if ! id grype-server >/dev/null 2>&1; then
    useradd --system --home-dir /var/lib/grype-db --no-create-home \
        --shell /sbin/nologin grype-server
fi
chown grype-server:grype-server /var/lib/grype-db

systemctl daemon-reload >/dev/null 2>&1 || true
systemctl enable grype-server.service >/dev/null 2>&1 || true

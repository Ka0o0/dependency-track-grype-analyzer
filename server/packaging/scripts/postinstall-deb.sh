#!/bin/sh
set -e

# Dedicated system account for the service; no login shell, home at the DB dir.
if ! id grype-server >/dev/null 2>&1; then
    if command -v adduser >/dev/null 2>&1; then
        adduser --system --group --home /var/lib/grype-db --no-create-home \
            --shell /usr/sbin/nologin grype-server
    else
        groupadd --system grype-server
        useradd --system --gid grype-server --home-dir /var/lib/grype-db \
            --no-create-home --shell /usr/sbin/nologin grype-server
    fi
fi
chown grype-server:grype-server /var/lib/grype-db

# Register the unit. deb-systemd-helper (init-system-helpers, essential on
# Debian) records the enablement so it survives upgrades and is applied on
# systems where systemd is actually running.
deb-systemd-helper enable grype-server.service >/dev/null 2>&1 || true
deb-systemd-helper update-state grype-server.service >/dev/null 2>&1 || true

if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi

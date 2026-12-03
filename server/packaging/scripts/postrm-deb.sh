#!/bin/sh
set -e

# On purge, forget the enablement state recorded at install time.
if [ "$1" = purge ]; then
    deb-systemd-helper purge grype-server.service >/dev/null 2>&1 || true
    deb-systemd-helper unmask grype-server.service >/dev/null 2>&1 || true
fi

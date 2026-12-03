#!/bin/sh
# $1 is the number of versions of this package installed after the
# transaction completes; 0 means erase, anything else is an upgrade.
if [ "$1" = 0 ]; then
    systemctl disable --now grype-server.service >/dev/null 2>&1 || true
    systemctl daemon-reload >/dev/null 2>&1 || true
fi

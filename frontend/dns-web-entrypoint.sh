#!/bin/sh
set -eu
if [ "${DNS_SECURITY_TLS_ENABLED:-0}" = "1" ]; then
    exec python3 /opt/dns-tls/tls_bridge.py "$@"
fi
exec /docker-entrypoint.sh "$@"

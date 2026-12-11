#!/bin/sh
set -eu
if [ "${DNS_SECURITY_TLS_ENABLED:-0}" = "1" ]; then
    python3 /opt/dns-tls/tls_bridge.py --initialize
fi

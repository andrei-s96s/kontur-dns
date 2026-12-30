#!/usr/bin/env bash
# Export a consistent SELECT of the event table. Only ciphertext touches local storage.
set -euo pipefail
umask 077
base=/opt/kontur-dns/private
: "${CLICKHOUSE_CONTAINER:?}" "${GPG_RECIPIENT:?}" "${REMOTE:?}"
[[ $GPG_RECIPIENT =~ ^[a-fA-F0-9]{40,64}$ && $REMOTE =~ ^[a-zA-Z0-9_-]+: ]] || exit 2
exec 9>"$base/backup-events.lock"
flock -n 9
work=$(mktemp -d "$base/events.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
name="dns-events-$(date -u +%Y%m%dT%H%M%SZ).native.gz.gpg"
docker exec "$CLICKHOUSE_CONTAINER" clickhouse-client --query 'SELECT * FROM dns_security.dns_events FORMAT Native' |
    gzip -1 | gpg --batch --no-tty --trust-model always --recipient "$GPG_RECIPIENT" \
    --compress-algo none --output "$work/$name" --encrypt
dest="${REMOTE%/}/$name"
rclone --config "$base/rclone.conf" copyto --immutable "$work/$name" "$dest"
rclone --config "$base/rclone.conf" cat "$dest" | cmp - "$work/$name"
echo "Verified $name"

#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

if [[ $# != 1 ]]; then
    echo "Usage: sudo $0 <vX.Y.Z[-prerelease] | --check | --status | --rollback>" >&2
    exit 2
fi
target=$1
root=/opt/kontur-dns
private=/etc/kontur-dns
state=$root/updates
project=kontur-dns
here=$(cd -- "$(dirname -- "$0")" && pwd)
if [[ -f "$here/install-state.json" ]]; then
    private=$here
    state=$private/updates
    root=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["bundle"])' "$private/install-state.json")
    project=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["project"])' "$private/install-state.json")
    [[ "$root" == /* && -f "$root/deploy/compose.yml" && -n "$project" ]] || exit 2
fi
repo=https://github.com/andrei-s96s/kontur-dns
services=(api web dns-recursor dns-ingress)

install -d -m 700 "$state" "$state/releases"
exec 9>"$state/lock"
flock -n 9 || { echo "Another update is running." >&2; exit 1; }

read_pointer() {
    if [[ -f "$state/$1" ]]; then cat "$state/$1"; fi
}
write_pointer() {
    printf '%s\n' "$2" > "$state/$1.new"
    mv -f "$state/$1.new" "$state/$1"
}
standard_https() {
    [[ -f "$private/standard-https" && -f "$1/deploy/compose.https.yml" ]]
}
compose() {
    local bundle=$1
    shift
    local files=(-f "$bundle/deploy/compose.yml" -f "$bundle/deploy/compose.lan.yml")
    if [[ "$bundle" == "$root" && -f "$root/deploy/compose.prod.yml" && ! -f "$private/install-state.json" ]]; then
        files+=(-f "$root/deploy/compose.prod.yml")
    elif [[ -f "$private/compose.site.yml" ]]; then
        files+=(-f "$private/compose.site.yml")
    fi
    if standard_https "$bundle"; then
        files+=(-f "$bundle/deploy/compose.https.yml")
    fi
    docker compose -p "$project" --env-file "$private/host.env" "${files[@]}" "$@"
}
check_pair() {
    local bundle=$1 candidate=$2 since=$3 protocol=none
    if [[ -f "$candidate/release-manifest.json" ]]; then
        protocol=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("cluster_protocol"))' "$candidate/release-manifest.json") || return 1
    fi
    compose "$bundle" exec -T api python - "$protocol" "$since" <<'PYTHON'
import json, sys
from dns_security_api import storage

path = storage.STATE / "cluster.json"
if not path.exists() or json.loads(path.read_bytes())["role"] == "standalone":
    sys.exit(0)
if sys.argv[1] != "1":
    sys.exit("Release does not declare compatible DNS cluster protocol 1")
from dns_security_api import cluster

state = cluster.load()
report = cluster.query_master("monitor") if state["role"] == "replica" else cluster.monitor_data(state)
nodes = report["nodes"]
master = next(n for n in nodes if n["role"] == "master")
if not any(n["id"] == state["id"] for n in nodes) or not master.get("applied"):
    sys.exit("Missing node or master revision")
for node in nodes:
    seen = node.get("seen", 0)
    if (node.get("protocol") != 1 or not 0 <= report["now"] - seen < 45
            or seen < int(sys.argv[2]) or node.get("expires", 0) <= report["now"]
            or node.get("source") != master["applied"] or not node.get("local")
            or node["local"] != node.get("applied")):
        sys.exit("Cluster is offline, incompatible or still synchronizing")
PYTHON
}
verify() {
    local bundle=$1 panel address pin
    address=$(sed -n 's/^DNS_SECURITY_LAN_IP=//p' "$private/host.env")
    panel=$(sed -n 's/^DNS_SECURITY_WEB_PORT=//p' "$private/host.env")
    if standard_https "$bundle"; then panel=443; fi
    for attempt in {1..12}; do
        if pin=$(compose "$bundle" exec -T web cat /run/dns-tls/current/certificate.pem 2>/dev/null |
            openssl x509 -pubkey -noout 2>/dev/null | openssl pkey -pubin -outform der 2>/dev/null |
            openssl dgst -sha256 -binary | openssl base64 -A) && [[ -n "$pin" ]] &&
            curl -fsS --max-time 3 http://127.0.0.1:8088/readyz >/dev/null &&
            curl -kfsSL --pinnedpubkey "sha256//$pin" --max-time 5 "https://$address:$panel/" >/dev/null &&
            { [[ "$panel" != 443 ]] || [[ "$(curl -fsS -o /dev/null -w '%{http_code} %{redirect_url}' --max-time 3 "http://$address/")" == "308 https://$address/" ]]; } &&
            python3 "$bundle/deploy/preflight.py" --resolver "$address" > "$state/preflight.json" &&
            check_pair "$bundle" "$bundle" "${2:-0}" &&
            { [[ ! -x "$private/check-update" ]] || "$private/check-update" "$address"; }; then
            return 0
        fi
        sleep 2
    done
    return 1
}
deploy() {
    local bundle=$1 from=$2
    if standard_https "$bundle" && ! standard_https "$from"; then
        compose "$from" stop -t 3 dns-ingress || return 1
    elif ! standard_https "$bundle" && standard_https "$from"; then
        compose "$from" stop -t 3 web || return 1
    fi
    compose "$bundle" up -d --no-build --pull never --no-deps --wait --wait-timeout 120 "${services[@]}" &&
        verify "$bundle" "$(date +%s)"
}

current=$(read_pointer current)
current=${current:-$root}
if [[ "$target" == --check ]]; then
    verify "$current"
    exit
fi
if [[ "$target" == --status ]]; then
    echo "Current: $current"
    echo "Previous: $(read_pointer previous)"
    compose "$current" ps
    exit
fi

if [[ "$target" == --rollback ]]; then
    next=$(read_pointer previous)
    [[ -n "$next" ]] || { echo "No previous deployment." >&2; exit 1; }
else
    [[ "$target" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9]+([.-][a-z0-9]+)*)?$ ]] || exit 2
    case "$target" in
        v0.1.0-alpha.[1-8]) echo "Production requires alpha.9 or newer." >&2; exit 2 ;;
    esac
    [[ "$(uname -m)" == x86_64 ]] || { echo "This release requires amd64." >&2; exit 1; }
    name=kontur-dns-$target-linux-amd64
    images=kontur-dns-$target-images-linux-amd64.tar.gz
    next=$state/releases/$name
    if [[ "$next" == "$current" ]]; then
        verify "$current"
        exit
    fi
    if [[ ! -d "$next" ]]; then
        stage=$(mktemp -d "$state/download.XXXXXXXX")
        trap 'rm -rf -- "$stage"' EXIT
        for asset in SHA256SUMS "$name.tar.gz" "$images"; do
            curl --fail --silent --show-error --location --retry 3 --connect-timeout 10 \
                --output "$stage/$asset" "$repo/releases/download/$target/$asset"
        done
        (
            cd "$stage"
            for asset in "$name.tar.gz" "$images"; do
                awk -v asset="$asset" '$2 == asset && length($1) == 64 { print $1 "  " asset; found++ } END { exit found != 1 }' SHA256SUMS |
                    sha256sum --check --strict -
            done
            tar -xzf "$name.tar.gz"
            docker load -i "$images"
        )
        mv "$stage/$name" "$next"
        rm -rf -- "$stage"
        trap - EXIT
    fi
fi

compose "$next" config --quiet
check_pair "$current" "$next" 0
if [[ "$target" != --rollback ]] && ! verify "$current"; then
    echo "Current installation failed preflight. No changes applied." >&2
    exit 1
fi
if deploy "$next" "$current"; then
    write_pointer previous "$current"
    write_pointer current "$next"
    echo "Updated: $next"
else
    echo "Update failed. Restoring: $current" >&2
    deploy "$current" "$next" || { echo "Rollback failed. Check the Compose logs." >&2; exit 2; }
    exit 1
fi

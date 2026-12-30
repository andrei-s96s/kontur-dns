#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

usage() {
    echo "Update.sh [--config DIR] [--offline vX.Y.Z | --available | --latest | --check | --status | --rollback | vX.Y.Z[-alpha.N]]"
}
fail() { echo "$*" >&2; exit 1; }
here=$(cd -- "$(dirname -- "$0")" && pwd)
if [[ ${1:-} == --config ]]; then
    [[ $# -ge 2 && -d "$2" ]] || fail "Укажите каталог установки с host.env"
    here=$(cd -- "$2" && pwd)
    shift 2
elif [[ ! -f "$here/install-state.json" && -f /opt/kontur-dns/private/install-state.json ]]; then
    here=/opt/kontur-dns/private
elif [[ ! -f "$here/install-state.json" && -f /etc/kontur-dns/private/install-state.json ]]; then
    here=/etc/kontur-dns/private
elif [[ ! -f "$here/install-state.json" ]]; then
    here=/etc/kontur-dns
fi
offline=0
if [[ ${1:-} == --offline ]]; then
    [[ $# == 2 && $2 =~ ^v[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$ ]] || { usage; exit 2; }
    offline=1
    shift
fi
[[ $# -le 1 ]] || { usage; exit 2; }
target=${1:---interactive}
case "$target" in --help|-h) usage; exit 0;; esac
private=$here
[[ -f "$private/host.env" ]] || fail "Не найден $private/host.env. Укажите --config DIR"
root=/opt/kontur-dns
state=$root/updates
project=kontur-dns
if [[ -f "$here/install-state.json" ]]; then
    state=$private/updates
    metadata=$(python3 - "$private/install-state.json" <<'PYTHON'
import json, re, sys
data = json.load(open(sys.argv[1]))
if data.get("status") != "ready" or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", data.get("project", "")):
    sys.exit("Установка не завершена или проект не указан")
if not data.get("bundle", "").startswith("/") or "\n" in data["bundle"]:
    sys.exit("Не указан исходный каталог сборки")
if "data_directory" in data:
    from pathlib import Path
    base = Path(data["data_directory"])
    site = Path(sys.argv[1]).with_name("compose.site.yml")
    if not site.is_file() or not base.is_dir():
        sys.exit("Отсутствует каталог данных или compose.site.yml")
    volumes = json.loads(site.read_text())["volumes"]
    names = {"api-state", "dns-config", "dns-status", "tls-config", "tls-status"}
    if data["analytics"] == "local":
        names.add("clickhouse-data")
    for name in names:
        path = base / ("clickhouse" if name == "clickhouse-data" else name)
        if not path.is_dir() or volumes[name]["driver_opts"]["device"] != str(path).replace("$", "$$"):
            sys.exit(f"Проверьте каталог данных {path}")
print(data["project"], data["bundle"], sep="\n")
PYTHON
)
    project=${metadata%%$'\n'*}
    root=${metadata#*$'\n'}
elif [[ "$private" != /etc/kontur-dns || ! -f "$root/deploy/compose.prod.yml" ]]; then
    fail "Установка не распознана. Требуется install-state.json"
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
compose_files() {
    local bundle=$1
    shift
    files=(-f "$bundle/deploy/compose.yml" -f "$bundle/deploy/compose.lan.yml")
    if [[ "$bundle" == "$root" && -f "$root/deploy/compose.prod.yml" && ! -f "$private/install-state.json" ]]; then
        files+=(-f "$root/deploy/compose.prod.yml")
    elif [[ -f "$private/compose.site.yml" ]]; then
        files+=(-f "$private/compose.site.yml")
    fi
    if standard_https "$bundle"; then
        files+=(-f "$bundle/deploy/compose.https.yml")
    fi
}
compose() {
    local -a files
    compose_files "$1"
    shift
    docker compose -p "$project" --env-file "$private/host.env" "${files[@]}" "$@"
}
check_pair() {
    local bundle=$1 candidate=$2 since=$3 pair=${4:-pair} protocol=none
    if [[ -f "$candidate/release-manifest.json" ]]; then
        protocol=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("cluster_protocol"))' "$candidate/release-manifest.json") || return 1
    fi
    compose "$bundle" exec -T api python - "$protocol" "$since" "$pair" <<'PYTHON'
import json, sys
from dns_security_api import storage

path = storage.STATE / "cluster.json"
if not path.exists() or json.loads(path.read_bytes())["role"] == "standalone":
    sys.exit(0)
if sys.argv[1] != "1":
    sys.exit("Release does not declare compatible DNS cluster protocol 1")
if sys.argv[3] == "local":
    sys.exit(0)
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
    local bundle=$1 since=${2:-0} pair=${3:-pair} panel address pin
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
            check_pair "$bundle" "$bundle" "$since" "$pair" &&
            { [[ ! -x "$private/check-update" ]] || "$private/check-update" "$address"; }; then
            return 0
        fi
        sleep 2
    done
    return 1
}
control_schema() {
    if [[ ! -f "$1/release-manifest.json" ]]; then echo 0; return; fi
    python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("control_schema", 0))' "$1/release-manifest.json"
}
deploy() {
    local bundle=$1 from=$2 old_schema new_schema
    old_schema=$(control_schema "$from") || return 1
    new_schema=$(control_schema "$bundle") || return 1
    if [[ "$old_schema" == 1 && "$new_schema" == 0 ]]; then
        # Freeze writes before exporting the latest committed records for the legacy API.
        compose "$from" stop -t 30 api || return 1
        if ! compose "$from" run --rm --no-deps -T --entrypoint python api -c \
            'from dns_security_api.state_db import export_legacy; export_legacy()'; then
            echo "Не удалось подготовить данные старой версии. Возвращаем API." >&2
            compose "$from" start api || return 1
            return 1
        fi
    fi
    if standard_https "$bundle" && ! standard_https "$from"; then
        compose "$from" stop -t 3 dns-ingress || return 1
    elif ! standard_https "$bundle" && standard_https "$from"; then
        compose "$from" stop -t 3 web || return 1
    fi
    compose "$bundle" up -d --no-build --pull never --no-deps --wait --wait-timeout 120 "${services[@]}" &&
        verify "$bundle" "$(date +%s)" "${3:-pair}"
}

current=$(read_pointer current)
current=${current:-$root}
[[ -f "$current/deploy/compose.yml" ]] || fail "Нет текущей сборки $current"
version=unknown
if [[ -f "$current/release-manifest.json" ]]; then
    version=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$current/release-manifest.json")
fi
if [[ "$target" == --maintenance ]]; then
    compose "$current" exec -T api python -m dns_security_api.update_bridge
    exit
fi
printf 'Проект %s · версия %s · настройки %s\n' "$project" "$version" "$private"
if [[ "$target" == --interactive || "$target" == --available || "$target" == --latest ]]; then
    releases=$(curl -fsSL --retry 2 --connect-timeout 10 --max-time 45 'https://api.github.com/repos/andrei-s96s/kontur-dns/releases?per_page=100')
    latest=$(python3 - "$version" 3<<<"$releases" <<'PYTHON'
import json, os, re, sys

def key(tag):
    match = re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)(?:-(alpha|beta|rc)\.(\d+))?", tag)
    if match:
        major, minor, patch, channel, number = match.groups()
        return int(major), int(minor), int(patch), ("alpha", "beta", "rc", None).index(channel), int(number or 0)

current = key(sys.argv[1])
if not current:
    sys.exit("Не удалось определить версию. Укажите точный тег выпуска")
best = sys.argv[1]
for release in json.load(os.fdopen(3)):
    tag = release["tag_name"]
    candidate = key(tag)
    if release["draft"] or not candidate or candidate <= key(best):
        continue
    if current[3] == 3 and (candidate[3] != 3 or release["prerelease"]):
        continue
    base = f"kontur-dns-{tag}"
    required = {"SHA256SUMS", base+"-linux-amd64.tar.gz", base+"-images-linux-amd64.tar.gz"}
    if required <= {a["name"] for a in release["assets"] if a["state"] == "uploaded"}:
        best = tag
print(best)
PYTHON
)
    if [[ "$latest" == "$version" ]]; then echo "Новых выпусков для этого канала нет"; exit 0; fi
    echo "Доступно обновление $version → $latest"
    if [[ "$target" == --available ]]; then exit 0; fi
    if [[ "$target" == --interactive ]]; then
        [[ -t 0 ]] || fail "Для запуска без терминала укажите тег или --latest"
        read -r -p "Обновить этот сервер? [д/Н] " answer
        [[ "$answer" =~ ^[дДyY]$ ]] || exit 0
    fi
    target=$latest
fi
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

# Refuse to lose custom Compose overlays or accidentally switch projects.
container=$(compose "$current" ps -q api)
[[ -n "$container" ]] || fail "API проекта не запущен"
actual=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.config_files"}}' "$container")
compose_files "$current"
expected=""
for file in "${files[@]}"; do
    if [[ "$file" != -f ]]; then expected+="${expected:+,}$file"; fi
done
[[ "$actual" == "$expected" ]] || fail "Состав Compose отличается от конфигурации установки. Обновление остановлено"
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
    if [[ "$target" == "$version" || "$next" == "$current" ]]; then
        verify "$current"
        exit
    fi
    if [[ ! -d "$next" ]]; then
        stage=$(mktemp -d "$state/download.XXXXXXXX")
        trap 'rm -rf -- "$stage"' EXIT
        for asset in SHA256SUMS "$name.tar.gz" "$images"; do
            if ((offline)); then
                cp -- "$private/offline/$target/$asset" "$stage/$asset"
                continue
            fi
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

export DNS_SECURITY_CONTROL_SCHEMA=1
compose "$next" config --quiet
verification=pair
if [[ "$target" == --rollback ]]; then
    # A failed peer must not prevent recovery of the local resolver.
    verification=local
    check_pair "$current" "$next" 0 local
    echo "Rollback verifies the local node. Check cluster synchronization after recovery."
else
    check_pair "$current" "$next" 0
    if ! verify "$current"; then
        echo "Current installation failed preflight. No changes applied." >&2
        exit 1
    fi
fi
if deploy "$next" "$current" "$verification"; then
    if [[ $(control_schema "$next") == 1 ]] && ! grep -q '^DNS_SECURITY_CONTROL_SCHEMA=' "$private/host.env"; then
        printf '\nDNS_SECURITY_CONTROL_SCHEMA=1\n' >> "$private/host.env"
    fi
    write_pointer previous "$current"
    write_pointer current "$next"
    if [[ -f "$private/install-state.json" && -f "$next/deploy/update-production.sh" ]] &&
       grep -q -- 'control_schema()' "$next/deploy/update-production.sh"; then
        install -m 700 "$next/deploy/update-production.sh" "$private/.update.sh.new"
        mv -f "$private/.update.sh.new" "$private/update.sh"
        if [[ ! -e "$private/Update.sh" && ! -L "$private/Update.sh" ]]; then
            ln -s update.sh "$private/Update.sh"
        fi
    fi
    echo "Updated: $next"
else
    echo "Update failed. Restoring: $current" >&2
    deploy "$current" "$next" local || { echo "Rollback failed. Check the Compose logs." >&2; exit 2; }
    exit 1
fi

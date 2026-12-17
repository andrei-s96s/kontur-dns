#!/usr/bin/env bash
set -Eeuo pipefail

version=${1:-}
if [[ ! "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9]+([.-][a-z0-9]+)*)?$ ]]; then
  printf 'Укажите версию релиза, например v0.1.3.\n' >&2
  exit 2
fi
if ! ( : </dev/tty ) 2>/dev/null; then
  printf 'Для вопросов установщику нужен интерактивный терминал.\n' >&2
  exit 2
fi
exec 3</dev/tty
umask 077
archive="kontur-dns-$version-linux-amd64.tar.gz"
images="kontur-dns-$version-images-linux-amd64.tar.gz"
work=$(mktemp -d)
trap 'rm -f -- "$work/SHA256SUMS" "$work/$archive" "$work/$images" "$work/docker.asc"; if [[ -n ${bundle:-} && -d "$bundle" ]]; then rm -r -- "$bundle"; fi; rmdir -- "$work"' EXIT
url="https://github.com/andrei-s96s/kontur-dns/releases/download/$version"
root=()
if (( EUID != 0 )); then root=(sudo); fi

ask() {
  local question=$1 default=${2:-}
  printf '%s%s: ' "$question" "${default:+ [$default]}" >&2
  IFS= read -r answer <&3
  answer=${answer:-$default}
}

fail() { printf '%s\n' "$*" >&2; exit 1; }
download() { curl -fLSs --proto '=https' --proto-redir '=https' --retry 3 -o "$work/$1" "$url/$1"; }
verify() {
  local sum
  sum=$(awk -v filename="$1" '$2 == filename && NF == 2 {print $1}' "$work/SHA256SUMS")
  [[ "$sum" =~ ^[a-f0-9]{64}$ ]] || fail "В выпуске нет контрольной суммы $1."
  (cd "$work" && printf '%s  %s\n' "$sum" "$1" | sha256sum --check --strict)
}

. /etc/os-release
[[ "$ID" == ubuntu || "$ID" == debian ]] || fail 'Поддерживаются Ubuntu и Debian.'
[[ "$(uname -m)" == x86_64 ]] || fail 'Для этой версии нужен сервер linux/amd64.'
download SHA256SUMS
download "$archive"
verify "$archive"
bundle="$work/${archive%.tar.gz}"
tar --no-same-owner --no-same-permissions -xzf "$work/$archive" -C "$work"
# This public config is bind-mounted into ClickHouse and read after it drops root.
# Keep umask 077 for the work directory and any private installation data.
chmod 0644 -- "$bundle/deploy/clickhouse-local.xml"

missing=()
command -v python3 >/dev/null || missing+=(python3)
command -v openssl >/dev/null || missing+=(openssl)
command -v ip >/dev/null || missing+=(iproute2)
if (( ${#missing[@]} )); then
  ask "Установить необходимые пакеты: ${missing[*]}? [д/Н]" "н"
  [[ "$answer" =~ ^([дД]|[yY])$ ]] || fail 'Установка остановлена.'
  "${root[@]}" apt-get update
  "${root[@]}" apt-get install -y "${missing[@]}"
fi
if ! command -v docker >/dev/null; then
  if dpkg-query -W -f='${Status}\n' docker.io docker-ce containerd containerd.io podman-docker 2>/dev/null | grep -q '^install ok installed$'; then
    fail 'На сервере уже установлена контейнерная платформа. Подготовьте рабочий Docker и Compose v2.'
  fi
  ask 'Установить Docker Engine и Compose из репозитория Docker? [д/Н]' 'н'
  [[ "$answer" =~ ^([дД]|[yY])$ ]] || fail 'Установка остановлена.'
  codename=${UBUNTU_CODENAME:-${VERSION_CODENAME:-}}
  [[ "$codename" =~ ^[a-z0-9]+$ ]] || fail 'Не удалось определить выпуск ОС.'
  curl -fsSL --proto '=https' "https://download.docker.com/linux/$ID/gpg" -o "$work/docker.asc"
  "${root[@]}" install -m 0755 -d /etc/apt/keyrings
  "${root[@]}" install -m 0644 "$work/docker.asc" /etc/apt/keyrings/docker.asc
  rm -f -- "$work/docker.asc"
  printf 'Types: deb\nURIs: https://download.docker.com/linux/%s\nSuites: %s\nComponents: stable\nArchitectures: amd64\nSigned-By: /etc/apt/keyrings/docker.asc\n' "$ID" "$codename" |
    "${root[@]}" tee /etc/apt/sources.list.d/docker.sources >/dev/null
  "${root[@]}" apt-get update
  "${root[@]}" apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi
"${root[@]}" docker compose version >/dev/null || fail 'Подготовьте Docker Compose v2.'
"${root[@]}" docker info >/dev/null || fail 'Запустите Docker Engine перед установкой.'

ip -br -4 address show scope global
ask 'IPv4-адрес DNS-сервера'; address=$answer
ask 'Подсеть DNS-клиентов в CIDR'; network=$answer
ask 'Порт HTTPS-панели' 18741; port=$answer
ask 'Каталог приложения' "/opt/kontur-dns/$version"; destination=$answer
ask 'Закрытый каталог настроек и паролей' "$(dirname -- "$destination")/private"; private=$answer
ask 'Имя проекта Compose' 'kontur-dns'; project=$answer
[[ "$destination" =~ ^/[A-Za-z0-9._/-]+$ && "$private" =~ ^/[A-Za-z0-9._/-]+$ ]] ||
  fail 'Укажите абсолютные пути без пробелов и специальных символов.'
ask 'Аналитика (local — локальная БД, external — внешняя, replica — реплика, disabled — без БД)' 'local'; analytics=$answer
options=(--analytics "$analytics" --address "$address" --network "$network" --web-port "$port" --directory "$private" --project-name "$project")
python3 "$bundle/deploy/install.py" "${options[@]}"
ask 'Скачать образы и выполнить установку? [д/Н]' 'н'
[[ "$answer" =~ ^([дД]|[yY])$ ]] || exit 0
"${root[@]}" test ! -e "$destination" || fail 'Каталог приложения уже существует.'
"${root[@]}" test ! -e "$private" || fail 'Закрытый каталог уже существует.'
download "$images"
verify "$images"
"${root[@]}" install -d -- "$(dirname -- "$destination")"
"${root[@]}" mkdir -- "$destination"
"${root[@]}" cp -a -- "$bundle/." "$destination/"
"${root[@]}" python3 "$destination/deploy/install.py" "${options[@]}" --images-archive "$work/$images" --apply
printf '\nПанель: https://%s:%s\nНачальный пользователь: admin\nПароль хранится в %s/password\n' "$address" "$port" "$private"

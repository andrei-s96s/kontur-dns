# Сборка и установка «Контур DNS»

## Установка одной командой

На новом сервере Ubuntu или Debian для amd64 запустите в терминале:

```bash
curl -fsSL https://github.com/andrei-s96s/kontur-dns/releases/download/v0.1.0-alpha.1/install.sh | bash -s -- v0.1.0-alpha.1
```

Установщик проверяет SHA-256 и спрашивает адрес сервера, подсеть клиентов,
порт панели, каталоги приложения и секретов, имя проекта Compose. Если
пакетов или Docker нет, предложит их установить. После подтверждения
скачает готовые образы из GitHub Releases, запустит контейнеры и
проверит DNS по UDP и TCP. Аккаунт в реестре образов не требуется.

В конце появится адрес панели и путь к файлу пароля. При сбое сохраните
каталог с секретами и посмотрите стадию в `install-state.json`.
Ручное продолжение, начальная настройка и приёмка описаны в
[инструкции Ubuntu/Debian](INSTALL_UBUNTU_DEBIAN.txt).

## Ручная установка из того же пакета

Скачайте архив установщика, архив образов и `SHA256SUMS` из одного выпуска.

```sh
sha256sum -c SHA256SUMS
tar -xzf kontur-dns-v0.1.0-alpha.1-linux-amd64.tar.gz
cd kontur-dns-v0.1.0-alpha.1-linux-amd64
python3 deploy/install.py --address 192.168.50.10 --network 192.168.50.0/24 \
  --directory /etc/kontur-dns/private
sudo python3 deploy/install.py --address 192.168.50.10 --network 192.168.50.0/24 \
  --directory /etc/kontur-dns/private --apply \
  --images-archive ../kontur-dns-v0.1.0-alpha.1-images-linux-amd64.tar.gz
```

## Выпуск из исходников

Тег вида `v0.1.0-alpha.1` запускает проверку Python, Go и веб-панели,
затем сборку трёх образов для `linux/amd64`. GitHub Actions публикует
образы в GHCR и прикладывает в GitHub Releases установщик, архив
образов и контрольные суммы. ClickHouse включается по digest
официального образа. Манифест выпуска хранит digests всех образов.
Тег с суффиксом помечается как предварительный релиз.

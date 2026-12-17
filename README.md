<div align="center">

<img src="frontend/public/favicon.svg" width="68" alt="">

# Контур DNS

**Рекурсивный DNS, фильтрация и аналитика в своей сети**

[![CI](https://github.com/andrei-s96s/kontur-dns/actions/workflows/ci.yml/badge.svg)](https://github.com/andrei-s96s/kontur-dns/actions/workflows/ci.yml)
[![Выпуск](https://img.shields.io/github/v/release/andrei-s96s/kontur-dns?label=release&color=7061c9)](https://github.com/andrei-s96s/kontur-dns/releases/latest)
[![Apache 2.0](https://img.shields.io/badge/license-Apache_2.0-368577)](LICENSE)

[Установить](docs/RELEASE.md) · [Подключить реплику](docs/INTEGRATIONS.md#узлы-dns-в-панели) · [Документация](docs/README.md) · [Возможности и ограничения](docs/STATUS.md)

</div>

Контур DNS показывает, кто запросил домен, какое правило сработало и сколько времени занял ответ. Каждый узел применяет правила локально. Если панель или ClickHouse недоступны, PowerDNS продолжает отвечать по последней применённой конфигурации.

![Панель мониторинга с графиками трафика, задержкой p95 и состоянием двух DNS-узлов](docs/images/dashboard.png)

*Обзор за сутки на демонстрационных данных. В правой колонке видны состояние мастера и реплики и результат сверки ревизий.*

## Выберите схему установки

| Сценарий | Режим | Где хранятся события |
| --- | --- | --- |
| Первый сервер с аналитикой | `local` | В ClickHouse на этом сервере |
| Уже есть ClickHouse | `external` | В указанной внешней базе |
| Второй DNS без локального ClickHouse | `replica` | По умолчанию реплика передаёт события мастеру по mTLS |

**Ubuntu или Debian, amd64.** Откройте [последний выпуск](https://github.com/andrei-s96s/kontur-dns/releases/latest) и скопируйте команду установки. Для существующего сервера сначала запустите `sudo /opt/kontur-dns/private/Update.sh --check`. [Установка и обновление](docs/RELEASE.md) · [Проверка с клиентской машины](docs/MIGRATION.md)

## Что можно сделать в панели

- **Настроить DNS.** Выберите рекурсию или пересылку, добавьте локальную зону и проверьте ответ в DNS Client. Для клиентов доступны UDP, TCP, DoT и DoH.
- **Разобрать блокировку.** Найдите запрос в журнале, проверьте правило и добавьте исключение для нужной сети. Правила проверяются сверху вниз, по умолчанию запрос разрешён.
- **Сравнить узлы.** Проверьте совпадение ревизий, нагрузку, SERVFAIL и доставку событий. Правила, учётные записи и интеграции меняются на мастере.
- **Ограничить доступ.** Настройте роли, AD/LDAP и двухфакторный вход. Перед обновлением сохраните зашифрованную копию вне сервера.

## Запуск через Docker Compose на Linux

```bash
docker compose -f deploy/compose.yml up --build -d
```

Панель доступна на [127.0.0.1:18741](http://127.0.0.1:18741), интерактивная документация на [/docs](http://127.0.0.1:18741/docs).
DNS слушает UDP и TCP на `127.0.0.1:5354`.

```bash
dig @127.0.0.1 -p 5354 ads.example.org A
dig @127.0.0.1 -p 5354 +tcp service.lab.test A
docker compose -f deploy/compose.yml down
```

Первый запрос должен вернуть `NXDOMAIN` по демонстрационному правилу. Второй проверяет локальный ответ по TCP с двумя A-записями.
Проверка стенда выполняется командой `python3 deploy/smoke.py`. Для подключения ClickHouse через веб-панель и загрузки тестовых событий см. [инструкцию](docs/CLICKHOUSE.md).

## Быстрый локальный запуск policy API

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]' -r tests/requirements.txt
DNS_SECURITY_STATE_DIR="$PWD/.dns-state" uvicorn dns_security_api.main:app --app-dir backend --reload
```

В другом терминале из корня репозитория запустите тесты.

```bash
. .venv/bin/activate
python3 -m pytest -q tests deploy dns-engine
```

Проверить решение можно через `POST /api/v1/policy/lookup`. Схема запроса и ответа доступна в `/docs`.

## DNS PoC

PoC не запускается автоматически. Инструкции, ограничения и проверяемые гипотезы находятся в [docs/POC.md](docs/POC.md). Recursor использует loopback-порты `5354/udp` и `5354/tcp`; перед запуском всё равно нужно убедиться, что они свободны.

## Документация

[Все руководства по задачам](docs/README.md) · [Архитектура](docs/ARCHITECTURE.md) · [Безопасность входа](docs/ACCOUNT_SECURITY.md) · [Восстановление](docs/FULL_BACKUP.md)

## Лицензирование

Код в этом репозитории предлагается под Apache-2.0. Лицензии и условия распространения будущих внешних списков доменов проверяются отдельно до их добавления или распространения.

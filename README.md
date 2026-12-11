# Контур DNS

**Контур DNS** — локальная платформа для управления рекурсивным DNS, сетевыми политиками и наблюдаемостью. Имя проекта отражает его роль как управляемого контура защиты DNS.

Проект строит локальный DNS policy pipeline поверх открытого DNS-ядра. Его базовые принципы: локальное принятие решений, порядок правил сверху вниз, `Default Allow`, отсутствие сетевых обращений в горячем пути и независимость DNS от панели управления и телеметрии.

Пакет для Ubuntu/Debian и процесс публикации описаны в [инструкции выпуска](docs/RELEASE.md).

## Состояние

Это стенд разработки. Панель управляет PowerDNS Recursor, правилами по доменам, категориям и клиентам, зонами и пересылками, внешними списками, геоблокировкой и эвристической защитой DGA. Доступны реальные DNS-журналы с источником ответа, графики, ClickHouse, роли, 2FA и отзыв сессий, зашифрованные копии, настройки AD/LDAP, SIEM и оповещений. Интерфейс поддерживает три темы.

Базовый Compose использует loopback DNS `5354`; LAN-конфигурация публикует UDP/TCP `53` и защищённую HTTPS-панель. Для новой установки используйте [подготовку и проверку хоста](docs/MIGRATION.md). API рассчитан на один worker; проверка реальных AD/SIEM выполняется после задания реквизитов в панели.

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
PYTHONPATH=policy-engine python3 -m unittest discover -s tests
```

Проверить решение можно через `POST /api/v1/policy/lookup`. Схема запроса и ответа доступна в `/docs`.

## DNS PoC

PoC не запускается автоматически. Инструкции, ограничения и проверяемые гипотезы находятся в [docs/POC.md](docs/POC.md). Recursor использует loopback-порты `5354/udp` и `5354/tcp`; перед запуском всё равно нужно убедиться, что они свободны.

## Документация

- [Спецификация](docs/PROJECT_SPEC.md)
- [Архитектура и границы 0.1](docs/ARCHITECTURE.md)
- [План PoC](docs/POC.md)
- [Статус реализации](docs/STATUS.md)
- [Режимы upstream и их проверка](docs/UPSTREAM_MODES.md)
- [Транспорты DNS](docs/DNS_TRANSPORTS.md)
- [Копии и восстановление DNS](docs/DNS_BACKUPS.md)
- [Полная зашифрованная копия](docs/FULL_BACKUP.md)
- [Вход, 2FA и сессии](docs/ACCOUNT_SECURITY.md)
- [AD/LDAP, SIEM и оповещения](docs/INTEGRATIONS.md)
- [Подготовка и проверка переноса](docs/MIGRATION.md)
- [Диагностика нагрузки и системного аудита](docs/DNS_LOAD_DIAGNOSTICS.md)

## Лицензирование

Код в этом репозитории предлагается под Apache-2.0. Лицензии и условия распространения будущих внешних списков доменов проверяются отдельно до их добавления или распространения.

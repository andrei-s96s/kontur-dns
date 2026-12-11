# PoC PowerDNS Recursor

## Цель

Подтвердить пригодность конкретной версии PowerDNS Recursor для локального policy pipeline. Стенд проверен на Linux с PowerDNS Recursor 5.4.9.

## Безопасный запуск

На Linux контейнер Recursor использует сеть хоста и слушает только `127.0.0.1:5354` (UDP/TCP).

Перед запуском:

```bash
docker compose -f deploy/compose.yml config
docker compose -f deploy/compose.yml up --build dns-recursor
```

Для остановки выполните `docker compose -f deploy/compose.yml down`.

Для локального ClickHouse запустите Compose с профилем `analytics`, затем [подключите базу из панели](CLICKHOUSE.md).

## Быстрая проверка

```bash
python3 deploy/smoke.py
dig @127.0.0.1 -p 5354 service.lab.test A +short
dig @127.0.0.1 -p 5354 blocked.lab.test A +short
curl -fsSL --resolve blocked.lab.test:18741:127.0.0.1 http://blocked.lab.test:18741/
docker compose -f deploy/compose.yml exec -T dns-recursor rec_control --config-dir=/etc/dns-security get packetcache-hits
```

`service.lab.test` демонстрирует выдачу двух A-записей. Состояние серверов этот тест не учитывает.
`blocked.lab.test` демонстрирует HTTP-страницу блокировки на тестовом имени. Политика для `ads.example.org` возвращает NXDOMAIN.

## Проверки

| Проверка | Команда/наблюдение | Статус |
|---|---|---|
| UDP и TCP | `dig @127.0.0.1 -p 5354 service.lab.test A`; добавить `+tcp` | Проверено |
| Lua policy hook | NXDOMAIN для `ads.example.org`, адрес страницы блокировки для `blocked.lab.test` | DNS-ответы проверены |
| Порядок правил | Несколько совпадений, первое завершающее действие | Частично проверено unit-тестами вне Recursor |
| Reload | Изменить snapshot, выполнить поддерживаемый reload, проверить new revision | Не проверено |
| Cache hit | Повторные запросы к `service.lab.test` и счётчик `packetcache-hits` | Попадания проверены. Смена ревизии политики ещё не проверена |
| CNAME | Ответ с заблокированной alias-целью | Не проверено |
| Protobuf | Приём и корреляция событий локальным collector | Не реализовано |


## Внешние имена на тестовом хосте

Если сеть ограничивает прямые DNS-запросы к авторитетным серверам, укажите рекурсивный DNS вашей сети через `DNS_FORWARD_ZONES_RECURSE`. Например, для тестового адреса `192.0.2.53`:

```bash
DNS_FORWARD_ZONES_RECURSE='.=192.0.2.53' docker compose -f deploy/compose.yml up -d dns-recursor
```

Локальная зона и Lua-политика применяются внутри Recursor. Внешние запросы передаются на настроенный резолвер.

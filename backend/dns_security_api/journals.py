"""Authenticated DNS and administrator journals."""
import json
import logging
from datetime import UTC, datetime, timedelta
from ipaddress import IPv6Address
from threading import Lock
from typing import Literal

from fastapi import APIRouter, Header, HTTPException, Query

from . import dns_settings, storage

router = APIRouter(prefix="/api/v1", tags=["Journals"])
lock = Lock()
AUDIT = storage.STATE / "audit.json"
HISTORY_LIMIT = 500
AUDIT_ACTIONS = {
    ("POST", "/api/v1/auth/login"): "Вход в панель",
    ("POST", "/api/v1/auth/mfa/login"): "Вход с двухфакторной проверкой",
    ("POST", "/api/v1/auth/logout"): "Выход из панели",
    ("PUT", "/api/v1/dns/settings"): "Сохранение настроек DNS",
    ("GET", "/api/v1/dns/backups/export"): "Экспорт копии настроек DNS",
    ("POST", "/api/v1/dns/backups/restore"): "Восстановление настроек DNS",
    ("POST", "/api/v1/dns/cache/flush"): "Запрос очистки кэша",
    ("PUT", "/api/v1/settings/clickhouse"): "Настройка ClickHouse",
    ("POST", "/api/v1/users"): "Создание пользователя",
    ("POST", "/api/v1/auth/security/totp/setup"): "Подготовка двухфакторной проверки",
    ("POST", "/api/v1/auth/security/totp/confirm"): "Включение двухфакторной проверки",
    ("POST", "/api/v1/auth/security/totp/disable"): "Отключение двухфакторной проверки",
    ("POST", "/api/v1/auth/security/recovery-codes"): "Обновление резервных кодов",
    ("POST", "/api/v1/auth/sessions/revoke-others"): "Завершение остальных сессий",
    ("POST", "/api/v1/backup/full/export"): "Экспорт зашифрованной копии",
    ("POST", "/api/v1/backup/full/restore"): "Полное восстановление системы",
    ("PUT", "/api/v1/integrations"): "Настройка интеграций",
    ("POST", "/api/v1/integrations/ldap/test"): "Проверка LDAP",
    ("POST", "/api/v1/integrations/siem/test"): "Проверка SIEM",
    ("PUT", "/api/v1/alerts/settings"): "Настройка оповещений",
}


def read_audit():
    try:
        return json.loads(AUDIT.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []


def record(action: str, actor: str, status: int) -> None:
    try:
        with lock:
            events = read_audit()
            events.insert(0, {"time": datetime.now(UTC).isoformat(), "action": action,
                              "actor": actor, "status": status})
            storage.write_private(AUDIT, json.dumps(events[:500], ensure_ascii=False))
    except (OSError, ValueError):
        logging.getLogger(__name__).exception("Could not save administrator audit event")


@router.get("/dns/queries")
def queries(
    start: datetime | None = None,
    end: datetime | None = None,
    blocked: bool = False,
    domain: str = Query(default="", max_length=253),
    client: str = Query(default="", max_length=128),
    qtype: str = Query(default="", max_length=16),
    upstream: str = Query(default="", max_length=253),
    source: Literal["", "packet-cache", "dns-cache", "upstream", "policy", "other"] = "",
    rcode: str = Query(default="", max_length=32),
    x_setup_token: str = Header(default=""),
):
    dns_settings.require_setup_token(x_setup_token)
    if start is not None or end is not None or blocked or domain or client or qtype or upstream or source or rcode:
        return query_history(period_parameters(start, end), blocked, domain, client, qtype, upstream, source, rcode)
    try:
        return json.loads((dns_settings.STATUS / "queries.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"enabled": False, "events": [], "updated_at": None}


def period_parameters(start: datetime | None, end: datetime | None) -> dict[str, int]:
    if (start is None or end is None or start.tzinfo is None or end.tzinfo is None
            or not timedelta(0) < end - start <= timedelta(days=7)):
        raise HTTPException(status_code=422, detail="invalid_dns_history_interval")
    return {"start_ms": int(start.timestamp() * 1000), "end_ms": int(end.timestamp() * 1000)}


def query_history(period: dict[str, int], blocked: bool, domain: str, client: str = "",
                  qtype: str = "", upstream: str = "", source: str = "", rcode: str = ""):
    try:
        rows = storage.client().query(
            """
            SELECT timestamp, toString(client_ip), domain, query_type, response_code,
                   action, categories, rule_name, cache_hit, upstream_servers, upstream_latency_ms, outgoing_queries,
                   response_time_ms
            FROM dns_events
            WHERE timestamp >= fromUnixTimestamp64Milli({start_ms:Int64}, 'UTC')
              AND timestamp < fromUnixTimestamp64Milli({end_ms:Int64}, 'UTC')
              AND startsWith(sensor_name, 'powerdns-')
              AND ({blocked:UInt8} = 0 OR action = 'block')
              AND ({domain:String} = '' OR domain = {domain:String})
              AND ({client:String} = '' OR replaceOne(toString(client_ip), '::ffff:', '') = {client:String})
              AND ({qtype:String} = '' OR query_type = {qtype:String})
              AND ({rcode:String} = '' OR response_code = {rcode:String})
              AND ({upstream:String} = '' OR has(upstream_servers, {upstream:String}))
              AND ({source:String} = ''
                   OR ({source:String} = 'packet-cache' AND cache_hit = 1)
                   OR ({source:String} = 'dns-cache' AND action != 'block' AND outgoing_queries = 0)
                   OR ({source:String} = 'upstream' AND notEmpty(upstream_servers))
                   OR ({source:String} = 'policy' AND action = 'block')
                   OR ({source:String} = 'other' AND ifNull(cache_hit, 0) != 1 AND action != 'block'
                       AND empty(upstream_servers) AND (isNull(outgoing_queries) OR outgoing_queries > 0)))
            ORDER BY timestamp DESC, event_id DESC
            LIMIT {limit:UInt32}
            """,
            parameters={
                **period,
                "blocked": int(blocked),
                "domain": domain,
                "client": client,
                "qtype": qtype,
                "upstream": upstream,
                "source": source,
                "rcode": rcode,
                "limit": HISTORY_LIMIT + 1,
            },
            settings={"max_execution_time": 10},
        ).result_rows
    except Exception as error:
        raise HTTPException(status_code=503, detail="dns_history_unavailable") from error
    events = []
    for when, client, domain, qtype, rcode, action, categories, rule, cache, upstreams, upstream_latency, outgoing, latency in rows[:HISTORY_LIMIT]:
        address = IPv6Address(client)
        events.append({
            "time": when.replace(tzinfo=UTC),
            "client": str(address.ipv4_mapped or address),
            "name": domain,
            "qtype": qtype,
            "rcode": rcode,
            "action": action,
            "rule_name": rule,
            "tags": [f"dns-security:category:{category}" for category in categories],
            "cache_hit": cache,
            "upstream_servers": upstreams,
            "upstream_latency_ms": upstream_latency,
            "outgoing_queries": outgoing,
            "latency_ms": latency,
        })
    return {"enabled": True, "events": events, "truncated": len(rows) > HISTORY_LIMIT}


@router.get("/dns/top-domains")
def top_domains(start: datetime, end: datetime, x_setup_token: str = Header(default="")):
    dns_settings.require_setup_token(x_setup_token)
    period = period_parameters(start, end)
    try:
        rows = storage.client().query(
            """
            SELECT domain, count() AS queries
            FROM dns_events
            WHERE timestamp >= fromUnixTimestamp64Milli({start_ms:Int64}, 'UTC')
              AND timestamp < fromUnixTimestamp64Milli({end_ms:Int64}, 'UTC')
              AND startsWith(sensor_name, 'powerdns-') AND domain != ''
            GROUP BY domain
            ORDER BY queries DESC, domain
            LIMIT 8
            """,
            parameters=period,
            settings={"max_execution_time": 10},
        ).result_rows
    except Exception as error:
        raise HTTPException(status_code=503, detail="dns_history_unavailable") from error
    return {"domains": [{"domain": domain, "queries": count} for domain, count in rows]}


@router.get("/audit")
def audit(x_setup_token: str = Header(default="")):
    dns_settings.require_setup_token(x_setup_token)
    return {"events": read_audit()}

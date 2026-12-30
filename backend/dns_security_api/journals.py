"""Authenticated DNS and administrator journals."""
import json
import logging
import sqlite3
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address, IPv6Address, ip_address
from math import isfinite
from threading import Lock
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Header, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, model_validator

from . import state_db
from . import dns_settings, storage

router = APIRouter(prefix="/api/v1", tags=["Journals"])
lock = Lock()
AUDIT = storage.STATE / "audit.json"
HISTORY_LIMIT = 500
HISTORY_FIELDS = {
    "name": "[domain]", "client": "[replaceOne(toString(client_ip), '::ffff:', '')]",
    "qtype": "[query_type]", "rcode": "[response_code]", "action": "[action]",
    "rule": "[rule_name]", "category": "categories", "upstream": "upstream_servers",
    "latency": "[ifNull(toString(response_time_ms), '')]", "client_group": "[client_group]", "sensor": "[sensor_name]",
    "source": """[multiIf(ifNull(cache_hit, 0) = 1, 'Пакетный кэш',
        action = 'block', 'Правило DNS',
        notEmpty(upstream_servers), arrayStringConcat(upstream_servers, ', '),
        ifNull(outgoing_queries, 1) = 0, 'DNS-кэш',
        ifNull(outgoing_queries, 0) > 0, 'Внешний DNS · сервер не определён',
        'Нет данных')]""",
}


class HistoryCondition(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    field: Literal["name", "client", "qtype", "rcode", "action", "rule", "category", "upstream", "latency", "source", "client_group", "sensor"]
    operator: Literal["contains", "not-contains", "is", "is-not", "gt", "lt"]
    value: str = Field(min_length=1, max_length=253)

    @model_validator(mode="after")
    def numeric_comparison(self):
        if self.operator in ("gt", "lt"):
            if self.field != "latency" or not isfinite(float(self.value.replace(",", "."))):
                raise ValueError("invalid numeric filter")
        return self


class HistoryCursor(BaseModel):
    time_ms: int = Field(ge=0, le=253402300799999)
    event_id: UUID


class JournalHistory(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    start: datetime | None = None
    end: datetime | None = None
    snapshot_ms: int | None = Field(default=None, ge=0)
    before: HistoryCursor | None = None
    page_size: Literal[20, 50, 100] = 20
    search: str = Field(default="", max_length=253)
    filters: list[HistoryCondition] = Field(default_factory=list, max_length=8)
    blocked: bool = False
    domain: str = Field(default="", max_length=253)
    client: str = Field(default="", max_length=128)
    qtype: str = Field(default="", max_length=16)
    upstream: str = Field(default="", max_length=253)
    source: Literal["", "packet-cache", "dns-cache", "upstream", "policy", "other"] = ""
    rcode: str = Field(default="", max_length=32)


@router.post("/dns/queries/history")
def paged_queries(request: JournalHistory, x_setup_token: str = Header(default="")):
    dns_settings.require_setup_token(x_setup_token)
    from . import cluster
    if cluster.uses_master():
        return cluster.query_master("history", page=request.model_dump(mode="json"))
    return history_result(request)


def history_result(request: JournalHistory):
    end = request.end or datetime.now(UTC)
    try:
        start = request.start or end - timedelta(days=90)
    except OverflowError as error:
        raise HTTPException(status_code=422, detail="invalid_dns_history_interval") from error
    period = period_parameters(start, end, max_days=90)
    now_ms = int(datetime.now(UTC).timestamp() * 1000)
    snapshot = request.snapshot_ms if request.snapshot_ms is not None else now_ms
    if snapshot > now_ms or request.before and request.snapshot_ms is None:
        raise HTTPException(status_code=422, detail="invalid_dns_history_snapshot")
    return query_history(period, request.blocked, request.domain, request.client, request.qtype,
                         request.upstream, request.source, request.rcode, page=request, snapshot=snapshot)


def paging_conditions(page: JournalHistory, snapshot: int) -> tuple[str, dict]:
    clauses = ["created_at <= fromUnixTimestamp64Milli({snapshot:Int64}, 'UTC')"]
    params: dict = {"snapshot": snapshot}
    if page.before:
        clauses.append("(timestamp, event_id) < (fromUnixTimestamp64Milli({before_ms:Int64}, 'UTC'), {before_id:UUID})")
        params.update(before_ms=page.before.time_ms, before_id=str(page.before.event_id))
    if page.search:
        columns = ", ".join(HISTORY_FIELDS.values())
        clauses.append(f"arrayExists(item -> positionCaseInsensitiveUTF8(item, {{search:String}}) > 0, arrayConcat({columns}))")
        params["search"] = page.search
    for index, condition in enumerate(page.filters):
        key = f"filter{index}"
        if condition.operator in ("gt", "lt"):
            sign = ">" if condition.operator == "gt" else "<"
            clauses.append(f"response_time_ms {sign} {{{key}:Float64}}")
            params[key] = float(condition.value.replace(",", "."))
            continue
        values = HISTORY_FIELDS[condition.field]
        if condition.operator in ("is", "is-not"):
            predicate = f"lowerUTF8(item) = lowerUTF8({{{key}:String}})"
        else:
            predicate = f"positionCaseInsensitiveUTF8(item, {{{key}:String}}) > 0"
        negation = "NOT " if condition.operator in ("is-not", "not-contains") else ""
        clauses.append(f"{negation}arrayExists(item -> {predicate}, {values})")
        params[key] = condition.value
    return "".join(f" AND ({clause})" for clause in clauses), params

AUDIT_ACTIONS = {
    ("POST", "/api/v1/auth/login"): "Вход в панель",
    ("POST", "/api/v1/auth/mfa/login"): "Вход с двухфакторной проверкой",
    ("POST", "/api/v1/auth/logout"): "Выход из панели",
    ("PUT", "/api/v1/dns/settings"): "Сохранение настроек DNS",
    ("GET", "/api/v1/dns/backups/export"): "Экспорт копии настроек DNS",
    ("POST", "/api/v1/dns/backups/restore"): "Восстановление настроек DNS",
    ("POST", "/api/v1/dns/cache/flush"): "Запрос очистки кэша",
    ("PUT", "/api/v1/settings/clickhouse/retention"): "Изменение срока хранения DNS-событий",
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
    ("POST", "/api/v1/integrations/ldap/inspect"): "Поиск групп и проверка роли LDAP",
    ("POST", "/api/v1/integrations/ldap/test"): "Проверка LDAP",
    ("POST", "/api/v1/integrations/siem/test"): "Проверка SIEM",
    ("PUT", "/api/v1/alerts/settings"): "Настройка оповещений",
}


def read_audit():
    try:
        return json.loads(state_db.read(AUDIT))
    except FileNotFoundError:
        return []


def record(action: str, actor: str, status: int) -> None:
    try:
        with lock:
            event = {"time": datetime.now(UTC).isoformat(), "action": action, "actor": actor, "status": status}
            if state_db.managed(AUDIT):
                state_db.append_audit(event)
            else:
                storage.write_private(AUDIT, json.dumps([event, *read_audit()][:500], ensure_ascii=False))
    except (OSError, ValueError, sqlite3.Error):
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


def period_parameters(start: datetime | None, end: datetime | None, *, max_days: int = 7) -> dict[str, int]:
    if (start is None or end is None or start.tzinfo is None or end.tzinfo is None
            or not timedelta(0) < end - start <= timedelta(days=max_days)):
        raise HTTPException(status_code=422, detail="invalid_dns_history_interval")
    return {"start_ms": int(start.timestamp() * 1000), "end_ms": int(end.timestamp() * 1000)}


def query_history(period: dict[str, int], blocked: bool, domain: str, client: str = "",
                  qtype: str = "", upstream: str = "", source: str = "", rcode: str = "", *,
                  page: JournalHistory | None = None, snapshot: int = 0):
    predicates, paging_params = paging_conditions(page, snapshot) if page else ("", {})
    select_cursor = ", toUnixTimestamp64Milli(timestamp), toString(event_id), client_group, sensor_name" if page else ""
    size = page.page_size if page else HISTORY_LIMIT
    try:
        rows = storage.client().query(
            f"""
            SELECT timestamp, toString(client_ip), domain, query_type, response_code,
                   action, categories, rule_name, cache_hit, upstream_servers, upstream_latency_ms, outgoing_queries,
                   response_time_ms {select_cursor}
            FROM dns_events
            WHERE timestamp >= fromUnixTimestamp64Milli({{start_ms:Int64}}, 'UTC')
              AND timestamp < fromUnixTimestamp64Milli({{end_ms:Int64}}, 'UTC')
              AND startsWith(sensor_name, 'powerdns-')
              AND ({{blocked:UInt8}} = 0 OR action = 'block')
              AND ({{domain:String}} = '' OR domain = {{domain:String}})
              AND ({{client:String}} = '' OR replaceOne(toString(client_ip), '::ffff:', '') = {{client:String}})
              AND ({{qtype:String}} = '' OR query_type = {{qtype:String}})
              AND ({{rcode:String}} = '' OR response_code = {{rcode:String}})
              AND ({{upstream:String}} = '' OR has(upstream_servers, {{upstream:String}}))
              AND ({{source:String}} = ''
                   OR ({{source:String}} = 'packet-cache' AND cache_hit = 1)
                   OR ({{source:String}} = 'dns-cache' AND action != 'block' AND outgoing_queries = 0)
                   OR ({{source:String}} = 'upstream' AND notEmpty(upstream_servers))
                   OR ({{source:String}} = 'policy' AND action = 'block')
                   OR ({{source:String}} = 'other' AND ifNull(cache_hit, 0) != 1 AND action != 'block'
                       AND empty(upstream_servers) AND (isNull(outgoing_queries) OR outgoing_queries > 0)))
              {predicates}
            ORDER BY timestamp DESC, event_id DESC
            LIMIT {{limit:UInt32}}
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
                "limit": size + 1,
                **paging_params,
            },
            settings={"max_execution_time": 10},
        ).result_rows
    except Exception as error:
        raise HTTPException(status_code=503, detail="dns_history_unavailable") from error
    events = []
    # One entry per distinct address on this page only (at most HISTORY_LIMIT).
    client_labels: dict[str, str] = {}
    for when, client, domain, qtype, rcode, action, categories, rule, cache, upstreams, upstream_latency, outgoing, latency, *cursor in rows[:size]:
        if client not in client_labels:
            address = IPv6Address(client)
            client_labels[client] = str(address.ipv4_mapped or address)
        events.append({
            "time": when.replace(tzinfo=UTC),
            "client": client_labels[client],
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
            **({"event_id": cursor[1], "client_group": cursor[2], "sensor": cursor[3] if len(cursor) > 3 else ""} if cursor else {}),
        })
    if page:
        next_cursor = None
        if len(rows) > size:
            time_ms, event_id = rows[size - 1][13:15]
            next_cursor = {"time_ms": time_ms, "event_id": event_id}
        return {"enabled": True, "events": events, "snapshot_ms": snapshot, "next_cursor": next_cursor}
    return {"enabled": True, "events": events, "truncated": len(rows) > HISTORY_LIMIT}


@router.get("/dns/queries/client")
def client_details(client: str = Query(max_length=64), x_setup_token: str = Header(default="")):
    dns_settings.require_setup_token(x_setup_token)
    try:
        address = ip_address(client)
        if "%" in client:
            raise ValueError()
    except ValueError as error:
        raise HTTPException(422, "invalid_client_address") from error
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped

    settings = dns_settings.applied_settings()
    group = dns_settings.matching_client_group(settings, address)
    profile = next((p.name for p in settings.filter_profiles if group and p.id == group.profile_id), None)
    end = datetime.now(UTC)
    start = end - timedelta(days=1)
    period = period_parameters(start, end)
    stored_address = f"::ffff:{address}" if isinstance(address, IPv4Address) else str(address)
    try:
        (total, blocked, failures, refused, timings, p95), = storage.client().query(
            """
            SELECT count(), countIf(action = 'block'),
                   countIf(response_code = 'SERVFAIL'), countIf(response_code = 'REFUSED'),
                   count(response_time_ms), quantile(0.95)(response_time_ms)
            FROM dns_events
            WHERE timestamp >= fromUnixTimestamp64Milli({start_ms:Int64}, 'UTC')
              AND timestamp < fromUnixTimestamp64Milli({end_ms:Int64}, 'UTC')
              AND startsWith(sensor_name, 'powerdns-')
              AND client_ip = toIPv6({client:String})
            """,
            parameters={**period, "client": stored_address},
            settings={"max_execution_time": 5},
        ).result_rows
        summary = {"total": total, "blocked": blocked, "servfail": failures,
                   "refused": refused, "p95_ms": round(p95, 2) if timings else None}
        recent = query_history(period, False, "", str(address),
                               page=JournalHistory(client=str(address)), snapshot=period["end_ms"])["events"]
    except Exception:
        summary, recent = None, []
    return {"client": str(address), "reverse_name": address.reverse_pointer,
            "group": group.name if group else None, "profile": profile,
            "summary": summary, "events": recent, "start": start, "end": end}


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

from __future__ import annotations

import asyncio
import json
import logging
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from importlib.metadata import version
from typing import Literal
from uuid import UUID

from fastapi import Cookie, FastAPI, Header, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from dns_security_policy import Action, PolicyEngine, Rule

from . import state_db, maintenance
from . import (access_control, account_security, alerts, auth, dns_backups, dns_settings,
               feeds, full_backup, ingest, integrations, journals, session_store, storage, users)
from . import cluster, node_monitor, ad_zones, certificates, dns_client, forwarding_probe, monitoring, node_sync, policy_preview


@asynccontextmanager
async def lifespan(app: FastAPI):
    storage.ensure_setup_token()
    await run_in_threadpool(full_backup.recover_pending_restore)
    await run_in_threadpool(storage.migrate_credentials)
    await run_in_threadpool(state_db.initialize)
    await run_in_threadpool(session_store.initialize)
    if storage.CONFIG.exists():
        try:
            saved = json.loads(storage.CONFIG.read_text(encoding="utf-8"))
            await run_in_threadpool(storage.initialize, storage.admin_client(), saved["database"])
        except Exception as error:
            logging.getLogger(__name__).warning(
                "ClickHouse schema initialization failed (%s)", type(error).__name__
            )
    workers = [asyncio.create_task(worker()) for worker in
               (maintenance.run, node_monitor.run, cluster.run, feeds.run, ingest.run, integrations.run, alerts.run, ad_zones.run)]
    workers.append(asyncio.create_task(integrations.run(integrations.webhook_cycle, "Webhook")))
    try:
        yield
    finally:
        for worker in workers:
            worker.cancel()
        for worker in workers:
            with suppress(asyncio.CancelledError):
                await worker


app = FastAPI(title="Контур DNS API", version=version("dns-security"), lifespan=lifespan)


@app.exception_handler(RequestValidationError)
async def validation_error_without_inputs(request: Request, error: RequestValidationError):
    # Pydantic's default error input may contain passwords, OTPs or PEM keys.
    return JSONResponse(status_code=422, content={"detail": [
        {key: item[key] for key in ("type", "loc", "msg") if key in item}
        for item in error.errors()
    ]})


app.include_router(dns_settings.router)
app.include_router(dns_client.router)
app.include_router(policy_preview.router)
app.include_router(certificates.router)
app.include_router(node_sync.router)
app.include_router(cluster.router)
app.include_router(dns_backups.router)
app.include_router(auth.router)
app.include_router(account_security.router)
app.include_router(full_backup.router)
app.include_router(maintenance.router)
app.include_router(integrations.router)
app.include_router(ad_zones.router)
app.include_router(forwarding_probe.router)
app.include_router(alerts.router)
app.include_router(users.router)
app.include_router(access_control.router)
app.include_router(journals.router)
app.include_router(monitoring.router)
app.include_router(feeds.router)


@app.middleware("http")
async def audit_actions(request: Request, call_next):
    if not request.url.path.startswith("/api/v1/"):
        return await call_next(request)
    principal = users.principal_from_cookie(request.cookies.get(auth.COOKIE, ""))
    response = await call_next(request)
    action = journals.AUDIT_ACTIONS.get((request.method, request.url.path))
    if request.url.path.startswith("/api/v1/users/"):
        action = {"PATCH": "Изменение пользователя", "DELETE": "Удаление пользователя"}.get(request.method, action)
        if request.method == "GET" and request.url.path.endswith("/sessions"):
            action = "Просмотр сессий пользователя"
        if request.method == "POST" and "/sessions/" in request.url.path and request.url.path.endswith("/revoke"):
            action = ("Завершение всех сессий пользователя" if request.url.path.endswith("/all/revoke")
                      else "Завершение сессии пользователя")
        if request.method == "POST" and request.url.path.endswith("/mfa/reset"):
            action = "Сброс двухфакторной защиты пользователя"
    if request.url.path.startswith("/api/v1/access/roles"):
        action = {"POST": "Создание роли", "PATCH": "Изменение роли", "DELETE": "Удаление роли"}.get(request.method, action)
    if request.url.path.startswith("/api/v1/auth/sessions/") and request.method == "DELETE":
        action = "Завершение сессии"
    if request.url.path.startswith("/api/v1/alerts/") and request.url.path.endswith("/ack") and request.method == "POST":
        action = "Подтверждение оповещения"
    if request.url.path == "/api/v1/access/security-policy" and request.method == "PUT":
        action = "Изменение политики безопасности"
    login_path = request.url.path in {"/api/v1/auth/login", "/api/v1/auth/mfa/login"}
    if login_path and response.status_code == 202:
        action = "Проверка пароля · ожидается 2FA"
    if action and (response.status_code < 300 or login_path):
        if request.url.path.endswith("/login"):
            actor = response.headers.get("X-Console-Actor", "Гость") if response.status_code == 204 else "Гость"
        else:
            actor = principal["username"] if principal else "API"
        await run_in_threadpool(journals.record, action, actor, response.status_code)
    return response


@app.middleware("http")
async def authorize_console_roles(request: Request, call_next):
    """Require a valid role cookie and nginx-authenticated role on all console APIs."""
    path = request.url.path
    method = request.method.upper()
    if (not path.startswith("/api/v1/")
            or path in {"/api/v1/auth/login", "/api/v1/auth/mfa/login", "/api/v1/auth/session", "/api/v1/auth/logout"}):
        return await call_next(request)

    principal = users.principal_from_cookie(request.cookies.get(auth.COOKIE, ""))
    if principal is None:
        from fastapi.responses import JSONResponse
        return JSONResponse({"detail": "login_required"}, status_code=401)
    if principal.get("enrollment_only") and (method, path) not in {
        ("GET", "/api/v1/users/me"), ("GET", "/api/v1/access/capabilities"),
        ("GET", "/api/v1/auth/security"), ("POST", "/api/v1/auth/security/totp/setup"),
        ("POST", "/api/v1/auth/security/totp/confirm"),
    }:
        from fastapi.responses import JSONResponse
        return JSONResponse({"detail": "mfa_enrollment_required"}, status_code=403)
    role = principal.get("role")
    forwarded_role = request.headers.get("x-console-role")
    if role not in access_control.role_catalog() or forwarded_role != role:
        from fastapi.responses import JSONResponse
        return JSONResponse({"detail": "invalid_role_context"}, status_code=403)

    if cluster.replica() and method not in {"GET", "HEAD", "OPTIONS"} and path.startswith(
            ("/api/v1/users", "/api/v1/access", "/api/v1/auth/security/", "/api/v1/backup/full")):
        from fastapi.responses import JSONResponse
        return JSONResponse({"detail": "replica_read_only"}, status_code=409)

    # Every authenticated account may inspect its own capabilities and profile.
    if (path in {"/api/v1/access/capabilities", "/api/v1/users/me", "/api/v1/auth/security", "/api/v1/auth/sessions"}
            or path.startswith(("/api/v1/auth/security/", "/api/v1/auth/sessions/"))):
        return await call_next(request)

    if path in {"/api/v1/cluster", "/api/v1/cluster/monitor"}:
        return await call_next(request)
    if cluster.replica() and method not in {"GET", "HEAD", "OPTIONS"} and (
        path.startswith(("/api/v1/dns/settings", "/api/v1/dns/backups", "/api/v1/dns/feed-refresh",
                         "/api/v1/integrations", "/api/v1/settings/clickhouse/retention", "/api/v1/alerts/settings",
                         "/api/v1/dns/revisions"))):
        from fastapi.responses import JSONResponse
        return JSONResponse({"detail": "replica_read_only"}, status_code=409)
    permission = None
    if path.startswith("/api/v1/users"):
        permission = "users_manage" if path == "/api/v1/users" or path.startswith("/api/v1/users/") and path != "/api/v1/users/me" else "dns_read"
    elif path == "/api/v1/access/capabilities":
        permission = "dns_read"
    elif path.startswith("/api/v1/access/roles"):
        if path == "/api/v1/access/roles" and method == "GET":
            if (access_control.has_permission(principal, "roles_manage")
                    or access_control.has_permission(principal, "users_manage")):
                permission = ("roles_manage" if access_control.has_permission(principal, "roles_manage")
                              else "users_manage")
            else:
                permission = "roles_manage"
        else:
            permission = "roles_manage"
    elif path.startswith("/api/v1/access/security-policy"):
        permission = "security_policy_manage"
    elif path.startswith("/api/v1/backup/full/"):
        required = ("users_manage", "roles_manage", "security_policy_manage")
        if all(access_control.has_permission(principal, item) for item in required):
            return await call_next(request)
        permission = "__full_backup_forbidden__"
    elif path.startswith("/api/v1/integrations"):
        permission = "security_policy_manage"
    elif path.startswith("/api/v1/certificates"):
        permission = "security_policy_manage"
    elif path.startswith("/api/v1/alerts"):
        if path == "/api/v1/alerts/settings":
            permission = ("dns_read" if method == "GET" and access_control.has_permission(principal, "dns_read")
                          else "security_policy_manage")
        else:
            permission = "dns_read" if method == "GET" else "dns_write"
    elif path in {"/api/v1/settings/clickhouse", "/api/v1/settings/clickhouse/retention"}:
        permission = "clickhouse_manage"
    elif path == "/api/v1/dns/settings":
        permission = "dns_write" if method in {"PUT", "PATCH", "POST"} else "dns_read"
    elif path.startswith("/api/v1/dns/backups/"):
        permission = "dns_read" if method == "GET" else "dns_write"
    elif path == "/api/v1/dns/cache/flush":
        permission = "cache_flush"
    elif path == "/api/v1/dns/feed-refresh":
        permission = "feeds_update"
    elif path.startswith("/api/v1/analytics/"):
        permission = "analytics_read"
    elif path == "/api/v1/audit":
        permission = "audit_read"
    elif path.startswith("/api/v1/dns/") or path == "/api/v1/policy/lookup" or path == "/api/v1/settings/access":
        permission = "dns_read"
    elif path.startswith("/api/v1/") and method in {"GET", "HEAD", "OPTIONS"}:
        permission = "dns_read"
    if permission is None or not access_control.has_permission(principal, permission):
        from fastapi.responses import JSONResponse
        return JSONResponse({"detail": "insufficient_permission"}, status_code=403)

    return await call_next(request)


@app.middleware("http")
async def protect_control_plane_restore(request: Request, call_next):
    path = request.url.path
    if not path.startswith("/api/v1/"):
        return await call_next(request)
    if not full_backup.begin_mutation():
        from fastapi.responses import JSONResponse
        return JSONResponse({"detail": "full_restore_in_progress"}, status_code=503,
                            headers={"Retry-After": "3", "Cache-Control": "no-store",
                                     "X-Content-Type-Options": "nosniff"})
    try:
        request.state.control_plane_registered = True
        response = await call_next(request)
        # Console responses can contain account details, DNS history or policy data.
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response
    finally:
        if getattr(request.state, "control_plane_registered", False):
            request.state.control_plane_registered = False
            full_backup.end_mutation()


class LookupRequest(BaseModel):
    domain: str = Field(examples=["ads.example.org"])
    client_ip: str = Field(examples=["192.0.2.10"])
    qtype: str = Field(default="A", examples=["A"])


class RuleReference(BaseModel):
    id: str | None
    name: str


class MatchedRule(RuleReference):
    action: Action


class LookupResult(BaseModel):
    domain: str
    action: Action
    final_rule: RuleReference
    matches: list[MatchedRule]
    categories: list[str]


class TrafficBucket(BaseModel):
    start: datetime
    queries: int
    blocked: int
    cache_hits: int
    cache_known: int
    latency_p95_ms: float | None = None
    latency_p50_ms: float | None = None
    latency_p99_ms: float | None = None


class TrafficReport(BaseModel):
    start: datetime
    end: datetime
    bucket_seconds: float
    buckets: list[TrafficBucket]
    latency_p95_ms: float | None = None
    latency_p50_ms: float | None = None
    latency_p99_ms: float | None = None


@lru_cache(maxsize=1)
def policy(blacklist: tuple[str, ...], allowlist: tuple[str, ...], local_names: tuple[str, ...],
           category_rules: tuple[tuple[str, tuple[str, ...], bool], ...],
           custom_rules: tuple[tuple[str, Action, tuple[str, ...], tuple[str, ...], tuple[str, ...], UUID], ...],
           ) -> PolicyEngine:
    rules = []
    if local_names:
        rules.append(Rule("Local DNS record", Action.ALLOW, 0, domains=local_names))
    for position, (name, action, domains, networks, qtypes, rule_id) in enumerate(custom_rules, start=1):
        rules.append(Rule(name, action, position, domains, networks, qtypes, rule_id=rule_id))
    if allowlist:
        rules.append(Rule("DNS allowlist", Action.ALLOW, 1000, domains=tuple(f".{name}" for name in allowlist)))
    if blacklist:
        rules.append(
            Rule("DNS blacklist", Action.BLOCK, 1001, domains=tuple(f".{name}" for name in blacklist))
        )
    for position, (name, domains, blocks) in enumerate(category_rules, start=1002):
        action = Action.BLOCK if blocks else Action.LOG_CONTINUE
        rules.append(Rule(name, action, position, domains=tuple(f".{domain}" for domain in domains)))
    return PolicyEngine(rules)


@app.get("/healthz", tags=["Health"])
def healthcheck() -> dict[str, str]:
    return {"status": "ok", "service": "kontur-dns-api"}


@app.post("/api/v1/policy/lookup", response_model=LookupResult, tags=["Policy"])
def policy_lookup(request: LookupRequest) -> dict:
    try:
        config = dns_settings.applied_settings()
        domains = set(config.blacklist)
        imported = feeds.read_json(feeds.DOMAINS_FILE).get("sources", {})
        for feed in config.feeds:
            if feed.enabled:
                domains.update(imported.get(feed.url, []))
        blacklist = tuple(sorted(domains)) if config.blocking_enabled else ()
        rules = []
        for group in config.categories:
            domains = set(group.domains)
            if group.subscription and group.subscription.enabled:
                domains.update(imported.get(group.subscription.url, []))
            if domains:
                rules.append((group.name, tuple(sorted(domains)), group.block and config.blocking_enabled))
        local_names = tuple(sorted({row.name for row in config.local_records}))
        category_domains = {name: domains for name, domains, _ in rules}
        custom_rules = []
        for rule in config.rules:
            if not rule.enabled or (rule.action == "block" and not config.blocking_enabled):
                continue
            targets = ()
            if rule.target_type == "category":
                if rule.target not in category_domains:
                    continue
                targets = category_domains[rule.target]
            elif rule.target_type == "domain":
                targets = (rule.target,)
            custom_rules.append((
                rule.name, Action(rule.action), tuple(f".{name}" for name in targets),
                tuple(rule.source_networks), (rule.qtype,) if rule.qtype else (), rule.id,
            ))
        decision = policy(blacklist, config.active_allowlist(), local_names, tuple(rules), tuple(custom_rules)).lookup(
            domain=request.domain, client_ip=request.client_ip, qtype=request.qtype
        )
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    return {
        "domain": decision.normalized_domain,
        "action": decision.action,
        "categories": [
            name for name, domains, _ in rules
            if any(decision.normalized_domain == domain or decision.normalized_domain.endswith("." + domain)
                   for domain in domains)
        ],
        "final_rule": (
            {"id": str(decision.final_rule_id), "name": decision.final_rule_name}
            if decision.final_rule_id
            else {"id": None, "name": "Default Allow"}
        ),
        "matches": [
            {"id": str(match.rule_id), "name": match.rule_name, "action": match.action}
            for match in decision.matched_rules
        ],
    }


@app.get("/api/v1/analytics/health", tags=["Analytics"])
def analytics_health() -> dict[str, str]:
    if not storage.CONFIG.exists():
        return {"status": "not_configured"}
    try:
        storage.client().command("SELECT 1")
    except Exception as error:  # connection errors are intentionally not exposed to the client
        return {"status": "unavailable", "detail": type(error).__name__}
    return {"status": "ok"}


@app.get("/api/v1/analytics/overview", tags=["Analytics"])
def analytics_overview(
    from_ts: datetime = Query(default_factory=lambda: datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)),
    to_ts: datetime = Query(default_factory=lambda: datetime.now(UTC)),
) -> dict:
    if not storage.CONFIG.exists():
        raise HTTPException(status_code=503, detail="analytics_unavailable: ClickHouse is not configured")
    if from_ts.utcoffset() is None or to_ts.utcoffset() is None:
        raise HTTPException(status_code=422, detail="timestamps must include a timezone")
    if to_ts <= from_ts:
        raise HTTPException(status_code=422, detail="to_ts must be later than from_ts")
    try:
        rows = storage.client().query(
            """
            SELECT count(), countIf(action = 'block'), countIf(cache_hit = 1)
            FROM dns_events
            WHERE timestamp >= fromUnixTimestamp64Milli({from_ms:Int64}, 'UTC')
              AND timestamp < fromUnixTimestamp64Milli({to_ms:Int64}, 'UTC')
            """,
            parameters={"from_ms": int(from_ts.timestamp() * 1000),
                        "to_ms": int(to_ts.timestamp() * 1000)},
        ).first_row
    except Exception as error:
        raise HTTPException(status_code=503, detail="analytics_unavailable") from error
    total, blocked, cached = rows
    return {"from": from_ts, "to": to_ts, "queries": total, "blocked": blocked, "cache_hits": cached}


# Bound concurrent reads and spill large domain rankings on small hosts.
_ANALYTICS_READ = {
    "max_execution_time": 10, "max_threads": 1, "max_block_size": 8192,
    "max_bytes_before_external_group_by": 32 * 1024 * 1024,
}


def _analytics_window(hours, until_ms=None, span=None):
    """Bound custom reports to 24 equal buckets and seven days of data."""
    now = datetime.now(UTC)
    now = now.replace(microsecond=now.microsecond // 1000 * 1000)
    if span is None and until_ms is None:
        return now - timedelta(hours=int(hours)), now, {}
    if (type(span) not in (int, float) or not 1 <= span <= 604800
            or round(span * 1000) / 1000 != span
            or type(until_ms) is not int
            or not round(span * 1000) <= until_ms <= int(now.timestamp() * 1000) + 60000):
        raise HTTPException(status_code=422, detail="invalid_analytics_window")
    end = datetime.fromtimestamp(until_ms / 1000, UTC)
    return end - timedelta(seconds=span), end, {"until_ms": until_ms, "span": span}


@app.get("/api/v1/analytics/traffic", tags=["Analytics"])
def analytics_traffic(
    hours: Literal["6", "24", "168"] = "24",
    source: Literal["all", "powerdns"] = "all",
    until_ms: int | None = None, span: float | None = None,
) -> TrafficReport:
    """Return DNS activity in UTC buckets, including intervals with no events."""
    start, end, custom = _analytics_window(hours, until_ms, span)
    if cluster.uses_master():
        return TrafficReport.model_validate(cluster.query_master("traffic", hours=hours, **custom))
    if not storage.CONFIG.exists():
        raise HTTPException(status_code=503, detail="analytics_unavailable: ClickHouse is not configured")
    duration_ms = round((span or int(hours) * 3600) * 1000)
    start_ms = int(start.timestamp() * 1000)
    try:
        rows = storage.client().query(
            """
            SELECT
                intDiv((toUnixTimestamp64Milli(timestamp) - {start_ms:Int64}) * 24, {duration_ms:Int64})
                    AS bucket,
                grouping(bucket) AS is_total,
                count(),
                countIf(action = 'block'),
                countIf(cache_hit = 1),
                count(cache_hit),
                countIf(startsWith(sensor_name, 'powerdns-') AND isNotNull(response_time_ms)),
                quantilesTDigestIf(0.5, 0.95, 0.99)(response_time_ms,
                    startsWith(sensor_name, 'powerdns-') AND isNotNull(response_time_ms))
            FROM dns_events
            WHERE timestamp >= fromUnixTimestamp64Milli({start_ms:Int64}, 'UTC')
              AND timestamp < fromUnixTimestamp64Milli({end_ms:Int64}, 'UTC')
              AND ({source:String} = 'all' OR startsWith(sensor_name, 'powerdns-'))
            GROUP BY GROUPING SETS ((bucket), ())
            ORDER BY bucket
            """,
            parameters={
                "start_ms": start_ms,
                "end_ms": start_ms + duration_ms,
                "duration_ms": duration_ms,
                "source": source,
            },
            settings=_ANALYTICS_READ.copy(),
        ).result_rows
    except Exception as error:
        raise HTTPException(status_code=503, detail="analytics_unavailable") from error
    counts = {bucket: values for bucket, total, *values in rows if not total}
    latency = next((percentiles for _, total, *_, samples, percentiles in rows if total and samples), None)
    buckets = []
    for index in range(24):
        queries, blocked, cache_hits, cache_known, samples, percentiles = counts.get(
            index, (0, 0, 0, 0, 0, None),
        )
        buckets.append(TrafficBucket(
            # First millisecond assigned to this bucket by the SQL floor division.
            start=start + timedelta(milliseconds=(index * duration_ms + 23) // 24),
            queries=queries,
            blocked=blocked,
            cache_hits=cache_hits,
            cache_known=cache_known,
            latency_p50_ms=percentiles[0] if samples else None,
            latency_p95_ms=percentiles[1] if samples else None,
            latency_p99_ms=percentiles[2] if samples else None,
        ))
    return TrafficReport(
        start=start, end=end, bucket_seconds=duration_ms / 24000, buckets=buckets,
        latency_p50_ms=latency[0] if latency else None,
        latency_p95_ms=latency[1] if latency else None,
        latency_p99_ms=latency[2] if latency else None,
    )


@app.get("/api/v1/analytics/dashboard", tags=["Analytics"])
def analytics_dashboard(hours: Literal["6", "24", "168"] = "24",
                        until_ms: int | None = None, span: float | None = None) -> dict:
    """Return the ranked and categorical data used by the DNS dashboard."""
    start, end, custom = _analytics_window(hours, until_ms, span)
    if cluster.uses_master():
        return cluster.query_master("dashboard", hours=hours, **custom)
    if not storage.CONFIG.exists():
        raise HTTPException(status_code=503, detail="analytics_unavailable")
    parameters = {
        "start_ms": int(start.timestamp() * 1000),
        "end_ms": int(end.timestamp() * 1000),
    }
    window = """
        timestamp >= fromUnixTimestamp64Milli({start_ms:Int64}, 'UTC')
        AND timestamp < fromUnixTimestamp64Milli({end_ms:Int64}, 'UTC')
        AND startsWith(sensor_name, 'powerdns-')
    """
    client = storage.client()
    try:
        query_types = client.query(
            f"SELECT query_type, count() AS total FROM dns_events WHERE {window} "
            "GROUP BY query_type ORDER BY total DESC LIMIT 8",
            parameters=parameters, settings=_ANALYTICS_READ.copy(),
        ).result_rows
        response_codes = client.query(
            f"SELECT response_code, count() AS total FROM dns_events WHERE {window} "
            "GROUP BY response_code ORDER BY total DESC LIMIT 8",
            parameters=parameters, settings=_ANALYTICS_READ.copy(),
        ).result_rows
        upstreams = client.query(
            f"SELECT tupleElement(upstream, 1) AS server, count() AS total, "
            f"avgIf(tupleElement(upstream, 2), tupleElement(upstream, 2) > 0) AS latency_ms "
            f"FROM dns_events ARRAY JOIN arrayZip(upstream_servers, upstream_latency_ms) AS upstream "
            f"WHERE {window} GROUP BY server ORDER BY total DESC LIMIT 6",
            parameters=parameters, settings=_ANALYTICS_READ.copy(),
        ).result_rows
        clients = client.query(
            f"SELECT replaceOne(toString(client_ip), '::ffff:', '') AS client, "
            f"count() AS queries, countIf(action = 'block') AS blocked FROM dns_events WHERE {window} "
            "GROUP BY client_ip ORDER BY queries DESC LIMIT 8",
            parameters=parameters, settings=_ANALYTICS_READ.copy(),
        ).result_rows
        blocked_clients = client.query(
            f"SELECT replaceOne(toString(client_ip), '::ffff:', '') AS client, "
            f"countIf(action = 'block') AS blocked FROM dns_events WHERE {window} AND action = 'block' "
            "GROUP BY client_ip ORDER BY blocked DESC LIMIT 8",
            parameters=parameters, settings=_ANALYTICS_READ.copy(),
        ).result_rows
        domains = client.query(
            f"SELECT domain, count() AS queries, countIf(action = 'block') AS blocked "
            f"FROM dns_events WHERE {window} AND domain != '' GROUP BY domain "
            "ORDER BY queries DESC LIMIT 8",
            parameters=parameters, settings=_ANALYTICS_READ.copy(),
        ).result_rows
        blocked_domains = client.query(
            f"SELECT domain, count() AS blocked FROM dns_events "
            f"WHERE {window} AND action = 'block' AND domain != '' GROUP BY domain "
            "ORDER BY blocked DESC LIMIT 8",
            parameters=parameters, settings=_ANALYTICS_READ.copy(),
        ).result_rows
        sources = client.query(
            f"SELECT multiIf(cache_hit = 1, 'Пакетный кэш', action = 'block', 'Правило блокировки', "
            "notEmpty(upstream_servers), 'Внешний DNS', outgoing_queries = 0, 'DNS-кэш или локальная запись', "
            f"'Нет данных') AS source, count() AS total FROM dns_events WHERE {window} "
            "AND (cache_hit = 1 OR action = 'block' OR notEmpty(upstream_servers) OR outgoing_queries = 0) "
            "GROUP BY source ORDER BY total DESC",
            parameters=parameters, settings=_ANALYTICS_READ.copy(),
        ).result_rows
    except Exception as error:
        raise HTTPException(status_code=503, detail="analytics_unavailable") from error
    return {
        "query_types": [{"name": name, "count": count} for name, count in query_types],
        "response_codes": [{"name": name, "count": count} for name, count in response_codes],
        "upstreams": [{"name": name, "count": count, "avg_latency_ms": latency}
                      for name, count, latency in upstreams],
        "clients": [{"name": name, "queries": queries, "blocked": blocked}
                    for name, queries, blocked in clients],
        "blocked_clients": [{"name": name, "blocked": count} for name, count in blocked_clients],
        "domains": [{"name": name, "queries": queries, "blocked": blocked}
                    for name, queries, blocked in domains],
        "blocked_domains": [{"name": name, "blocked": count} for name, count in blocked_domains],
        "sources": [{"name": name, "count": count} for name, count in sources],
        "start": start,
        "end": end,
    }


@app.get("/api/v1/settings/access", tags=["Settings"])
def settings_access(dns_console_session: str = Cookie(default="")) -> dict[str, bool | str]:
    principal = users.principal_from_cookie(dns_console_session)
    role = principal["role"] if principal else ""
    permissions = access_control.role_permissions(role)
    can_write = "dns_write" in permissions
    return {"can_write": can_write, "role": role,
            "id": principal["id"] if principal else "",
            "username": principal["username"] if principal else "",
            "can_manage_users": "users_manage" in permissions,
            "can_manage_clickhouse": "clickhouse_manage" in permissions}


@app.get("/api/v1/settings/clickhouse", tags=["Settings"])
def clickhouse_connection() -> storage.ClickHouseConnection | None:
    try:
        return storage.ClickHouseConnection.model_validate_json(storage.CONFIG.read_bytes())
    except FileNotFoundError:
        return None


def retention_policy(change: storage.RetentionChange | None = None) -> dict[str, int]:
    with storage.setup_lock:
        if not storage.CONFIG.exists():
            raise HTTPException(404, "clickhouse_not_configured")
        try:
            client = storage.admin_client()
            current = storage.retention_days(client)
            if not current:
                raise HTTPException(409, "unsupported_retention")
            if change and change.expected_days != current:
                raise HTTPException(409, "retention_changed")
            if change and change.days < current and not change.confirm_shortening:
                raise HTTPException(409, "confirm_shortening")
            if change and change.days != current:
                client.command(f"ALTER TABLE dns_events MODIFY TTL timestamp + INTERVAL {change.days} DAY")
                current = storage.retention_days(client)
                if current != change.days:
                    raise HTTPException(502, "retention_unverified")
            return {"days": current}
        except HTTPException:
            raise
        except Exception as error:
            raise HTTPException(502, "retention_unavailable") from error


@app.get("/api/v1/settings/clickhouse/retention", tags=["Settings"])
def get_retention() -> dict[str, int]:
    return retention_policy()


@app.put("/api/v1/settings/clickhouse/retention", tags=["Settings"])
def set_retention(change: storage.RetentionChange, x_setup_token: str = Header(default="")) -> dict[str, int]:
    dns_settings.require_setup_token(x_setup_token)
    return retention_policy(change)


@app.put("/api/v1/settings/clickhouse", tags=["Settings"])
def configure_clickhouse(
    settings: storage.ClickHouseSettings,
    x_setup_token: str = Header(default=""),
    dns_console_session: str = Cookie(default=""),
) -> dict[str, str]:
    """Check credentials, initialize the analytics schema, and save the connection."""
    dns_settings.require_setup_token(x_setup_token)
    with users.security_transaction():
        access_control.require_permission(users.require_current_session(dns_console_session), "clickhouse_manage")
    if cluster.replica():
        full_backup._admin(dns_console_session)
        if (storage.STATE / "analytics-inflight.json").exists() and cluster.load().get("destination") == "paused":
            raise HTTPException(409, "delivery_pending")
        if cluster.load().get("destination") == "direct":
            raise HTTPException(409, "pause_delivery_first")
    with storage.setup_lock:
        try:
            client = storage.connect(settings)
        except Exception as error:
            raise HTTPException(status_code=502, detail="clickhouse_connection_failed") from error
        try:
            storage.initialize(client, settings.database)
        except Exception as error:
            raise HTTPException(status_code=502, detail="clickhouse_initialization_failed") from error
        finally:
            client.close()
        try:
            storage.validate_role_clients(settings)
        except ValueError as error:
            raise HTTPException(status_code=422, detail="clickhouse_role_permissions_invalid") from error
        except Exception as error:
            raise HTTPException(status_code=502, detail="clickhouse_role_connection_failed") from error
        with users.security_transaction():
            principal = users.require_current_session(dns_console_session)
            access_control.require_permission(principal, "clickhouse_manage")
            storage.save_settings(settings)
    return {"status": "ok"}

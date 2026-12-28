"""Stateful operational alerts; evaluation stays outside the DNS data path."""
from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
import hashlib
import json
import logging
from math import ceil, isfinite
from threading import RLock

from fastapi import APIRouter, Cookie, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool

from . import state_db
from . import access_control, dns_settings, feeds, storage

router = APIRouter(prefix="/api/v1/alerts", tags=["Alerts"])
LOCK = RLock()
LIMIT = 200
EXPORT_LIMIT = 4096
EXPORT_BATCH = 64
LOG = logging.getLogger(__name__)


class AlertSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = True
    dns_unavailable: bool = True
    feeds_failed: bool = True
    latency_enabled: bool = True
    latency_p95_ms: float = Field(default=500, ge=1, le=60000)
    servfail_enabled: bool = True
    servfail_percent: float = Field(default=5, ge=0.1, le=100)
    window_minutes: int = Field(default=5, ge=1, le=60)
    minimum_samples: int = Field(default=20, ge=1, le=10000)
    unavailable_grace_seconds: int = Field(default=30, ge=0, le=300)
    evaluation_interval_seconds: int = Field(default=30, ge=5, le=300)


def read_settings() -> AlertSettings:
    try:
        return AlertSettings.model_validate_json(state_db.read(storage.STATE / "alert-settings.json"))
    except FileNotFoundError:
        return AlertSettings()


def _state() -> dict:
    try:
        return json.loads(state_db.read(storage.STATE / "alerts.json"))
    except FileNotFoundError:
        return {"updated_at": None, "events": [], "metrics": None, "evaluation_error": None}


def _save(state):
    storage.write_private(storage.STATE / "alerts.json", json.dumps(state, ensure_ascii=False, separators=(",", ":")))


def _principal(cookie, permission, *alternatives):
    from . import users
    principal = users.principal_from_cookie(cookie)
    if principal and any(access_control.has_permission(principal, item) for item in alternatives):
        return principal
    return access_control.require_permission(principal, permission)


def _recent_metrics(settings: AlertSettings, now: datetime) -> dict:
    if storage.CONFIG.exists():
        try:
            row = storage.client().query("""
                SELECT count(), quantileTDigest(0.95)(response_time_ms), countIf(response_code='SERVFAIL')
                FROM dns_events
                WHERE timestamp >= now('UTC') - toIntervalMinute({minutes:UInt16})
                  AND startsWith(sensor_name, 'powerdns-')
            """, parameters={"minutes": settings.window_minutes}).result_rows[0]
            return {"samples": row[0], "latency_p95_ms": row[1] if row[0] else None,
                    "servfail_percent": row[2] / row[0] * 100 if row[0] else None,
                    "source": "clickhouse", "window_minutes": settings.window_minutes, "partial": False}
        except Exception as error:
            LOG.warning("Using local DNS metrics (%s)", type(error).__name__)
    since = now - timedelta(minutes=settings.window_minutes)
    try:
        events = json.loads((dns_settings.STATUS / "queries.json").read_bytes()).get("events", [])
    except FileNotFoundError:
        events = []
    selected = []
    for event in events:
        try:
            stamp = datetime.fromisoformat(event["time"].replace("Z", "+00:00"))
            if stamp.tzinfo is not None and since <= stamp <= now:
                selected.append(event)
        except (ValueError, KeyError, TypeError):
            continue
    latencies = []
    for event in selected:
        try:
            latency = float(event["latency_ms"])
            if isfinite(latency) and latency >= 0:
                latencies.append(latency)
        except (TypeError, ValueError, KeyError):
            continue
    latencies.sort()
    count = len(selected)
    return {"samples": count, "latency_p95_ms": latencies[max(0, ceil(len(latencies) * .95) - 1)] if latencies else None,
            "servfail_percent": sum(event.get("rcode") == "SERVFAIL" for event in selected) / count * 100 if count else None,
            "source": "journal", "window_minutes": settings.window_minutes, "partial": True}


def conditions(settings: AlertSettings, runtime: dict, metrics: dict, feed_status: dict, now: datetime) -> dict:
    found = {}
    if not settings.enabled:
        return found
    observed = runtime.get("_unavailable_since", now.timestamp())
    updated = runtime.get("updated_at")
    if isinstance(updated, (float, int)) and runtime.get("state") == "offline":
        observed = min(observed, updated)
    stale = now.timestamp() - observed >= settings.unavailable_grace_seconds
    failed = runtime.get("state") == "error" or bool(runtime.get("error"))
    if settings.dns_unavailable and (failed or (runtime.get("state") in {"offline", "starting"} and stale)):
        found["dns"] = {"severity": "critical", "title": "Ошибка конфигурации DNS" if failed else "DNS-сервис недоступен",
            "message": "Резолвер сообщил об ошибке применения настроек. Проверьте журнал и сохранённую версию." if failed else "Нет актуального подтверждения работы резолвера. Проверьте контейнер DNS и сетевую доступность."}
    sufficient = metrics.get("samples", 0) >= settings.minimum_samples
    latency = metrics.get("latency_p95_ms")
    if settings.latency_enabled and sufficient and latency is not None and latency > settings.latency_p95_ms:
        found["latency"] = {"severity": "warning", "title": "Высокая задержка DNS",
                            "message": f"p95 {latency:.1f} мс при пороге {settings.latency_p95_ms:g} мс; запросов в выборке: {metrics['samples']}."}
    ratio = metrics.get("servfail_percent")
    if settings.servfail_enabled and sufficient and ratio is not None and ratio > settings.servfail_percent:
        found["servfail"] = {"severity": "warning", "title": "Рост ошибок SERVFAIL",
                             "message": f"SERVFAIL: {ratio:.1f}% при пороге {settings.servfail_percent:g}%; запросов в выборке: {metrics['samples']}."}
    if settings.feeds_failed:
        configured = dns_settings.settings().settings
        active = {feed.url: feed.name for feed in configured.feeds if feed.enabled}
        active.update({group.subscription.url: group.name for group in configured.categories
                       if group.subscription is not None and group.subscription.enabled})
        for url, name in active.items():
            if feed_status.get(url, {}).get("error"):
                found["feed:" + hashlib.sha256(url.encode()).hexdigest()[:24]] = {
                    "severity": "warning", "title": "Не удалось обновить список",
                    "message": f"Источник «{name}»: последняя попытка загрузки завершилась ошибкой. Предыдущие загруженные данные продолжают использоваться."}
    return found


def evaluate_once():
    settings = read_settings()
    now = datetime.now(UTC)
    runtime = dns_settings.read_status()
    with LOCK:
        state = _state()
    if runtime.get("state") in {"offline", "starting"}:
        state["unavailable_since"] = state.get("unavailable_since") or now.timestamp()
        runtime["_unavailable_since"] = state["unavailable_since"]
    else:
        state["unavailable_since"] = None
    metrics = _recent_metrics(settings, now) if settings.enabled else {"samples": 0, "source": "disabled"}
    source = feeds.read_json(feeds.STATE_FILE) if settings.enabled else {}
    incoming = conditions(settings, runtime, metrics, source, now)
    with LOCK:
        # Preserve acknowledgements made while metrics were being collected.
        latest = _state()
        latest["unavailable_since"] = state["unavailable_since"]
        state = latest
        indexed = {event["key"]: event for event in state["events"]}
        stamp = now.isoformat()
        changed_events = []
        for key, details in incoming.items():
            previous = indexed.get(key)
            if previous is None:
                previous = {"id": hashlib.sha256(key.encode()).hexdigest()[:32], "key": key,
                            "first_seen_at": stamp, "occurrences": 0}
                indexed[key] = previous
            if previous.get("state") != "active":
                previous.update({"state": "active", "opened_at": stamp, "acknowledged_at": None,
                                 "acknowledged_by": None, "resolved_at": None,
                                 "occurrences": previous["occurrences"] + 1})
                changed_events.append(previous)
            previous.update({**details, "last_seen_at": stamp})
        uncertain = set()
        if settings.enabled:
            insufficient = metrics.get("samples", 0) < settings.minimum_samples
            if settings.latency_enabled and (insufficient or metrics.get("latency_p95_ms") is None):
                uncertain.add("latency")
            if settings.servfail_enabled and (insufficient or metrics.get("servfail_percent") is None):
                uncertain.add("servfail")
        metrics["insufficient_data"] = sorted(uncertain)
        for key, event in indexed.items():
            if key in uncertain:
                continue
            if key not in incoming and event.get("state") == "active":
                event.update({"state": "resolved", "resolved_at": stamp})
                changed_events.append(event)
        ordered = sorted(indexed.values(), key=lambda event: event.get("opened_at", event["first_seen_at"]), reverse=True)
        active = [event for event in ordered if event["state"] == "active"]
        resolved = [event for event in ordered if event["state"] != "active"]
        state.update({"updated_at": stamp, "events": (active + resolved)[:LIMIT], "metrics": metrics, "evaluation_error": None})
        pending = state.get("pending_exports", [])
        for event in changed_events:
            identity = event["id"] + ":" + str(event["occurrences"]) + ":" + event["state"]
            pending.append({"identity": identity, "event": {"time": stamp, "title": event["title"], "state": event["state"],
                "severity": event["severity"], "message": event["message"]}})
        overflow = max(0, len(pending) - EXPORT_LIMIT)
        if overflow:
            state["export_dropped"] = state.get("export_dropped", 0) + overflow
            LOG.error("Alert outbox full, dropped %d new notifications", overflow)
        state["pending_exports"] = pending[:EXPORT_LIMIT]
        _save(state)
    _flush_exports(pending[:EXPORT_LIMIT])


def _flush_exports(batch):
    # One unavailable destination must not block the other.
    from . import integrations
    if not batch:
        return
    blocked = set()
    sent = {"siem": 0, "webhook": 0}
    for item in batch:
        if all(channel in blocked or sent[channel] >= EXPORT_BATCH for channel in sent):
            break
        identity = item["identity"]
        event = integrations._event("alert", identity, item["event"])
        for channel, send, payload in (
            ("siem", integrations.enqueue, [event]),
            ("webhook", integrations.enqueue_webhook, event),
        ):
            if channel in blocked or item.get(channel) or sent[channel] >= EXPORT_BATCH:
                continue
            try:
                send("alert", identity, payload)
                sent[channel] += 1
                item[channel] = True
            except Exception as error:
                blocked.add(channel)
                LOG.warning("Alert %s export deferred (%s)", channel, type(error).__name__)
    # Re-read to preserve concurrent acknowledgements. Stable IDs deduplicate retries.
    with LOCK:
        state = _state()
        updated = {item["identity"]: item for item in batch}
        pending = [updated.get(item["identity"], item) for item in state["pending_exports"]]
        state["pending_exports"] = [item for item in pending
                                    if not (item.get("siem") and item.get("webhook"))]
        _save(state)


def cycle() -> int:
    from . import full_backup
    if not full_backup.begin_mutation():
        return 10
    try:
        try:
            evaluate_once()
        except Exception as error:
            if isinstance(error, HTTPException) and error.status_code == 503:
                return 10
            with LOCK:
                state = _state()
                state.update({"evaluation_error": type(error).__name__, "updated_at": datetime.now(UTC).isoformat()})
                _save(state)
            raise
        return read_settings().evaluation_interval_seconds
    finally:
        full_backup.end_mutation()


async def run():
    from . import cluster
    while True:
        if cluster.replica():
            await asyncio.sleep(10)
            continue
        interval = 10
        try:
            interval = await run_in_threadpool(cycle)
        except asyncio.CancelledError:
            raise
        except Exception as error:
            LOG.warning("Alert evaluation failed (%s)", type(error).__name__)
        await asyncio.sleep(interval)


@router.get("")
def list_alerts(dns_console_session: str = Cookie(default="")):
    _principal(dns_console_session, "dns_read")
    with LOCK:
        state = _state()
    return {"export_pending": len(state.get("pending_exports", [])), **{key: value for key, value in state.items() if key not in {"pending_exports", "unavailable_since"}}, "active_count": sum(row.get("state") == "active" for row in state["events"]),
            "unacknowledged_count": sum(row.get("state") == "active" and not row.get("acknowledged_at") for row in state["events"])}


@router.get("/settings")
def get_settings(dns_console_session: str = Cookie(default="")):
    _principal(dns_console_session, "dns_read", "security_policy_manage")
    return read_settings()


@router.put("/settings")
def put_settings(request: AlertSettings, dns_console_session: str = Cookie(default="")):
    _principal(dns_console_session, "security_policy_manage")
    with LOCK:
        storage.write_private(storage.STATE / "alert-settings.json", request.model_dump_json())
    return request


@router.post("/{alert_id}/ack")
def acknowledge(alert_id: str, dns_console_session: str = Cookie(default="")):
    principal = _principal(dns_console_session, "dns_write")
    with LOCK:
        state = _state()
        event = next((row for row in state["events"] if row["id"] == alert_id), None)
        if event is None:
            raise HTTPException(status_code=404, detail="alert_not_found")
        if event.get("state") != "active":
            raise HTTPException(status_code=409, detail="alert_already_resolved")
        if event.get("acknowledged_at"):
            return event
        event.update({"acknowledged_at": datetime.now(UTC).isoformat(), "acknowledged_by": principal["username"]})
        _save(state)
    return event

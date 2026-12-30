"""DNS configuration exports, checked restore and bounded revision history."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any, Literal

from fastapi import APIRouter, Cookie, Header, HTTPException, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.concurrency import run_in_threadpool

from . import dns_settings, storage

router = APIRouter(prefix="/api/v1/dns", tags=["DNS backups"])
HISTORY = storage.STATE / "dns-revisions"
HISTORY_LIMIT = 30
MAX_BYTES = 32 * 1024 * 1024
REVISION = re.compile(r"(?:[0-9a-f]{32}|initial)\Z")
LABELS = {
    "upstreams": "Серверы по умолчанию", "upstream_mode": "Выбор upstream",
    "forwarding": "Пересылки", "authoritative_zones": "Свои зоны",
    "blacklist": "Список блокировки", "allowlist": "Исключения блокировки",
    "temporary_allowlist": "Временные исключения",
    "feeds": "Внешние списки", "categories": "Категории доменов", "rules": "Правила DNS",
    "local_records": "Локальные записи", "blocking_enabled": "Блокировка",
    "client_transports": "Защищённые клиентские транспорты",
    "blocking_response": "Ответ при блокировке", "cache": "Кэш",
    "log_queries": "Журнал запросов", "geo_blocking": "Геоблокировка", "dga": "Защита DGA",
}


class Backup(BaseModel):
    model_config = ConfigDict(extra="forbid")
    format: Literal["kontur-dns-settings"]
    version: Literal[1]
    created_at: datetime
    source_revision: str = Field(min_length=1, max_length=128)
    settings: dict[str, Any]
    checksum_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def document(snapshot: dns_settings.Snapshot) -> dict:
    settings = snapshot.settings.model_dump(mode="json")
    return {"format": "kontur-dns-settings", "version": 1,
            "created_at": datetime.now(UTC).isoformat(), "source_revision": snapshot.revision,
            "settings": settings, "checksum_sha256": hashlib.sha256(canonical(settings)).hexdigest()}


def archive(snapshot: dns_settings.Snapshot, *, actor: str, source: str,
            restored_from: str | None = None) -> None:
    if not REVISION.fullmatch(snapshot.revision):
        raise OSError("invalid revision identifier")
    HISTORY.mkdir(parents=True, mode=0o700, exist_ok=True)
    path = HISTORY / (snapshot.revision + ".json")
    if path.exists():
        return
    backup = document(snapshot)
    entry = {"revision": snapshot.revision, "saved_at": backup["created_at"],
             "actor": actor, "source": source, "restored_from": restored_from, "backup": backup}
    with NamedTemporaryFile(mode="wb", dir=HISTORY, delete=False) as temporary:
        staged = Path(temporary.name)
        try:
            temporary.write(canonical(entry))
            temporary.close()
            staged.replace(path)
        finally:
            staged.unlink(missing_ok=True)


def discard(revision: str) -> None:
    try:
        (HISTORY / (revision + ".json")).unlink(missing_ok=True)
    except OSError:
        pass


def prune() -> None:
    # Preserve both the requested and the last working version even when an
    # operator saves repeatedly while a new configuration cannot be applied.
    protected = {dns_settings.settings().revision}
    applied = dns_settings.applied_snapshot()
    if applied:
        protected.add(applied.revision)
    try:
        paths = sorted(HISTORY.glob("*.json"), key=lambda path: path.stat().st_mtime_ns, reverse=True)
        kept = sum(path.stem in protected for path in paths)
        for path in paths:
            if path.stem in protected:
                continue
            if kept < HISTORY_LIMIT:
                kept += 1
            else:
                path.unlink(missing_ok=True)
    except OSError:
        # Retention failure cannot undo a configuration already published.
        pass


def read_entry(revision: str) -> dict:
    if not REVISION.fullmatch(revision):
        raise HTTPException(status_code=404, detail="dns_revision_not_found")
    try:
        return json.loads((HISTORY / (revision + ".json")).read_bytes())
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="dns_revision_not_found") from None
    except (ValueError, OSError):
        raise HTTPException(status_code=503, detail="dns_history_unavailable") from None


def unknown_keys(raw: Any, normalized: Any) -> bool:
    if isinstance(raw, dict) and isinstance(normalized, dict):
        return any(key not in normalized or unknown_keys(value, normalized[key]) for key, value in raw.items())
    if isinstance(raw, list) and isinstance(normalized, list):
        return any(unknown_keys(left, right) for left, right in zip(raw, normalized))
    return False


def checked_document(raw: Any) -> tuple[Backup, dns_settings.Settings]:
    try:
        backup = Backup.model_validate(raw)
        if backup.created_at.tzinfo is None:
            raise ValueError("missing timezone")
        checksum = hashlib.sha256(canonical(backup.settings)).hexdigest()
        if checksum != backup.checksum_sha256:
            raise HTTPException(status_code=422, detail="backup_checksum_mismatch")
        settings = dns_settings.Settings.model_validate(backup.settings)
        if unknown_keys(backup.settings, settings.model_dump(mode="json")):
            raise HTTPException(status_code=422, detail="backup_unknown_settings")
        return backup, settings
    except (ValidationError, ValueError, TypeError, OverflowError, RecursionError):
        raise HTTPException(status_code=422, detail="invalid_dns_backup") from None


async def read_document(request: Request) -> Any:
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > MAX_BYTES:
            raise HTTPException(status_code=413, detail="dns_backup_too_large")
    try:
        return json.loads(body)
    except (ValueError, RecursionError):
        raise HTTPException(status_code=422, detail="invalid_dns_backup") from None


def describe(value: Any) -> str:
    if isinstance(value, bool):
        return "Включено" if value else "Выключено"
    if isinstance(value, list):
        return str(len(value))
    if isinstance(value, dict):
        return ", ".join(f"{key}: {describe(item)}" for key, item in value.items())
    return {"balanced": "Распределение нагрузки", "parallel": "Параллельные запросы"}.get(str(value), str(value))


@router.get("/backups/export")
def export_backup(x_setup_token: str = Header(default="")) -> Response:
    dns_settings.require_setup_token(x_setup_token)
    backup = document(dns_settings.settings())
    stamp = datetime.now(UTC).strftime("%Y-%m-%d-%H%M%S")
    return Response(canonical(backup), media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="kontur-dns-{stamp}.json"',
                             "Cache-Control": "no-store"})


@router.post("/backups/validate")
async def validate_backup(request: Request, x_setup_token: str = Header(default="")) -> dict:
    dns_settings.require_setup_token(x_setup_token)
    backup, incoming = await run_in_threadpool(checked_document, await read_document(request))
    current = dns_settings.settings()
    dns_settings._advance_serials(incoming, current.settings)
    before, after = current.settings.model_dump(mode="json"), incoming.model_dump(mode="json")
    changes = [{"key": key, "label": LABELS.get(key, key), "before": describe(before[key]),
                "after": describe(value), "contents_changed": isinstance(value, list) and len(before[key]) == len(value)}
               for key, value in after.items() if before[key] != value]
    return {"base_revision": current.revision, "source_revision": backup.source_revision,
            "created_at": backup.created_at.isoformat(), "changes": changes,
            "summary": {key: len(after[key]) for key in ("rules", "authoritative_zones", "forwarding",
                                                        "categories", "feeds", "local_records")}}


@router.post("/backups/restore", response_model=dns_settings.Snapshot, status_code=202)
async def restore_backup(request: Request, expected_revision: str = Query(min_length=1, max_length=128),
                         x_setup_token: str = Header(default=""),
                         dns_console_session: str = Cookie(default="")) -> dns_settings.Snapshot:
    dns_settings.require_setup_token(x_setup_token)
    backup, incoming = await run_in_threadpool(checked_document, await read_document(request))
    return await run_in_threadpool(dns_settings.stage_settings, incoming,
                                  actor=dns_settings.session_actor(dns_console_session),
                                  source="restore", restored_from=backup.source_revision,
                                  expected_revision=expected_revision)


@router.get("/revisions")
def revisions(x_setup_token: str = Header(default="")) -> dict:
    dns_settings.require_setup_token(x_setup_token)
    with dns_settings.settings_lock:
        desired = dns_settings.settings()
        try:
            dns_settings_applied = dns_settings.applied_snapshot()
            archive(desired, actor="Система", source="baseline")
            if dns_settings_applied:
                archive(dns_settings_applied, actor="Система", source="baseline")
            prune()
            entries = [read_entry(path.stem) for path in HISTORY.glob("*.json") if REVISION.fullmatch(path.stem)]
        except OSError:
            raise HTTPException(status_code=503, detail="dns_history_unavailable") from None
    runtime = dns_settings.read_status()
    return {"desired_revision": desired.revision, "applied_revision": runtime.get("revision"),
            "runtime_state": runtime["state"], "runtime_error": runtime.get("error"),
            "limit": HISTORY_LIMIT,
            "revisions": [{key: entry.get(key) for key in ("revision", "saved_at", "actor", "source", "restored_from")}
                          for entry in sorted(entries, key=lambda row: row["saved_at"], reverse=True)]}


@router.get("/revisions/{revision}")
def revision_backup(revision: str, x_setup_token: str = Header(default="")) -> dict:
    dns_settings.require_setup_token(x_setup_token)
    backup = read_entry(revision)["backup"]
    checked_document(backup)
    return backup

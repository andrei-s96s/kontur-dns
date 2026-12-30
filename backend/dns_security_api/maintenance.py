"""Node-local encrypted snapshots and the administrator's rolling-update request."""
import asyncio
import json
import logging
import re
from datetime import UTC, datetime, timedelta
from threading import Lock
from time import time
from typing import Literal
from uuid import uuid4

from fastapi import APIRouter, Cookie, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from starlette.concurrency import run_in_threadpool

from . import account_security, cluster, full_backup, journals, releases, security_vault, storage

router = APIRouter(prefix="/api/v1/backup/full", tags=["Maintenance"])
LOCK = Lock()
CONTEXT = "daily-full-backup"
ARCHIVE = re.compile(r"kontur-\d{8}T\d{12}Z\.encrypted\.json")
VERSION = releases.VERSION


class Command(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal["enable", "disable", "create", "download", "update"]
    current_password: SecretStr = Field(min_length=1, max_length=1024)
    code: SecretStr = Field(default=SecretStr(""), max_length=128)
    passphrase: SecretStr | None = Field(default=None, min_length=12, max_length=1024)
    at: str = Field(default="02:00", pattern=r"^([01]\d|2[0-3]):[0-5]\d$")
    keep: int = Field(default=7, ge=1, le=30)
    filename: str = Field(default="", max_length=80)
    target: str = Field(default="", max_length=32)


def read(name):
    try:
        return json.loads((storage.STATE / name).read_bytes())
    except FileNotFoundError:
        return {}


def write(name, data):
    storage.write_private(storage.STATE / name, json.dumps(data))


def archives():
    folder = storage.STATE / "scheduled"
    return sorted((p for p in folder.glob("kontur-*.encrypted.json")
                   if ARCHIVE.fullmatch(p.name) and not p.is_symlink() and p.is_file()), reverse=True)


def create(config, now):
    password = security_vault.decrypt_secret(config["sealed"], CONTEXT)
    payload = full_backup.export_document()
    data = full_backup.encrypt_document(payload, password)
    folder = storage.STATE / "scheduled"
    folder.mkdir(mode=0o700, exist_ok=True)
    name = now.strftime("kontur-%Y%m%dT%H%M%S%fZ.encrypted.json")
    staged = folder / ("." + uuid4().hex)
    try:
        storage.write_file(staged, full_backup.canonical(data).decode())
        if full_backup.decrypt_document(json.loads(staged.read_bytes()), password) != payload:
            raise RuntimeError("backup verification failed")
        staged.replace(folder / name)
        full_backup._fsync_directory(folder)
    finally:
        staged.unlink(missing_ok=True)
    config.update(last_success=int(now.timestamp()), failed_at=None)
    write("schedule.json", config)
    for old in archives()[config["keep"]:]:
        old.unlink(missing_ok=True)


def tick(now):
    if not full_backup.begin_mutation():
        return
    try:
        with LOCK:
            config = read("schedule.json")
            if not config.get("sealed") or cluster.replica():
                return
            hour, minute = map(int, config["at"].split(":"))
            due = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
            if now < due:
                due -= timedelta(days=1)
            if config.get("last_success", 0) >= due.timestamp() or now.timestamp() < (config.get("failed_at") or 0) + 900:
                return
            try:
                create(config, now)
            except Exception:
                config["failed_at"] = int(now.timestamp())
                write("schedule.json", config)
                journals.record("Ошибка плановой копии", "system", 500)
                raise
            journals.record("Плановая зашифрованная копия", "system", 200)
    finally:
        full_backup.end_mutation()


async def run():
    while True:
        try:
            await run_in_threadpool(tick, datetime.now(UTC))
        except Exception as exc:
            logging.getLogger(__name__).error("Scheduled backup failed (%s)", type(exc).__name__)
        try:
            if cluster.load()["role"] == "master":
                await run_in_threadpool(releases.check)
        except Exception:
            logging.getLogger(__name__).exception("Release check failed")
        await asyncio.sleep(60)


def status():
    config = read("schedule.json")
    worker = read("update-worker.json")
    job = read("update-job.json")
    progress = read("update-progress.json")
    fresh = 0 <= time() - worker.get("seen", 0) < 180
    release = releases.summary()
    offer = release["available"] if worker.get("automatic") else worker.get("target")
    return {**release, "worker": fresh, "history": read("update-history.json").get("items", []),
            "enabled": bool(config.get("sealed")), "at": config.get("at", "02:00"), "keep": config.get("keep", 7),
            "last_success": config.get("last_success"), "failed_at": config.get("failed_at"),
            "files": [p.name for p in archives()], "offer": offer if fresh else None,
            "target": job.get("target"), "stage": (progress.get("stage") if job and progress.get("id") == job["id"]
                                                     else "queued" if job else "idle")}


@router.get("/maintenance")
def view(dns_console_session: str = Cookie(default="")):
    full_backup._admin(dns_console_session)
    with LOCK:
        return status()


@router.post("/maintenance/check")
def check_releases(dns_console_session: str = Cookie(default="")):
    full_backup._admin(dns_console_session)
    if cluster.load()["role"] != "master":
        raise HTTPException(409, "master_required")
    releases.check(manual=True)
    return releases.summary()


@router.get("/maintenance/release")
def available_release(dns_console_session: str = Cookie(default="")):
    full_backup._admin(dns_console_session)
    return {"available": releases.summary()["available"] if cluster.load()["role"] == "master" else None}


def execute(command, cookie):
    actor = full_backup._admin(cookie)
    generation = account_security.verify_sensitive_action(actor, command.current_password.get_secret_value(),
                                                         command.code.get_secret_value())
    with LOCK:
        principal = full_backup._admin(cookie)
        if principal["id"] != actor["id"] or generation != principal["generation"]:
            raise HTTPException(409, "mfa_state_changed")
        config = read("schedule.json")
        now = datetime.now(UTC)
        if command.action == "download":
            archive = next((p for p in archives() if p.name == command.filename), None)
            if not archive:
                raise HTTPException(404, "archive_not_found")
            return Response(archive.read_bytes(), media_type="application/json",
                            headers={"Content-Disposition": f'attachment; filename="{archive.name}"'})
        if cluster.replica():
            raise HTTPException(409, "replica_read_only")
        if command.action == "disable":
            config.pop("sealed", None)
            write("schedule.json", config)
        else:
            if command.action == "enable":
                if not command.passphrase:
                    raise HTTPException(422, "invalid_full_backup_request")
                config = {"at": command.at, "keep": command.keep,
                          "sealed": security_vault.encrypt_secret(command.passphrase.get_secret_value(), CONTEXT)}
            if not config.get("sealed"):
                raise HTTPException(409, "schedule_required")
            if command.action == "update":
                current = status()
                if (cluster.load()["role"] != "master" or not re.fullmatch(VERSION, command.target)
                        or command.target != current["offer"] or current["stage"] not in ("idle", "failed", "done")):
                    raise HTTPException(409, "update_unavailable")
            create(config, now)
            if command.action == "update":
                write("update-job.json", {"id": uuid4().hex, "target": command.target, "created": int(time())})
        return status()


@router.post("/maintenance")
async def change(request: Request, dns_console_session: str = Cookie(default="")):
    principal = await run_in_threadpool(full_backup._admin, dns_console_session)
    command = await full_backup._body(request, Command)
    result = await run_in_threadpool(execute, command, dns_console_session)
    label = {"enable": "Включение плановых копий", "disable": "Отключение плановых копий",
             "create": "Создание плановой копии вручную", "download": "Скачивание плановой копии",
             "update": "Запрос обновления кластера " + command.target}
    await run_in_threadpool(journals.record, label[command.action], principal["username"], 200)
    return result

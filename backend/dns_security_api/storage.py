from __future__ import annotations

import json
import os
import re
from functools import lru_cache
from pathlib import Path
from secrets import token_urlsafe
from tempfile import NamedTemporaryFile
from threading import Lock

import clickhouse_connect
from typing import Literal

from pydantic import BaseModel, Field, SecretStr, model_validator

STATE = Path(os.getenv("DNS_SECURITY_STATE_DIR", "/var/lib/dns-security"))
SETUP_TOKEN = STATE / "setup-token"
CONFIG = STATE / "clickhouse.json"
MIGRATION = Path(os.getenv(
    "DNS_SECURITY_MIGRATION",
    str(Path(__file__).resolve().parents[2] / "migrations/clickhouse/0001_initial.sql"),
))
setup_lock = Lock()


class ClickHouseConnection(BaseModel):
    host: str = Field(min_length=1, max_length=253, pattern=r"^[a-zA-Z0-9.:-]+$")
    port: int = Field(ge=1, le=65535)
    username: str = Field(min_length=1, max_length=128)
    secure: bool = True
    database: str = Field(default="dns_security", pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
    reader_username: str | None = Field(default=None, min_length=1, max_length=128)
    writer_username: str | None = Field(default=None, min_length=1, max_length=128)


class ClickHouseSettings(ClickHouseConnection):
    password: SecretStr
    reader_password: SecretStr | None = None
    writer_password: SecretStr | None = None

    @model_validator(mode="after")
    def require_complete_role_pairs(self):
        if (self.reader_username is None) != (self.reader_password is None):
            raise ValueError("reader username and password must be provided together")
        if (self.writer_username is None) != (self.writer_password is None):
            raise ValueError("writer username and password must be provided together")
        if (self.reader_username is None) != (self.writer_username is None):
            raise ValueError("reader and writer must be configured together")
        if self.reader_username and self.reader_username == self.writer_username:
            raise ValueError("reader and writer must use separate accounts")
        if self.reader_username and (self.reader_username == self.username or self.writer_username == self.username):
            raise ValueError("admin, reader and writer must use separate accounts")
        return self


def ensure_setup_token() -> None:
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not SETUP_TOKEN.exists():
        write_private(SETUP_TOKEN, token_urlsafe(32) + "\n")


def write_private(path: Path, value: str) -> None:
    from . import state_db
    if state_db.managed(path):
        state_db.write(path, value)
        return
    write_file(path, value)


def write_file(path: Path, value: str) -> None:
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=STATE, delete=False) as file:
        staged = Path(file.name)
        try:
            file.write(value)
            file.flush()
            os.fsync(file.fileno())
            file.close()
            staged.replace(path)
            fd = os.open(path.parent, os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            staged.unlink(missing_ok=True)


PASSWORDS = ("password", "reader_password", "writer_password")


def plain_connection(settings: ClickHouseSettings) -> dict:
    data = settings.model_dump(exclude=set(PASSWORDS))
    for name in PASSWORDS:
        secret = getattr(settings, name)
        data[name] = secret.get_secret_value() if secret is not None else None
    return data


def sealed_connection(data: dict) -> dict:
    from .security_vault import encrypt_secret
    result = dict(data)
    for name in PASSWORDS:
        value = result.pop(name, None)
        if value is not None:
            result["sealed_" + name] = encrypt_secret(value, "clickhouse:" + name)
    return result


def connection_data(raw: str | None = None) -> dict:
    from .security_vault import decrypt_secret
    data = json.loads(CONFIG.read_text(encoding="utf-8") if raw is None else raw)
    for name in PASSWORDS:
        if "sealed_" + name in data:
            if name in data:
                raise ValueError("ambiguous ClickHouse credentials")
            data[name] = decrypt_secret(data.pop("sealed_" + name), "clickhouse:" + name)
    return data


def migrate_credentials() -> None:
    if CONFIG.exists():
        raw = CONFIG.read_text(encoding="utf-8")
        settings = ClickHouseSettings.model_validate(connection_data(raw))
        if any(name in json.loads(raw) for name in PASSWORDS):
            save_settings(settings)


def save_settings(settings: ClickHouseSettings) -> None:
    write_private(CONFIG, json.dumps(sealed_connection(plain_connection(settings))))
    _client_for.cache_clear()


def connect(settings: ClickHouseSettings, *, database: str = "default",
            purpose: Literal["admin", "read", "write"] = "admin"):
    username, password = settings.username, settings.password
    if purpose == "read" and settings.reader_username:
        username, password = settings.reader_username, settings.reader_password
    elif purpose == "write" and settings.writer_username:
        username, password = settings.writer_username, settings.writer_password
    return clickhouse_connect.get_client(
        host=settings.host,
        port=settings.port,
        username=username,
        password=password.get_secret_value(),
        secure=settings.secure,
        database=database,
        connect_timeout=4,
        send_receive_timeout=12,
        autogenerate_session_id=False,
    )


def initialize(client, database: str) -> None:
    migration = re.sub(r"\bdns_security\b", f"`{database}`", MIGRATION.read_text(encoding="utf-8"))
    for statement in migration.split(";"):
        if statement.strip():
            client.command(statement)
    client.command(
        f"ALTER TABLE `{database}`.dns_events "
        "ADD COLUMN IF NOT EXISTS upstream_servers Array(String)"
    )
    client.command(
        f"ALTER TABLE `{database}`.dns_events "
        "ADD COLUMN IF NOT EXISTS upstream_latency_ms Array(Float32)"
    )
    client.command(
        f"ALTER TABLE `{database}`.dns_events "
        "ADD COLUMN IF NOT EXISTS outgoing_queries Nullable(UInt32)"
    )
    client.command(f"SELECT 1 FROM `{database}`.dns_events LIMIT 1")
    client.command(f"ALTER TABLE `{database}`.dns_events ADD COLUMN IF NOT EXISTS client_group LowCardinality(String)")
    client.command(f"ALTER TABLE `{database}`.dns_events MODIFY SETTING non_replicated_deduplication_window = 128")
    if os.getenv("DNS_SECURITY_RETIRE_MINUTE_VIEW") == "1":
        # Existing aggregate rows remain available for historical readers.
        client.command(f"DROP VIEW IF EXISTS `{database}`.dns_stats_minute_mv")


def validate_role_clients(settings: ClickHouseSettings) -> None:
    """Confirm both least-privilege identities before publishing settings."""
    if settings.reader_username is None:
        return
    database = settings.database
    for purpose, grant in (("read", "SELECT"), ("write", "INSERT")):
        connection = connect(settings, database=database, purpose=purpose)
        try:
            rows = connection.query(f"CHECK GRANT {grant} ON `{database}`.dns_events").result_rows
            if not rows or rows[0][0] != 1:
                raise ValueError(f"ClickHouse {purpose} account lacks {grant} on dns_events")
        finally:
            connection.close()


@lru_cache(maxsize=3)
def _client_for(saved_settings: str, purpose: Literal["admin", "read", "write"]):
    settings = ClickHouseSettings.model_validate(connection_data(saved_settings))
    return connect(settings, database=settings.database, purpose=purpose)


def client():
    return _client_for(CONFIG.read_text(encoding="utf-8"), "read")


def write_client():
    return _client_for(CONFIG.read_text(encoding="utf-8"), "write")


def admin_client():
    return _client_for(CONFIG.read_text(encoding="utf-8"), "admin")


class RetentionChange(BaseModel):
    days: int = Field(strict=True, ge=1, le=36500)
    expected_days: int = Field(strict=True, ge=1)
    confirm_shortening: bool = Field(default=False, strict=True)


def retention_days(client) -> int | None:
    # Only edit the application's single deletion rule. Preserve custom policies.
    engine = client.query(
        "SELECT engine_full FROM system.tables WHERE database = currentDatabase() AND name = 'dns_events'"
    ).result_rows[0][0]
    match = re.search(
        r"\bTTL\s+`?timestamp`?\s*\+\s*(?:toIntervalDay\(\s*(\d+)\s*\)|INTERVAL\s+(\d+)\s+DAY)"
        r"(?:\s+DELETE)?\s*(?=SETTINGS\b|$)", engine, re.I,
    )
    return int(match[1] or match[2]) if match else None

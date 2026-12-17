"""Persistent custom roles, permissions and authentication policy."""
from __future__ import annotations

import json
import re
from threading import RLock
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, Cookie, HTTPException, Response
from pydantic import BaseModel, Field, field_validator

from . import state_db
from . import storage

router = APIRouter(prefix="/api/v1/access", tags=["Access control"])
FILE = storage.STATE / "access-control.json"
_lock = RLock()
MAX_LOGIN_FAILURES = 1000
PERMISSIONS = frozenset({
    "dns_read", "dns_write", "cache_flush", "feeds_update", "analytics_read", "audit_read",
    "users_manage", "roles_manage", "security_policy_manage", "clickhouse_manage",
})
SYSTEM_ROLES: dict[str, dict[str, Any]] = {
    "administrator": {"name": "Администратор", "description": "Полный доступ", "permissions": sorted(PERMISSIONS)},
    "operator": {"name": "Оператор", "description": "Управление DNS и мониторинг", "permissions": [
        "dns_read", "dns_write", "cache_flush", "feeds_update", "analytics_read", "audit_read"]},
    "read-only": {"name": "Только чтение", "description": "Просмотр DNS и мониторинга", "permissions": [
        "dns_read", "analytics_read", "audit_read"]},
}
DEFAULT_POLICY = {
    "password": {"min_length": 12, "require_uppercase": True, "require_lowercase": True,
                 "require_digit": True, "require_symbol": False},
    "session_ttl_minutes": 480,
    "mfa_required": False,
    "lockout": {"max_failed_attempts": 5, "lockout_minutes": 15},
}
ROLE_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{1,63}\Z")


class RoleInput(BaseModel):
    name: str = Field(min_length=2, max_length=64)
    description: str = Field(default="", max_length=256)
    permissions: list[str] = Field(default_factory=list, max_length=len(PERMISSIONS))

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        value = value.strip()
        if len(value) < 2 or not value.isprintable():
            raise ValueError("role name must be printable")
        return value

    @field_validator("permissions")
    @classmethod
    def known_permissions(cls, values: list[str]) -> list[str]:
        if len(set(values)) != len(values) or not set(values) <= PERMISSIONS:
            raise ValueError("permissions must be unique known permission identifiers")
        return values


class RolePatch(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=64)
    description: str | None = Field(default=None, max_length=256)
    permissions: list[str] | None = Field(default=None, max_length=len(PERMISSIONS))

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if len(value) < 2 or not value.isprintable():
            raise ValueError("role name must be printable")
        return value

    @field_validator("permissions")
    @classmethod
    def known_permissions(cls, values: list[str] | None) -> list[str] | None:
        if values is not None and (len(set(values)) != len(values) or not set(values) <= PERMISSIONS):
            raise ValueError("permissions must be unique known permission identifiers")
        return values


class PasswordPolicy(BaseModel):
    min_length: int = Field(ge=8, le=128)
    require_uppercase: bool
    require_lowercase: bool
    require_digit: bool
    require_symbol: bool


class LockoutPolicy(BaseModel):
    max_failed_attempts: int = Field(ge=3, le=20)
    lockout_minutes: int = Field(ge=1, le=1440)


class SecurityPolicy(BaseModel):
    mfa_required: bool = False
    password: PasswordPolicy
    session_ttl_minutes: int = Field(ge=5, le=1440)
    lockout: LockoutPolicy


def _local_state() -> dict[str, Any]:
    try:
        data = json.loads(state_db.read(FILE))
    except FileNotFoundError:
        return {"roles": {}, "security_policy": DEFAULT_POLICY.copy(), "login_failures": {}}
    if not isinstance(data, dict) or not isinstance(data.get("roles", {}), dict):
        raise RuntimeError("access control store is corrupt")
    data.setdefault("roles", {})
    data.setdefault("security_policy", DEFAULT_POLICY.copy())
    data.setdefault("login_failures", {})
    # Invalid persisted policy must never weaken the configured defaults.
    try:
        data["security_policy"] = SecurityPolicy.model_validate(data["security_policy"]).model_dump()
    except Exception as error:
        raise RuntimeError("security policy is corrupt") from error
    for role_id, role in data["roles"].items():
        if (not isinstance(role_id, str) or not ROLE_ID.fullmatch(role_id) or role_id in SYSTEM_ROLES
                or not isinstance(role, dict) or not isinstance(role.get("name"), str)
                or not isinstance(role.get("description", ""), str)
                or not isinstance(role.get("permissions"), list)
                or not set(role["permissions"]) <= PERMISSIONS):
            raise RuntimeError("custom role store is corrupt")
    return data


def _load() -> dict[str, Any]:
    from .cluster_access import overlay
    data = _local_state()
    directory = overlay()
    if directory is not None:
        data.update(directory["access"])
    return data


def _save(data: dict[str, Any]) -> None:
    from .cluster_access import overlay
    if overlay() is not None:
        local = _local_state()
        data = {**data, "roles": local["roles"], "security_policy": local["security_policy"]}
    storage.write_private(FILE, json.dumps(data, ensure_ascii=False, separators=(",", ":")))


def security_policy() -> dict[str, Any]:
    with _lock:
        return _load()["security_policy"]


def validate_password(password: str) -> None:
    p = security_policy()["password"]
    ok = (len(password) >= p["min_length"]
          and (not p["require_uppercase"] or any(c.isupper() for c in password))
          and (not p["require_lowercase"] or any(c.islower() for c in password))
          and (not p["require_digit"] or any(c.isdigit() for c in password))
          and (not p["require_symbol"] or any(not c.isalnum() and not c.isspace() for c in password)))
    if not ok:
        raise HTTPException(status_code=422, detail="password_policy_not_satisfied")


def session_ttl_seconds() -> int:
    return security_policy()["session_ttl_minutes"] * 60


def role_catalog() -> dict[str, dict[str, Any]]:
    with _lock:
        custom = _load()["roles"]
    result = {key: {**value, "system": True} for key, value in SYSTEM_ROLES.items()}
    result.update({key: {**value, "system": False} for key, value in custom.items()})
    return result


def role_permissions(role_id: str) -> frozenset[str]:
    role = role_catalog().get(role_id)
    return frozenset(role["permissions"]) if role else frozenset()


def has_permission(principal: dict[str, Any], permission: str) -> bool:
    if principal.get("enrollment_only"):
        return False
    return permission in role_permissions(str(principal.get("role", "")))


def require_permission(principal: dict[str, Any] | None, permission: str) -> dict[str, Any]:
    if principal is None:
        raise HTTPException(status_code=401, detail="login_required")
    if principal.get("enrollment_only"):
        raise HTTPException(status_code=403, detail="mfa_enrollment_required")
    if not has_permission(principal, permission):
        raise HTTPException(status_code=403, detail="insufficient_permission")
    return principal


def _prune_login_failures(data, now):
    window = data["security_policy"]["lockout"]["lockout_minutes"] * 60
    for row in data["login_failures"].values():
        row.setdefault("last_attempt_at", now)
    data["login_failures"] = {name: row for name, row in data["login_failures"].items()
        if row.get("locked_until", 0) > now or now - row["last_attempt_at"] < window}


def _login_locked(data, key, now):
    row = data["login_failures"].get(key)
    return (int(row.get("locked_until", 0)) > now if row is not None
            else int(data.get("login_overflow_until", 0)) > now)


def login_locked(username: str) -> bool:
    import time
    with _lock:
        return _login_locked(_load(), username.strip().casefold()[:128], int(time.time()))


def _record_login_failure(data, key, now):
    policy = data["security_policy"]["lockout"]
    failures = data["login_failures"]
    if key not in failures and len(failures) >= MAX_LOGIN_FAILURES:
        # Spraying new names must never clear or evict another account's budget.
        data["login_overflow_until"] = max(data.get("login_overflow_until", 0), now + policy["lockout_minutes"] * 60)
        return None
    row = failures.setdefault(key, {"count": 0, "locked_until": 0, "epoch": uuid4().hex})
    row.setdefault("epoch", uuid4().hex)
    row["count"] += 1
    row["last_attempt_at"] = now
    if row["count"] >= policy["max_failed_attempts"]:
        row["locked_until"] = now + policy["lockout_minutes"] * 60
    return row["epoch"]


def reserve_login_attempt(username: str) -> str | None:
    """Atomically charge the budget before work, including concurrent attempts."""
    import time
    key, now = username.strip().casefold()[:128], int(time.time())
    with _lock:
        data = _load()
        _prune_login_failures(data, now)
        if _login_locked(data, key, now):
            return None
        epoch = _record_login_failure(data, key, now)
        _save(data)
        return epoch


def cancel_login_attempt(username: str, epoch: str) -> None:
    """A directory/storage outage is not an incorrect password.

    Epochs prevent a delayed failed service call from reducing a newer budget
    created after another request successfully authenticated.
    """
    key = username.strip().casefold()[:128]
    with _lock:
        data = _load()
        row = data["login_failures"].get(key)
        if row is None or row.get("epoch") != epoch:
            return
        row["count"] -= 1
        if row["count"] <= 0:
            data["login_failures"].pop(key)
        elif row["count"] < data["security_policy"]["lockout"]["max_failed_attempts"]:
            row["locked_until"] = 0
        _save(data)


def record_login_attempt(username: str, success: bool) -> None:
    import time
    key, now = username.strip().casefold()[:128], int(time.time())
    with _lock:
        data = _load()
        _prune_login_failures(data, now)
        if success:
            data["login_failures"].pop(key, None)
        else:
            _record_login_failure(data, key, now)
        _save(data)


def _assigned_counts() -> dict[str, int]:
    from . import users
    try:
        rows = users._read_users()
    except OSError:
        return {}
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["role"]] = counts.get(row["role"], 0) + 1
    if (not users.bootstrap_disabled()
            and not any(row["username"].casefold() == "admin" for row in rows)):
        counts["administrator"] = counts.get("administrator", 0) + 1
    return counts


def _principal(token: str) -> dict[str, Any]:
    from . import users
    return users.principal_from_cookie(token)


def _admin(token: str) -> dict[str, Any]:
    return require_permission(_principal(token), "roles_manage")


@router.get("/capabilities")
def capabilities(dns_console_session: str = Cookie(default="")) -> dict[str, Any]:
    principal = _principal(dns_console_session)
    if principal is None:
        raise HTTPException(status_code=401, detail="login_required")
    permissions = [] if principal.get("enrollment_only") else sorted(role_permissions(principal["role"]))
    role = role_catalog().get(principal["role"])
    from . import cluster
    return {"replica": cluster.replica(), "mfa_enrollment_required": bool(principal.get("enrollment_only")),
            "user": {"id": principal["id"], "username": principal["username"]},
            "role": {"id": principal["role"], "name": role["name"] if role else principal["role"],
                     "system": bool(role and role["system"])},
            "permissions": permissions,
            "password_policy": security_policy()["password"],
            "capabilities": {key.replace(".", "_"): key in permissions for key in sorted(PERMISSIONS)}}


@router.get("/roles")
def list_roles(dns_console_session: str = Cookie(default="")) -> dict[str, Any]:
    principal = _principal(dns_console_session)
    if not (has_permission(principal or {}, "roles_manage") or has_permission(principal or {}, "users_manage")):
        if principal is None:
            raise HTTPException(status_code=401, detail="login_required")
        raise HTTPException(status_code=403, detail="insufficient_permission")
    counts = _assigned_counts()
    roles = [{"id": key, **value, "assigned_users": counts.get(key, 0)}
             for key, value in role_catalog().items()]
    return {"roles": roles, "permission_catalog": sorted(PERMISSIONS)}


@router.post("/roles", status_code=201)
def create_role(request: RoleInput, dns_console_session: str = Cookie(default="")) -> dict[str, Any]:
    from . import users
    _admin(dns_console_session)
    role_id = uuid4().hex
    with users.security_transaction():
        _admin(dns_console_session)
        data = _load()
        if any(role["name"].casefold() == request.name.casefold()
               for role in [*SYSTEM_ROLES.values(), *data["roles"].values()]):
            raise HTTPException(status_code=409, detail="role_name_already_exists")
        data["roles"][role_id] = {**request.model_dump(), "permissions": sorted(request.permissions)}
        _save(data)
    return {"id": role_id, **data["roles"][role_id], "system": False, "assigned_users": 0}


@router.patch("/roles/{role_id}")
def update_role(role_id: str, request: RolePatch,
                dns_console_session: str = Cookie(default="")) -> dict[str, Any]:
    from . import users
    _admin(dns_console_session)
    if role_id in SYSTEM_ROLES:
        raise HTTPException(status_code=409, detail="system_role_is_immutable")
    # User mutations already acquire users.lock before consulting role_catalog.
    # Preserve that order and check assignments atomically with permission edits.
    with users.security_transaction():
        _admin(dns_console_session)
        data = _load()
        row = data["roles"].get(role_id)
        if row is None:
            raise HTTPException(status_code=404, detail="role_not_found")
        critical = {"users_manage", "roles_manage"}
        if ("permissions" in request.model_fields_set
                and critical <= set(row["permissions"])
                and request.permissions is not None
                and not critical <= set(request.permissions)
                and users.bootstrap_disabled()):
            accounts = users._read_users()
            catalog = {**SYSTEM_ROLES, **data["roles"]}
            assigned = any(account["active"] and account["role"] == role_id for account in accounts)
            remaining = any(account["active"] and account["role"] != role_id
                            and critical <= set(catalog.get(account["role"], {}).get("permissions", []))
                            for account in accounts)
            if assigned and not remaining:
                raise HTTPException(status_code=409, detail="last_administrator_permissions_required")
        if request.name is not None and any(
            key != role_id and candidate["name"].casefold() == request.name.casefold()
            for key, candidate in {**SYSTEM_ROLES, **data["roles"]}.items()
        ):
            raise HTTPException(status_code=409, detail="role_name_already_exists")
        row.update(request.model_dump(exclude_unset=True, exclude_none=True))
        if request.permissions is not None:
            row["permissions"] = sorted(request.permissions or [])
        _save(data)
    return {"id": role_id, **row, "system": False, "assigned_users": _assigned_counts().get(role_id, 0)}


@router.delete("/roles/{role_id}", status_code=204)
def delete_role(role_id: str, dns_console_session: str = Cookie(default="")) -> Response:
    from . import users
    _admin(dns_console_session)
    if role_id in SYSTEM_ROLES:
        raise HTTPException(status_code=409, detail="system_role_is_immutable")
    with users.security_transaction():
        _admin(dns_console_session)
        if any(account["role"] == role_id for account in users._read_users()):
            raise HTTPException(status_code=409, detail="role_is_assigned")
        data = _load()
        if role_id not in data["roles"]:
            raise HTTPException(status_code=404, detail="role_not_found")
        del data["roles"][role_id]
        _save(data)
    return Response(status_code=204)


@router.get("/security-policy")
def get_security_policy(dns_console_session: str = Cookie(default="")) -> dict[str, Any]:
    require_permission(_principal(dns_console_session), "security_policy_manage")
    return security_policy()


@router.put("/security-policy")
def put_security_policy(request: SecurityPolicy,
                        dns_console_session: str = Cookie(default="")) -> dict[str, Any]:
    from . import users
    require_permission(_principal(dns_console_session), "security_policy_manage")
    with users.security_transaction():
        require_permission(_principal(dns_console_session), "security_policy_manage")
        data = _load()
        data["security_policy"] = request.model_dump()
        _save(data)
    return data["security_policy"]

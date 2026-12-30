"""Local user directory and role-aware session primitives.

This module is intentionally separate from the single-secret bootstrap login in
``auth.py``. The router and helpers can be integrated there without changing the
existing bootstrap path or exposing password material in API responses.
"""
from __future__ import annotations

import base64
from contextlib import ExitStack, contextmanager
import hashlib
import hmac
import json
import re
import secrets
import time
from datetime import UTC, datetime
from enum import StrEnum
from threading import RLock
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, Cookie, HTTPException, Request, Response
from pydantic import BaseModel, Field, field_validator, model_validator

from . import state_db
from . import access_control, account_security, auth, session_store, storage

router = APIRouter(prefix="/api/v1/users", tags=["Users and roles"])
USERS_FILE = storage.STATE / "users.json"
BOOTSTRAP_DISABLED = storage.STATE / "bootstrap-disabled"
PBKDF2_ROUNDS = 310_000
MAX_USERS = 256
PROFILE_FIELDS = ("full_name", "phone", "office", "position", "email")
SESSION_LIFETIME = 8 * 60 * 60
USERNAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}\Z")
EMAIL = re.compile(r"[^@\s]+@[^@\s.]+(?:\.[^@\s.]+)+\Z")
lock = RLock()
_DEFAULT_STATE = storage.STATE


@contextmanager
def security_transaction():
    """Serialize identity/permission checks with security writes in snapshot order."""
    from . import integrations
    with ExitStack() as stack:
        for item in (integrations.LOCK, lock, access_control._lock, account_security._lock, session_store._lock):
            stack.enter_context(item)
        yield


def require_current_session(cookie):
    principal = principal_from_cookie(cookie)
    if principal is None:
        raise HTTPException(status_code=401, detail="login_required")
    return principal


def _users_file():
    return USERS_FILE if USERS_FILE != _DEFAULT_STATE / "users.json" else storage.STATE / "users.json"


def _bootstrap_disabled_file():
    return BOOTSTRAP_DISABLED if BOOTSTRAP_DISABLED != _DEFAULT_STATE / "bootstrap-disabled" else storage.STATE / "bootstrap-disabled"



def _profile_value(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError("profile values must be printable")
    return value


class Role(StrEnum):
    ADMINISTRATOR = "administrator"
    OPERATOR = "operator"
    READ_ONLY = "read-only"


class UserCreate(BaseModel):
    username: str = Field(min_length=2, max_length=64)
    password: str = Field(min_length=1, max_length=1024)
    role: str = Role.READ_ONLY.value
    full_name: str = Field(default="", max_length=120)
    phone: str = Field(default="", max_length=64)
    office: str = Field(default="", max_length=80)
    position: str = Field(default="", max_length=100)
    email: str = Field(default="", max_length=254)

    @field_validator("username")
    @classmethod
    def valid_username(cls, value: str) -> str:
        value = value.strip()
        if not USERNAME.fullmatch(value) or value.casefold() == "admin":
            raise ValueError("username must be 2–64 ASCII letters, digits, dots, underscores or hyphens; admin is reserved")
        return value

    @field_validator("password")
    @classmethod
    def valid_password(cls, value: str) -> str:
        if not value.strip() or any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError("password must contain printable characters")
        return value

    @field_validator("full_name", "phone", "office", "position", "email")
    @classmethod
    def clean_profile(cls, value: str) -> str:
        return _profile_value(value) or ""

    @field_validator("email")
    @classmethod
    def valid_email(cls, value: str) -> str:
        if value and not EMAIL.fullmatch(value):
            raise ValueError("email address is invalid")
        return value


class UserPatch(BaseModel):
    username: str | None = Field(default=None, min_length=2, max_length=64)
    role: str | None = None
    active: bool | None = None
    password: str | None = Field(default=None, min_length=1, max_length=1024)
    full_name: str | None = Field(default=None, max_length=120)
    phone: str | None = Field(default=None, max_length=64)
    office: str | None = Field(default=None, max_length=80)
    position: str | None = Field(default=None, max_length=100)
    email: str | None = Field(default=None, max_length=254)

    @field_validator("password")
    @classmethod
    def valid_password(cls, value: str | None) -> str | None:
        if value is not None and (not value.strip() or any(ord(char) < 32 or ord(char) == 127 for char in value)):
            raise ValueError("password must contain printable characters")
        return value

    @field_validator("username")
    @classmethod
    def valid_username(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not USERNAME.fullmatch(value) or value.casefold() == "admin":
            raise ValueError("username must be 2–64 ASCII letters, digits, dots, underscores or hyphens; admin is reserved")
        return value

    @field_validator("full_name", "phone", "office", "position", "email")
    @classmethod
    def clean_profile(cls, value: str | None) -> str | None:
        return _profile_value(value)

    @field_validator("email")
    @classmethod
    def valid_email(cls, value: str | None) -> str | None:
        if value and not EMAIL.fullmatch(value):
            raise ValueError("email address is invalid")
        return value

    @model_validator(mode="after")
    def at_least_one_change(self):
        if not self.model_fields_set:
            raise ValueError("specify username, role, active or password")
        return self


class UserSelfPatch(BaseModel):
    code: str = Field(default="", max_length=128)
    current_password: str | None = Field(default=None, max_length=1024)
    username: str | None = Field(default=None, min_length=2, max_length=64)
    password: str | None = Field(default=None, min_length=1, max_length=1024)
    full_name: str | None = Field(default=None, max_length=120)
    phone: str | None = Field(default=None, max_length=64)
    office: str | None = Field(default=None, max_length=80)
    position: str | None = Field(default=None, max_length=100)
    email: str | None = Field(default=None, max_length=254)

    @field_validator("username")
    @classmethod
    def valid_username(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not USERNAME.fullmatch(value):
            raise ValueError("invalid username")
        return value

    @field_validator("password")
    @classmethod
    def valid_password(cls, value: str | None) -> str | None:
        if value is not None and (not value.strip() or any(ord(char) < 32 or ord(char) == 127 for char in value)):
            raise ValueError("password must contain printable characters")
        return value

    @field_validator("full_name", "phone", "office", "position", "email")
    @classmethod
    def clean_profile(cls, value: str | None) -> str | None:
        return _profile_value(value)

    @field_validator("email")
    @classmethod
    def valid_email(cls, value: str | None) -> str | None:
        if value and not EMAIL.fullmatch(value):
            raise ValueError("email address is invalid")
        return value

    @model_validator(mode="after")
    def has_change(self):
        if not any(getattr(self, field) is not None for field in (
            "username", "password", "full_name", "phone", "office", "position", "email",
        )):
            raise ValueError("specify username or password")
        return self


def _read_users() -> list[dict[str, Any]]:
    from .cluster_access import overlay
    directory = overlay()
    if directory is not None:
        return directory["users"]
    try:
        data = json.loads(state_db.read(_users_file()))
    except FileNotFoundError:
        return []
    if not isinstance(data, list):
        raise RuntimeError("users directory is corrupt")
    # Fail closed on malformed persisted rows rather than silently granting access.
    for row in data:
        if (not isinstance(row, dict) or not isinstance(row.get("id"), str)
                or not isinstance(row.get("username"), str)
                or not isinstance(row.get("role"), str) or not row.get("role")
                or not isinstance(row.get("active"), bool)
                or not isinstance(row.get("token_version"), int)):
            raise RuntimeError("users directory is corrupt")
    return data


def _write_users(rows: list[dict[str, Any]]) -> None:
    storage.write_private(_users_file(), json.dumps(rows, ensure_ascii=False, separators=(",", ":")))


def bootstrap_disabled() -> bool:
    from .cluster_access import overlay
    if overlay() is not None:
        return True
    return _bootstrap_disabled_file().exists()


def _bootstrap_profile() -> dict[str, str]:
    try:
        data = json.loads((storage.STATE / "bootstrap-profile.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        data = {}
    if not isinstance(data, dict):
        raise RuntimeError("bootstrap profile is corrupt")
    return {field: data.get(field, "") for field in PROFILE_FIELDS}


def _hash_password(password: str, salt: bytes | None = None) -> tuple[str, str]:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS)
    return salt.hex(), digest.hex()


def _verify_password(password: str, row: dict[str, Any]) -> bool:
    try:
        salt = bytes.fromhex(row["password_salt"])
        expected = bytes.fromhex(row["password_hash"])
    except (KeyError, TypeError, ValueError):
        return False
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS)
    return hmac.compare_digest(candidate, expected)


def _public(row: dict[str, Any]) -> dict[str, Any]:
    keys = ("id", "username", "role", "active", "created_at", "updated_at", "last_login",
            "full_name", "phone", "office", "position", "email")
    return {key: row.get(key, "") for key in keys}


def _directory_rows():
    try:
        rows = json.loads(state_db.read(storage.STATE / "directory-users.json"))
    except FileNotFoundError:
        return []
    if not isinstance(rows, list) or any(not isinstance(row, dict) or not isinstance(row.get("id"), str)
            or not isinstance(row.get("token_version"), int) for row in rows):
        raise RuntimeError("directory account cache is corrupt")
    return rows


def current_identity(account_id: str) -> dict[str, Any] | None:
    """Resolve live identity and credential version without trusting cookie claims."""
    if account_id == "bootstrap-admin":
        if bootstrap_disabled():
            return None
        try:
            password = auth.PASSWORD_FILE.read_bytes().strip()
            version_key = storage.SETUP_TOKEN.read_bytes().strip()
        except OSError:
            return None
        if not password or not version_key:
            return None
        return {"id": account_id, "username": "admin", "role": Role.ADMINISTRATOR.value,
                "bootstrap": True, "version": int.from_bytes(hmac.new(version_key,
                    b"bootstrap-credential-version:" + password, hashlib.sha256).digest()[:16], "big"), "source": "bootstrap"}
    with lock:
        if account_id.startswith("ldap:"):
            from . import integrations
            row = next((row for row in _directory_rows() if row["id"] == account_id), None)
        else:
            row = next((row for row in _read_users() if row["id"] == account_id), None)
    # Integration configuration locks precede users.lock in full snapshots.
    # Never resolve the directory epoch while holding users.lock.
    if account_id.startswith("ldap:") and (row is None or not integrations.directory_enabled(
            row["directory_id"], row.get("directory_revision", ""))):
        return None
    if row is None or not row.get("active") or row["role"] not in access_control.role_catalog():
        return None
    return {"id": row["id"], "username": row["username"], "role": row["role"], "bootstrap": False,
            "version": row["token_version"], "source": row.get("auth_source", "local"),
            **({"directory_id": row["directory_id"]} if row.get("auth_source") == "ldap" else {})}


def local_username_exists(username: str) -> bool:
    if username.strip().casefold() == "admin":
        return True
    with lock:
        return any(row["username"].casefold() == username.strip().casefold() for row in _read_users())


def authenticate_directory(username: str, password: str):
    from . import integrations
    identity = integrations.authenticate_directory(username, password)
    if identity is None:
        return None
    if not integrations.directory_enabled(identity["directory_id"], identity.get("directory_revision", "")):
        return None
    now = datetime.now(UTC).isoformat()
    account_id = "ldap:" + identity["directory_id"]
    with security_transaction():
        if (not integrations.directory_enabled(identity["directory_id"], identity.get("directory_revision", ""))
                or identity["role"] not in access_control.role_catalog()
                or any(row["username"].casefold() in {username.strip().casefold(), identity["username"].casefold()}
                       for row in _read_users()) or identity["username"].casefold() == "admin"):
            return None
        rows = _directory_rows()
        row = next((row for row in rows if row["id"] == account_id), None)
        if row is None:
            if len(rows) >= MAX_USERS:
                raise HTTPException(status_code=503, detail="directory_account_limit_reached")
            row = {"id": account_id, "token_version": 1, "created_at": now}
            rows.append(row)
        elif (row.get("role") != identity["role"] or row.get("username") != identity["username"]
                or row.get("directory_revision") != identity.get("directory_revision")):
            row["token_version"] += 1
        row.update({field: identity.get(field, "") for field in ("username", "role", *PROFILE_FIELDS)})
        row.update(active=True, directory_id=identity["directory_id"], directory_revision=identity.get("directory_revision", ""),
                   auth_source="ldap", updated_at=now, last_login=now)
        storage.write_private(storage.STATE / "directory-users.json", json.dumps(rows, ensure_ascii=False, separators=(",", ":")))
    return current_identity(account_id)


def verify_current_password(principal: dict[str, Any], password: str) -> bool:
    if not password:
        return False
    identity = current_identity(principal["id"])
    if identity is None:
        return False
    if identity.get("bootstrap"):
        try:
            return hmac.compare_digest(password.encode(), auth.PASSWORD_FILE.read_bytes().strip())
        except OSError:
            return False
    if identity.get("source") == "ldap":
        from . import integrations
        return integrations.verify_directory_password(identity, password)
    with lock:
        row = next((row for row in _read_users() if row["id"] == identity["id"]), None)
        return bool(row and row["active"] and _verify_password(password, row))


def _legacy_identity(token):
    if auth.valid_session(token):
        identity = current_identity("bootstrap-admin")
        return (identity, int(token.split(".", 1)[0])) if identity else (None, 0)
    payload, separator, signature = token.rpartition(".")
    if not separator or len(signature) != 64:
        return None, 0
    try:
        expected = hmac.new(storage.SETUP_TOKEN.read_bytes().strip(),
                            b"console-user-session:" + payload.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected):
            return None, 0
        decoded = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        identity = current_identity(decoded["id"])
        if (type(decoded["exp"]) is not int or decoded["exp"] <= time.time()
                or identity is None or decoded["ver"] != identity["version"]):
            return None, 0
        return identity, decoded["exp"]
    except (OSError, ValueError, TypeError, KeyError):
        return None, 0


def principal_from_cookie(token: str) -> dict[str, Any] | None:
    if not token or len(token) > 4096:
        return None
    try:
        row = session_store.resolve(token) if token.startswith("s2.") else session_store.resolve_any(token)
        if row is None and not token.startswith("s2."):
            identity, expires_at = _legacy_identity(token)
            # Legacy cookies never bypass an enabled second factor.
            if identity is None or account_security.is_enabled(identity["id"]):
                return None
            row = session_store.register_legacy(token, identity["id"], identity["version"],
                                                account_security.generation(identity["id"]), expires_at)
        if row is None:
            return None
        identity = current_identity(row["account_id"])
        if (identity is None or row["version"] != identity["version"]
                or row["generation"] != account_security.generation(identity["id"])
                or (account_security.is_enabled(identity["id"]) and not row.get("mfa_verified"))):
            return None
        enrollment_only = bool(access_control.security_policy().get("mfa_required")
                               and not account_security.is_enabled(identity["id"]))
        return {**identity, "session_id": row["id"], "mfa_verified": row.get("mfa_verified", False),
                "generation": row["generation"], "enrollment_only": enrollment_only}
    except (OSError, RuntimeError, ValueError, TypeError, KeyError):
        return None


def require_role(principal: dict[str, Any] | None, *roles: Role) -> dict[str, Any]:
    if principal is None:
        raise HTTPException(status_code=401, detail="login_required")
    if principal["role"] not in {role.value for role in roles}:
        raise HTTPException(status_code=403, detail="insufficient_role")
    return principal


def authenticate(username: str, password: str) -> dict[str, Any] | None:
    """Authenticate a local account; the secret-file bootstrap remains in auth.py."""
    with lock:
        rows = _read_users()
        row = next((candidate for candidate in rows
                    if candidate["username"].casefold() == username.strip().casefold()), None)
        if row is None or not row["active"] or not _verify_password(password, row):
            return None
        now = datetime.now(UTC).isoformat()
        row["last_login"] = now
        row["updated_at"] = now
        from .cluster_access import overlay
        if overlay() is None:
            _write_users(rows)
        return {**_public(row), "authenticated_version": row["token_version"]}


def issue_session(user_id: str, *, mfa_verified=False, request=None, expected_version=None, expected_generation=None,
                  enrollment_only=False) -> str:
    with security_transaction():
        identity = current_identity(user_id)
        generation = account_security.generation(user_id)
        if (identity is None or (expected_version is not None and identity["version"] != expected_version)
                or (expected_generation is not None and generation != expected_generation)):
            raise HTTPException(status_code=401, detail="login_required")
        enabled = account_security.is_enabled(user_id)
        if enabled and not mfa_verified:
            raise HTTPException(status_code=401, detail="mfa_required")
        enrollment_only = bool(enrollment_only or (access_control.security_policy().get("mfa_required") and not enabled))
        ttl = min(600, access_control.session_ttl_seconds()) if enrollment_only else access_control.session_ttl_seconds()
        return session_store.issue(user_id, identity["version"], generation, ttl, mfa_verified=mfa_verified,
                                   request=request, source=identity.get("source", "local"), enrollment_only=enrollment_only)


def _require_administrator(dns_console_session: str) -> dict[str, Any]:
    principal = principal_from_cookie(dns_console_session)
    return access_control.require_permission(principal, "users_manage")


def _is_privileged_role(role_id: str) -> bool:
    return bool(access_control.role_permissions(role_id) & {
        "users_manage", "roles_manage", "security_policy_manage", "clickhouse_manage",
    })


def _is_full_admin_role(role_id: str) -> bool:
    permissions = access_control.role_permissions(role_id)
    return {"users_manage", "roles_manage"} <= permissions


@router.get("/me")
def me(dns_console_session: str = Cookie(default="")) -> dict[str, Any]:
    principal = principal_from_cookie(dns_console_session)
    return _public_or_bootstrap(principal)


@router.patch("/me")
def update_me(request: UserSelfPatch, response: Response, http_request: Request,
              dns_console_session: str = Cookie(default="")) -> dict[str, Any]:
    principal = principal_from_cookie(dns_console_session)
    if principal is None:
        raise HTTPException(status_code=401, detail="login_required")
    if principal.get("source") == "ldap":
        raise HTTPException(status_code=409, detail="directory_profile_managed_externally")
    if principal.get("bootstrap"):
        credentials_changed = (request.username is not None and request.username != principal["username"]) or request.password is not None
        if not credentials_changed:
            with security_transaction():
                principal = require_current_session(dns_console_session)
                if bootstrap_disabled():
                    raise HTTPException(status_code=401, detail="login_required")
                profile = _bootstrap_profile()
                for field in PROFILE_FIELDS:
                    if field in request.model_fields_set:
                        profile[field] = getattr(request, field) or ""
                storage.write_private(storage.STATE / "bootstrap-profile.json", json.dumps(profile, ensure_ascii=False))
            return _public_or_bootstrap(principal)
        if request.username is None or request.password is None or not request.current_password:
            raise HTTPException(status_code=422, detail="bootstrap_migration_requires_username_and_password")
        proof_generation = account_security.verify_sensitive_action(principal, request.current_password, request.code)
        access_control.validate_password(request.password)
        salt, digest = _hash_password(request.password)
        now = datetime.now(UTC).isoformat()
        row = {"id": uuid4().hex, "username": request.username,
               "role": Role.ADMINISTRATOR.value, "active": True,
               "password_salt": salt, "password_hash": digest,
               "token_version": 1, "created_at": now, "updated_at": now, "last_login": now,
               "full_name": request.full_name or "", "phone": request.phone or "",
               "office": request.office or "", "position": request.position or "",
               "email": request.email or ""}
        with security_transaction():
            principal = require_current_session(dns_console_session)
            rows = _read_users()
            previous_profile = _bootstrap_profile()
            for field in PROFILE_FIELDS:
                if field not in request.model_fields_set:
                    row[field] = previous_profile[field]
            if any(candidate["username"].casefold() == request.username.casefold() for candidate in rows):
                raise HTTPException(status_code=409, detail="username_already_exists")
            if len(rows) >= MAX_USERS:
                raise HTTPException(status_code=409, detail="user_limit_reached")
            rows.append(row)
            def commit_identity():
                _write_users(rows)
                storage.write_private(_bootstrap_disabled_file(), "disabled\n")
            expected_generation = account_security.migrate_account("bootstrap-admin", row["id"], proof_generation, commit_identity)
        session_store.revoke_all("bootstrap-admin")
        response.set_cookie(auth.COOKIE, issue_session(row["id"], mfa_verified=principal.get("mfa_verified", False), request=http_request,
                                                       expected_version=row["token_version"], expected_generation=expected_generation),
                            max_age=access_control.session_ttl_seconds(),
                            httponly=True, secure=True, samesite="strict")
        return {**_public(row), "bootstrap": False, "migrated_from_bootstrap": True}
    changing_credentials = (request.username is not None and request.username != principal["username"]) or request.password is not None
    if changing_credentials:
        if not request.current_password:
            raise HTTPException(status_code=422, detail="current_password_required")
        proof_generation = account_security.verify_sensitive_action(principal, request.current_password, request.code)
    with security_transaction():
        principal = require_current_session(dns_console_session)
        rows = _read_users()
        row = next((candidate for candidate in rows if candidate["id"] == principal["id"]), None)
        if row is None or not row["active"]:
            raise HTTPException(status_code=401, detail="login_required")
        if changing_credentials and account_security.generation(principal["id"]) != proof_generation:
            raise HTTPException(status_code=409, detail="mfa_state_changed")
        new_username = request.username if request.username is not None else row["username"]
        credentials_changed = new_username != row["username"] or request.password is not None
        if credentials_changed and not request.current_password:
            raise HTTPException(status_code=422, detail="current_password_required")
        if request.current_password and not _verify_password(request.current_password, row):
            raise HTTPException(status_code=401, detail="current_password_invalid")
        if new_username.casefold() == "admin" and row["username"].casefold() != "admin":
            raise HTTPException(status_code=409, detail="username_reserved")
        if any(candidate["id"] != row["id"] and candidate["username"].casefold() == new_username.casefold()
               for candidate in rows):
            raise HTTPException(status_code=409, detail="username_already_exists")
        row["username"] = new_username
        for field in ("full_name", "phone", "office", "position", "email"):
            if field in request.model_fields_set:
                row[field] = getattr(request, field) or ""
        if request.password is not None:
            access_control.validate_password(request.password)
            salt, digest = _hash_password(request.password)
            row["password_salt"] = salt
            row["password_hash"] = digest
        if credentials_changed:
            row["token_version"] += 1
        row["updated_at"] = datetime.now(UTC).isoformat()
        _write_users(rows)
        updated = _public(row)
        user_id = row["id"]
    if credentials_changed:
        session_store.revoke_all(user_id)
        new_token = issue_session(user_id, mfa_verified=principal.get("mfa_verified", False), request=http_request,
                                  expected_version=row["token_version"], expected_generation=proof_generation)
        response.set_cookie(auth.COOKIE, new_token, max_age=access_control.session_ttl_seconds(),
                            httponly=True, secure=True, samesite="strict")
    return {**updated, "bootstrap": False}


def _public_or_bootstrap(principal: dict[str, Any] | None) -> dict[str, Any]:
    if principal is None:
        raise HTTPException(status_code=401, detail="login_required")
    if principal.get("bootstrap"):
        return {"id": principal["id"], "username": principal["username"],
                "role": principal["role"], "bootstrap": True, "auth_source": "bootstrap",
                "mfa_enrollment_required": bool(principal.get("enrollment_only")), **_bootstrap_profile()}
    with lock:
        rows = _directory_rows() if principal.get("source") == "ldap" else _read_users()
        row = next((candidate for candidate in rows if candidate["id"] == principal["id"]), None)
    if row is None:
        raise HTTPException(status_code=401, detail="login_required")
    return {**_public(row), "bootstrap": False, "auth_source": principal.get("source", "local"),
            "mfa_enrollment_required": bool(principal.get("enrollment_only"))}


@router.get("")
def list_users(dns_console_session: str = Cookie(default="")) -> list[dict[str, Any]]:
    with security_transaction():
        _require_administrator(dns_console_session)
        rows = _read_users()
        result = [{**_public(row), "auth_source": "local", "mfa_enabled": account_security.is_enabled(row["id"])}
                  for row in rows]
        result.extend({**_public(row), "auth_source": "ldap", "directory_managed": True,
                       "mfa_enabled": account_security.is_enabled(row["id"])} for row in _directory_rows())
        if not bootstrap_disabled() and not any(row["username"].casefold() == "admin" for row in rows):
            result.insert(0, {"id": "bootstrap-admin", "username": "admin", "auth_source": "bootstrap",
                              "role": Role.ADMINISTRATOR.value, "active": True,
                              "created_at": None, "updated_at": None, "last_login": None,
                              "mfa_enabled": account_security.is_enabled("bootstrap-admin"),
                              "bootstrap": True, **_bootstrap_profile()})
        return result


def _managed_target(user_id):
    if user_id == "bootstrap-admin":
        principal = current_identity(user_id)
        if principal is not None:
            return principal
    else:
        row = next((row for row in [*_read_users(), *_directory_rows()] if row["id"] == user_id), None)
        if row is not None:
            return row
    raise HTTPException(status_code=404, detail="user_not_found")


def _authorize_security_action(cookie, user_id):
    actor = _require_administrator(cookie)
    if actor["id"] == user_id:
        raise HTTPException(status_code=409, detail="edit_own_mfa_in_security")
    target = _managed_target(user_id)
    if _is_privileged_role(target["role"]) and not access_control.has_permission(actor, "roles_manage"):
        raise HTTPException(status_code=403, detail="roles_manage_required_for_privileged_role")
    return actor


@router.get("/{user_id}/sessions")
def managed_sessions(user_id: str, dns_console_session: str = Cookie(default="")):
    with security_transaction():
        _authorize_security_action(dns_console_session, user_id)
        return {"sessions": session_store.list_for(user_id, dns_console_session)}


@router.post("/{user_id}/sessions/{session_id}/revoke")
def revoke_managed_session(user_id: str, session_id: str, proof: account_security.Proof,
                           dns_console_session: str = Cookie(default="")):
    with security_transaction():
        actor = _authorize_security_action(dns_console_session, user_id)
    generation = account_security.verify_sensitive_action(actor, proof.current_password, proof.code)
    with security_transaction():
        actor = _authorize_security_action(dns_console_session, user_id)
        if actor["generation"] != generation:
            raise HTTPException(status_code=409, detail="mfa_state_changed")
        if session_id == "all":
            session_store.revoke_all(user_id)
        elif not session_store.revoke_id(user_id, session_id):
            raise HTTPException(status_code=404, detail="session_not_found")
        return {"revoked": True}


@router.post("/{user_id}/mfa/reset")
def reset_user_mfa(user_id: str, proof: account_security.Proof,
                   dns_console_session: str = Cookie(default="")) -> dict[str, Any]:
    with security_transaction():
        actor = _authorize_security_action(dns_console_session, user_id)
    proof_generation = account_security.verify_sensitive_action(actor, proof.current_password, proof.code)
    with security_transaction():
        actor = _authorize_security_action(dns_console_session, user_id)
        if actor["generation"] != proof_generation:
            raise HTTPException(status_code=409, detail="mfa_state_changed")
        target = _managed_target(user_id)
        account_security.reset_for_account(user_id)
        session_store.revoke_all(user_id)
        access_control.record_login_attempt(target["username"], True)
        return {"reset": True, "user_id": user_id,
                "mfa_required": bool(access_control.security_policy().get("mfa_required"))}


@router.post("", status_code=201)
def create_user(request: UserCreate, dns_console_session: str = Cookie(default="")) -> dict[str, Any]:
    actor = _require_administrator(dns_console_session)
    if request.role not in access_control.role_catalog():
        raise HTTPException(status_code=422, detail="unknown_role")
    if _is_privileged_role(request.role) and not access_control.has_permission(actor, "roles_manage"):
        raise HTTPException(status_code=403, detail="roles_manage_required_for_privileged_role")
    access_control.validate_password(request.password)
    salt, digest = _hash_password(request.password)
    now = datetime.now(UTC).isoformat()
    row = {"id": uuid4().hex, "username": request.username, "role": request.role,
           "active": True, "password_salt": salt, "password_hash": digest,
           "token_version": 1, "created_at": now, "updated_at": now, "last_login": None,
           "full_name": request.full_name, "phone": request.phone, "office": request.office,
           "position": request.position, "email": request.email}
    with security_transaction():
        actor = _require_administrator(dns_console_session)
        rows = _read_users()
        if request.role not in access_control.role_catalog():
            raise HTTPException(status_code=422, detail="unknown_role")
        if _is_privileged_role(request.role) and not access_control.has_permission(actor, "roles_manage"):
            raise HTTPException(status_code=403, detail="roles_manage_required_for_privileged_role")
        if any(user["username"].casefold() == request.username.casefold() for user in rows):
            raise HTTPException(status_code=409, detail="username_already_exists")
        if len(rows) >= MAX_USERS:
            raise HTTPException(status_code=409, detail="user_limit_reached")
        rows.append(row)
        _write_users(rows)
    return _public(row)


@router.patch("/{user_id}")
def update_user(user_id: str, request: UserPatch,
                dns_console_session: str = Cookie(default="")) -> dict[str, Any]:
    actor = _require_administrator(dns_console_session)
    if actor["id"] == user_id:
        raise HTTPException(status_code=409, detail="edit_own_account_in_profile")
    with security_transaction():
        actor = _require_administrator(dns_console_session)
        rows = _read_users()
        row = next((candidate for candidate in rows if candidate["id"] == user_id), None)
        if row is None:
            raise HTTPException(status_code=404, detail="user_not_found")
        new_username = request.username if request.username is not None else row["username"]
        if any(candidate["id"] != user_id and candidate["username"].casefold() == new_username.casefold()
               for candidate in rows):
            raise HTTPException(status_code=409, detail="username_already_exists")
        new_role = request.role if request.role is not None else row["role"]
        if request.role is not None and new_role not in access_control.role_catalog():
            raise HTTPException(status_code=422, detail="unknown_role")
        if (_is_privileged_role(row["role"]) or _is_privileged_role(new_role)) and not access_control.has_permission(actor, "roles_manage"):
            raise HTTPException(status_code=403, detail="roles_manage_required_for_privileged_role")
        if request.password is not None:
            access_control.validate_password(request.password)
        new_active = request.active if request.active is not None else row["active"]
        revoke_sessions = (new_username != row["username"] or new_role != row["role"] or new_active != row["active"]
                           or request.password is not None)
        if _is_full_admin_role(row["role"]) and row["active"] and (
            not _is_full_admin_role(new_role) or not new_active
        ) and sum(user["active"] and _is_full_admin_role(user["role"]) for user in rows) <= 1:
            raise HTTPException(status_code=409, detail="last_administrator_cannot_be_removed")
        row["username"] = new_username
        row["role"] = new_role
        row["active"] = new_active
        row["updated_at"] = datetime.now(UTC).isoformat()
        if request.password is not None:
            salt, digest = _hash_password(request.password)
            row["password_salt"] = salt
            row["password_hash"] = digest
        for field in ("full_name", "phone", "office", "position", "email"):
            if field in request.model_fields_set:
                row[field] = getattr(request, field) or ""
        if revoke_sessions:
            row["token_version"] += 1
        _write_users(rows)
        result = _public(row)
    if revoke_sessions:
        session_store.revoke_all(user_id)
    return result


@router.delete("/{user_id}", status_code=204)
def delete_user(user_id: str, dns_console_session: str = Cookie(default="")) -> Response:
    actor = _require_administrator(dns_console_session)
    with security_transaction():
        actor = _require_administrator(dns_console_session)
        rows = _read_users()
        row = next((candidate for candidate in rows if candidate["id"] == user_id), None)
        if row is None:
            raise HTTPException(status_code=404, detail="user_not_found")
        if _is_privileged_role(row["role"]) and not access_control.has_permission(actor, "roles_manage"):
            raise HTTPException(status_code=403, detail="roles_manage_required_for_privileged_role")
        if _is_full_admin_role(row["role"]) and row["active"] and sum(
            user["active"] and _is_full_admin_role(user["role"]) for user in rows
        ) <= 1:
            raise HTTPException(status_code=409, detail="last_administrator_cannot_be_removed")
        if actor["id"] == user_id:
            raise HTTPException(status_code=409, detail="cannot_delete_current_user")
        _write_users([candidate for candidate in rows if candidate["id"] != user_id])
    session_store.revoke_all(user_id)
    return Response(status_code=204)

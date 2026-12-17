"""Portable encrypted configuration backups and crash-recoverable restore.

Only the allowlisted configuration is portable. Transport passwords never enter
URLs, files or audit events. The on-disk transaction contains prepared local
configuration (MFA/LDAP secrets encrypted with the destination vault), not the
portable plaintext payload. Call recover_pending_restore before starting workers.
"""
from __future__ import annotations

import base64
from contextlib import nullcontext, ExitStack, contextmanager
from datetime import UTC, datetime
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
from threading import BoundedSemaphore, Condition
from time import monotonic, sleep, time
from typing import Any
from uuid import uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from fastapi import APIRouter, Cookie, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError
from starlette.concurrency import run_in_threadpool

from . import state_db
from . import access_control, account_security, dns_backups, dns_settings, integrations
from . import session_store, storage, users

router = APIRouter(prefix="/api/v1/backup/full", tags=["Full backup"])
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_DECODED_BYTES = 32 * 1024 * 1024
APPLY_TIMEOUT = 25.0
DRAIN_TIMEOUT = 30.0
REQUIRED_PERMISSIONS = frozenset({"users_manage", "roles_manage", "security_policy_manage"})
FORMAT = "kontur-full-backup"
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 17, 8, 1
_condition = Condition()
_writers = 0
_restoring = False
_recovery_blocked = False
_crypto_slot = BoundedSemaphore(1)  # Bound aggregate scrypt memory, not just each archive.


def begin_mutation() -> bool:
    """Register work before it starts; callers must skip work when False."""
    global _writers
    with _condition:
        if _restoring or _recovery_blocked:
            return False
        _writers += 1
        return True


def end_mutation() -> None:
    global _writers
    with _condition:
        if _writers <= 0:
            raise RuntimeError("unbalanced full backup mutation barrier")
        _writers -= 1
        _condition.notify_all()


def restore_in_progress() -> bool:
    with _condition:
        return _restoring


@contextmanager
def exclusive_restore():
    """Drain requests/workers without holding a thread lock across any await."""
    global _restoring
    with _condition:
        if _restoring or _recovery_blocked:
            raise HTTPException(409, "full_restore_in_progress")
        _restoring = True
        deadline = monotonic() + DRAIN_TIMEOUT
        while _writers:
            remaining = deadline - monotonic()
            if remaining <= 0:
                _restoring = False
                _condition.notify_all()
                raise HTTPException(503, "full_restore_busy")
            _condition.wait(remaining)
    try:
        yield
    finally:
        with _condition:
            _restoring = False
            _condition.notify_all()


def canonical(value: Any) -> bytes:
    return dns_backups.canonical(value)


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _unb64(value: Any, maximum: int, exact: int | None = None) -> bytes:
    if not isinstance(value, str) or len(value) > 4 * ((maximum + 2) // 3):
        raise ValueError("invalid encoded length")
    result = base64.b64decode(value, validate=True)
    if len(result) > maximum or (exact is not None and len(result) != exact):
        raise ValueError("invalid decoded length")
    return result


def encrypt_document(payload: dict, passphrase: str) -> dict:
    raw = canonical(payload)
    if len(raw) > MAX_DECODED_BYTES:
        raise HTTPException(413, "full_backup_too_large")
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    header = {"format": FORMAT, "version": 1, "cipher": "AES-256-GCM",
              "kdf": {"name": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R,
                      "p": SCRYPT_P, "salt": _b64(salt)}, "nonce": _b64(nonce)}
    with _crypto_slot:
        key = Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P).derive(passphrase.encode())
        encrypted = AESGCM(key).encrypt(nonce, raw, canonical(header))
    return {**header, "ciphertext": _b64(encrypted)}


def decrypt_document(archive: Any, passphrase: str) -> dict:
    try:
        if (not isinstance(archive, dict)
                or set(archive) != {"format", "version", "cipher", "kdf", "nonce", "ciphertext"}
                or archive["format"] != FORMAT or type(archive["version"]) is not int
                or archive["version"] != 1 or archive["cipher"] != "AES-256-GCM"):
            raise ValueError("invalid envelope")
        kdf = archive["kdf"]
        if (not isinstance(kdf, dict) or set(kdf) != {"name", "n", "r", "p", "salt"}
                or kdf["name"] != "scrypt" or any(type(kdf[k]) is not int for k in ("n", "r", "p"))
                or (kdf["n"], kdf["r"], kdf["p"]) != (SCRYPT_N, SCRYPT_R, SCRYPT_P)):
            raise ValueError("unsupported KDF")
        salt = _unb64(kdf["salt"], 16, 16)
        nonce = _unb64(archive["nonce"], 12, 12)
        ciphertext = _unb64(archive["ciphertext"], MAX_DECODED_BYTES + 16)
        if len(ciphertext) < 16:
            raise ValueError("missing tag")
        header = {key: value for key, value in archive.items() if key != "ciphertext"}
        with _crypto_slot:
            key = Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P).derive(passphrase.encode())
            plaintext = AESGCM(key).decrypt(nonce, ciphertext, canonical(header))
        raw = _json(plaintext)
        if not isinstance(raw, dict):
            raise ValueError("invalid document")
        return raw
    except HTTPException:
        raise
    except (InvalidTag, ValueError, TypeError, KeyError, OverflowError, RecursionError):
        # Do not distinguish a wrong password from a modified authenticated file.
        raise HTTPException(422, "full_backup_invalid_or_wrong_password") from None


def _json(raw: bytes) -> Any:
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("non-finite JSON")))


@contextmanager
def _configuration_locks():
    # Keep the same order as user edits and role/policy updates.
    with ExitStack() as stack:
        # Integration saves hold their lock while checking role references.
        for lock in (integrations.LOCK, users.lock, access_control._lock, dns_settings.settings_lock,
                     account_security._lock, session_store._lock):
            stack.enter_context(lock)
        yield


def _access_export() -> dict:
    data = access_control._load()
    return {"roles": data["roles"], "security_policy": data["security_policy"]}


def _portable_users() -> tuple[list[dict], dict[str, str]]:
    rows = json.loads(json.dumps(users._read_users()))
    remap = {}
    if not users.bootstrap_disabled() and not any(row["username"].casefold() == "admin" for row in rows):
        now = datetime.now(UTC).isoformat()
        salt, digest = users._hash_password(users.auth.PASSWORD_FILE.read_text().strip())
        portable_id = uuid4().hex
        rows.append({"id": portable_id, "username": "admin", "role": "administrator", "active": True,
                     "password_salt": salt, "password_hash": digest, "token_version": 1,
                     "created_at": now, "updated_at": now, "last_login": None,
                     **users._bootstrap_profile()})
        remap["bootstrap-admin"] = portable_id
    return rows, remap


def export_document(*, cookie: str | None = None, current_password: str = "", code: str = "") -> dict:
    # The global request barrier prevents concurrent restore; module locks provide
    # a coherent point-in-time snapshot among ordinary configuration writers.
    with _configuration_locks():
        if cookie is not None:
            # Role/password checks may re-enter the users/access locks, so those
            # module locks are reentrant. No await occurs while holding them.
            principal = _admin(cookie)
            account_security.verify_sensitive_action(principal, current_password, code)
        rows, remap = _portable_users()
        directory_rows = users._directory_rows()
        valid_ids = {row["id"] for row in rows + directory_rows}
        mfa = account_security.export_backup_state()
        mfa["accounts"] = {remap.get(key, key): value for key, value in mfa["accounts"].items()
                           if remap.get(key, key) in valid_ids}
        connection = storage.connection_data() if storage.CONFIG.exists() else None
        snapshot = dns_settings.settings()
        payload = {"format": "kontur-full-configuration", "version": 1,
                   "created_at": datetime.now(UTC).isoformat(), "source_revision": snapshot.revision,
                   "dns": snapshot.settings.model_dump(mode="json"), "users": rows, "directory_users": directory_rows,
                   "access": _access_export(), "clickhouse": connection,
                   "mfa": mfa, "integrations": integrations.export_portable_config()}
    checked_document(payload)
    return payload


def _checked_users(raw: Any, roles: dict) -> list[dict]:
    # A source can have MAX_USERS local rows plus its bootstrap administrator.
    if not isinstance(raw, list) or not 1 <= len(raw) <= users.MAX_USERS + 1:
        raise ValueError("invalid user directory")
    allowed = {"id", "username", "role", "active", "password_salt", "password_hash", "token_version",
               "created_at", "updated_at", "last_login", *users.PROFILE_FIELDS}
    ids, names, result = set(), set(), []
    for row in raw:
        if (not isinstance(row, dict) or not set(row) <= allowed
                or not isinstance(row.get("id"), str) or not re.fullmatch(r"[a-f0-9]{32}", row["id"])
                or not isinstance(row.get("username"), str) or not users.USERNAME.fullmatch(row["username"])
                or row.get("role") not in roles or type(row.get("active")) is not bool
                or type(row.get("token_version")) is not int or not 0 <= row["token_version"] < 2 ** 53
                or not isinstance(row.get("password_salt"), str) or not re.fullmatch(r"[0-9a-f]{32}", row["password_salt"])
                or not isinstance(row.get("password_hash"), str) or not re.fullmatch(r"[0-9a-f]{64}", row["password_hash"])
                or row["id"] in ids or row["username"].casefold() in names):
            raise ValueError("invalid user")
        # Reuse public profile validators, including printable characters/email.
        profile = users.UserPatch.model_validate({key: row.get(key, "") for key in users.PROFILE_FIELDS})
        for key in ("created_at", "updated_at", "last_login"):
            value = row.get(key)
            if value is not None and (not isinstance(value, str) or len(value) > 64
                                      or datetime.fromisoformat(value).tzinfo is None):
                raise ValueError("invalid user timestamp")
        ids.add(row["id"])
        names.add(row["username"].casefold())
        result.append({**row, **profile.model_dump(exclude_none=True, exclude_unset=True)})
    if not any(row["active"] and REQUIRED_PERMISSIONS <= set(roles[row["role"]]["permissions"])
               for row in result):
        raise HTTPException(422, "full_backup_local_administrator_required")
    return result


def checked_document(raw: Any) -> dict:
    """Validate all sections before creating files or changing live configuration."""
    try:
        required = {"format", "version", "created_at", "source_revision", "dns", "users", "directory_users",
                    "access", "clickhouse", "mfa", "integrations"}
        if (not isinstance(raw, dict) or set(raw) != required
                or raw["format"] != "kontur-full-configuration" or type(raw["version"]) is not int
                or raw["version"] != 1 or not isinstance(raw["source_revision"], str)
                or not 1 <= len(raw["source_revision"]) <= 128
                or datetime.fromisoformat(raw["created_at"]).tzinfo is None):
            raise ValueError("invalid payload")
        dns = dns_settings.Settings.model_validate(raw["dns"])
        if dns_backups.unknown_keys(raw["dns"], dns.model_dump(mode="json")):
            raise ValueError("unknown DNS setting")
        access = raw["access"]
        if not isinstance(access, dict) or set(access) != {"roles", "security_policy"} or not isinstance(access["roles"], dict):
            raise ValueError("invalid access state")
        if len(access["roles"]) > 128:
            raise ValueError("too many roles")
        roles = dict(access_control.SYSTEM_ROLES)
        custom = {}
        for key, value in access["roles"].items():
            if (not isinstance(key, str) or not access_control.ROLE_ID.fullmatch(key)
                    or key in roles or not isinstance(value, dict)
                    or not set(value) <= {"name", "description", "permissions"}):
                raise ValueError("invalid custom role")
            custom[key] = access_control.RoleInput.model_validate(value).model_dump()
        roles.update(custom)
        policy = access_control.SecurityPolicy.model_validate(access["security_policy"]).model_dump()
        if dns_backups.unknown_keys(access["security_policy"], policy):
            raise ValueError("unknown security policy")
        rows = _checked_users(raw["users"], roles)
        directory_rows = _checked_directory_users(raw["directory_users"], roles)
        clickhouse = raw["clickhouse"]
        if clickhouse is not None:
            connection = storage.ClickHouseSettings.model_validate(clickhouse)
            normalized = storage.plain_connection(connection)
            if dns_backups.unknown_keys(clickhouse, normalized) or len(normalized["password"]) > 4096:
                raise ValueError("invalid ClickHouse settings")
            clickhouse = normalized
        _check_mfa(raw["mfa"], {row["id"] for row in rows + directory_rows})
        _check_integrations(raw["integrations"], set(roles))
        return {**raw, "dns": dns.model_dump(mode="json"), "users": rows, "directory_users": directory_rows,
                "access": {"roles": custom, "security_policy": policy}, "clickhouse": clickhouse}
    except HTTPException:
        raise
    except (ValueError, TypeError, KeyError, OverflowError, AttributeError, RecursionError):
        raise HTTPException(422, "invalid_full_backup_contents") from None


def _checked_directory_users(raw: Any, roles: dict) -> list[dict]:
    if not isinstance(raw, list) or len(raw) > users.MAX_USERS:
        raise ValueError("invalid directory cache")
    allowed = {"id", "directory_id", "directory_revision", "auth_source", "username", "role", "active", "token_version",
               "created_at", "updated_at", "last_login", *users.PROFILE_FIELDS}
    ids = set()
    for row in raw:
        if (not isinstance(row, dict) or not set(row) <= allowed
                or not isinstance(row.get("directory_id"), str)
                or not re.fullmatch(r"[a-f0-9]{16}:[a-f0-9]{64}", row["directory_id"])
                or row.get("id") != "ldap:" + row["directory_id"] or row["id"] in ids
                or not isinstance(row.get("directory_revision", ""), str)
                or len(row.get("directory_revision", "")) > 64
                or row.get("auth_source") != "ldap" or row.get("role") not in roles
                or type(row.get("active")) is not bool or type(row.get("token_version")) is not int
                or not 0 <= row["token_version"] < 2 ** 53
                or not isinstance(row.get("username"), str) or not 1 <= len(row["username"]) <= 128
                or not row["username"].isprintable()):
            raise ValueError("invalid directory identity")
        users.UserPatch.model_validate({key: row.get(key, "") for key in users.PROFILE_FIELDS})
        for key in ("created_at", "updated_at", "last_login"):
            value = row.get(key)
            if value is not None and (not isinstance(value, str) or len(value) > 64
                                      or datetime.fromisoformat(value).tzinfo is None):
                raise ValueError("invalid directory timestamp")
        ids.add(row["id"])
    return raw


def _check_mfa(raw: Any, valid_ids: set[str]) -> None:
    if (not isinstance(raw, dict) or set(raw) != {"version", "accounts"} or raw["version"] != 1
            or not isinstance(raw["accounts"], dict) or not set(raw["accounts"]) <= valid_ids):
        raise ValueError("invalid MFA accounts")
    for row in raw["accounts"].values():
        if (not isinstance(row, dict) or set(row) != {"secret", "recovery_hashes", "enabled_at", "last_step"}
                or not isinstance(row["secret"], str) or not re.fullmatch(r"[A-Z2-7]{32,128}", row["secret"])
                or not isinstance(row["recovery_hashes"], list) or len(row["recovery_hashes"]) > 20
                or any(not isinstance(v, str) or not re.fullmatch(r"[0-9a-f]{64}", v) for v in row["recovery_hashes"])
                or len(set(row["recovery_hashes"])) != len(row["recovery_hashes"])
                or type(row["enabled_at"]) is not int or row["enabled_at"] < 0
                or type(row["last_step"]) is not int or not -1 <= row["last_step"] <= int(time()) // 30 + 1):
            raise ValueError("invalid MFA credential")
        account_security.pyotp.TOTP(row["secret"]).byte_secret()


def _check_integrations(raw: Any, roles: set[str]) -> None:
    from . import alerts
    if (not isinstance(raw, dict) or set(raw) != {"version", "integrations", "alerts"} or raw["version"] != 1
            or not isinstance(raw["integrations"], dict)
            or set(raw["integrations"]) not in ({"ldap", "siem"}, {"ldap", "siem", "webhook"})):
        raise ValueError("invalid integration backup")
    ldap = integrations.LdapSettings.model_validate(raw["integrations"]["ldap"])
    integrations.SiemSettings.model_validate(raw["integrations"]["siem"])
    webhook = integrations.WebhookSettings.model_validate(raw["integrations"].get("webhook", {}))
    if webhook.enabled and not webhook.secret:
        raise ValueError("missing webhook secret")
    alerts.AlertSettings.model_validate(raw["alerts"])
    if any(mapping.role not in roles for mapping in ldap.groups):
        raise ValueError("unknown LDAP role")
    if ldap.enabled and not (ldap.bind_password and ldap.bind_password.get_secret_value()):
        raise ValueError("missing LDAP bind password")


def _state_paths() -> dict[str, Path]:
    names = ("users.json", "access-control.json", "account-security.json", "clickhouse.json",
             "integrations.json", "alert-settings.json", "bootstrap-disabled", "sessions.json",
             "auth-challenges.json", "directory-users.json", "siem-cursor.json", "integration-status.json",
             "alerts.json", "siem-spool")
    return {**{name: storage.STATE / name for name in names}, "dns-settings": dns_settings.SNAPSHOT}


def state_revision() -> str:
    digest = hashlib.sha256()
    # Session usage, MFA replay counters and worker cursors are intentionally not
    # part of the optimistic configuration revision.
    for name in ("users.json", "directory-users.json", "clickhouse.json", "integrations.json", "alert-settings.json", "bootstrap-disabled"):
        path = _state_paths()[name]
        digest.update(name.encode() + b"\0")
        digest.update(state_db.read(path) if state_db.exists(path) else b"<absent>")
    digest.update(canonical(_access_export()))
    stable_mfa = {key: {field: row.get(field) for field in ("enabled", "secret", "generation")}
                  for key, row in account_security._load()["accounts"].items()}
    digest.update(canonical(stable_mfa))
    digest.update((storage.STATE / "bootstrap-profile.json").read_bytes()
                  if (storage.STATE / "bootstrap-profile.json").exists() else b"<absent-profile>")
    if not users.bootstrap_disabled():
        digest.update(hashlib.sha256(users.auth.PASSWORD_FILE.read_bytes().strip()).digest())
    digest.update(dns_settings.settings().revision.encode())
    return digest.hexdigest()


def preview_document(payload: dict) -> dict:
    with _configuration_locks():
        current = dns_settings.settings()
        incoming = dns_settings.Settings.model_validate(payload["dns"])
        dns_settings._advance_serials(incoming, current.settings)
        before, after = current.settings.model_dump(mode="json"), incoming.model_dump(mode="json")
        changes = [{"key": key, "label": dns_backups.LABELS.get(key, key),
                    "before": dns_backups.describe(before[key]), "after": dns_backups.describe(value)}
                   for key, value in after.items() if value != before[key]]
        connection = payload["clickhouse"]
        return {"base_revision": current.revision, "expected_state": state_revision(),
                "source_revision": payload["source_revision"], "created_at": payload["created_at"],
                "dns_changes": changes, "summary": {"users": len(payload["users"]), "directory_users": len(payload["directory_users"]),
                    "custom_roles": len(payload["access"]["roles"]), "mfa_accounts": len(payload["mfa"]["accounts"])},
                "users": [{key: row.get(key, "") for key in ("username", "role", "active", *users.PROFILE_FIELDS)}
                          for row in payload["users"]],
                "security_policy": payload["access"]["security_policy"],
                "recovery_codes_need_regeneration": bool(payload["mfa"]["accounts"]),
                "roles": payload["access"]["roles"],
                "dns": after,
                "clickhouse": storage.ClickHouseConnection.model_validate(connection).model_dump() if connection else None,
                "integrations": {"ldap": {key: value for key, value in payload["integrations"]["integrations"]["ldap"].items()
                                           if key not in {"bind_password", "clear_bind_password"}},
                                 "siem": payload["integrations"]["integrations"]["siem"],
                                 "webhook": {key: value for key, value in payload["integrations"]["integrations"].get("webhook", {}).items()
                                             if key not in {"secret", "clear_secret"}},
                                 "alerts": payload["integrations"]["alerts"]}}


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _write(path: Path, value: bytes, *, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o755 if mode == 0o644 else 0o700)
    staged = path.with_name(path.name + ".pending-" + uuid4().hex)
    try:
        with staged.open("xb") as stream:
            os.chmod(staged, mode)
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(staged, path)
        _fsync_directory(path.parent)
    finally:
        staged.unlink(missing_ok=True)


def _transaction_path() -> Path:
    return storage.STATE / "full-restore-pending"


def _manifest(transaction: Path, data: dict) -> None:
    _write(transaction / "manifest.json", canonical(data))


def _prepare_transaction(files: dict[str, bytes | None], previous: dns_settings.Snapshot,
                         new: dns_settings.Snapshot) -> tuple[Path, dict]:
    transaction = _transaction_path()
    if transaction.exists():
        raise HTTPException(503, "full_restore_recovery_required")
    transaction.mkdir(mode=0o700)
    _fsync_directory(storage.STATE)
    (transaction / "original").mkdir(mode=0o700)
    (transaction / "staged").mkdir(mode=0o700)
    entries = []
    paths = _state_paths()
    try:
        for name, value in files.items():
            target = paths[name]
            if target.is_symlink():
                raise OSError("configuration symlinks cannot be restored")
            exists = state_db.exists(target)
            directory = target.is_dir() or name == "siem-spool"
            entries.append({"name": name, "exists": exists, "directory": directory, "delete": value is None})
            if exists and directory:
                shutil.copytree(target, transaction / "original" / name, symlinks=True)
                for path in (transaction / "original" / name).rglob("*"):
                    if path.is_symlink():
                        raise OSError("spool symlinks cannot be restored")
                    if path.is_file():
                        with path.open("rb") as stream:
                            os.fsync(stream.fileno())
                for path in reversed(list((transaction / "original" / name).rglob("*"))):
                    if path.is_dir():
                        _fsync_directory(path)
                _fsync_directory(transaction / "original" / name)
            elif exists:
                _write(transaction / "original" / name, state_db.read(target))
            if value is not None:
                _write(transaction / "staged" / name, value, mode=0o644 if name == "dns-settings" else 0o600)
        data = {"version": 1, "phase": "prepared", "entries": entries,
                "previous_dns": previous.model_dump(mode="json"), "new_dns": new.model_dump(mode="json"),
                "rollback_dns": None}
        _fsync_directory(transaction / "original")
        _fsync_directory(transaction / "staged")
        _manifest(transaction, data)
        return transaction, data
    except BaseException:
        shutil.rmtree(transaction)
        _fsync_directory(storage.STATE)
        raise


def _remove(path: Path) -> None:
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink(missing_ok=True)
    if path.parent.exists():
        _fsync_directory(path.parent)


def _install(transaction: Path, entry: dict, *, original=False) -> None:
    target = _state_paths()[entry["name"]]
    if state_db.managed(target):
        present = entry["exists"] if original else not entry["delete"]
        source = transaction / ("original" if original else "staged") / entry["name"]
        state_db.write(target, source.read_bytes() if present else None)
        return
    if original and entry["exists"]:
        source = transaction / "original" / entry["name"]
        if entry["directory"]:
            _remove(target)
            shutil.copytree(source, target)
            _fsync_directory(target)
            _fsync_directory(target.parent)
        else:
            _write(target, source.read_bytes(), mode=0o644 if entry["name"] == "dns-settings" else 0o600)
    elif original or entry["delete"]:
        _remove(target)
    else:
        source = transaction / "staged" / entry["name"]
        _write(target, source.read_bytes(), mode=0o644 if entry["name"] == "dns-settings" else 0o600)


def _rollback(transaction: Path, data: dict) -> str | None:
    # Always publish DNS last. Persist the compensating revision before publishing
    # it so repeated startup recovery is idempotent, including SOA serials.
    previous = dns_settings.Snapshot.model_validate(data["previous_dns"])
    proposed = dns_settings.Snapshot.model_validate(data["new_dns"])
    published = data["phase"] in {"dns-publishing", "waiting", "rolling-back", "committed"}
    if published and data.get("rollback_dns") is None:
        reverted = previous.settings.model_copy(deep=True)
        dns_settings._advance_serials(reverted, proposed.settings)
        # Include serial-only changes too: secondary servers may have observed
        # the proposed serial before the runtime acknowledgement was received.
        proposed_zones = {zone.name: zone for zone in proposed.settings.authoritative_zones}
        for zone in reverted.authoritative_zones:
            candidate = proposed_zones.get(zone.name)
            if candidate and zone != candidate and zone.serial <= candidate.serial:
                if candidate.serial == 4294967295:
                    raise RuntimeError("SOA rollback serial exhausted")
                zone.serial = candidate.serial + 1
        data["rollback_dns"] = dns_settings.Snapshot(revision=uuid4().hex, settings=reverted).model_dump(mode="json")
    data["phase"] = "rolling-back" if published else "rolling-back-files"
    _manifest(transaction, data)
    with state_db.transaction() if state_db.active() else nullcontext():
        for entry in data["entries"]:
            if entry["name"] != "dns-settings":
                _install(transaction, entry, original=True)
    if published:
        snapshot = dns_settings.Snapshot.model_validate(data["rollback_dns"])
        _write(dns_settings.SNAPSHOT, snapshot.model_dump_json().encode(), mode=0o644)
        dns_backups.archive(snapshot, actor="Система", source="restore", restored_from=previous.revision)
        return snapshot.revision
    dns_entry = next(entry for entry in data["entries"] if entry["name"] == "dns-settings")
    _install(transaction, dns_entry, original=True)
    return None


def _cleanup_transaction(transaction: Path) -> None:
    shutil.rmtree(transaction)
    _fsync_directory(storage.STATE)


def recover_pending_restore() -> None:
    """Fail closed on unreadable recovery metadata; never start workers halfway."""
    global _recovery_blocked
    transaction = _transaction_path()
    if not transaction.exists():
        return
    manifest = transaction / "manifest.json"
    if not manifest.exists():
        # No live writes precede the first durable manifest.
        _cleanup_transaction(transaction)
        return
    data = _json(manifest.read_bytes())
    phases = {"prepared", "committing", "dns-publishing", "waiting", "rolling-back", "rolling-back-files", "committed"}
    if (not isinstance(data, dict) or data.get("version") != 1 or data.get("phase") not in phases
            or not isinstance(data.get("entries"), list)
            or any(not isinstance(entry, dict) or set(entry) != {"name", "exists", "directory", "delete"}
                   or entry.get("name") not in _state_paths()
                   or any(type(entry[key]) is not bool for key in ("exists", "directory", "delete"))
                   for entry in data["entries"])
            or len({entry["name"] for entry in data["entries"]}) != len(data["entries"])
            or sum(entry["name"] == "dns-settings" for entry in data["entries"]) != 1):
        raise RuntimeError("invalid full restore recovery journal")
    if data["phase"] != "committed":
        with _configuration_locks():
            _rollback(transaction, data)
    _cleanup_transaction(transaction)
    _recovery_blocked = False
    storage._client_for.cache_clear()


def _await_applied(revision: str, timeout: float = APPLY_TIMEOUT) -> None:
    deadline = monotonic() + min(timeout, 30.0)
    while monotonic() < deadline:
        runtime = dns_settings.read_status()
        if runtime.get("revision") == revision and runtime.get("state") == "running":
            return
        if runtime.get("attempted_revision") == revision and runtime.get("error"):
            raise HTTPException(503, "full_restore_dns_rejected")
        sleep(0.1)
    raise HTTPException(503, "full_restore_dns_timeout")


def restore_document(payload: dict, *, expected_revision: str, expected_state: str,
                     principal: dict, current_password: str, code: str, cookie: str | None = None) -> dict:
    # Validate/decrypt before the global barrier and before any live writes.
    payload = checked_document(payload)
    with exclusive_restore():
        live_principal = _admin(cookie) if cookie is not None else users.current_identity(principal["id"])
        if live_principal is not None and live_principal["id"] != principal["id"]:
            raise HTTPException(401, "login_required")
        for permission in REQUIRED_PERMISSIONS:
            access_control.require_permission(live_principal, permission)
        if live_principal.get("source") == "ldap":
            raise HTTPException(403, "local_administrator_required")
        principal = live_principal
        with _configuration_locks():
            # Authentication and optimistic guards are checked again after drain.
            # Password verification takes users.lock: call it outside these locks.
            if dns_settings.settings().revision != expected_revision or state_revision() != expected_state:
                raise HTTPException(409, "full_backup_state_changed")
        account_security.verify_sensitive_action(principal, current_password, code)
        with _configuration_locks():
            previous = dns_settings.settings()
            incoming = dns_settings.Settings.model_validate(payload["dns"])
            dns_settings._advance_serials(incoming, previous.settings)
            # Reserve a serial for a possible compensating restore.
            old_zones = {zone.name: zone for zone in previous.settings.authoritative_zones}
            if any(zone.name in old_zones and zone != old_zones[zone.name] and zone.serial == 4294967295
                   for zone in incoming.authoritative_zones):
                raise HTTPException(409, "soa_serial_exhausted")
            new = dns_settings.Snapshot(revision=uuid4().hex, settings=incoming)
            old_versions = {row["id"]: row["token_version"] for row in users._read_users()}
            rows = [{**row, "token_version": max(row["token_version"], old_versions.get(row["id"], 0)) + 1}
                    for row in payload["users"]]
            old_directory_versions = {row["id"]: row["token_version"] for row in users._directory_rows()}
            directory_rows = [{**row, "token_version": max(row["token_version"], old_directory_versions.get(row["id"], 0)) + 1}
                              for row in payload["directory_users"]]
            prepared_mfa = account_security.prepare_backup_restore(payload["mfa"], {row["id"] for row in rows + directory_rows})
            prepared_integrations = integrations.prepare_backup_restore(payload["integrations"],
                role_ids=set(access_control.SYSTEM_ROLES) | set(payload["access"]["roles"]))
            files = {"users.json": canonical(rows),
                     "access-control.json": canonical({**payload["access"], "login_failures": {}}),
                     "account-security.json": canonical(prepared_mfa),
                     "clickhouse.json": canonical(storage.sealed_connection(payload["clickhouse"])) if payload["clickhouse"] else None,
                     **{name: canonical(value) for name, value in prepared_integrations.items()},
                     "bootstrap-disabled": b"full-restore\n", "directory-users.json": canonical(directory_rows),
                     "auth-challenges.json": None,
                     "sessions.json": canonical({"version": 1, "legacy_until": 0, "legacy_revoked_users": [],
                                                 "legacy_revoked_tokens": [], "sessions": {}}),
                     "siem-cursor.json": None, "integration-status.json": None, "alerts.json": None,
                     "siem-spool": None,
                     "dns-settings": new.model_dump_json().encode()}
            try:
                transaction, data = _prepare_transaction(files, previous, new)
            except HTTPException:
                raise
            except OSError:
                raise HTTPException(503, "full_restore_prepare_failed") from None
            try:
                dns_backups.archive(previous, actor="Система", source="baseline")
                dns_backups.archive(new, actor=principal["username"], source="restore", restored_from=payload["source_revision"])
                data["phase"] = "committing"
                _manifest(transaction, data)
                with state_db.transaction() if state_db.active() else nullcontext():
                    for entry in data["entries"]:
                        if entry["name"] != "dns-settings":
                            _install(transaction, entry)
                data["phase"] = "dns-publishing"
                _manifest(transaction, data)
                _install(transaction, next(e for e in data["entries"] if e["name"] == "dns-settings"))
                data["phase"] = "waiting"
                _manifest(transaction, data)
            except Exception:
                try:
                    _rollback(transaction, data)
                except Exception:
                    _retain_barrier()
                    raise HTTPException(503, "full_restore_recovery_required") from None
                _cleanup_transaction(transaction)
                raise HTTPException(503, "full_restore_failed_rolled_back") from None
        try:
            _await_applied(new.revision)
            session_store.revoke_all()
            data["phase"] = "committed"
            _manifest(transaction, data)
        except Exception:
            with _configuration_locks():
                try:
                    rollback_revision = _rollback(transaction, data)
                except Exception:
                    # Keep the journal for mandatory startup recovery. The barrier
                    # stays closed until process restart if rollback itself fails.
                    _retain_barrier()
                    raise HTTPException(503, "full_restore_recovery_required") from None
            rollback_pending = False
            if rollback_revision:
                try:
                    _await_applied(rollback_revision, timeout=5.0)
                except Exception:
                    rollback_pending = True
            _cleanup_transaction(transaction)
            storage._client_for.cache_clear()
            raise HTTPException(503, {"code": "full_restore_failed_rolled_back",
                                      "rollback_revision": rollback_revision, "rollback_pending": rollback_pending}) from None
        _cleanup_transaction(transaction)
        storage._client_for.cache_clear()
        integrations.backup_reset_state()
        dns_backups.prune()
        return {"status": "restored", "revision": new.revision, "login_required": True}


def _retain_barrier() -> None:
    # A failed rollback is an external storage failure; recovery is mandatory.
    # Mark it durably via the journal and have middleware reject further work.
    # exclusive_restore's finally will reopen its transient flag, so the persistent
    # recovery state is checked by begin_mutation as well.
    global _recovery_blocked
    with _condition:
        _recovery_blocked = True


class ExportInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    passphrase: SecretStr = Field(min_length=12, max_length=1024)
    current_password: SecretStr = Field(min_length=1, max_length=1024)
    code: SecretStr = Field(default=SecretStr(""), max_length=128)


class ArchiveInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    archive: dict
    passphrase: SecretStr = Field(min_length=1, max_length=1024)


class RestoreInput(ArchiveInput):
    current_password: SecretStr = Field(min_length=1, max_length=1024)
    code: SecretStr = Field(default=SecretStr(""), max_length=128)
    expected_revision: str = Field(min_length=1, max_length=128)
    expected_state: str = Field(pattern=r"^[0-9a-f]{64}$")
    confirm: bool = Field(strict=True)


async def _body(request: Request, model):
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > MAX_FILE_BYTES:
            raise HTTPException(413, "full_backup_too_large")
    try:
        return model.model_validate(_json(body))
    except (ValidationError, ValueError, TypeError, RecursionError):
        raise HTTPException(422, "invalid_full_backup_request") from None


def _admin(cookie: str) -> dict:
    principal = users.principal_from_cookie(cookie)
    for permission in REQUIRED_PERMISSIONS:
        access_control.require_permission(principal, permission)
    if principal.get("source") == "ldap" or principal.get("directory"):
        raise HTTPException(403, "local_administrator_required")
    return principal


@router.get("/status")
def status(dns_console_session: str = Cookie(default="")) -> dict:
    _admin(dns_console_session)
    return {"in_progress": restore_in_progress(),
            "recovery_required": _transaction_path().exists() and not restore_in_progress(),
            "max_file_bytes": MAX_FILE_BYTES, "max_decoded_bytes": MAX_DECODED_BYTES,
            "format": FORMAT, "version": 1}


@router.post("/export")
async def export_backup(request: Request, dns_console_session: str = Cookie(default="")) -> Response:
    await run_in_threadpool(_admin, dns_console_session)
    body = await _body(request, ExportInput)
    document = await run_in_threadpool(export_document, cookie=dns_console_session,
        current_password=body.current_password.get_secret_value(), code=body.code.get_secret_value())
    archive = await run_in_threadpool(encrypt_document, document, body.passphrase.get_secret_value())
    stamp = datetime.now(UTC).strftime("%Y-%m-%d-%H%M%S")
    return Response(canonical(archive), media_type="application/json", headers={
        "Cache-Control": "no-store", "Content-Disposition": f'attachment; filename="kontur-full-{stamp}.encrypted.json"'})


@router.post("/validate")
async def validate_backup(request: Request, dns_console_session: str = Cookie(default="")) -> dict:
    await run_in_threadpool(_admin, dns_console_session)
    body = await _body(request, ArchiveInput)
    payload = await run_in_threadpool(decrypt_document, body.archive, body.passphrase.get_secret_value())
    payload = await run_in_threadpool(checked_document, payload)
    return await run_in_threadpool(preview_document, payload)


@router.post("/restore")
async def restore_backup(request: Request, dns_console_session: str = Cookie(default="")) -> Response:
    principal = await run_in_threadpool(_admin, dns_console_session)
    body = await _body(request, RestoreInput)
    if body.confirm is not True:
        raise HTTPException(422, "full_backup_confirmation_required")
    payload = await run_in_threadpool(decrypt_document, body.archive, body.passphrase.get_secret_value())
    # Authentication/body reads also touch sessions. Register them like any
    # request, then release this request before draining for the exclusive
    # transaction. Requests arriving during commit cannot enter auth at all.
    if getattr(request.state, "control_plane_registered", False):
        request.state.control_plane_registered = False
        end_mutation()
    result = await run_in_threadpool(restore_document, payload, expected_revision=body.expected_revision,
        expected_state=body.expected_state, principal=principal,
        current_password=body.current_password.get_secret_value(), code=body.code.get_secret_value(),
        cookie=dns_console_session)
    response = Response(canonical(result), media_type="application/json", headers={"Cache-Control": "no-store"})
    response.delete_cookie("dns_console_session", path="/")
    return response

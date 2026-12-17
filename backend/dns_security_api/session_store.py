"""Bounded, persistent and revocable browser sessions. Tokens are never stored."""
from __future__ import annotations

import hashlib
import json
import secrets
from threading import RLock
from time import time
from uuid import uuid4

from . import state_db
from . import storage

_lock = RLock()
MAX_SESSIONS = 4096
MAX_USER_SESSIONS = 20
LEGACY_GRACE = 15 * 60


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _load():
    try:
        data = json.loads(state_db.read(storage.STATE / "sessions.json"))
    except FileNotFoundError:
        data = {"version": 1, "legacy_until": int(time()) + LEGACY_GRACE,
                "legacy_revoked_users": [], "legacy_revoked_tokens": [], "sessions": {}}
    if not isinstance(data, dict) or not isinstance(data.get("sessions"), dict):
        raise RuntimeError("session registry is corrupt")
    now = int(time())
    data["sessions"] = {key: row for key, row in data["sessions"].items()
                        if isinstance(row, dict) and row.get("expires_at", 0) > now}
    if data.get("legacy_until", 0) <= now:
        data["legacy_revoked_users"] = []
        data["legacy_revoked_tokens"] = []
    return data


def _save(data):
    storage.STATE.mkdir(parents=True, mode=0o700, exist_ok=True)
    storage.write_private(storage.STATE / "sessions.json", json.dumps(data, separators=(",", ":")))


def initialize():
    with _lock:
        _save(_load())


def _metadata(request):
    if request is None:
        return "", ""
    # nginx overwrites this header; no client-supplied X-Forwarded-For is used.
    return request.headers.get("x-console-client-ip", "")[:64], request.headers.get("user-agent", "")[:256]


def issue(account_id: str, version: int, generation: int, ttl: int, *, mfa_verified=False,
          request=None, source="local", enrollment_only=False) -> str:
    token = "s2." + secrets.token_urlsafe(32)
    now = int(time())
    ip, agent = _metadata(request)
    row = {"id": uuid4().hex, "account_id": account_id, "version": version,
           "generation": generation, "mfa_verified": bool(mfa_verified), "source": source,
           "enrollment_only": bool(enrollment_only),
           "created_at": now, "last_seen_at": now, "expires_at": now + ttl,
           "ip": ip, "user_agent": agent}
    with _lock:
        data = _load()
        own = sorted(((key, item) for key, item in data["sessions"].items() if item["account_id"] == account_id),
                     key=lambda pair: pair[1]["created_at"])
        for key, _ in own[:max(0, len(own) - MAX_USER_SESSIONS + 1)]:
            del data["sessions"][key]
        while len(data["sessions"]) >= MAX_SESSIONS:
            key = min(data["sessions"], key=lambda key: data["sessions"][key]["last_seen_at"])
            del data["sessions"][key]
        data["sessions"][_hash(token)] = row
        _save(data)
    return token


def resolve(token: str):
    if not token.startswith("s2.") or not 40 <= len(token) <= 100:
        return None
    if state_db.active():
        with _lock:
            return state_db.session(_hash(token), int(time()), touch=True)
    with _lock:
        data = _load()
        row = data["sessions"].get(_hash(token))
        if row and int(time()) - row["last_seen_at"] >= 60:
            row["last_seen_at"] = int(time())
            _save(data)
        return dict(row) if row else None


def register_legacy(token: str, account_id: str, version: int, generation: int, expires_at: int):
    key = _hash(token)
    with _lock:
        data = _load()
        row = data["sessions"].get(key)
        if row:
            return dict(row)
        now = int(time())
        if (data.get("legacy_until", 0) <= now or account_id in data.get("legacy_revoked_users", [])
                or key in data.get("legacy_revoked_tokens", [])):
            return None
        row = {"id": uuid4().hex, "account_id": account_id, "version": version,
               "generation": generation, "mfa_verified": False, "source": "legacy",
               "created_at": now, "last_seen_at": now,
               "expires_at": min(expires_at, data["legacy_until"]), "ip": "", "user_agent": ""}
        if len(data["sessions"]) >= MAX_SESSIONS:
            return None
        data["sessions"][key] = row
        _save(data)
        return dict(row)


def resolve_any(token: str):
    with _lock:
        if state_db.active():
            return state_db.session(_hash(token), int(time()), touch=False)
        return _load()["sessions"].get(_hash(token))


def list_for(account_id: str, token: str):
    with _lock:
        data = _load()
        current = _hash(token)
        return [{**{field: row[field] for field in ("id", "created_at", "last_seen_at", "expires_at", "ip", "user_agent", "source")},
                 "current": key == current, "mfa_verified": row.get("mfa_verified", False),
                 "enrollment_only": row.get("enrollment_only", False)}
                for key, row in sorted(data["sessions"].items(), key=lambda pair: pair[1]["last_seen_at"], reverse=True)
                if row["account_id"] == account_id]


def revoke(token: str):
    with _lock:
        data = _load()
        key = _hash(token)
        row = data["sessions"].pop(key, None)
        if not token.startswith("s2.") and data.get("legacy_until", 0) > time():
            revoked = data.setdefault("legacy_revoked_tokens", [])
            if key not in revoked:
                if len(revoked) >= MAX_SESSIONS:
                    # Never evict a revocation tombstone and resurrect its cookie.
                    data["legacy_until"] = 0
                    data["sessions"] = {key: item for key, item in data["sessions"].items()
                                        if item.get("source") != "legacy"}
                else:
                    revoked.append(key)
        _save(data)


def revoke_id(account_id: str, session_id: str):
    with _lock:
        data = _load()
        key = next((key for key, row in data["sessions"].items()
                    if row["account_id"] == account_id and row["id"] == session_id), None)
        if key is None:
            return False
        row = data["sessions"].pop(key)
        if row.get("source") == "legacy":
            data.setdefault("legacy_revoked_tokens", []).append(key)
        _save(data)
        return True


def revoke_all(user_id=None, *, keep_token=None):
    with _lock:
        data = _load()
        keep = _hash(keep_token) if keep_token else None
        data["sessions"] = {key: row for key, row in data["sessions"].items()
                            if key == keep or (user_id is not None and row["account_id"] != user_id)}
        if user_id is None:
            data["legacy_until"] = 0
        elif user_id not in data.setdefault("legacy_revoked_users", []):
            data["legacy_revoked_users"].append(user_id)
        _save(data)

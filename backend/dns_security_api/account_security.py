"""Confirmed TOTP enrollment, one-use recovery codes and self-service sessions."""
from __future__ import annotations

import base64
import hashlib
import hmac
from io import BytesIO
import json
import re
import secrets
from threading import RLock
from time import time

from fastapi import APIRouter, Cookie, HTTPException, Request, Response
from pydantic import BaseModel, Field
import pyotp
import qrcode
from qrcode.image.svg import SvgPathImage

from . import state_db
from . import security_vault, session_store, storage

router = APIRouter(prefix="/api/v1/auth", tags=["Account security"])
_lock = RLock()
_challenge_lock = RLock()
OTP_INTERVAL = 30
CHALLENGE_TTL = 300
RECOVERY_COUNT = 8


class Proof(BaseModel):
    current_password: str = Field(min_length=1, max_length=1024)
    code: str = Field(default="", max_length=128)


class Factor(BaseModel):
    code: str = Field(min_length=1, max_length=128)


class ChallengeFactor(Factor):
    challenge: str = Field(min_length=32, max_length=128)


def _load():
    try:
        data = json.loads(state_db.read(storage.STATE / "account-security.json"))
    except FileNotFoundError:
        return {"version": 1, "accounts": {}}
    if not isinstance(data, dict) or not isinstance(data.get("accounts"), dict):
        raise RuntimeError("account security state is corrupt")
    return data


def _save(data):
    storage.write_private(storage.STATE / "account-security.json", json.dumps(data, separators=(",", ":")))


def _record(data, account_id):
    return data["accounts"].setdefault(account_id, {"enabled": False, "generation": 0,
                                                   "last_step": -1, "recovery_hashes": []})


def generation(account_id):
    from .cluster_access import overlay
    directory = overlay()
    if directory is not None:
        return directory["factors"].get(account_id, {}).get("generation", 0)
    with _lock:
        return int(_load()["accounts"].get(account_id, {}).get("generation", 0))


def is_enabled(account_id):
    from .cluster_access import overlay
    directory = overlay()
    if directory is not None:
        return directory["factors"].get(account_id, {}).get("enabled", False)
    with _lock:
        return bool(_load()["accounts"].get(account_id, {}).get("enabled", False))


def _principal(cookie):
    from . import users
    principal = users.principal_from_cookie(cookie)
    if principal is None:
        raise HTTPException(status_code=401, detail="login_required")
    return principal


def _recover_hash(code):
    compact = code.replace("-", "").replace(" ", "").lower()
    if not re.fullmatch(r"[0-9a-f]{20}", compact):
        return ""
    return hashlib.sha256(b"kontur-dns-recovery-v1:" + compact.encode()).hexdigest()


def _recovery_codes():
    raw = [secrets.token_hex(10) for _ in range(RECOVERY_COUNT)]
    codes = ["-".join(value[offset:offset + 4] for offset in range(0, 20, 4)) for value in raw]
    return codes, [_recover_hash(code) for code in codes]


def _matched_step(secret, code, last_step):
    if not re.fullmatch(r"[0-9]{6}", code):
        return None
    current = int(time()) // OTP_INTERVAL
    totp = pyotp.TOTP(secret, interval=OTP_INTERVAL)
    for step in (current, current - 1, current + 1):
        if step > last_step and step >= 0 and totp.verify(code, for_time=step * OTP_INTERVAL):
            return step
    return None


def verify_factor(account_id, code):
    """Consume an OTP counter/recovery token atomically, including concurrent requests."""
    from .cluster_access import overlay, remote_factor
    if overlay() is not None:
        return remote_factor(account_id, code)
    with _lock:
        data = _load()
        row = _record(data, account_id)
        if not row.get("enabled"):
            raise HTTPException(status_code=409, detail="mfa_not_enabled")
        if row.get("locked_until", 0) > time():
            raise HTTPException(status_code=429, detail="mfa_temporarily_locked")
        secret = security_vault.decrypt_secret(row["secret"], "mfa:" + account_id)
        step = _matched_step(secret, code.strip(), row.get("last_step", -1))
        recovery = _recover_hash(code.strip())
        index = next((i for i, digest in enumerate(row.get("recovery_hashes", []))
                      if recovery and hmac.compare_digest(recovery, digest)), None)
        if step is None and index is None:
            row["failures"] = row.get("failures", 0) + 1
            if row["failures"] >= 5:
                row["locked_until"] = int(time()) + 300
                row["failures"] = 0
            _save(data)
            raise HTTPException(status_code=401, detail="mfa_code_invalid")
        if step is not None:
            row["last_step"] = step
        else:
            row["recovery_hashes"].pop(index)
        row["failures"] = 0
        row["locked_until"] = 0
        _save(data)


def verify_sensitive_action(principal, current_password, code=""):
    from . import access_control, users
    # The same persisted account lockout also bounds password step-up attempts.
    reservation = access_control.reserve_login_attempt(principal["username"])
    if reservation is None:
        raise HTTPException(status_code=429, detail="authentication_temporarily_locked")
    try:
        valid_password = users.verify_current_password(principal, current_password)
    except (OSError, RuntimeError, ValueError):
        access_control.cancel_login_attempt(principal["username"], reservation)
        raise
    if not valid_password:
        raise HTTPException(status_code=401, detail="current_password_invalid")
    with _lock:
        if is_enabled(principal["id"]):
            verify_factor(principal["id"], code)
        proof_generation = generation(principal["id"])
    access_control.record_login_attempt(principal["username"], True)
    return proof_generation


def _set_cookie(response, principal, request, *, mfa_verified, expected_generation):
    from . import auth, users, access_control
    token = users.issue_session(principal["id"], mfa_verified=mfa_verified, request=request,
                                expected_version=principal["version"], expected_generation=expected_generation)
    response.set_cookie(auth.COOKIE, token, max_age=access_control.session_ttl_seconds(),
                        httponly=True, secure=True, samesite="strict")


@router.get("/security")
def status(dns_console_session: str = Cookie(default="")):
    from . import access_control, users
    with users.security_transaction():
        principal = _principal(dns_console_session)
        from .cluster_access import overlay
        directory = overlay()
        row = (directory["factors"] if directory is not None else _load()["accounts"]).get(principal["id"], {})
        return {"enabled": bool(row.get("enabled")), "recovery_codes_remaining": len(row.get("recovery_hashes", [])),
                "enabled_at": row.get("enabled_at"), "pending": row.get("pending_expires_at", 0) > time(),
                "recovery_codes_need_regeneration": bool(row.get("enabled") and not row.get("recovery_hashes")),
                "required": bool(access_control.security_policy().get("mfa_required")),
                "enrollment_required": bool(principal.get("enrollment_only"))}


@router.post("/security/totp/setup")
def setup(proof: Proof, response: Response, dns_console_session: str = Cookie(default="")):
    from . import users
    principal = _principal(dns_console_session)
    proof_generation = verify_sensitive_action(principal, proof.current_password, proof.code)
    secret = pyotp.random_base32()
    with users.security_transaction():
        principal = _principal(dns_console_session)
        data = _load()
        row = _record(data, principal["id"])
        if row.get("generation", 0) != proof_generation:
            raise HTTPException(status_code=409, detail="mfa_state_changed")
        if row.get("enabled"):
            raise HTTPException(status_code=409, detail="mfa_already_enabled")
        row["pending_secret"] = security_vault.encrypt_secret(secret, "mfa:" + principal["id"])
        row["pending_expires_at"] = int(time()) + CHALLENGE_TTL
        row["pending_session"] = hashlib.sha256(dns_console_session.encode()).hexdigest()
        _save(data)
    response.headers["Cache-Control"] = "no-store"
    uri = pyotp.TOTP(secret).provisioning_uri(principal["username"], issuer_name="Контур DNS")
    output = BytesIO()
    qrcode.make(uri, image_factory=SvgPathImage).save(output)
    return {"secret": secret, "otpauth_uri": uri, "expires_in": CHALLENGE_TTL,
            "qr_image": "data:image/svg+xml;base64," + base64.b64encode(output.getvalue()).decode()}


@router.post("/security/totp/confirm")
def confirm(factor: Factor, request: Request, response: Response, dns_console_session: str = Cookie(default="")):
    from . import users
    principal = _principal(dns_console_session)
    with users.security_transaction():
        principal = _principal(dns_console_session)
        data = _load()
        row = _record(data, principal["id"])
        if (row.get("enabled") or row.get("pending_expires_at", 0) <= time()
                or not hmac.compare_digest(row.get("pending_session", ""), hashlib.sha256(dns_console_session.encode()).hexdigest())):
            raise HTTPException(status_code=409, detail="mfa_setup_expired")
        if row.get("locked_until", 0) > time():
            raise HTTPException(status_code=429, detail="mfa_temporarily_locked")
        secret = security_vault.decrypt_secret(row["pending_secret"], "mfa:" + principal["id"])
        step = _matched_step(secret, factor.code.strip(), -1)
        if step is None:
            row["failures"] = row.get("failures", 0) + 1
            if row["failures"] >= 5:
                row["locked_until"] = int(time()) + 300
                row["failures"] = 0
            _save(data)
            raise HTTPException(status_code=401, detail="mfa_code_invalid")
        codes, hashes = _recovery_codes()
        row.update(enabled=True, secret=row.pop("pending_secret"), last_step=step,
                   generation=row.get("generation", 0) + 1, enabled_at=int(time()), recovery_hashes=hashes,
                   failures=0, locked_until=0)
        row.pop("pending_session", None)
        row.pop("pending_expires_at", None)
        _save(data)
    session_store.revoke_all(principal["id"])
    _set_cookie(response, principal, request, mfa_verified=True, expected_generation=row["generation"])
    response.headers["Cache-Control"] = "no-store"
    return {"enabled": True, "recovery_codes": codes}


@router.post("/security/totp/disable")
def disable(proof: Proof, request: Request, response: Response, dns_console_session: str = Cookie(default="")):
    from . import access_control, users
    principal = _principal(dns_console_session)
    if access_control.security_policy().get("mfa_required"):
        raise HTTPException(status_code=409, detail="mfa_required_by_policy")
    proof_generation = verify_sensitive_action(principal, proof.current_password, proof.code)
    with users.security_transaction():
        principal = _principal(dns_console_session)
        if access_control.security_policy().get("mfa_required"):
            raise HTTPException(status_code=409, detail="mfa_required_by_policy")
        data = _load()
        row = _record(data, principal["id"])
        if row.get("generation", 0) != proof_generation:
            raise HTTPException(status_code=409, detail="mfa_state_changed")
        row.update(enabled=False, generation=row.get("generation", 0) + 1, recovery_hashes=[], last_step=-1)
        for field in ("secret", "pending_secret", "pending_session", "pending_expires_at", "enabled_at"):
            row.pop(field, None)
        _save(data)
    session_store.revoke_all(principal["id"])
    _set_cookie(response, principal, request, mfa_verified=False, expected_generation=row["generation"])
    return {"enabled": False}


@router.post("/security/recovery-codes")
def regenerate(proof: Proof, request: Request, response: Response, dns_console_session: str = Cookie(default="")):
    from . import users
    principal = _principal(dns_console_session)
    proof_generation = verify_sensitive_action(principal, proof.current_password, proof.code)
    with users.security_transaction():
        principal = _principal(dns_console_session)
        data = _load()
        row = _record(data, principal["id"])
        if row.get("generation", 0) != proof_generation:
            raise HTTPException(status_code=409, detail="mfa_state_changed")
        if not row.get("enabled"):
            raise HTTPException(status_code=409, detail="mfa_not_enabled")
        codes, hashes = _recovery_codes()
        row.update(recovery_hashes=hashes, generation=row.get("generation", 0) + 1)
        _save(data)
    session_store.revoke_all(principal["id"])
    _set_cookie(response, principal, request, mfa_verified=True, expected_generation=row["generation"])
    response.headers["Cache-Control"] = "no-store"
    return {"recovery_codes": codes}


@router.get("/sessions")
def sessions(dns_console_session: str = Cookie(default="")):
    principal = _principal(dns_console_session)
    return {"sessions": session_store.list_for(principal["id"], dns_console_session)}


@router.delete("/sessions/{session_id}", status_code=204)
def revoke_session(session_id: str, response: Response, dns_console_session: str = Cookie(default="")):
    from . import auth
    principal = _principal(dns_console_session)
    current = session_store.resolve_any(dns_console_session)
    if not session_store.revoke_id(principal["id"], session_id):
        raise HTTPException(status_code=404, detail="session_not_found")
    if current and current["id"] == session_id:
        response.delete_cookie(auth.COOKIE, httponly=True, secure=True, samesite="strict")


@router.post("/sessions/revoke-others", status_code=204)
def revoke_others(dns_console_session: str = Cookie(default="")):
    principal = _principal(dns_console_session)
    session_store.revoke_all(principal["id"], keep_token=dns_console_session)
    return Response(status_code=204)


def _challenges():
    try:
        data = json.loads(state_db.read(storage.STATE / "auth-challenges.json"))
    except FileNotFoundError:
        data = {}
    if not isinstance(data, dict):
        raise RuntimeError("authentication challenge store is corrupt")
    return {key: row for key, row in data.items() if row.get("expires_at", 0) > time()}


def create_challenge(principal, version, request=None, *, login_name=None):
    token = secrets.token_urlsafe(32)
    ip = request.headers.get("x-console-client-ip", "")[:64] if request else ""
    agent = request.headers.get("user-agent", "")[:256] if request else ""
    with _challenge_lock:
        data = _challenges()
        own = sorted(((key, row) for key, row in data.items() if row["account_id"] == principal["id"]),
                     key=lambda pair: pair[1]["expires_at"])
        for key, _ in own[:max(0, len(own) - 4)]:
            data.pop(key, None)
        if len(data) >= 2048:
            raise HTTPException(status_code=429, detail="authentication_busy")
        data[hashlib.sha256(token.encode()).hexdigest()] = {"account_id": principal["id"], "version": version,
            "generation": generation(principal["id"]), "expires_at": int(time()) + CHALLENGE_TTL,
            "attempts": 0, "ip": ip, "user_agent": agent, "login_name": login_name or principal["username"]}
        storage.write_private(storage.STATE / "auth-challenges.json", json.dumps(data, separators=(",", ":")))
    return {"mfa_required": True, "challenge": token, "expires_in": CHALLENGE_TTL}


def consume_challenge(token, code, request=None):
    from . import users
    key = hashlib.sha256(token.encode()).hexdigest()
    with _challenge_lock:
        data = _challenges()
        row = data.get(key)
        principal = users.current_identity(row["account_id"]) if row else None
        ip = request.headers.get("x-console-client-ip", "")[:64] if request else ""
        agent = request.headers.get("user-agent", "")[:256] if request else ""
        if (row is None or principal is None or row["version"] != principal["version"]
                or row["generation"] != generation(principal["id"])
                or (row["ip"] and ip != row["ip"]) or (row["user_agent"] and agent != row["user_agent"])):
            raise HTTPException(status_code=401, detail="mfa_challenge_expired")
        try:
            verify_factor(principal["id"], code)
        except HTTPException:
            row["attempts"] += 1
            if row["attempts"] >= 5:
                data.pop(key, None)
            storage.write_private(storage.STATE / "auth-challenges.json", json.dumps(data, separators=(",", ":")))
            raise
        data.pop(key)
        storage.write_private(storage.STATE / "auth-challenges.json", json.dumps(data, separators=(",", ":")))
        return {**principal, "authenticated_generation": row["generation"],
                "login_name": row.get("login_name", principal["username"])}


def migrate_account(old_id, new_id, proof_generation, commit_identity):
    """Persist the destination factor before its account can become accessible.

    Keep the source credential until the identity/disable-marker commit succeeds.
    A crash or partial identity write can never create an account without its MFA.
    """
    with _lock:
        data = _load()
        source = data["accounts"].get(old_id, {"enabled": False, "generation": 0,
                                              "last_step": -1, "recovery_hashes": []})
        if source.get("generation", 0) != proof_generation:
            raise HTTPException(status_code=409, detail="mfa_state_changed")
        row = dict(source)
        if row.get("secret"):
            plain = security_vault.decrypt_secret(row["secret"], "mfa:" + old_id)
            row["secret"] = security_vault.encrypt_secret(plain, "mfa:" + new_id)
        for field in ("pending_secret", "pending_session", "pending_expires_at"):
            row.pop(field, None)
        row["generation"] = proof_generation + 1
        data["accounts"][new_id] = row
        _save(data)
        commit_identity()
        data["accounts"].pop(old_id, None)
        _save(data)
        return row["generation"]


def reset_for_account(account_id):
    with _lock:
        data = _load()
        previous = data["accounts"].get(account_id, {})
        if not previous.get("enabled") and not previous.get("pending_secret"):
            raise HTTPException(status_code=409, detail="mfa_not_enabled")
        data["accounts"][account_id] = {"enabled": False, "generation": previous.get("generation", 0) + 1,
                                        "last_step": -1, "recovery_hashes": []}
        _save(data)


def export_backup_state():
    with _lock:
        accounts = {}
        for account_id, row in _load()["accounts"].items():
            if row.get("enabled"):
                accounts[account_id] = {"secret": security_vault.decrypt_secret(row["secret"], "mfa:" + account_id),
                    "recovery_hashes": row.get("recovery_hashes", []), "enabled_at": row.get("enabled_at", 0),
                    "last_step": row.get("last_step", -1)}
        return {"version": 1, "accounts": accounts}


def prepare_backup_restore(raw, valid_user_ids):
    if (not isinstance(raw, dict) or set(raw) != {"version", "accounts"} or raw["version"] != 1
            or not isinstance(raw["accounts"], dict) or not set(raw["accounts"]) <= valid_user_ids):
        raise ValueError("invalid MFA backup")
    with _lock:
        existing = _load()["accounts"]
        # Keep a revocation generation even when a portable backup disables an
        # existing factor, so older pending/login challenges cannot become valid
        # after a later enrollment reuses the same identity.
        prepared = {"version": 1, "accounts": {
            account_id: {"enabled": False, "generation": existing.get(account_id, {}).get("generation", 0) + 1,
                         "recovery_hashes": [], "last_step": -1, "failures": 0, "locked_until": 0}
            for account_id in valid_user_ids}}
        live_steps = []
        unreadable_live_secret = False
        for live_id, live_row in existing.items():
            if live_row.get("enabled"):
                try:
                    plain = security_vault.decrypt_secret(live_row["secret"], "mfa:" + live_id)
                    live_steps.append((plain, live_row.get("last_step", -1)))
                except (OSError, RuntimeError, ValueError, KeyError):
                    # A portable encrypted backup must also recover a lost local
                    # vault. Bound replay with the verification window instead.
                    unreadable_live_secret = True
        for account_id, row in raw["accounts"].items():
            if (not isinstance(row, dict) or set(row) != {"secret", "recovery_hashes", "enabled_at", "last_step"}
                    or not isinstance(row["secret"], str) or not re.fullmatch(r"[A-Z2-7]{32,128}", row["secret"])
                    or not isinstance(row["recovery_hashes"], list) or len(row["recovery_hashes"]) > 20
                    or any(not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value) for value in row["recovery_hashes"])
                    or len(set(row["recovery_hashes"])) != len(row["recovery_hashes"])
                    or type(row["last_step"]) is not int or not -1 <= row["last_step"] <= int(time()) // 30 + 1
                    or type(row["enabled_at"]) is not int or row["enabled_at"] < 0):
                raise ValueError("invalid MFA backup credential")
            pyotp.TOTP(row["secret"]).byte_secret()
            previous = existing.get(account_id, {})
            matching_steps = [step for secret, step in live_steps if hmac.compare_digest(secret, row["secret"])]
            current_step = int(time()) // OTP_INTERVAL
            if any(step > current_step + 1 for step in matching_steps):
                # Preserve replay guarantees after a clock rollback without
                # silently creating a factor that cannot be used for hours.
                raise HTTPException(status_code=409, detail="full_backup_mfa_clock_out_of_range")
            replay_floor = current_step + (1 if unreadable_live_secret else 0)
            prepared["accounts"][account_id] = {"enabled": True,
                "secret": security_vault.encrypt_secret(row["secret"], "mfa:" + account_id),
                # Restoring an old bundle must not resurrect already consumed recovery codes.
                "recovery_hashes": [], "enabled_at": row["enabled_at"],
                "last_step": max(row["last_step"], replay_floor, *matching_steps),
                "generation": previous.get("generation", 0) + 1, "failures": 0, "locked_until": 0}
        return prepared

"""Password and second-factor authentication with revocable browser sessions."""
import hashlib
import hmac
import logging
import time
from pathlib import Path

from fastapi import APIRouter, Cookie, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from . import storage
from .account_security import ChallengeFactor

router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])
PASSWORD_FILE = Path("/run/secrets/dns-console-password")
COOKIE = "dns_console_session"
LIFETIME = 8 * 60 * 60


class Login(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=1024)


def sign(message: str) -> str:
    """Legacy signature validation only; new cookies are opaque registry tokens."""
    key = storage.SETUP_TOKEN.read_bytes().strip()
    return hmac.new(key, b"console-session:" + message.encode(), hashlib.sha256).hexdigest()


def _record_attempt(username, success):
    from . import access_control, cluster_access
    if success:
        cluster_access.login_budget(username, complete=True)
    try:
        access_control.record_login_attempt(username, success)
    except (OSError, RuntimeError, ValueError):
        logging.getLogger(__name__).error("Access policy unavailable during login")


def _login_response(principal, request, *, mfa_verified=False):
    from . import access_control, account_security, users
    with users.security_transaction():
        current = users.current_identity(principal["id"])
        if current is None or current["version"] != principal["version"]:
            raise HTTPException(status_code=401, detail="invalid_credentials")
        enrollment_only = bool(access_control.security_policy().get("mfa_required") and not account_security.is_enabled(principal["id"]))
        response = (JSONResponse({"mfa_enrollment_required": True, "expires_in": min(600, access_control.session_ttl_seconds())}, status_code=202)
                    if enrollment_only else Response(status_code=204))
        response.set_cookie(COOKIE, users.issue_session(principal["id"], request=request, mfa_verified=mfa_verified,
                                               expected_version=principal["version"],
                                               expected_generation=principal.get("authenticated_generation"), enrollment_only=enrollment_only),
                            max_age=min(600, access_control.session_ttl_seconds()) if enrollment_only else access_control.session_ttl_seconds(), httponly=True, secure=True, samesite="strict")
        response.headers["X-Console-Actor"] = principal["username"]
        response.headers["Cache-Control"] = "no-store"
        return response


@router.post("/login")
def login(credentials: Login, request: Request) -> Response:
    from . import access_control, account_security, users
    username = credentials.username.strip()
    try:
        reservation = access_control.reserve_login_attempt(username)
    except (OSError, RuntimeError, ValueError):
        raise HTTPException(status_code=503, detail="login_unavailable") from None
    from . import cluster_access
    if reservation is None or not cluster_access.login_budget(username):
        raise HTTPException(status_code=401, detail="invalid_credentials")
    try:
        # A disabled or wrong-password local account never falls through to LDAP.
        with users.lock:
            local_name = users.local_username_exists(username)
            account = users.authenticate(username, credentials.password)
        if account is not None:
            principal = users.current_identity(account["id"])
            if principal is None or principal["version"] != account["authenticated_version"]:
                raise HTTPException(status_code=401, detail="invalid_credentials")
        elif username == "admin" and not users.bootstrap_disabled():
            principal = users.current_identity("bootstrap-admin")
            if principal is None:
                access_control.cancel_login_attempt(username, reservation)
                raise HTTPException(status_code=503, detail="login_not_configured")
            if not users.verify_current_password(principal, credentials.password):
                principal = None
        elif not local_name:
            principal = users.authenticate_directory(username, credentials.password)
        else:
            principal = None
    except (OSError, RuntimeError, ValueError) as error:
        logging.getLogger(__name__).error("Authentication unavailable (%s)", type(error).__name__)
        try:
            access_control.cancel_login_attempt(username, reservation)
        except (OSError, RuntimeError, ValueError):
            pass
        raise HTTPException(status_code=503, detail="login_unavailable") from None
    if principal is None:
        raise HTTPException(status_code=401, detail="invalid_credentials")
    if account_security.is_enabled(principal["id"]):
        # Only completing both factors resets the primary password budget.
        return JSONResponse(account_security.create_challenge(principal, principal["version"], request,
                                                              login_name=username),
                            status_code=202, headers={"Cache-Control": "no-store"})
    _record_attempt(username, True)
    return _login_response(principal, request)


@router.post("/mfa/login", status_code=204)
def mfa_login(factor: ChallengeFactor, request: Request) -> Response:
    from . import account_security
    principal = account_security.consume_challenge(factor.challenge, factor.code, request)
    _record_attempt(principal.get("login_name", principal["username"]), True)
    return _login_response(principal, request, mfa_verified=True)



def valid_session(dns_console_session: str) -> bool:
    """Check old bootstrap signatures; callers also enforce the migration registry."""
    try:
        payload, _, signature = dns_console_session.rpartition(".")
        expiry, _, nonce = payload.partition(".")
        return bool(len(expiry) == 10 and expiry.isascii() and expiry.isdigit()
                    and len(nonce) == 32 and len(signature) == 64 and int(expiry) > time.time()
                    and hmac.compare_digest(signature.encode(), sign(payload).encode()))
    except (OSError, ValueError, UnicodeError):
        return False


@router.get("/session", status_code=204)
def session(dns_console_session: str = Cookie(default="")) -> Response:
    from . import users
    principal = users.principal_from_cookie(dns_console_session)
    if principal is None:
        raise HTTPException(status_code=401, detail="login_required")
    response = Response(status_code=204)
    response.headers["X-Console-Role"] = principal["role"]
    response.headers["X-Console-MFA-Enrollment"] = "1" if principal.get("enrollment_only") else "0"
    response.headers["Cache-Control"] = "no-store"
    return response


@router.post("/logout", status_code=204)
def logout(dns_console_session: str = Cookie(default="")) -> Response:
    from . import session_store
    if dns_console_session:
        session_store.revoke(dns_console_session)
    response = Response(status_code=204)
    response.delete_cookie(COOKIE, httponly=True, secure=True, samesite="strict")
    return response

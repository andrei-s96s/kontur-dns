"""HTTPS certificate validation and acknowledged activation through a volume bridge."""
from __future__ import annotations

import asyncio
from datetime import UTC, datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
from tempfile import NamedTemporaryFile
from uuid import uuid4

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID
from fastapi import APIRouter, Cookie, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError
from starlette.concurrency import run_in_threadpool

from . import access_control, account_security, users

router = APIRouter(prefix="/api/v1/certificates", tags=["HTTPS certificates"])
TLS_DIR = Path(os.getenv("DNS_SECURITY_TLS_CONFIG_DIR", "/var/lib/dns-tls"))
STATUS_DIR = Path(os.getenv("DNS_SECURITY_TLS_STATUS_DIR", "/var/lib/dns-tls-status"))
MAX_REQUEST_BYTES = 128 * 1024
ACTIVATION_TIMEOUT = 12.0
ROLLBACK_TIMEOUT = 8.0
ACTIVATION_LOCK = asyncio.Lock()
REVISION = re.compile(r"[a-f0-9]{32}\Z")
CERTIFICATE = re.compile(rb"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----")


class CertificateInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    certificate_pem: str = Field(min_length=1, max_length=65536)
    private_key_pem: SecretStr = Field(min_length=1, max_length=32768)


class ActivationInput(CertificateInput):
    expected_revision: str = Field(min_length=1, max_length=64)
    current_password: SecretStr = Field(min_length=1, max_length=1024)
    code: str = Field(default="", max_length=32)


def _error(code: str, status=422):
    raise HTTPException(status, code)


def _certificates(pem: str, *, allow_pem_annotations: bool = False) -> list[x509.Certificate]:
    try:
        raw = pem.encode("ascii")
        blocks = CERTIFICATE.findall(raw)
        if not 1 <= len(blocks) <= 8 or (not allow_pem_annotations and CERTIFICATE.sub(b"", raw).strip()):
            raise ValueError()
        return [x509.load_pem_x509_certificate(block) for block in blocks]
    except (ValueError, UnicodeError):
        _error("tls_invalid_certificate")


def metadata(certificates: list[x509.Certificate]) -> dict:
    leaf = certificates[0]
    now = datetime.now(UTC)
    try:
        names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns_names = names.get_values_for_type(x509.DNSName)[:100]
        ip_addresses = [str(value) for value in names.get_values_for_type(x509.IPAddress)][:100]
    except x509.ExtensionNotFound:
        dns_names, ip_addresses = [], []
    return {"subject": leaf.subject.rfc4514_string()[:512], "issuer": leaf.issuer.rfc4514_string()[:512],
            "serial": format(leaf.serial_number, "x"),
            "sha256": hashlib.sha256(leaf.public_bytes(serialization.Encoding.DER)).hexdigest(),
            "not_before": leaf.not_valid_before_utc.isoformat(), "not_after": leaf.not_valid_after_utc.isoformat(),
            "dns_names": dns_names, "ip_addresses": ip_addresses,
            "expired": leaf.not_valid_after_utc <= now, "not_yet_valid": leaf.not_valid_before_utc > now,
            "days_remaining": max(0, int((leaf.not_valid_after_utc - now).total_seconds() // 86400)),
            "self_signed": leaf.subject == leaf.issuer, "chain_length": len(certificates)}


def prepare(request: CertificateInput) -> tuple[bytes, bytes, dict]:
    certificates = _certificates(request.certificate_pem)
    now = datetime.now(UTC)
    for certificate in certificates:
        if certificate.not_valid_after_utc <= now:
            _error("tls_certificate_expired")
        if certificate.not_valid_before_utc > now:
            _error("tls_certificate_not_yet_valid")
        algorithm = certificate.signature_hash_algorithm
        if algorithm is not None and algorithm.name in {"md5", "sha1"}:
            _error("tls_weak_signature")
    try:
        usage = certificates[0].extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if ExtendedKeyUsageOID.SERVER_AUTH not in usage and ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE not in usage:
            _error("tls_certificate_wrong_usage")
    except x509.ExtensionNotFound:
        pass
    for child, issuer in zip(certificates, certificates[1:]):
        try:
            child.verify_directly_issued_by(issuer)
            if not issuer.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                raise ValueError()
        except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm, x509.ExtensionNotFound):
            _error("tls_invalid_chain")
    secret = request.private_key_pem.get_secret_value()
    try:
        key = serialization.load_pem_private_key(secret.encode("ascii"), password=None)
    except TypeError:
        _error("tls_encrypted_key_unsupported")
    except (ValueError, UnicodeError, UnsupportedAlgorithm):
        _error("tls_invalid_private_key")
    supported = (isinstance(key, rsa.RSAPrivateKey) and key.key_size >= 2048
        or isinstance(key, ec.EllipticCurvePrivateKey) and key.curve.name in {"secp256r1", "secp384r1", "secp521r1"}
        or isinstance(key, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)))
    if not supported:
        _error("tls_unsupported_or_weak_key")
    def public(value):
        return value.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if public(key.public_key()) != public(certificates[0].public_key()):
        _error("tls_key_mismatch")
    bundle = b"".join(cert.public_bytes(serialization.Encoding.PEM) for cert in certificates)
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return bundle, private, metadata(certificates)


def _read(path: Path, default=None):
    try:
        if path.stat().st_size > MAX_REQUEST_BYTES:
            raise ValueError("invalid TLS bridge file")
        return json.loads(path.read_bytes())
    except FileNotFoundError:
        return default


def _write(path: Path, value: bytes):
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    with NamedTemporaryFile(dir=path.parent, delete=False) as staged:
        temporary = Path(staged.name)
        try:
            staged.write(value)
            staged.flush()
            os.fsync(staged.fileno())
            staged.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def _desired(request_id, revision):
    _write(TLS_DIR / "desired.json", json.dumps({"request_id": request_id, "revision": revision}).encode())


def state() -> dict:
    status = _read(STATUS_DIR / "status.json", {})
    certificate = None
    if status.get("certificate_pem"):
        certificate = metadata(_certificates(status["certificate_pem"], allow_pem_annotations=True))
    return {"revision": status.get("active_revision") or "bootstrap", "configured": certificate is not None,
            "certificate": certificate, "bridge": {key: status.get(key) for key in
                ("state", "active_revision", "error", "updated_at", "rollback_verified")}}


def _principal(cookie):
    return access_control.require_permission(users.require_current_session(cookie), "security_policy_manage")


async def _input(request: Request, model):
    content = bytearray()
    async for part in request.stream():
        content.extend(part)
        if len(content) > MAX_REQUEST_BYTES:
            _error("tls_request_too_large", 413)
    try:
        return model.model_validate(json.loads(content))
    except (ValueError, ValidationError):
        _error("tls_invalid_request")


async def _wait(request_id, revision, timeout):
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        status = await run_in_threadpool(_read, STATUS_DIR / "status.json", {})
        if status.get("request_id") == request_id:
            if status.get("state") == "active" and status.get("active_revision") == revision:
                return True
            if status.get("state") == "error":
                return False
        await asyncio.sleep(.2)
    return None


def _publish(request, bundle, private, cookie, original, generation):
    with users.security_transaction():
        fresh = _principal(cookie)
        if (fresh["id"] != original["id"] or fresh["version"] != original["version"]
                or account_security.generation(fresh["id"]) != generation):
            _error("tls_authentication_changed", 409)
        current = state()
        if current["revision"] != request.expected_revision:
            _error("tls_revision_changed", 409)
        status = _read(STATUS_DIR / "status.json", {})
        pending = _read(TLS_DIR / "desired.json", {})
        if pending.get("request_id") and pending["request_id"] != status.get("request_id"):
            _error("tls_activation_in_progress", 409)
        if status.get("state") != "active" and not status.get("rollback_verified"):
            _error("tls_bridge_unavailable", 503)
        versions = TLS_DIR / "versions"
        versions.mkdir(parents=True, mode=0o700, exist_ok=True)
        protected = {current["revision"], pending.get("revision")}
        paths = sorted((path for path in versions.iterdir() if REVISION.fullmatch(path.name)
                        and path.is_dir() and not path.is_symlink()), key=lambda path: path.stat().st_mtime_ns)
        for path in paths:
            if len(paths) < 8:
                break
            if path.name not in protected:
                shutil.rmtree(path)
                paths.remove(path)
        revision, request_id = uuid4().hex, uuid4().hex
        directory = TLS_DIR / "versions" / revision
        directory.mkdir(parents=True, mode=0o700)
        _write(directory / "certificate.pem", bundle)
        _write(directory / "private.key", private)
        _desired(request_id, revision)
        return revision, request_id, current["revision"]


@router.get("")
def get_state(response: Response, dns_console_session: str = Cookie(default="")):
    _principal(dns_console_session)
    response.headers["Cache-Control"] = "no-store"
    return state()


@router.post("/validate")
async def validate(request: Request, response: Response, dns_console_session: str = Cookie(default="")):
    _principal(dns_console_session)
    incoming = await _input(request, CertificateInput)
    _, _, certificate = await run_in_threadpool(prepare, incoming)
    response.headers["Cache-Control"] = "no-store"
    return {"certificate": certificate, "validation_digest": certificate["sha256"]}


@router.put("")
async def activate(request: Request, response: Response, dns_console_session: str = Cookie(default="")):
    original = _principal(dns_console_session)
    if os.getenv("DNS_SECURITY_TLS_ENABLED") != "1":
        _error("tls_management_unavailable", 503)
    incoming = await _input(request, ActivationInput)
    if ACTIVATION_LOCK.locked():
        _error("tls_activation_in_progress", 409)
    async with ACTIVATION_LOCK:
        bundle, private, certificate = await run_in_threadpool(prepare, incoming)
        generation = await run_in_threadpool(account_security.verify_sensitive_action, original,
            incoming.current_password.get_secret_value(), incoming.code)
        status = await run_in_threadpool(_read, STATUS_DIR / "status.json", {})
        try:
            updated = datetime.fromisoformat(status["updated_at"])
            fresh = (datetime.now(UTC) - updated).total_seconds() < 20
        except (KeyError, ValueError, TypeError):
            fresh = False
        if not fresh or not status.get("active_revision"):
            _error("tls_bridge_unavailable", 503)
        revision, request_id, previous = await run_in_threadpool(_publish, incoming, bundle, private,
            dns_console_session, original, generation)
        applied = await _wait(request_id, revision, ACTIVATION_TIMEOUT)
        if applied is not True:
            rollback_id = uuid4().hex
            await run_in_threadpool(_desired, rollback_id, previous)
            restored = await _wait(rollback_id, previous, ROLLBACK_TIMEOUT)
            raise HTTPException(503 if applied is None else 422, {"code": "tls_activation_timeout" if applied is None else "tls_reload_rejected",
                "rollback_pending": restored is not True, "previous_revision": previous})
        response.headers["Cache-Control"] = "no-store"
        return {"status": "active", "revision": revision, "certificate": certificate}

"""Authenticated encryption for installation-local secrets."""
import hmac
import json
from threading import Lock

from cryptography.fernet import Fernet, InvalidToken

from . import storage

_lock = Lock()


def _fernet(*, create=False):
    path = storage.STATE / "security-vault.key"
    with _lock:
        try:
            key = path.read_bytes().strip()
        except FileNotFoundError:
            if not create:
                raise RuntimeError("security vault key is unavailable") from None
            storage.STATE.mkdir(parents=True, mode=0o700, exist_ok=True)
            key = Fernet.generate_key()
            storage.write_private(path, key.decode("ascii"))
    return Fernet(key)


def encrypt_secret(value: str, context: str = "") -> str:
    payload = json.dumps({"context": context, "value": value}, separators=(",", ":")).encode()
    return _fernet(create=True).encrypt(payload).decode("ascii")


def decrypt_secret(value: str, context: str = "") -> str:
    try:
        payload = json.loads(_fernet().decrypt(value.encode("ascii")))
        if not hmac.compare_digest(payload["context"], context) or not isinstance(payload["value"], str):
            raise ValueError("invalid secret context")
        return payload["value"]
    except (InvalidToken, ValueError, UnicodeError, KeyError, TypeError):
        raise RuntimeError("encrypted secret is unavailable") from None

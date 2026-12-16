"""Opt-in authenticated DNS revision receiver for a second node.

The receiver never runs in the DNS query path. A peer can stage a validated
configuration only after a signed, ordered, target-bound request. Each peer's
sequence is durably claimed before publishing a DNS revision, so a crash cannot
make an already accepted message replayable.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile
from threading import Lock
from time import time
from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.concurrency import run_in_threadpool

from . import dns_backups, dns_settings, full_backup, journals, storage

router = APIRouter(prefix="/node-sync/v1", tags=["Node synchronization"])
MAX_BODY = 16 * 1024 * 1024
MAX_CLOCK_SKEW = 90
MAX_PEERS = 16
IDENTITY = re.compile(r"[a-z][a-z0-9-]{0,47}\Z")
HEX32 = re.compile(r"[0-9a-f]{32}\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
SEQUENCE = re.compile(r"(?:0|[1-9][0-9]{0,18})\Z")
_lock = Lock()


class SyncInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    operation: Literal["apply", "rollback"]
    expected_local_revision: str = Field(pattern=r"^(?:[0-9a-f]{32}|initial)$")
    backup: dict


def _configured() -> tuple[str, dict[str, bytes]]:
    node = os.getenv("DNS_SECURITY_NODE_ID", "")
    location = os.getenv("DNS_SECURITY_NODE_PEERS_FILE", "")
    if not node or not location:
        raise HTTPException(404, "node_sync_disabled")
    if not IDENTITY.fullmatch(node):
        raise HTTPException(503, "node_sync_invalid_configuration")
    path = Path(location)
    try:
        if path.is_symlink() or path.stat().st_size > 4096 or path.stat().st_mode & 0o077:
            raise ValueError()
        data = json.loads(path.read_bytes())
        rows = data["peers"]
        if (set(data) != {"peers"} or not isinstance(rows, dict)
                or not 1 <= len(rows) <= MAX_PEERS):
            raise ValueError()
        peers = {}
        for name, secret in rows.items():
            if (not isinstance(name, str) or not IDENTITY.fullmatch(name) or name == node
                    or not isinstance(secret, str) or not HEX64.fullmatch(secret)):
                raise ValueError()
            peers[name] = bytes.fromhex(secret)
        return node, peers
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        raise HTTPException(503, "node_sync_invalid_configuration") from None


def signature(key: bytes, method: str, path: str, sender: str, target: str,
              sequence: str, timestamp: str, nonce: str, body: bytes) -> str:
    message = "\n".join((method, path, sender, target, sequence, timestamp, nonce,
                         hashlib.sha256(body).hexdigest())).encode("ascii")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def authenticate(request: Request, body: bytes, method: str) -> tuple[str, int, str]:
    node, peers = _configured()
    sender = request.headers.get("x-dns-node", "")
    target = request.headers.get("x-dns-target", "")
    number = request.headers.get("x-dns-sequence", "")
    stamp = request.headers.get("x-dns-timestamp", "")
    nonce = request.headers.get("x-dns-nonce", "")
    digest = request.headers.get("x-dns-signature", "")
    if (sender not in peers or target != node or not SEQUENCE.fullmatch(number)
            or not SEQUENCE.fullmatch(stamp) or not HEX32.fullmatch(nonce)
            or not HEX64.fullmatch(digest)):
        raise HTTPException(403, "node_sync_authentication_failed")
    if abs(time() - int(stamp)) > MAX_CLOCK_SKEW:
        raise HTTPException(403, "node_sync_clock_skew")
    if method == "POST" and (number == "0" or int(number) >= 2**63):
        raise HTTPException(403, "node_sync_authentication_failed")
    expected = signature(peers[sender], method, request.url.path, sender, target,
                         number, stamp, nonce, body)
    if not hmac.compare_digest(digest, expected):
        raise HTTPException(403, "node_sync_authentication_failed")
    return sender, int(number), node


def _ledger_path(peer: str) -> Path:
    return storage.STATE / "node-sync" / (peer + ".json")


def _ledger(peer: str) -> dict:
    try:
        path = _ledger_path(peer)
        if path.stat().st_size > 8192 or path.is_symlink():
            raise ValueError()
        value = json.loads(path.read_bytes())
        if (not isinstance(value, dict) or not isinstance(value.get("sequence"), int)
                or value["sequence"] < 0):
            raise ValueError()
        return value
    except FileNotFoundError:
        return {"sequence": 0, "state": "new"}
    except (OSError, ValueError, TypeError):
        raise HTTPException(503, "node_sync_ledger_unavailable") from None


def _save_ledger(peer: str, value: dict) -> None:
    directory = _ledger_path(peer).parent
    try:
        directory.mkdir(parents=True, mode=0o700, exist_ok=True)
        if directory.is_symlink():
            raise OSError("invalid node sync state")
        with NamedTemporaryFile(mode="wb", dir=directory, delete=False) as file:
            staged = Path(file.name)
            try:
                file.write(json.dumps(value, separators=(",", ":")).encode())
                file.flush()
                os.fsync(file.fileno())
                file.close()
                staged.replace(_ledger_path(peer))
                descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
            finally:
                staged.unlink(missing_ok=True)
    except OSError:
        raise HTTPException(503, "node_sync_ledger_unavailable") from None


def _apply(peer: str, sequence: int, payload: SyncInput) -> dict:
    from . import cluster
    if cluster.replica():
        raise HTTPException(409, "replica_read_only")
    with _lock:
        ledger = _ledger(peer)
        if sequence <= ledger["sequence"]:
            raise HTTPException(409, "node_sync_replayed_sequence")
        backup, settings = dns_backups.checked_document(payload.backup)
        if not dns_backups.REVISION.fullmatch(backup.source_revision):
            raise HTTPException(422, "node_sync_invalid_source_revision")
        current = dns_settings.settings()
        if current.revision != payload.expected_local_revision:
            raise HTTPException(409, "dns_revision_changed")
        accepted = {"sequence": sequence, "state": "accepted", "source_revision": backup.source_revision,
                    "expected_local_revision": current.revision, "operation": payload.operation,
                    "accepted_at": int(time())}
        _save_ledger(peer, accepted)
        try:
            snapshot = dns_settings.stage_settings(settings, actor="DNS-узел " + peer,
                source="node-rollback" if payload.operation == "rollback" else "node-sync",
                restored_from=backup.source_revision, expected_revision=current.revision)
        except Exception:
            journals.record("Ошибка синхронизации DNS-узла", peer, 409)
            raise
        committed = {**accepted, "state": "staged", "local_revision": snapshot.revision}
        _save_ledger(peer, committed)
        journals.record("Откат DNS-узла" if payload.operation == "rollback" else "Синхронизация DNS-узла", peer, 202)
        return {"state": "staged", "local_revision": snapshot.revision,
                "source_revision": backup.source_revision, "operation": payload.operation}


async def _body(request: Request) -> bytes:
    result = bytearray()
    async for block in request.stream():
        result.extend(block)
        if len(result) > MAX_BODY:
            raise HTTPException(413, "node_sync_request_too_large")
    return bytes(result)


@router.get("/status")
async def status(request: Request):
    peer, _, node = authenticate(request, b"", "GET")
    ledger = await run_in_threadpool(_ledger, peer)
    desired = await run_in_threadpool(dns_settings.settings)
    runtime = await run_in_threadpool(dns_settings.read_status)
    return {"node_id": node, "local_revision": desired.revision,
            "applied_revision": runtime.get("revision"), "runtime_state": runtime.get("state"),
            "last_peer_sequence": ledger["sequence"], "last_peer_state": ledger.get("state"),
            "last_peer_local_revision": ledger.get("local_revision"),
            "last_peer_source_revision": ledger.get("source_revision")}


@router.post("/apply", status_code=202)
async def apply(request: Request):
    body = await _body(request)
    peer, sequence, _ = authenticate(request, body, "POST")
    try:
        payload = SyncInput.model_validate_json(body)
    except (ValidationError, ValueError, RecursionError):
        raise HTTPException(422, "node_sync_invalid_request") from None
    if not full_backup.begin_mutation():
        raise HTTPException(503, "full_restore_in_progress")
    try:
        return await run_in_threadpool(_apply, peer, sequence, payload)
    finally:
        full_backup.end_mutation()

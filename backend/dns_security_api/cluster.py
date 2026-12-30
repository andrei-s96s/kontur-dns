"""One primary, multiple outbound-only replicas. No shared database credentials."""
import asyncio
import base64
import hashlib
import http.client
import json
import logging
import os
import secrets
import sqlite3
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from threading import RLock
from time import time
from uuid import UUID, uuid4, uuid5

import h11
from fastapi import APIRouter, Cookie, Header, HTTPException, Response
from pydantic import BaseModel, Field, SecretStr

from . import state_db
from . import (
    access_control,
    cluster_access,
    dns_backups,
    dns_settings,
    feeds,
    full_backup,
    ingest,
    integrations,
    journals,
    node_monitor,
    security_vault,
    session_store,
    storage,
    users,
)
from . import cluster_tls as tls

router = APIRouter(prefix="/api/v1/cluster", tags=["Cluster"])
lock = RLock()
PORT = 9443
LIMIT = 48 * 1024 * 1024
log = logging.getLogger(__name__)


def path():
    return storage.STATE / "cluster.json"


def load():
    try:
        data = json.loads(path().read_bytes())
        if "sealed_key" in data:
            data["key"] = security_vault.decrypt_secret(data.pop("sealed_key"), "cluster:leaf")
        if data.get("role") == "master":
            ca = data["ca"]
            ca["key"] = security_vault.decrypt_secret(ca.pop("sealed_key"), "cluster:ca")
        return data
    except FileNotFoundError:
        return {"role": "standalone"}


def save(data):
    stored = dict(data)
    if "key" in stored:
        stored["sealed_key"] = security_vault.encrypt_secret(stored.pop("key"), "cluster:leaf")
    if stored["role"] == "master":
        ca = stored["ca"] = dict(stored["ca"])
        ca["sealed_key"] = security_vault.encrypt_secret(ca.pop("key"), "cluster:ca")
    state_db.stage_directory(stored)
    full_backup._write(path(), json.dumps(stored).encode())
    if state_db.active() and ("directory" in data or stored["role"] == "standalone"):
        state_db.clean_directory(stored)


def replica():
    return path().exists() and json.loads(path().read_bytes())["role"] == "replica"


def uses_master():
    return replica() and node_monitor.destination(load()) != "direct"


def stamp():
    return int(time())


def digest(data):
    return hashlib.sha256(data).hexdigest()


def address(raw):
    ip = IPv4Address(raw)
    if not any(ip in IPv4Network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        raise ValueError("private IPv4 required")
    return str(ip)


def identity():
    if not ingest.NODE_ID.exists():
        storage.write_private(ingest.NODE_ID, str(uuid4()))
    return UUID(ingest.NODE_ID.read_text().strip()).hex


def invite(ip):
    ip = address(ip)
    with lock:
        data = load()
        if data["role"] == "replica":
            raise HTTPException(409, "replica_read_only")
        if data["role"] == "standalone":
            node = identity()
            ca = tls.authority("Kontur DNS " + node)
            key = tls.keypair()
            data = {"role": "master", "name": data.get("name", ""), "id": node, "address": ip, "ca": ca, "peers": {},
                    "key": key, "cert": tls.issue(ca, node, tls.public(key), ip)}
        if ip != data["address"]:
            raise HTTPException(409, "master_address_changed")
        token = secrets.token_urlsafe(32)
        expires = stamp() + 600
        data["invitation"] = {"digest": digest(token.encode()), "expires": expires}
        save(data)
        packet = {"address": ip, "ca": data["ca"]["cert"], "master": data["id"],
                  "token": token, "expires": expires}
        return "KDNS1." + base64.urlsafe_b64encode(json.dumps(packet).encode()).decode()


def decode(value):
    if not value.startswith("KDNS1."):
        raise ValueError()
    packet = json.loads(base64.b64decode(value[6:], altchars=b"-_", validate=True))
    if not isinstance(packet, dict) or not all(isinstance(packet.get(key), str)
            for key in ("address", "token", "ca", "master")) or type(packet.get("expires")) is not int:
        raise ValueError()
    address(packet["address"])
    UUID(hex=packet["master"])
    if packet["expires"] <= stamp() or tls.due(packet["ca"], 0):
        raise ValueError()
    return packet


def enroll(data, body):
    pending = data.get("invitation", {})
    if pending.get("expires", 0) <= stamp() or not secrets.compare_digest(
            pending["digest"], digest(body["token"].encode())):
        raise ValueError()
    node = UUID(hex=body["id"]).hex
    if node == data["id"] or node in data["peers"] or len(data["peers"]) >= 16:
        raise ValueError()
    pem = body["public"]
    leaf = tls.issue(data["ca"], node, pem)
    data["peers"][node] = {"public": pem, "expires": tls.expiry(leaf), "joined": stamp()}
    del data["invitation"]
    save(data)
    journals.record("Подключение реплики DNS", node, 200)
    return {"cert": leaf, "master": data["id"]}


def call(data, action, body, *, bootstrap=False):
    ctx = tls.context(data["ca"], None if bootstrap else data)
    conn = http.client.HTTPSConnection(address(data["address"]), PORT, context=ctx, timeout=20)
    try:
        conn.request("POST", "/" + action, json.dumps({**body, "id": data["id"]}).encode(),
                     {"Content-Type": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError("cluster request denied")
        raw = response.read(LIMIT + 1)
        if len(raw) > LIMIT:
            raise ValueError()
        return json.loads(raw)
    finally:
        conn.close()


def join(value):
    packet = decode(value)
    if node_monitor.installation() == "disabled":
        raise HTTPException(409, "analytics_disabled")
    with ingest.delivery_lock, lock:
        if (storage.STATE / "analytics-inflight.json").exists():
            raise HTTPException(409, "delivery_pending")
        if load()["role"] != "standalone":
            raise HTTPException(409, "already_paired")
        current = dns_settings.settings()
        dns_backups.archive(current, actor="Система", source="baseline")
        data = {"role": "replica", "name": load().get("name", ""), "id": identity(), "master": packet["master"],
                "address": packet["address"], "ca": packet["ca"], "key": tls.keypair(),
                "local": current.revision, "source": ""}
        result = call(data, "enroll", {"token": packet["token"], "public": tls.public(data["key"])},
                      bootstrap=True)
        if result["master"] != data["master"]:
            raise ValueError()
        data["cert"] = result["cert"]
        tls.context(data["ca"], data)
        save(data)


def receive_events(data, node, body):
    peer = data["peers"][node]
    token = UUID(hex=body["token"]).hex
    if token in peer.get("receipts", []):
        return {"ack": token}
    batches = body["batches"]
    if not storage.CONFIG.exists() or not 1 <= len(batches) <= ingest.MAX_SPOOL_FILES_PER_INSERT:
        raise ValueError()
    rows = []
    for batch in batches:
        batch_id = UUID(hex=batch["id"])
        if not 1 <= len(batch["events"]) <= 256:
            raise ValueError()
        rows.extend(ingest.row_for(event, uuid5(batch_id, str(i)), UUID(hex=node))
                    for i, event in enumerate(batch["events"]))
    retry = peer.get("pending_delivery") == token
    if not retry:
        peer["pending_delivery"] = token
        save(data)
    ingest.insert_rows(rows, node + token, retry=retry)
    for batch in batches:
        try:
            integrations.capture_dns_batch(Path(node + "-" + UUID(hex=batch["id"]).hex + ".json"), batch["events"])
        except Exception as error:
            integrations.record_capture_failure(len(batch["events"]), error)
            log.warning("Could not spool replicated DNS events for SIEM (%s)", type(error).__name__)
    peer["receipts"] = (peer.get("receipts", []) + [token])[-32:]
    peer.pop("pending_delivery", None)
    peer["delivery"] = stamp()
    save(data)
    return {"ack": token}


def forward(batches, token):
    payload = [{"id": UUID(file.stem.rsplit("-", 1)[1]).hex, "events": json.loads(file.read_bytes())}
               for file in batches]
    data = load()
    if data["role"] != "replica" or call(data, "events", {"token": token, "batches": payload}).get("ack") != token:
        raise ValueError("unconfirmed delivery")


def assets():
    return {"feeds": (feeds.DOMAINS_FILE, feeds.FeedDomains), "geo": (feeds.GEO_FILE, feeds.GeoPrefixes)}


def fingerprints():
    return {name: digest(file.read_bytes()) for name, (file, _) in assets().items() if file.exists()}


def analytics(action, body):
    from fastapi.encoders import jsonable_encoder

    from . import main
    if action == "history":
        return jsonable_encoder(journals.history_result(journals.JournalHistory.model_validate(body["page"])))
    if body["hours"] not in ("6", "24", "168"):
        raise ValueError()
    window = {key: body[key] for key in ("until_ms", "span") if key in body}
    if action == "traffic":
        return jsonable_encoder(main.analytics_traffic(body["hours"], "powerdns", **window))
    return jsonable_encoder(main.analytics_dashboard(body["hours"], **window))


def query_master(action, **body):
    try:
        return call(load(), action, body)
    except (ValueError, OSError, http.client.HTTPException) as exc:
        raise HTTPException(503, "cluster_master_unavailable") from exc


def dispatch(action, body, der):
    if not full_backup.begin_mutation():
        raise ValueError()
    try:
        with lock:
            data = load()
            if data["role"] != "master":
                raise ValueError()
            if action == "enroll" and not der:
                return enroll(data, body)
            node = body["id"]
            peer = data["peers"][node]
            if not der or tls.peer_key(der) != peer["public"]:
                raise ValueError()
            if action == "monitor":
                return monitor_data(data)
            if action == "login-reserve":
                return {"allowed": access_control.reserve_login_attempt(body["username"]) is not None}
            if action == "login-complete":
                access_control.record_login_attempt(body["username"], True)
                return {"ok": True}
            if action in {"traffic", "dashboard", "history"}:
                return analytics(action, body)
            if action == "factor":
                return cluster_access.verify(data["id"], body)
            if action == "events":
                return receive_events(data, node, body)
            if action != "sync":
                raise ValueError()
            peer.update(node_monitor.peer_info(body.get("info", {})))
            if not body.get("info", {}).get("database"):
                peer.pop("database", None)
            try:
                peer["metrics"] = node_monitor.sample(node, body.get("metrics", {}), body["queued"])
            except (OSError, sqlite3.Error):
                log.warning("Could not persist replica metrics")
            peer.update(seen=stamp(), applied=str(body["applied"])[:32], queued=int(body["queued"]),
                        source=str(body["source"])[:32], local=str(body["local"])[:32])
            result = {"master_info": node_monitor.info(data)}
            if body.get("ca") != digest(data["ca"]["cert"].encode()):
                result["ca"] = data["ca"]["cert"]
            if body.get("renew"):
                result["cert"] = tls.issue(data["ca"], node, peer["public"])
                peer["expires"] = tls.expiry(result["cert"])
            save(data)
            directory = cluster_access.snapshot(data["id"])
            if cluster_access.revision(directory) != body.get("directory"):
                result["directory"] = directory
            snap = dns_settings.applied_snapshot()
            if snap and snap.revision != body["source"]:
                result["dns"] = dns_backups.document(snap)
            for name, (file, _) in assets().items():
                if file.exists():
                    raw = file.read_bytes()
                    if digest(raw) != body["assets"].get(name):
                        result[name] = raw.decode()
            return result
    finally:
        full_backup.end_mutation()


def metrics():
    stats = dns_settings.read_status().get("stats", {})
    result = {"questions": stats.get("questions", 0), "servfail": stats.get("servfail-answers", 0)}
    try:
        journal = json.loads((dns_settings.STATUS / "queries.json").read_bytes())
        if "dropped_events" in journal:
            result.update(dropped=journal["dropped_events"], pending=journal["pending_events"])
    except (OSError, ValueError, KeyError):
        pass
    return result


def _recover_dns_sync(data):
    revision = dns_settings.settings().revision
    pending = data.get("dns_pending")
    if pending and revision == pending["revision"]:
        data.update(local=revision, source=pending["source"])
        data.pop("dns_pending")
        save(data)
    elif revision != data["local"]:
        raise HTTPException(409, "dns_revision_changed")


def sync():
    with lock, dns_settings.settings_lock:
        data = load()
        _recover_dns_sync(data)
    applied = dns_settings.applied_snapshot()
    queue = node_monitor.spool_status()
    result = call(data, "sync", {"metrics": {**node_monitor.counters(), **queue}, "info": node_monitor.info(data), "source": data["source"], "local": data["local"],
                                 "applied": applied.revision if applied else "",
                                 "queued": queue["queued"],
                                 "directory": data.get("directory_revision"), "assets": fingerprints(), "ca": digest(data["ca"].encode()), "renew": tls.due(data["cert"])})
    with lock:
        current = load()
        if any(current.get(key) != data.get(key) for key in ("master", "key", "local", "source")):
            return
        data = current
        data["master_info"] = node_monitor.peer_info(result.get("master_info", {}))
        if "ca" in result:
            if tls.cert(result["ca"]).public_key() != tls.cert(data["ca"]).public_key():
                raise ValueError("unexpected CA key change")
            data["ca"] = result["ca"]
        if "cert" in result:
            data["cert"] = result["cert"]
            tls.context(data["ca"], data)
            save(data)
        if "directory" in result:
            prepared = cluster_access.prepare(result["directory"])
            with users.security_transaction():
                session_store.revoke_all()
                data.update(directory=prepared, directory_revision=cluster_access.revision(result["directory"]))
                save(data)
        with dns_settings.settings_lock:
            _recover_dns_sync(data)
            writes = []
            for name, (file, model) in assets().items():
                if name in result:
                    model.model_validate_json(result[name])
                    writes.append((file, result[name].encode()))
            dns = dns_backups.checked_document(result["dns"]) if "dns" in result else None
            # Validate the whole update before touching assets. Persist assets first;
            # if interrupted, the next sync requests only the outstanding digests.
            for file, raw in writes:
                full_backup._write(file, raw, mode=0o644)
            if dns is not None:
                doc, settings = dns
                pending = {"revision": uuid4().hex, "source": doc.source_revision}
                data["dns_pending"] = pending
                save(data)
                updated = dns_settings.stage_settings(settings, actor="Мастер " + data["master"],
                    source="node-sync", restored_from=doc.source_revision, expected_revision=data["local"],
                    reserved_revision=pending["revision"])
                data.update(local=updated.revision, source=doc.source_revision)
            data.pop("dns_pending", None)
            data.update(seen=stamp(), error="")
            save(data)


async def handle(reader, writer):
    try:
        async with asyncio.timeout(35):
            der = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
            conn = h11.Connection(h11.SERVER)
            raw = bytearray()
            action = ""
            while True:
                event = conn.next_event()
                if event is h11.NEED_DATA:
                    chunk = await reader.read(65536)
                    if not chunk:
                        return
                    conn.receive_data(chunk)
                elif isinstance(event, h11.Request):
                    if event.method != b"POST" or (not der and event.target != b"/enroll"):
                        return
                    action = event.target.decode().removeprefix("/")
                elif isinstance(event, h11.Data):
                    raw.extend(event.data)
                    if len(raw) > (LIMIT if der else 4096):
                        return
                elif isinstance(event, h11.EndOfMessage):
                    break
                else:
                    return
            try:
                result = await asyncio.to_thread(dispatch, action, json.loads(raw), der)
                payload = json.dumps(result, ensure_ascii=False).encode()
                if len(payload) > LIMIT:
                    raise ValueError()
                status = 200
            except Exception as exc:  # noqa: BLE001 - never expose internal errors on the wire
                log.warning("Cluster request rejected (%s)", type(exc).__name__)
                status, payload = 403, b"{}"
            headers = [(b"Content-Length", str(len(payload)).encode()), (b"Connection", b"close"),
                       (b"Content-Type", b"application/json"), (b"Cache-Control", b"no-store")]
            writer.write(conn.send(h11.Response(status_code=status, headers=headers)))
            writer.write(conn.send(h11.Data(data=payload)))
            writer.write(conn.send(h11.EndOfMessage()))
            await writer.drain()
    except (OSError, ValueError, h11.ProtocolError, TimeoutError):
        pass
    finally:
        writer.close()


def maintain():
    with lock:
        data = load()
        if data["role"] == "master" and tls.due(data["ca"]["cert"], 365):
            ca = data["ca"]
            ca["cert"] = tls.issue(ca, "Kontur DNS " + data["id"], tls.public(ca["key"]), root=True)
            save(data)
        if data["role"] == "master" and tls.due(data["cert"]):
            key = tls.keypair()
            data.update(key=key, cert=tls.issue(data["ca"], data["id"], tls.public(key), data["address"]))
            save(data)
        return data


def promote_fenced(data):
    """Replace the replica identity atomically, without a standalone interval."""
    ip = address(os.environ["DNS_SECURITY_DNS_LAN_IP"])
    node = data["id"]
    ca = tls.authority("Kontur DNS " + node)
    key = tls.keypair()
    promoted = {"role": "master", "name": data.get("name", ""), "id": node, "address": ip,
                "ca": ca, "peers": {}, "key": key, "cert": tls.issue(ca, node, tls.public(key), ip)}
    with users.security_transaction():
        session_store.revoke_all()
        save(promoted)
    if state_db.active():
        state_db.clean_directory(promoted)
    journals.record("Автоматическое повышение реплики после изоляции мастера", "system", 200)


def pull():
    if not full_backup.begin_mutation():
        return
    try:
        sync()
    finally:
        full_backup.end_mutation()


async def run():
    from .operations import consume_fence
    server = active = None
    try:
        while True:
            interval = 2
            try:
                await asyncio.to_thread(consume_fence)
                data = await asyncio.to_thread(maintain)
                if data["role"] != "standalone":
                    interval = 10
                desired = (data["cert"], data["ca"]["cert"]) if data["role"] == "master" else None
                if server and desired != active:
                    server.close()
                    await server.wait_closed()
                    server = active = None
                if desired and not server:
                    ctx = tls.context(data["ca"]["cert"], data, server=True)
                    server = await asyncio.start_server(handle, "0.0.0.0", PORT, ssl=ctx, ssl_handshake_timeout=5)
                    active = desired
                if data["role"] == "replica":
                    await asyncio.to_thread(pull)
            except Exception as exc:  # noqa: BLE001 - transient failures must not stop DNS replication
                log.warning("Cluster cycle failed (%s)", type(exc).__name__)
            await asyncio.sleep(interval)
    finally:
        if server:
            server.close()
            await server.wait_closed()


def monitor_data(data):
    snap = dns_settings.applied_snapshot()
    applied = snap.revision if snap else ""
    now = stamp()
    own = data.get("id", "local")
    rows = [{"id": own, "role": data["role"], "seen": now, "applied": applied,
             "source": data.get("source", applied), "local": data.get("local", applied),
             "queued": sum(1 for _ in ingest.SPOOL.glob("*.json")),
             "expires": tls.expiry(data["cert"]) if data.get("cert") else None,
             **node_monitor.info(data)}]
    for node, peer in data.get("peers", {}).items():
        rows.append({"id": node, "role": "replica", **{k: peer[k] for k in
                     ("seen", "applied", "source", "local", "queued", "expires", "delivery",
                      "ip", "name", "version", "installation", "protocol", "destination", "database")
                     if k in peer}})
    try:
        traces = node_monitor.history([row["id"] for row in rows])
    except (OSError, sqlite3.Error):
        traces = {}
    for row in rows:
        row["samples"] = traces.get(row["id"], [])
    return {"nodes": rows, "now": now}


def inspector(cookie):
    principal = users.require_current_session(cookie)
    for permission in full_backup.REQUIRED_PERMISSIONS:
        access_control.require_permission(principal, permission)
    return principal


@router.get("/monitor")
def monitor(response: Response, dns_console_session: str = Cookie(default=""), diagnose: bool = False):
    inspector(dns_console_session)
    response.headers["Cache-Control"] = "no-store"
    data = load()
    if diagnose:
        from .operations import diagnostics
        return diagnostics(data)
    if data["role"] == "replica":
        try:
            return query_master("monitor")
        except HTTPException:
            return {**monitor_data(data), "degraded": True}
    return monitor_data(data)


class Command(BaseModel):
    action: str
    invitation: SecretStr = Field(default=SecretStr(""), max_length=4096)
    node: str = Field(default="", max_length=32)
    name: str = Field(default="", max_length=60, pattern=r"^[^\x00-\x1f\x7f]*$")
    destination: str = Field(default="master", pattern="^(master|direct|paused)$")
    confirm: bool = False


@router.get("")
def status(response: Response, dns_console_session: str = Cookie(default="")):
    principal = inspector(dns_console_session)
    response.headers["Cache-Control"] = "no-store"
    data = load()
    snap = dns_settings.applied_snapshot()
    result = {k: data[k] for k in ("role", "id", "address", "master", "local", "source", "seen") if k in data}
    result["can_manage"] = principal.get("source") != "ldap" and not principal.get("directory")
    result.update(info=node_monitor.info(data), master_info=data.get("master_info", {}),
                  configured_database=node_monitor.database(),
                  can_route=result["can_manage"] and access_control.has_permission(principal, "clickhouse_manage"),
                  inflight=(storage.STATE / "analytics-inflight.json").exists())
    result.update(metrics=metrics(), applied=snap.revision if snap else "", queued=sum(1 for _ in ingest.SPOOL.glob("*.json")),
                  now=stamp(), peers=[{"id": node, **{k: v for k, v in peer.items()
                  if k not in {"public", "receipts", "pending_delivery"}}} for node, peer in data.get("peers", {}).items()])
    if data.get("invitation", {}).get("expires", 0) > stamp():
        result["pending"] = True
    if "cert" in data:
        result["expires"] = tls.expiry(data["cert"])
        result["ca_expires"] = tls.expiry(data["ca"]["cert"] if data["role"] == "master" else data["ca"])
        result["fingerprint"] = digest((data["ca"]["cert"] if data["role"] == "master" else data["ca"]).encode())
    return result


@router.post("")
def configure(command: Command, response: Response, dns_console_session: str = Cookie(default=""),
              x_setup_token: str = Header(default="")):
    dns_settings.require_setup_token(x_setup_token)
    user = full_backup._admin(dns_console_session)
    response.headers["Cache-Control"] = "no-store"
    try:
        result = {}
        if command.action == "rename":
            with lock:
                data = load()
                data["name"] = command.name.strip()
                save(data)
            label = "Изменение имени DNS-узла"
        elif command.action == "route" and command.confirm:
            access_control.require_permission(user, "clickhouse_manage")
            with ingest.delivery_lock, lock:
                data = load()
                if data["role"] != "replica":
                    raise HTTPException(409, "not_replica")
                if command.destination == "direct" and not node_monitor.database():
                    raise HTTPException(409, "database_required")
                if command.destination != "paused" and (storage.STATE / "analytics-inflight.json").exists():
                    receipt = json.loads((storage.STATE / "analytics-inflight.json").read_bytes())
                    if receipt.get("destination", "master") != command.destination:
                        raise HTTPException(409, "delivery_pending")
                data["destination"] = command.destination
                save(data)
            label = "Доставка DNS-событий реплики · " + command.destination
        elif command.action == "reset" and command.confirm:
            with lock:
                data = load()
                if data["role"] != "master" or data["peers"]:
                    raise HTTPException(409, "revoke_peers_first")
                save({"role": "standalone"})
            label = "Отмена роли мастера DNS"
        elif command.action == "invite":
            if node_monitor.installation() == "disabled":
                raise HTTPException(409, "analytics_disabled")
            result["invitation"] = invite(os.environ["DNS_SECURITY_DNS_LAN_IP"])
            label = "Выпуск приглашения DNS"
        elif command.action == "preview":
            packet = decode(command.invitation.get_secret_value())
            return {"address": packet["address"], "master": packet["master"],
                    "fingerprint": digest(packet["ca"].encode()), "expires": packet["expires"]}
        elif command.action == "join" and command.confirm:
            join(command.invitation.get_secret_value())
            label = "Подключение к мастеру DNS"
        elif command.action == "revoke" and command.confirm:
            with lock:
                data = load()
                del data["peers"][command.node]
                save(data)
            label = "Отзыв доступа реплики DNS " + command.node
        elif command.action == "cancel":
            with lock:
                data = load()
                data.pop("invitation", None)
                save(data)
            label = "Отмена приглашения DNS"
        elif command.action in {"detach", "promote"} and command.confirm:
            with ingest.delivery_lock, lock:
                if not replica():
                    raise ValueError()
                if (storage.STATE / "analytics-inflight.json").exists():
                    raise HTTPException(409, "delivery_pending")
                with users.security_transaction():
                    session_store.revoke_all()
                    save({"role": "standalone", "name": load().get("name", "")})
                if command.action == "promote":
                    invite(os.environ["DNS_SECURITY_DNS_LAN_IP"])
                    promoted = load()
                    promoted.pop("invitation", None)
                    save(promoted)
            label = "Повышение реплики DNS" if command.action == "promote" else "Отключение реплики DNS"
        else:
            raise ValueError()
        journals.record(label, user["username"], 200)
        return result
    except (ValueError, KeyError, TypeError, OSError, http.client.HTTPException, AttributeError):
        raise HTTPException(400, "cluster_operation_failed") from None

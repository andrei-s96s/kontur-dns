"""Host counters collected independently of the ClickHouse delivery path."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
import sqlite3
from ipaddress import IPv4Address
from pathlib import Path
from time import time

from . import dns_settings, storage

LOG = logging.getLogger(__name__)
WINDOW = 3600
INTERVAL = 10
PROTOCOL = 1


def installation():
    return os.getenv("DNS_SECURITY_ANALYTICS", "local" if storage.CONFIG.exists() else "external")


def destination(data):
    if data["role"] == "replica":
        return data.get("destination", "master")
    return "disabled" if installation() == "disabled" else "direct"


def database():
    try:
        cfg = storage.ClickHouseConnection.model_validate_json(storage.CONFIG.read_bytes())
    except (ValueError, OSError):
        return None
    return f"{cfg.host}:{cfg.port}/{cfg.database}"


def host():
    return os.getenv("DNS_SECURITY_DNS_LAN_IP", "")


def info(data):
    return {"ip": host(), "name": data.get("name") or os.getenv("DNS_SECURITY_NODE_NAME", ""),
            "version": os.getenv("DNS_SECURITY_BUILD", "0.1.3-dev"), "protocol": PROTOCOL,
            "destination": destination(data), "database": database() if destination(data) == "direct" else None,
            "installation": installation()}


def peer_info(raw):
    if not isinstance(raw, dict) or not raw.get("ip"):
        return {}
    result = {k: str(raw[k])[:128] for k in ("name", "version", "database", "installation", "destination")
              if raw.get(k)}
    result.update(ip=str(IPv4Address(raw["ip"])), protocol=int(raw.get("protocol", 0)))
    return result


def spool_status():
    from . import ingest
    batches = sorted(ingest.SPOOL.glob("*.json"))
    result = {"queued": len(batches)}
    for batch in batches:
        try:
            result["oldest_batch"] = int(batch.stat().st_mtime)
        except FileNotFoundError:
            continue
        break
    return result


def counters():
    runtime = dns_settings.read_status()
    stats = runtime.get("stats", {})
    row = {"questions": stats.get("questions", 0), "servfail": stats.get("servfail-answers", 0),
           "running": int(runtime.get("state") == "running")}
    try:
        journal = json.loads((dns_settings.STATUS / "queries.json").read_bytes())
        if "dropped_events" in journal:
            row.update(dropped=journal["dropped_events"], pending=journal["pending_events"])
        if "spool_limit" in journal:
            row["spool_limit"] = journal["spool_limit"]
    except (OSError, ValueError, KeyError):
        pass
    try:
        with Path("/proc/stat").open() as src:
            ticks = [int(v) for v in src.readline().split()[1:9]]
        memory = {k: int(value.split()[0]) for k, value in
                  (line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())}
        disk = shutil.disk_usage(storage.STATE)
        row.update(ticks=sum(ticks), idle=ticks[3] + ticks[4],
                   memory=round(100 * (1 - memory["MemAvailable"] / memory["MemTotal"]), 1),
                   disk=round(100 * disk.used / disk.total, 1), free=disk.free)
    except (OSError, IndexError, KeyError, ValueError, ZeroDivisionError):
        pass
    try:
        row["uptime"] = int(float(Path("/proc/uptime").read_text().split()[0]))
    except (OSError, IndexError, ValueError):
        pass
    return row


def sample(node, metrics, queued, now=None):
    now = int(time()) if now is None else now
    row = {key: max(0, int(metrics[key])) for key in
           ("questions", "servfail", "running", "ticks", "idle", "free", "dropped", "pending", "spool_limit", "oldest_batch", "uptime") if key in metrics}
    for key in ("disk", "memory"):
        if key in metrics:
            row[key] = min(100, max(0, round(float(metrics[key]), 1)))
    row.update(queued=max(0, int(queued)), at=now)
    db = sqlite3.connect(storage.STATE / "node-metrics.sqlite", timeout=2)
    try:
        with db:
            db.execute("CREATE TABLE IF NOT EXISTS samples(node TEXT, t INTEGER, data TEXT, PRIMARY KEY(node,t))")
            last = db.execute("SELECT data FROM samples WHERE node=? ORDER BY t DESC LIMIT 1", (node,)).fetchone()
            if last:
                old = json.loads(last[0])
                seconds = now - old["at"]
                if 0 < seconds <= 45:
                    for key, output in (("questions", "qps"), ("servfail", "errors")):
                        if key in old and key in row and row[key] >= old[key] and row.get("running", 1) and old.get("running", 1):
                            row[output] = round((row[key] - old[key]) / seconds, 3)
                    if "idle" in row and "idle" in old and row["ticks"] > old["ticks"] and row["idle"] >= old["idle"]:
                        row["cpu"] = max(0, round(100 * (1 - (row["idle"] - old["idle"]) /
                                                           (row["ticks"] - old["ticks"])), 1))
            db.execute("INSERT OR REPLACE INTO samples VALUES(?,?,?)", (node, now, json.dumps(row)))
            db.execute("DELETE FROM samples WHERE t < ?", (now - WINDOW,))
    finally:
        db.close()
    return row


def history(nodes):
    path = storage.STATE / "node-metrics.sqlite"
    if not path.exists():
        return {}
    db = sqlite3.connect(path, timeout=2)
    try:
        result = {}
        for node in nodes:
            rows = db.execute("SELECT data FROM samples WHERE node=? AND t>=? ORDER BY t",
                              (node, int(time()) - WINDOW))
            result[node] = [{k: v for k, v in json.loads(record).items() if k not in ("ticks", "idle")}
                            for record, in rows]
        return result
    finally:
        db.close()


def local_sample():
    from . import cluster
    data = cluster.load()
    queue = spool_status()
    sample(data.get("id", "local"), {**counters(), **queue}, queue["queued"])


async def run():
    while True:
        try:
            await asyncio.to_thread(local_sample)
        except (OSError, ValueError, sqlite3.Error, RuntimeError) as error:
            LOG.warning("Node metrics unavailable (%s)", type(error).__name__)
        await asyncio.sleep(INTERVAL)

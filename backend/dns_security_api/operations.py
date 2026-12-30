"""Local operations bridge. Only the host supervisor can submit a fencing receipt."""
import json
import os
import sys
import shutil
from time import time

from . import alerts, cluster, dns_settings, full_backup, maintenance, node_monitor, storage


def database_ready():
    try:
        return bool(storage.CONFIG.exists() and int(storage.client().command("SELECT 1")) == 1)
    except Exception:
        return False


def candidate(data, *, probe=True):
    """Bind authorization to one specific last successful synchronization."""
    if data["role"] != "replica" or not data.get("source") or data.get("dns_pending"):
        return None
    if not 180 <= time() - data.get("seen", 0) <= 1800:
        return None
    if node_monitor.destination(data) != "direct" or not storage.CONFIG.is_file():
        return None
    if not os.getenv("DNS_SECURITY_DNS_LAN_IP") or cluster.identity() != data["id"]:
        return None
    runtime = dns_settings.read_status()
    if (runtime["state"] != "running" or not data.get("local")
            or runtime.get("revision") != data["local"] or dns_settings.settings().revision != data["local"]):
        return None
    if probe and not database_ready():
        return None
    return {**{k: data[k] for k in ("id", "master", "seen", "local", "source")},
            "ca": cluster.digest(data["ca"].encode())}


def consume_fence():
    receipt = storage.STATE / "promotion.json"
    if not receipt.exists() or not full_backup.begin_mutation():
        return
    try:
        with cluster.ingest.delivery_lock, cluster.lock, full_backup._configuration_locks():
            request = json.loads(receipt.read_bytes())
            receipt.unlink()
            data = cluster.load()
            expected = candidate(data, probe=False)
            if not expected or request.get("candidate") != expected or not 0 <= time() - request["issued"] <= 45:
                return
            cluster.promote_fenced(data)
    finally:
        full_backup.end_mutation()


def report():
    data = cluster.load()
    now = int(time())
    problems = {e["id"]: e["title"][:150] for e in alerts._state()["events"] if e["state"] == "active"}
    if dns_settings.read_status()["state"] != "running":
        problems["dns"] = "DNS не отвечает"
    if data["role"] == "replica" and now - data.get("seen", 0) > 60:
        problems["master"] = "Нет синхронизации с основным узлом"
    for node, peer in data.get("peers", {}).items():
        if now - peer.get("seen", 0) > 60:
            problems[node] = "Нет связи с репликой " + node[:8]
    if maintenance.read("schedule.json").get("failed_at"):
        problems["backup"] = "Ошибка создания резервной копии"
    return {"role": data["role"], "id": data.get("id"), "candidate": candidate(data),
            "problems": problems, "archives": [p.name for p in maintenance.archives()]}


def diagnostics(data):
    now = int(time())
    runtime = dns_settings.read_status()
    checks = {"dns": runtime["state"] == "running",
              "revision": bool(runtime.get("revision")) and runtime["revision"] == dns_settings.settings().revision,
              "disk": shutil.disk_usage(storage.STATE).free >= 2**31}
    if data["role"] == "master":
        for peer in data["peers"].values():
            checks["sync"] = (checks.get("sync", True) and 0 <= now - peer.get("seen", 0) < 45
                              and bool(peer.get("local")) and peer["local"] == peer.get("applied")
                              and peer.get("source") == runtime.get("revision"))
    if data["role"] == "replica":
        checks["sync"] = 0 <= now - data.get("seen", 0) < 45
    if data.get("cert"):
        checks["certificate"] = not cluster.tls.due(data["cert"], 14)
    if node_monitor.destination(data) == "direct":
        checks["database"] = database_ready()
    if data["role"] != "replica":
        schedule = maintenance.read("schedule.json")
        checks["backup"] = bool(schedule.get("sealed") and not schedule.get("failed_at")
                                and 0 <= now - schedule.get("last_success", 0) < 90000 and maintenance.archives())
    service = maintenance.read("operations.json")
    if service:
        checks["service"] = 0 <= now - service["seen"] < 300
        checks.update(service["checks"])
    return {"at": now, "checks": checks}


def handle(request):
    action = request["action"]
    if action == "report":
        return report()
    if action == "archive":
        path = next(p for p in maintenance.archives() if p.name == request["name"])
        raw = path.read_bytes()
        doc = json.loads(raw)
        if doc.get("format") != full_backup.FORMAT or doc.get("cipher") != "AES-256-GCM":
            raise ValueError("not an encrypted backup")
        sys.stdout.buffer.write(raw)
        return None
    if action == "fenced":
        expected = candidate(cluster.load())
        if not expected or request.get("candidate") != expected:
            raise ValueError("stale promotion")
        maintenance.write("promotion.json", {"candidate": expected, "issued": int(time())})
        return {"queued": True}
    if action == "status":
        checks = request["checks"]
        if not set(checks) <= {"offsite", "telegram", "email", "fence"} or not all(type(v) is bool for v in checks.values()):
            raise ValueError("invalid status")
        maintenance.write("operations.json", {"seen": int(time()), "checks": checks})
        return {}
    raise ValueError("unknown command")


if __name__ == "__main__":
    result = handle(json.load(sys.stdin))
    if result is not None:
        print(json.dumps(result))

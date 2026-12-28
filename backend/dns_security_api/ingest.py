"""Send bounded batches from the Recursor spool to ClickHouse."""
import asyncio
import json
import logging
from datetime import datetime
from heapq import nsmallest
from ipaddress import IPv6Address, ip_address
from threading import Lock
from time import time
from uuid import UUID, uuid4, uuid5

from starlette.concurrency import run_in_threadpool

from . import dns_settings, storage

SPOOL = dns_settings.STATUS / "analytics-spool"
NODE_ID = storage.STATE / "analytics-node-id"
MAX_SPOOL_FILES_PER_INSERT = 6
MAX_INSERT_DELAY_SECONDS = 20
LOG = logging.getLogger(__name__)
COLUMNS = [
    "event_id", "timestamp", "node_uuid", "sensor_name", "client_ip", "domain", "query_type",
    "response_code", "action", "categories", "rule_name", "cache_hit", "upstream_servers",
    "upstream_latency_ms",
    "outgoing_queries", "response_time_ms",
    "config_revision", "client_group",
]
RULES = {
    "rebinding-block": ("block", "Защита DNS rebinding"),
    "dga-block": ("block", "Защита DGA · блокировка"),
    "dga-review": ("review", "Защита DGA · на экспертизу"),
    "geo-block": ("block", "Геоблокировка"),
    "blocklist": ("block", "Список блокировки"),
    "category-block": ("block", "Категория доменов"),
    "block-page": ("allow", "Страница блокировки"),
    "allowlist": ("allow", "Исключение блокировки"),
    "local-record": ("allow", "Локальная запись"),
}
TAG_PREFIX = "dns-security:"
CATEGORY_PREFIX = TAG_PREFIX + "category:"
FEED_PREFIX = TAG_PREFIX + "feed:"
CLIENT_GROUP_PREFIX = TAG_PREFIX + "client-group:"


def row_for(event, event_id, node_id):
    tags = event["tags"]
    action, rule = next(
        (decision for tag, decision in RULES.items() if TAG_PREFIX + tag in tags),
        ("allow", ""),
    )
    score = next((tag[len(TAG_PREFIX + "dga-score:"):] for tag in tags
                  if tag.startswith(TAG_PREFIX + "dga-score:")), None)
    if score is not None and rule.startswith("Защита DGA"):
        rule += f" · балл {score}"
    for tag in tags:
        if tag.startswith(TAG_PREFIX + "rule:"):
            _, _, rule_action, rule_name = tag.split(":", 3)
            if rule_action in {"allow", "block", "monitor"} and TAG_PREFIX + "rebinding-block" not in tags:
                action, rule = rule_action, rule_name
                break
    if not rule:
        prefix = TAG_PREFIX + "rule:log_continue:"
        rule = next((tag[len(prefix):] for tag in tags if tag.startswith(prefix)), "")
    categories = [tag[len(CATEGORY_PREFIX):] for tag in tags if tag.startswith(CATEGORY_PREFIX)]
    feed_sources = list(dict.fromkeys(tag[len(FEED_PREFIX):] for tag in tags if tag.startswith(FEED_PREFIX)))
    if action == "block" and rule == "Список блокировки" and feed_sources:
        rule = "Список: " + ", ".join(feed_sources[:4])
        if len(feed_sources) > 4:
            rule += f" и ещё {len(feed_sources) - 4}"
    address = ip_address(event["client"])
    if address.version == 4:
        address = IPv6Address("::ffff:" + str(address))
    revision = event["revision"]
    return (
        event_id, datetime.fromisoformat(event["time"]), node_id, "powerdns-" + node_id.hex[:12],
        address, event["name"].rstrip(".").lower(), event["qtype"], event["rcode"], action,
        categories, rule, event["cache_hit"], event.get("upstream_servers", []),
        event.get("upstream_latency_ms", []),
        event.get("outgoing_queries"), event["latency_ms"],
        int(revision[:16], 16) if revision != "initial" else 0,
        next((tag[len(CLIENT_GROUP_PREFIX):] for tag in tags if tag.startswith(CLIENT_GROUP_PREFIX)), ""),
    )


delivery_lock = Lock()


def send_batch():
    with delivery_lock:
        return _deliver()


def _valid_batch(batch):
    try:
        _, identifier = batch.stem.rsplit("-", 1)
        batch_id = UUID(identifier)
        events = json.loads(batch.read_bytes())
        if not isinstance(events, list) or not 1 <= len(events) <= 256:
            raise ValueError("invalid batch size")
        for event in events:
            row_for(event, batch_id, batch_id)
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError) as error:
        quarantine = SPOOL / "quarantine"
        quarantine.mkdir(mode=0o700, exist_ok=True)
        batch.rename(quarantine / (batch.name + "." + uuid4().hex))
        LOG.error("Quarantined invalid DNS batch %s (%s)", batch.name, type(error).__name__)
        return False
    return True


def _deliver():
    from . import cluster, node_monitor
    destination = node_monitor.destination(cluster.load())
    if destination in {"disabled", "paused"} or (destination == "direct" and not storage.CONFIG.exists()):
        return False
    existing = True
    receipt = storage.STATE / "analytics-inflight.json"
    retry = True
    try:
        delivery = json.loads(receipt.read_bytes())
    except FileNotFoundError:
        retry = False
        existing = False
        batches = nsmallest(MAX_SPOOL_FILES_PER_INSERT, SPOOL.glob("*.json"))
        if not batches:
            return False
        if (len(batches) < MAX_SPOOL_FILES_PER_INSERT
                and time() - batches[0].stat().st_mtime < MAX_INSERT_DELAY_SECONDS):
            return False
        batches = [batch for batch in batches if _valid_batch(batch)]
        if not batches:
            return True
        delivery = {"destination": destination, "token": uuid4().hex, "files": [batch.name for batch in batches], "committed": False}
        storage.write_private(receipt, json.dumps(delivery))
    batches = [SPOOL / name for name in delivery["files"]]
    if not delivery["committed"]:
        present = [batch for batch in batches if batch.exists()]
        if present != batches:
            # A previous version can consume part of the spool after a rollback.
            # A token from a different set of files must never be reused.
            receipt.unlink()
            return bool(present)
        if delivery.get("destination", destination) != destination:
            raise ValueError("in-flight batch belongs to another destination")
        if existing:
            valid = [batch for batch in batches if _valid_batch(batch)]
            if valid != batches:
                # Never reuse a token after changing the group.
                receipt.unlink()
                return True
        if destination == "master":
            cluster.forward(batches, delivery["token"])
        else:
            insert_delivery(batches, delivery["token"], retry=retry)
        delivery["committed"] = True
        storage.write_private(receipt, json.dumps(delivery))
    for batch in batches:
        batch.unlink(missing_ok=True)
    receipt.unlink()
    return True


def insert_delivery(batches, token: str, *, retry=False):
    try:
        node_id = UUID(NODE_ID.read_text().strip())
    except FileNotFoundError:
        node_id = uuid4()
        storage.write_private(NODE_ID, str(node_id))
    rows = []
    from . import integrations
    for batch in batches:
        batch_id = UUID(batch.stem.rsplit("-", 1)[-1])
        events = json.loads(batch.read_text())
        try:
            from . import cluster
            if not cluster.replica():
                integrations.capture_dns_batch(batch, events)
        except Exception as error:
            # Delivery to analytics must continue if the optional SIEM queue fails.
            integrations.record_capture_failure(len(events), error)
            LOG.warning("Could not spool DNS events for SIEM (%s)", type(error).__name__)
        rows.extend(row_for(event, uuid5(batch_id, str(index)), node_id) for index, event in enumerate(events))
    insert_rows(rows, token, retry=retry)


def insert_rows(rows, token, *, retry=False):
    if not rows:
        return
    if retry:
        ids = [str(row[0]) for row in rows]
        times = [round(row[1].timestamp() * 1000) for row in rows]
        result = storage.client().query(
            """SELECT toString(event_id) FROM dns_events
            WHERE sensor_name = {sensor:String}
              AND timestamp BETWEEN fromUnixTimestamp64Milli({start:Int64}, 'UTC')
                                AND fromUnixTimestamp64Milli({end:Int64}, 'UTC')
              AND event_id IN {ids:Array(UUID)}""",
            parameters={"sensor": rows[0][3], "start": min(times) - 1, "end": max(times) + 1, "ids": ids},
        )
        existing = {record[0] for record in result.result_rows}
        if existing:
            rows = [row for row in rows if str(row[0]) not in existing]
            if not rows:
                return
            # A ClickHouse token identifies a particular set of rows.
            token += "-" + uuid5(UUID(hex=token[-32:]), ",".join(str(row[0]) for row in rows)).hex
    storage.write_client().insert(
        "dns_events", rows, column_names=COLUMNS,
        settings={"insert_deduplication_token": token, "async_insert": 0},
    )


def send_registered_batch():
    from . import full_backup
    if not full_backup.begin_mutation():
        return False
    try:
        return send_batch()
    finally:
        full_backup.end_mutation()


async def run():
    while True:
        try:
            if await run_in_threadpool(send_registered_batch):
                await asyncio.sleep(0)
                continue
            await asyncio.sleep(2)
        except Exception as error:
            LOG.warning("DNS analytics delivery failed (%s), retrying", type(error).__name__)
            await asyncio.sleep(15)

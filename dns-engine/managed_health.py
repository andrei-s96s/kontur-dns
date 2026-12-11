"""Bounded TCP checks for managed authoritative A/AAAA records.

The resolver continues serving its last loaded zone while checks run. If every
address in one RRset fails, the RRset remains available as a fail-open choice.
"""
from concurrent.futures import ThreadPoolExecutor
import socket
from time import monotonic, time

INTERVAL_SECONDS = 15
TIMEOUT_SECONDS = .4
TRANSITION_SAMPLES = 2
MAX_CHECKS = 64


def key(zone, record):
    return (zone, record["owner"], record["kind"], record["content"], record["health_check_port"])


def check(address, port):
    try:
        with socket.create_connection((address, port), timeout=TIMEOUT_SECONDS):
            return True
    except OSError:
        return False


class ManagedHealth:
    def __init__(self, settings):
        self.records = [(key(zone["name"], record), record) for zone in settings.get("authoritative_zones", [])
                        for record in zone.get("records", []) if record.get("health_check_port") is not None]
        if len(self.records) > MAX_CHECKS:
            raise ValueError("too many managed health checks")
        self.healthy = {identity: True for identity, _ in self.records}
        self.failures = {identity: 0 for identity, _ in self.records}
        self.successes = {identity: 0 for identity, _ in self.records}
        self.checked_at = None
        self.executor = ThreadPoolExecutor(max_workers=8, thread_name_prefix="dns-managed-health") if self.records else None
        self.futures = None
        self.next_check = 0

    def close(self):
        if self.executor:
            self.executor.shutdown(wait=False, cancel_futures=True)

    def poll(self):
        if not self.records:
            return False
        now = monotonic()
        if self.futures is None:
            if now < self.next_check:
                return False
            self.futures = {identity: self.executor.submit(check, record["content"], record["health_check_port"])
                            for identity, record in self.records}
            return False
        if not all(future.done() for future in self.futures.values()):
            return False
        changed = False
        for identity, future in self.futures.items():
            try:
                good = bool(future.result())
            except Exception:
                good = False
            if good:
                self.successes[identity] += 1
                self.failures[identity] = 0
                if not self.healthy[identity] and self.successes[identity] >= TRANSITION_SAMPLES:
                    self.healthy[identity] = True
                    changed = True
            else:
                self.failures[identity] += 1
                self.successes[identity] = 0
                if self.healthy[identity] and self.failures[identity] >= TRANSITION_SAMPLES:
                    self.healthy[identity] = False
                    changed = True
        self.checked_at = time()
        self.futures = None
        self.next_check = monotonic() + INTERVAL_SECONDS
        return changed

    def snapshot(self):
        return tuple(sorted(self.healthy.items()))

    def status(self, applied=True, error=None):
        return {"updated_at": time(), "checked_at": self.checked_at, "reload_applied": applied,
                "error": error, "interval_seconds": INTERVAL_SECONDS,
                "records": [{"zone": identity[0], "owner": identity[1], "kind": identity[2],
                             "address": identity[3], "port": identity[4], "healthy": self.healthy[identity],
                             "failures": self.failures[identity], "successes": self.successes[identity]}
                            for identity, _ in self.records]}


def active_records(zone, health):
    """Filter only failed members of managed RRsets; serve all when all fail."""
    records = zone.get("records", [])
    by_rrset = {}
    for record in records:
        if record["kind"] in {"A", "AAAA"}:
            by_rrset.setdefault((record["owner"], record["kind"]), []).append(record)
    excluded = set()
    for rrset in by_rrset.values():
        healthy = [record for record in rrset if record.get("health_check_port") is None
                   or health.get(key(zone["name"], record), True)]
        if healthy:
            excluded.update(id(record) for record in rrset if record not in healthy)
    return [record for record in records if id(record) not in excluded]

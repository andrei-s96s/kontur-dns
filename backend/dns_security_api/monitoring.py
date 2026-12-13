"""Read-only monitoring for the management listener on loopback."""

from time import time

from fastapi import APIRouter
from fastapi.responses import JSONResponse, Response

from . import dns_settings, full_backup

router = APIRouter(tags=["Health"])
COUNTERS = {
    "questions": ("dns_queries_total", "DNS queries received by the resolver."),
    "packetcache-hits": ("dns_packet_cache_hits_total", "DNS packet cache hits."),
    "packetcache-misses": ("dns_packet_cache_misses_total", "DNS packet cache misses."),
    "cache-hits": ("dns_record_cache_hits_total", "DNS record cache hits."),
    "cache-misses": ("dns_record_cache_misses_total", "DNS record cache misses."),
    "servfail-answers": ("dns_servfail_responses_total", "DNS responses with the SERVFAIL code."),
}


def _status() -> dict:
    try:
        return dns_settings.read_status()
    except (OSError, ValueError, TypeError, AttributeError):
        return {"state": "offline"}


def _readiness(status: dict) -> str:
    if full_backup.restore_in_progress():
        return "restore_in_progress"
    if status.get("state") != "running":
        return "resolver_unavailable"
    try:
        if dns_settings.settings().revision != status.get("revision"):
            return "dns_revision_pending"
    except (OSError, ValueError):
        return "dns_configuration_unavailable"
    return "ready"


@router.get("/readyz")
def readiness():
    state = _readiness(_status())
    return JSONResponse({"status": state}, status_code=200 if state == "ready" else 503,
                        headers={"Cache-Control": "no-store"})


@router.get("/metrics", response_class=Response)
def metrics():
    status = _status()
    running = status.get("state") == "running"
    lines = []

    def sample(name: str, description: str, kind: str, value: int | float):
        metric = "kontur_" + name
        lines.extend((f"# HELP {metric} {description}", f"# TYPE {metric} {kind}", f"{metric} {value}"))

    sample("dns_ready", "Whether the expected DNS revision is running.", "gauge", int(_readiness(status) == "ready"))
    updated = status.get("updated_at")
    if isinstance(updated, (int, float)) and 0 < updated <= time():
        sample("dns_status_timestamp_seconds", "Unix timestamp of the last resolver status.", "gauge", updated)
    if running:
        upstreams = status.get("upstream_health") or []
        sample("dns_upstreams_reported", "Upstreams with a recent probe result.", "gauge", len(upstreams))
        sample("dns_upstreams_healthy", "Upstreams with a recent successful probe.", "gauge",
               sum(row.get("state") == "healthy" for row in upstreams))
        stats = status.get("stats") or {}
        for key, (name, description) in COUNTERS.items():
            value = stats.get(key)
            if type(value) is int and value >= 0:
                sample(name, description, "counter", value)
    return Response("\n".join(lines) + "\n", media_type="text/plain; version=0.0.4",
                    headers={"Cache-Control": "no-store"})

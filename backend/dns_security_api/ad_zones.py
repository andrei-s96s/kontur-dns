"""Read the saved Active Directory connection and verify its DNS zones."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
import json
import logging
from threading import Lock
from typing import Literal

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
from fastapi import APIRouter, Cookie, HTTPException
from ldap3 import BASE, LEVEL
from pydantic import BaseModel, ConfigDict
from starlette.concurrency import run_in_threadpool

from . import dns_settings, integrations, storage

router = APIRouter(prefix="/api/v1/integrations/ldap", tags=["Integrations"])
_lock = Lock()
LOG = logging.getLogger(__name__)
MAX_ZONES = 128
ROOT_ATTRIBUTES = ["namingContexts", "defaultNamingContext", "configurationNamingContext",
                   "schemaNamingContext"]


def directory_zones(connection):
    connection.search("", "(objectClass=*)", BASE, attributes=ROOT_ATTRIBUTES, size_limit=1, time_limit=4)
    if connection.result.get("result") != 0 or len(connection.entries) != 1:
        raise HTTPException(503, "ad_zone_catalog_unavailable")
    root = connection.entries[0].entry_attributes_as_dict
    default = root.get("defaultNamingContext", [])
    excluded = {name.casefold() for key in ROOT_ATTRIBUTES[1:] for name in root.get(key, [])}
    contexts = [f"CN=MicrosoftDNS,{dn}" for dn in root.get("namingContexts", [])
                if dn.casefold() not in excluded]
    contexts += [f"CN=MicrosoftDNS,CN=System,{dn}" for dn in default]
    zones = set()
    incomplete = len(contexts) > 16
    for base in contexts[:16]:
        connection.search(base, "(objectClass=dnsZone)", LEVEL, attributes=["name"],
                          size_limit=MAX_ZONES + 1, time_limit=4)
        result = connection.result.get("result")
        if result == 32:  # The partition exists but has no DNS container.
            continue
        if result != 0:
            incomplete = True
        for entry in connection.entries:
            for name in entry.entry_attributes_as_dict.get("name", []):
                try:
                    zones.add(dns_settings.Forwarding.validate_zone(name))
                except ValueError:
                    continue
    return sorted(zones)[:MAX_ZONES], incomplete or len(zones) > MAX_ZONES


def authoritative_soa(zone: str, address: str) -> bool:
    request = dns.message.make_query(zone, dns.rdatatype.SOA)
    request.flags &= ~dns.flags.RD
    try:
        response, _ = dns.query.udp_with_fallback(request, address, timeout=1.5)
    except (dns.exception.DNSException, OSError, ValueError):
        return False
    return (response.rcode() == dns.rcode.NOERROR and bool(response.flags & dns.flags.AA)
            and any(rrset.name == request.question[0].name and rrset.rdtype == dns.rdatatype.SOA
                    for rrset in response.answer))


def read_state(name: str, default: dict) -> dict:
    try:
        return json.loads((storage.STATE / name).read_bytes())
    except FileNotFoundError:
        return default


def write_state(name: str, state: dict):
    storage.write_private(storage.STATE / name, json.dumps(state, ensure_ascii=False))


def last_scan(config: dict) -> dict:
    saved = read_state("ad-zone-scan.json", {})
    return saved if saved.get("directory_revision") == config["directory_revision"] else {}


class ZoneSchedule(BaseModel):
    model_config = ConfigDict(extra="forbid")
    interval_hours: Literal[0, 1, 6, 24] = 0


def interval_hours() -> int:
    return ZoneSchedule.model_validate(read_state("ad-zone-schedule.json", {})).interval_hours


def schedule_status() -> dict:
    config = integrations.read_config()
    state = last_scan(config)
    interval = interval_hours()
    last_attempt = state.get("last_attempt")
    next_attempt = None
    if interval and config["ldap"].get("enabled") and config["ldap"].get("directory_type") == "active_directory":
        now = datetime.now(UTC)
        next_attempt = max(now, datetime.fromisoformat(last_attempt) + timedelta(hours=interval)) if last_attempt else now
    return {"interval_hours": interval, "last_attempt": last_attempt, "next_attempt": next_attempt,
            "last_success": state.get("last_success"), "error": state.get("error"),
            "result": state.get("result")}


def scan(config: dict) -> dict:
    raw = config["ldap"]
    if not raw.get("enabled") or raw.get("directory_type") != "active_directory":
        raise HTTPException(409, "ad_zone_discovery_not_configured")
    if not _lock.acquire(blocking=False):
        raise HTTPException(429, "ad_zone_discovery_busy")
    try:
        state = last_scan(config)
        state.update(directory_revision=config["directory_revision"],
                     last_attempt=datetime.now(UTC).isoformat())
        try:
            _, connection = integrations._service_connection(raw)
            try:
                address = dns_settings.Server(address=connection.socket.getpeername()[0]).address
                zones, incomplete = directory_zones(connection)
            finally:
                integrations._close_directory(connection)
            with ThreadPoolExecutor(max_workers=8) as pool:
                confirmed = list(pool.map(lambda zone: authoritative_soa(zone, address), zones))
        except Exception as error:
            state["error"] = "ad_zone_catalog_unavailable"
            write_state("ad-zone-scan.json", state)
            raise HTTPException(503, "ad_zone_catalog_unavailable") from error
        if integrations.read_config()["directory_revision"] != config["directory_revision"]:
            raise HTTPException(409, "ad_zone_directory_changed")

        present = set(zones)
        missing = set(state.get("missing", [])) - present
        added = set(state.get("added", []))
        if not incomplete:
            missing.update(set(state.get("complete_zones", [])) - present)
            if "complete_zones" in state:
                added.update(present - set(state["complete_zones"]))
            added.intersection_update(present)
            state.update(complete_zones=zones, missing=sorted(missing), added=sorted(added))
        result = {"server": address, "incomplete": incomplete, "missing": sorted(missing), "added": sorted(added),
                  "zones": [{"name": zone, "authoritative": ok} for zone, ok in zip(zones, confirmed)]}
        state.update(error=None, result=result)
        if not incomplete and (not zones or any(confirmed)):
            state["last_success"] = datetime.now(UTC).isoformat()
        write_state("ad-zone-scan.json", state)
        return result
    finally:
        _lock.release()


@router.post("/dns-zones")
def discover_zones(dns_console_session: str = Cookie(default="")):
    integrations._principal(dns_console_session, "security_policy_manage")
    return scan(integrations.read_config())


@router.get("/dns-zones/schedule")
def get_schedule(dns_console_session: str = Cookie(default="")):
    integrations._principal(dns_console_session, "security_policy_manage")
    return schedule_status()


@router.put("/dns-zones/schedule")
def save_schedule(schedule: ZoneSchedule, dns_console_session: str = Cookie(default="")):
    integrations._principal(dns_console_session, "security_policy_manage")
    write_state("ad-zone-schedule.json", schedule.model_dump())
    return schedule_status()


def scheduled_scan():
    interval = interval_hours()
    if not interval:
        return
    config = integrations.read_config()
    if not config["ldap"].get("enabled") or config["ldap"].get("directory_type") != "active_directory":
        return
    last_attempt = last_scan(config).get("last_attempt")
    if last_attempt and datetime.now(UTC) < datetime.fromisoformat(last_attempt) + timedelta(hours=interval):
        return
    try:
        scan(config)
    except HTTPException as error:
        if error.status_code != 429:
            LOG.warning("Scheduled AD zone check failed: %s", error.detail)


async def run():
    from . import cluster
    while True:
        if cluster.replica():
            await asyncio.sleep(10)
            continue
        try:
            await run_in_threadpool(scheduled_scan)
        except (ValueError, OSError):
            LOG.exception("Could not read or write the AD zone schedule")
        await asyncio.sleep(30)

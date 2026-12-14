"""Read the saved Active Directory connection and verify its DNS zones."""
from concurrent.futures import ThreadPoolExecutor
from threading import Lock

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
from fastapi import APIRouter, Cookie, HTTPException
from ldap3 import BASE, LEVEL

from . import dns_settings, integrations

router = APIRouter(prefix="/api/v1/integrations/ldap", tags=["Integrations"])
_lock = Lock()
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


@router.post("/dns-zones")
def discover_zones(dns_console_session: str = Cookie(default="")):
    integrations._principal(dns_console_session, "security_policy_manage")
    raw = integrations.read_config()["ldap"]
    if not raw.get("enabled") or raw.get("directory_type") != "active_directory":
        raise HTTPException(409, "ad_zone_discovery_not_configured")
    if not _lock.acquire(blocking=False):
        raise HTTPException(429, "ad_zone_discovery_busy")
    try:
        _, connection = integrations._service_connection(raw)
        try:
            address = dns_settings.Server(address=connection.socket.getpeername()[0]).address
            zones, incomplete = directory_zones(connection)
        finally:
            integrations._close_directory(connection)
        with ThreadPoolExecutor(max_workers=8) as pool:
            confirmed = list(pool.map(lambda zone: authoritative_soa(zone, address), zones))
        return {"server": address, "incomplete": incomplete,
                "zones": [{"name": zone, "authoritative": ok} for zone, ok in zip(zones, confirmed)]}
    except HTTPException:
        raise
    except Exception as error:
        raise HTTPException(503, "ad_zone_catalog_unavailable") from error
    finally:
        _lock.release()

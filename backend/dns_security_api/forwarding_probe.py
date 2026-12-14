"""Bounded read-only checks of DNS forwarding drafts."""
from concurrent.futures import ThreadPoolExecutor
from ipaddress import ip_address
from threading import Lock

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
from fastapi import APIRouter, Cookie, HTTPException
from pydantic import BaseModel, ConfigDict, Field, model_validator

from . import access_control, dns_settings, users

router = APIRouter(prefix="/api/v1/dns/forwarding", tags=["DNS diagnostics"])
_lock = Lock()


class ForwardingCheck(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rule: dns_settings.Forwarding
    ptr_address: str = Field(default="", max_length=64)

    @model_validator(mode="after")
    def ptr_within_zone(self):
        if not self.ptr_address:
            return self
        if "%" in self.ptr_address:
            raise ValueError("use an IP address without a scope")
        reverse = ip_address(self.ptr_address).reverse_pointer
        if not reverse.endswith("." + self.rule.zone):
            raise ValueError("PTR address does not belong to the reverse zone")
        return self


def query(server: dns_settings.Server, name: str, kind: str, recursive: bool) -> dict:
    request = dns.message.make_query(name, kind)
    if not recursive:
        request.flags &= ~dns.flags.RD
    try:
        response, _ = dns.query.udp_with_fallback(request, server.address, port=server.port, timeout=1.5)
    except dns.exception.Timeout:
        return {"status": "timeout", "records": []}
    except (dns.exception.DNSException, OSError):
        return {"status": "unreachable", "records": []}
    records = [
        record.to_text() for rrset in response.answer
        if rrset.name == request.question[0].name and rrset.rdtype == request.question[0].rdtype
        for record in rrset
    ][:5]
    code = dns.rcode.to_text(response.rcode())
    return {"status": "answer" if records else "no_records", "rcode": code,
            "authoritative": bool(response.flags & dns.flags.AA), "records": records}


@router.post("/check")
def check_forwarding(request: ForwardingCheck, dns_console_session: str = Cookie(default="")):
    access_control.require_permission(users.principal_from_cookie(dns_console_session), "dns_write")
    if not _lock.acquire(blocking=False):
        raise HTTPException(429, "forwarding_check_busy")
    try:
        rule = request.rule
        ptr_name = ip_address(request.ptr_address).reverse_pointer if request.ptr_address else None

        def check_server(server):
            return {"server": server.model_dump(), "soa": query(server, rule.zone, "SOA", rule.recursive),
                    "ptr": query(server, ptr_name, "PTR", rule.recursive) if ptr_name else None}

        with ThreadPoolExecutor(max_workers=8) as pool:
            return {"results": list(pool.map(check_server, rule.servers))}
    finally:
        _lock.release()

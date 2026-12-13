"""Bounded local-Recursor diagnostics, without granting arbitrary socket access."""
import json
import re
from threading import Lock
from time import monotonic, sleep, time
from typing import Literal
from uuid import uuid4

from fastapi import APIRouter, Cookie, HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator

from . import access_control, dns_settings, users

router = APIRouter(prefix='/api/v1/dns', tags=['DNS diagnostics'])
_lock = Lock()


class Lookup(BaseModel):
    model_config = ConfigDict(extra='forbid')
    name: str = Field(min_length=1, max_length=253)
    qtype: Literal['A','AAAA','CNAME','MX','NS','PTR','SOA','SRV','TXT','HTTPS','SVCB'] = 'A'
    transport: Literal['udp','tcp'] = 'udp'
    dnssec: bool = False
    node: Literal['local'] = 'local'

    @field_validator('name')
    @classmethod
    def name_valid(cls, value):
        if value.strip() == '.':
            return '.'
        value = value.strip().rstrip('.').encode('idna').decode('ascii').lower()
        if len(value) > 253 or any(re.fullmatch(r'[a-z0-9_-]{1,63}', label) is None for label in value.split('.')):
            raise ValueError('Invalid DNS name')
        return value


@router.post('/lookup')
def lookup(request: Lookup, dns_console_session: str = Cookie(default='')):
    access_control.require_permission(users.principal_from_cookie(dns_console_session), 'dns_read')
    if dns_settings.read_status().get('state') != 'running':
        raise HTTPException(503, 'dns_unavailable')
    if not _lock.acquire(blocking=False):
        raise HTTPException(429, 'dns_lookup_busy')
    try:
        identifier = uuid4().hex
        path = dns_settings.STATE / 'dns-probe.json'
        body = {**request.model_dump(), 'id': identifier, 'created_at': time()}
        dns_settings.publish(path, Probe.model_validate(body))
        deadline = monotonic() + 10
        while monotonic() < deadline:
            try:
                result = json.loads((dns_settings.STATUS / 'dns-probe.json').read_bytes())
            except (FileNotFoundError, ValueError):
                result = {}
            if result.get('id') == identifier:
                if result.get('error'):
                    raise HTTPException(502, 'dns_lookup_failed')
                return result['result']
            sleep(.1)
        raise HTTPException(504, 'dns_lookup_timeout')
    finally:
        _lock.release()


class Probe(Lookup):
    id: str
    created_at: float
